package intel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// SyncOptions tunes the continuous scheduler.
type SyncOptions struct {
	Interval       time.Duration
	BackfillMonths int
	MaxItems       int
	Timeout        time.Duration
}

func (o SyncOptions) withDefaults() SyncOptions {
	if o.Interval <= 0 {
		o.Interval = 5 * time.Minute
	}
	if o.BackfillMonths <= 0 || o.BackfillMonths > 24 {
		o.BackfillMonths = 3
	}
	if o.MaxItems <= 0 || o.MaxItems > 5000 {
		o.MaxItems = 500
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Minute
	}
	return o
}

// Syncer owns source scheduling, conditional fetches, parsing, and merge
// handoff. Failures are isolated per source; one broken feed never stops the
// rest of the registry.
type Syncer struct {
	sink   Sink
	fetch  *Fetcher
	opts   SyncOptions
	log    *slog.Logger
	now    func() time.Time
	mu     sync.Mutex
	active bool
}

// NewSyncer wires a persistence sink and fetcher.
func NewSyncer(sink Sink, fetcher *Fetcher, opts SyncOptions, log *slog.Logger) *Syncer {
	if fetcher == nil {
		fetcher = NewFetcher(nil)
	}
	if log == nil {
		log = slog.Default()
	}
	return &Syncer{sink: sink, fetch: fetcher, opts: opts.withDefaults(), log: log, now: time.Now}
}

// Run blocks until ctx is cancelled. It starts with an immediate due pass so a
// process restart does not wait for the first interval.
func (s *Syncer) Run(ctx context.Context) {
	s.syncDue(ctx)
	ticker := time.NewTicker(s.opts.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.syncDue(ctx)
		}
	}
}

func (s *Syncer) syncDue(ctx context.Context) {
	sources, err := s.sink.ListSources(ctx)
	if err != nil {
		s.log.Warn("intel source list failed", "error", err)
		return
	}
	now := s.now().UTC()
	for _, source := range sources {
		if !source.Enabled {
			continue
		}
		if source.NextSyncAt != nil && source.NextSyncAt.After(now) {
			continue
		}
		mode := "incremental"
		if source.LastSyncAt == nil {
			// A fresh source starts with a bounded backfill so the feed has
			// history immediately; subsequent passes are incremental.
			mode = "backfill"
		}
		result, err := s.SyncSource(ctx, source.ID, mode)
		if err != nil {
			s.log.Warn("intel source sync failed", "source", source.ID, "error", err)
			continue
		}
		s.log.Info("intel source synced", "source", source.ID,
			"fetched", result.Fetched, "imported", result.Imported, "updated", result.Updated,
			"deduped", result.Deduped, "not_modified", result.NotModified)
	}
}

// SyncSources synchronizes the named sources, or every enabled source when
// ids is empty. Results are returned in registry order. Errors are per-source
// and do not abort the remaining sources.
func (s *Syncer) SyncSources(ctx context.Context, ids []string, mode string) ([]SyncResult, error) {
	sources, err := s.sink.ListSources(ctx)
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, id := range ids {
		wanted[strings.TrimSpace(id)] = true
	}
	var results []SyncResult
	var errs []string
	for _, source := range sources {
		if len(wanted) > 0 && !wanted[source.ID] {
			continue
		}
		result, err := s.SyncSource(ctx, source.ID, mode)
		if err != nil {
			errs = append(errs, source.ID+": "+err.Error())
			results = append(results, result)
			continue
		}
		results = append(results, result)
	}
	if len(errs) > 0 {
		return results, errors.New(strings.Join(errs, "; "))
	}
	return results, nil
}

// SyncSource performs one source sync. The returned result is always populated
// enough for an audit row even when err is non-nil.
func (s *Syncer) SyncSource(ctx context.Context, id, mode string) (SyncResult, error) {
	source, err := s.sink.GetSource(ctx, id)
	if err != nil {
		return SyncResult{Source: id, Mode: mode, Status: "failed", Error: err.Error()}, err
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "backfill" {
		mode = "incremental"
	}
	result := SyncResult{Source: id, Mode: mode, Status: "ok"}
	if !source.Enabled {
		result.Status = "skipped"
		result.Error = "source is disabled"
		return result, nil
	}
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return result, errors.New("intel sync already running")
	}
	s.active = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active = false
		s.mu.Unlock()
	}()

	started := s.now()
	runID, runErr := s.sink.StartSyncRun(ctx, id, mode)
	if runErr != nil {
		s.log.Warn("intel sync run could not be recorded", "source", id, "error", runErr)
	}

	syncCtx := ctx
	cancel := func() {}
	if s.opts.Timeout > 0 {
		syncCtx, cancel = context.WithTimeout(ctx, s.opts.Timeout)
	}
	defer cancel()

	items, fetched, notModified, etag, lastModified, fetchErr := s.fetchSource(syncCtx, source, mode)
	result.Fetched = fetched
	result.NotModified = notModified
	if fetchErr == nil && len(items) > 0 {
		merge, mergeErr := s.sink.UpsertIntelItems(syncCtx, items)
		if mergeErr != nil {
			fetchErr = fmt.Errorf("persist items: %w", mergeErr)
		} else {
			result.Imported = merge.Imported
			result.Updated = merge.Updated
			result.Deduped = merge.Deduped
			if alerter, ok := s.sink.(ExploitAlertSink); ok {
				_ = alerter.SyncExploitAlerts(syncCtx, source.ID, items)
			}
		}
	}
	if fetchErr != nil {
		result.Status = "failed"
		result.Error = fetchErr.Error()
		result.Duration = s.now().Sub(started)
		if runID != 0 {
			_ = s.sink.FinishSyncRun(ctx, runID, result)
		}
		failures := source.ConsecutiveFailures + 1
		next := s.now().UTC().Add(s.backoff(source, failures))
		_ = s.sink.RecordSourceFailure(ctx, id, fetchErr.Error(), failures, next)
		return result, fetchErr
	}
	cursor := source.Cursor
	if cursor == nil {
		cursor = map[string]string{}
	}
	cursor["mode"] = mode
	cursor["last_count"] = fmt.Sprint(len(items))
	if notModified {
		// Keep the stored validators and advance the due time; a 304 is a
		// successful sync.
		etag, lastModified = source.ETag, source.LastModified
	}
	_ = s.sink.RecordSourceFetch(ctx, id, etag, lastModified, cursor,
		s.now().UTC().Add(s.interval(source)))
	_ = s.sink.RecordSourceSuccess(ctx, id, s.now().UTC())
	result.Duration = s.now().Sub(started)
	if runID != 0 {
		_ = s.sink.FinishSyncRun(ctx, runID, result)
	}
	return result, nil
}

func (s *Syncer) interval(source SourceState) time.Duration {
	minutes := source.MinIntervalSeconds
	if minutes <= 0 {
		minutes = 900
	}
	return time.Duration(minutes) * time.Second
}

func (s *Syncer) backoff(source SourceState, failures int) time.Duration {
	base := s.interval(source)
	if base < time.Minute {
		base = time.Minute
	}
	if failures < 1 {
		failures = 1
	}
	shift := failures - 1
	if shift > 6 {
		shift = 6
	}
	delay := base * time.Duration(1<<shift)
	if delay > 24*time.Hour {
		delay = 24 * time.Hour
	}
	if delay < 5*time.Minute {
		delay = 5 * time.Minute
	}
	return delay
}

func (s *Syncer) fetchSource(ctx context.Context, source SourceState, mode string) ([]Item, int, bool, string, string, error) {
	if source.Kind == KindPacketStorm {
		return s.fetchPacketStorm(ctx, source, mode)
	}
	endpoints := SourceEndpoints(source, mode, s.opts.BackfillMonths, s.now())
	if len(endpoints) == 0 {
		return nil, 0, false, "", "", errors.New("source has no fetch endpoints")
	}
	seen := map[string]bool{}
	items := []Item{}
	fetched := 0
	notModified := true
	etag, lastModified := source.ETag, source.LastModified
	var firstErr error
	for i, endpoint := range endpoints {
		opts := FetchOptions{MinInterval: time.Second}
		if i == 0 {
			opts.ETag = source.ETag
			opts.LastModified = source.LastModified
		}
		opts.CheckRobots = source.Kind == KindOpenwall || source.Kind == KindSeclists
		res, err := s.fetch.Get(ctx, endpoint, opts)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if res.NotModified {
			continue
		}
		notModified = false
		if i == 0 {
			if res.ETag != "" {
				etag = res.ETag
			}
			if res.LastModified != "" {
				lastModified = res.LastModified
			}
		}
		parsedSource := source
		parsedSource.URL = endpoint
		parsed, err := ParseSource(source.Kind, res.Body, parsedSource)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", endpoint, err)
			}
			continue
		}
		fetched += len(parsed)
		for _, item := range parsed {
			key := item.Source + "\x00" + item.SourceID
			if item.SourceID == "" {
				key = item.Source + "\x00" + item.URL
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			items = append(items, item)
			if len(items) >= s.opts.MaxItems {
				break
			}
		}
		if len(items) >= s.opts.MaxItems {
			break
		}
	}
	if len(items) == 0 && firstErr != nil {
		return nil, fetched, false, etag, lastModified, firstErr
	}
	if len(items) == 0 && !notModified {
		// An empty successful parse is valid; callers can see fetched=0.
		notModified = false
	}
	return items, fetched, notModified, etag, lastModified, nil
}

// fetchPacketStorm calls the licensed Packet Storm JSON API. Public RSS was
// retired in 2025 and the site forbids scraping, so this source stays disabled
// until an operator supplies an API secret.
func (s *Syncer) fetchPacketStorm(ctx context.Context, source SourceState, mode string) ([]Item, int, bool, string, string, error) {
	secret := strings.TrimSpace(s.fetch.PacketStormSecret)
	if secret == "" {
		return nil, 0, false, "", "", errors.New("packetstorm API secret is not configured")
	}
	pages := packetStormPages(mode)
	seen := map[string]bool{}
	items := []Item{}
	fetched := 0
	var firstErr error
	for page := 1; page <= pages; page++ {
		form := url.Values{}
		form.Set("area", "files")
		form.Set("section", "main")
		form.Set("page", fmt.Sprint(page))
		form.Set("output", "json")
		res, err := s.fetch.PostForm(ctx, source.URL, form, map[string]string{"Apisecret": secret},
			FetchOptions{MinInterval: time.Second})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		parsed, err := ParsePacketStorm(res.Body, source.ID)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		fetched += len(parsed)
		for _, item := range parsed {
			key := item.Source + "\x00" + item.SourceID
			if seen[key] {
				continue
			}
			seen[key] = true
			items = append(items, item)
			if len(items) >= s.opts.MaxItems {
				break
			}
		}
		if len(items) >= s.opts.MaxItems {
			break
		}
	}
	if len(items) == 0 && firstErr != nil {
		return nil, fetched, false, "", "", firstErr
	}
	return items, fetched, false, "", "", nil
}

// SourceEndpoints builds the concrete URLs for a sync pass. HTML mailing-list
// archives are fetched month by month; backfill walks a bounded number of
// months, incremental refreshes the current and previous month.
func SourceEndpoints(source SourceState, mode string, backfillMonths int, now time.Time) []string {
	now = now.UTC()
	switch source.Kind {
	case KindGitHubAdvisories:
		pages := 1
		if mode == "backfill" {
			pages = 3
		}
		out := make([]string, 0, pages)
		for page := 1; page <= pages; page++ {
			u, err := url.Parse(source.URL)
			if err != nil {
				continue
			}
			q := u.Query()
			q.Set("per_page", "100")
			q.Set("sort", "published")
			q.Set("direction", "desc")
			if page > 1 {
				q.Set("page", fmt.Sprint(page))
			}
			u.RawQuery = q.Encode()
			out = append(out, u.String())
		}
		return out
	case KindOpenwall:
		months := 2
		if mode == "backfill" {
			months = backfillMonths
		}
		out := make([]string, 0, months)
		for i := range months {
			t := now.AddDate(0, -i, 0)
			out = append(out, fmt.Sprintf("%s/%04d/%02d/", strings.TrimRight(source.URL, "/"), t.Year(), int(t.Month())))
		}
		return out
	case KindSeclists:
		months := 2
		if mode == "backfill" {
			months = backfillMonths
		}
		out := make([]string, 0, months)
		for i := range months {
			t := now.AddDate(0, -i, 0)
			out = append(out, fmt.Sprintf("%s/%04d/%s/", strings.TrimRight(source.URL, "/"), t.Year(), t.Format("Jan")))
		}
		return out
	default:
		if strings.TrimSpace(source.URL) == "" {
			return nil
		}
		return []string{source.URL}
	}
}

// SortSources is a stable helper for API responses and tests.
func SortSources(sources []SourceState) {
	slices.SortFunc(sources, func(a, b SourceState) int { return cmp.Compare(a.ID, b.ID) })
}
