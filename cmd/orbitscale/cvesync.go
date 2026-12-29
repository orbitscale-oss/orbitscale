package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/cve"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

const cveNVDSource = "nvd-api"

// cveSyncLoop keeps the CVE catalog, KEV flags, and EPSS scores current, then
// rematches affected inventory. It is off unless ORBITSCALE_CVE_SYNC=true.
//
// The loop wakes at least once a minute so failure backoff and a short
// ORBITSCALE_CVE_SYNC_INTERVAL are both honored. Each run uses a configurable
// last-modified overlap (ORBITSCALE_CVE_SYNC_DAYS) so edits to older CVEs are
// observed as well as new publications.
func cveSyncLoop(ctx context.Context, st *store.Store, cfg config.Config, log *slog.Logger) {
	run := func() {
		now := time.Now().UTC()
		due, next := cveSyncDue(ctx, st, cfg, now)
		if !due {
			log.Debug("CVE sync not due", "next_attempt", next)
			return
		}
		syncCtx, cancel := context.WithTimeout(ctx, 2*time.Hour)
		defer cancel()
		start := time.Now()
		res := runCVESync(syncCtx, st, cfg)
		fields := []any{
			"imported", res.Imported, "rematched", res.Rematched, "changed", res.Changed,
			"kev", res.KEV, "epss", res.EPSS, "duration_s", int(time.Since(start).Seconds()),
		}
		if res.Err() != nil {
			log.Warn("CVE sync failed", append(fields, "error", res.Err())...)
			return
		}
		log.Info("CVE sync complete", fields...)
	}
	run()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// cveSyncDue returns true when any feed needs a run. It handles both the normal
// interval and a failure's next_attempt_at. The returned time is the earliest
// future attempt, for debug logging.
func cveSyncDue(ctx context.Context, st *store.Store, cfg config.Config, now time.Time) (bool, time.Time) {
	sources := []string{cveNVDSource, "cisa-kev", "first-epss"}
	states, err := st.CVESyncStates(ctx)
	if err != nil {
		return true, time.Time{}
	}
	bySource := make(map[string]store.CVESyncState, len(states))
	for _, s := range states {
		bySource[s.Source] = s
	}
	var earliest time.Time
	for _, source := range sources {
		state, ok := bySource[source]
		if !ok {
			return true, time.Time{}
		}
		if cve.SyncDue(now, state.LastSuccessAt, state.NextAttemptAt, cfg.CVESyncInterval) {
			return true, time.Time{}
		}
		if state.NextAttemptAt != nil && (earliest.IsZero() || state.NextAttemptAt.Before(earliest)) {
			earliest = *state.NextAttemptAt
		}
		if state.LastSuccessAt != nil {
			next := state.LastSuccessAt.Add(cfg.CVESyncInterval)
			if earliest.IsZero() || next.Before(earliest) {
				earliest = next
			}
		}
	}
	return false, earliest
}

type cveSyncResult struct {
	Imported   int
	Rematched  int
	Changed    int
	ChangedIDs []string
	KEV        int
	EPSS       int
	NVDErr     error
	KEVErr     error
	EPSSErr    error
}

func (r cveSyncResult) Err() error {
	return errors.Join(r.NVDErr, r.KEVErr, r.EPSSErr)
}

// runCVESync performs one continuous refresh: modified NVD window, KEV, EPSS,
// and a targeted rematch of services affected by the imported CVEs.
func runCVESync(ctx context.Context, st *store.Store, cfg config.Config) cveSyncResult {
	var res cveSyncResult
	fetcher := cve.NewFetcher(cfg.NVDAPIKey)
	overlap := cfg.CVESyncDays
	if overlap <= 0 {
		overlap = 3
	}
	end := time.Now().UTC()
	start := end.Add(-time.Duration(overlap) * 24 * time.Hour)
	changed := make([]string, 0)
	_, res.NVDErr = fetcher.FetchNVDModified(ctx, start, end, func(page []cve.Record) error {
		count, ids, err := st.UpsertCVEsDetailed(ctx, page)
		if err != nil {
			return err
		}
		res.Imported += count
		changed = append(changed, ids...)
		return nil
	})
	res.Changed = len(changed)
	res.ChangedIDs = changed
	_ = st.RecordCVESyncResult(ctx, cveNVDSource, res.Imported, res.NVDErr, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)

	if kev, err := fetcher.FetchKEV(ctx); err != nil {
		res.KEVErr = err
		_ = st.RecordCVESyncResult(ctx, "cisa-kev", 0, err, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
	} else if n, err := st.ApplyKEV(ctx, kev); err != nil {
		res.KEVErr = err
		_ = st.RecordCVESyncResult(ctx, "cisa-kev", 0, err, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
	} else {
		res.KEV = n
		_ = st.RecordCVESyncResult(ctx, "cisa-kev", n, nil, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
		// KEV flags and CVSS edits change per-service counters even when no
		// service-to-CVE match was added or removed.
		if _, err := st.RefreshServiceCVEStats(ctx); err != nil {
			res.KEVErr = err
		}
	}

	epssTotal := 0
	if _, err := fetcher.FetchEPSSBatches(ctx, 5000, func(batch []cve.EPSS) error {
		n, applyErr := st.ApplyEPSS(ctx, batch)
		if applyErr != nil {
			return applyErr
		}
		epssTotal += n
		return nil
	}); err != nil {
		res.EPSSErr = err
		_ = st.RecordCVESyncResult(ctx, "first-epss", epssTotal, err, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
	} else {
		res.EPSS = epssTotal
		_ = st.RecordCVESyncResult(ctx, "first-epss", epssTotal, nil, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
	}

	if len(changed) > 0 {
		n, err := st.RematchCVEs(ctx, changed, cfg.CVESyncRematchLimit)
		if err != nil {
			if res.NVDErr == nil {
				res.NVDErr = err
			}
		} else {
			res.Rematched = n
		}
	}
	return res
}
