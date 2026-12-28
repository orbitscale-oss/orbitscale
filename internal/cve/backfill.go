package cve

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// DefaultBackfillChunkDays is the largest publication window NVD accepts.
const DefaultBackfillChunkDays = 120

// BackfillCheckpoint is the durable progress record for a publication-date
// backfill. Cursor is the next chunk start; a checkpoint with Status
// "completed" has Cursor == RangeEnd.
type BackfillCheckpoint struct {
	Name        string     `json:"name"`
	RangeStart  time.Time  `json:"range_start"`
	RangeEnd    time.Time  `json:"range_end"`
	Cursor      time.Time  `json:"cursor"`
	ChunkDays   int        `json:"chunk_days"`
	Status      string     `json:"status"`
	Imported    int64      `json:"imported"`
	ChunksDone  int        `json:"chunks_done"`
	ChunksTotal int        `json:"chunks_total"`
	LastError   string     `json:"last_error,omitempty"`
	StartedAt   time.Time  `json:"started_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// BackfillStore persists checkpoints. The store package implements it; tests
// use an in-memory map.
type BackfillStore interface {
	LoadBackfillCheckpoint(ctx context.Context, name string) (*BackfillCheckpoint, error)
	SaveBackfillCheckpoint(ctx context.Context, cp *BackfillCheckpoint) error
}

// WindowFetcher fetches published CVEs for one NVD date window.
type WindowFetcher interface {
	FetchNVD(ctx context.Context, start, end time.Time, fn func([]Record) error) (int, error)
}

// BackfillProgress is emitted after each completed chunk.
type BackfillProgress struct {
	Chunk    int       `json:"chunk"`
	Chunks   int       `json:"chunks"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Imported int       `json:"imported"`
	Total    int64     `json:"total_imported"`
	Resumed  bool      `json:"resumed,omitempty"`
}

// BackfillOptions configures a resumable NVD publication backfill.
type BackfillOptions struct {
	Name         string
	From         time.Time
	To           time.Time
	ChunkDays    int
	Resume       bool
	Reset        bool
	Fetcher      WindowFetcher
	Import       func(ctx context.Context, records []Record) (int, error)
	Progress     func(BackfillProgress)
	ChunkDelay   time.Duration
	Retries      int
	RetryBackoff time.Duration
	Now          func() time.Time
}

// RunBackfill imports [From, To) in chunks of at most 120 days. Progress is
// checkpointed before and after every chunk, so an interrupted run resumes at
// the failed chunk without restarting earlier windows. Chunk imports must be
// idempotent because a retried chunk can replay its pages.
func RunBackfill(ctx context.Context, store BackfillStore, opts BackfillOptions) (*BackfillCheckpoint, error) {
	if store == nil {
		return nil, errors.New("backfill: nil checkpoint store")
	}
	if opts.Fetcher == nil {
		return nil, errors.New("backfill: nil NVD fetcher")
	}
	if opts.Import == nil {
		return nil, errors.New("backfill: nil importer")
	}
	from, to := opts.From.UTC(), opts.To.UTC()
	if !to.After(from) {
		return nil, fmt.Errorf("backfill: invalid range %s..%s", from.Format(time.RFC3339), to.Format(time.RFC3339))
	}
	name := opts.Name
	if name == "" {
		name = "nvd-published"
	}
	chunkDays := opts.ChunkDays
	if chunkDays <= 0 || chunkDays > DefaultBackfillChunkDays {
		chunkDays = DefaultBackfillChunkDays
	}
	chunks := PlanNVDChunks(from, to, chunkDays)
	if len(chunks) == 0 {
		return nil, errors.New("backfill: no chunks planned")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	cp := &BackfillCheckpoint{
		Name: name, RangeStart: from, RangeEnd: to, Cursor: from,
		ChunkDays: chunkDays, Status: "running", ChunksTotal: len(chunks),
		StartedAt: now, UpdatedAt: now,
	}
	resumed := false
	if opts.Resume && !opts.Reset {
		old, err := store.LoadBackfillCheckpoint(ctx, name)
		if err != nil && !errors.Is(err, ErrBackfillCheckpointNotFound) {
			return nil, err
		}
		if old != nil && sameBackfillRange(old, from, to, chunkDays) {
			if old.Status == "completed" {
				return old, nil
			}
			cp = old
			cp.ChunksTotal = len(chunks)
			resumed = cp.Cursor.After(from)
		}
	}
	if opts.Reset {
		cp.Status = "running"
		cp.Cursor = from
		cp.Imported = 0
		cp.ChunksDone = 0
		cp.LastError = ""
		cp.CompletedAt = nil
		cp.StartedAt = now
	}
	startIndex := 0
	if resumed {
		startIndex = chunkIndexForCursor(chunks, cp.Cursor)
		cp.Cursor = chunks[startIndex].Start
	}
	cp.Status = "running"
	cp.UpdatedAt = now
	if err := store.SaveBackfillCheckpoint(ctx, cp); err != nil {
		return cp, err
	}

	attempts := opts.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	backoff := opts.RetryBackoff
	if backoff <= 0 {
		backoff = DefaultRetryBackoff
	}

	for i := startIndex; i < len(chunks); i++ {
		chunk := chunks[i]
		var imported int
		var lastErr error
		for attempt := 1; attempt <= attempts; attempt++ {
			imported = 0
			_, lastErr = opts.Fetcher.FetchNVD(ctx, chunk.Start, chunk.End, func(page []Record) error {
				n, err := opts.Import(ctx, page)
				if err != nil {
					return err
				}
				imported += n
				return nil
			})
			if lastErr == nil {
				break
			}
			if attempt < attempts {
				if err := sleepContext(ctx, BackoffDelay(attempt, backoff, 10*backoff)); err != nil {
					lastErr = err
					break
				}
			}
		}
		if lastErr != nil {
			cp.Status = "failed"
			cp.LastError = lastErr.Error()
			cp.Cursor = chunk.Start
			cp.UpdatedAt = nowFn().UTC()
			_ = store.SaveBackfillCheckpoint(ctx, cp)
			return cp, fmt.Errorf("backfill chunk %s..%s: %w",
				chunk.Start.Format(time.RFC3339), chunk.End.Format(time.RFC3339), lastErr)
		}
		cp.Imported += int64(imported)
		cp.Cursor = chunk.End
		cp.ChunksDone++
		cp.LastError = ""
		cp.UpdatedAt = nowFn().UTC()
		if err := store.SaveBackfillCheckpoint(ctx, cp); err != nil {
			return cp, err
		}
		if opts.Progress != nil {
			opts.Progress(BackfillProgress{
				Chunk: i + 1, Chunks: len(chunks), Start: chunk.Start, End: chunk.End,
				Imported: imported, Total: cp.Imported, Resumed: resumed && i == startIndex,
			})
		}
		if i < len(chunks)-1 && opts.ChunkDelay > 0 {
			if err := sleepContext(ctx, opts.ChunkDelay); err != nil {
				cp.Status = "failed"
				cp.LastError = err.Error()
				cp.Cursor = chunks[i+1].Start
				cp.UpdatedAt = nowFn().UTC()
				_ = store.SaveBackfillCheckpoint(ctx, cp)
				return cp, err
			}
		}
	}
	done := nowFn().UTC()
	cp.Status = "completed"
	cp.Cursor = to
	cp.CompletedAt = new(done)
	cp.UpdatedAt = done
	if err := store.SaveBackfillCheckpoint(ctx, cp); err != nil {
		return cp, err
	}
	return cp, nil
}

func sameBackfillRange(cp *BackfillCheckpoint, from, to time.Time, chunkDays int) bool {
	return cp.RangeStart.UTC().Equal(from) && cp.RangeEnd.UTC().Equal(to) && cp.ChunkDays == chunkDays
}

func chunkIndexForCursor(chunks []NVDRange, cursor time.Time) int {
	cursor = cursor.UTC()
	for i, ch := range chunks {
		if !cursor.After(ch.Start) {
			return i
		}
		if cursor.Before(ch.End) {
			return i
		}
	}
	return len(chunks) - 1
}

// ErrBackfillCheckpointNotFound is returned by stores when no checkpoint
// exists for a name.
var ErrBackfillCheckpointNotFound = errors.New("backfill checkpoint not found")

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
