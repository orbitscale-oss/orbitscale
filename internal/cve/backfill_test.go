package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestPlanNVDChunks(t *testing.T) {
	from := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	chunks := PlanNVDChunks(from, to, 120)
	if len(chunks) != 4 {
		t.Fatalf("chunks=%d want 4: %+v", len(chunks), chunks)
	}
	if !chunks[0].Start.Equal(from) || !chunks[len(chunks)-1].End.Equal(to) {
		t.Fatalf("range not covered: %+v", chunks)
	}
	for i, ch := range chunks {
		if !ch.End.After(ch.Start) {
			t.Fatalf("chunk %d empty", i)
		}
		if ch.End.Sub(ch.Start) > 120*24*time.Hour {
			t.Fatalf("chunk %d too long: %s", i, ch.End.Sub(ch.Start))
		}
		if i > 0 && !ch.Start.Equal(chunks[i-1].End) {
			t.Fatalf("chunk %d does not start at previous end", i)
		}
	}
	if got := PlanNVDChunks(from, to, 365); len(got) != 4 || got[0].End.Sub(got[0].Start) != 120*24*time.Hour {
		t.Fatalf("oversized chunkDays not clamped: %+v", got)
	}
	if got := PlanNVDChunks(to, from, 120); len(got) != 0 {
		t.Fatalf("reverse range must be empty: %+v", got)
	}
}

func TestBackoffAndSyncDue(t *testing.T) {
	if got := BackoffDelay(1, time.Minute, time.Hour); got != time.Minute {
		t.Fatalf("first backoff=%s", got)
	}
	if got := BackoffDelay(4, time.Minute, time.Hour); got != 8*time.Minute {
		t.Fatalf("fourth backoff=%s want 8m", got)
	}
	if got := BackoffDelay(20, time.Minute, time.Hour); got != time.Hour {
		t.Fatalf("backoff cap=%s", got)
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if !SyncDue(now, nil, nil, time.Hour) {
		t.Fatal("never-synced feed must be due")
	}
	last := now.Add(-30 * time.Minute)
	if SyncDue(now, &last, nil, time.Hour) {
		t.Fatal("fresh success must not be due before interval")
	}
	future := now.Add(time.Minute)
	if SyncDue(now, &last, &future, time.Hour) {
		t.Fatal("failure backoff must suppress the run")
	}
	past := now.Add(-time.Minute)
	if !SyncDue(now, &last, &past, time.Hour) {
		t.Fatal("elapsed backoff must be due")
	}
}

type memBackfillStore struct {
	mu sync.Mutex
	cp map[string]*BackfillCheckpoint
}

func (m *memBackfillStore) LoadBackfillCheckpoint(_ context.Context, name string) (*BackfillCheckpoint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp, ok := m.cp[name]
	if !ok {
		return nil, ErrBackfillCheckpointNotFound
	}
	copy := *cp
	return &copy, nil
}

func (m *memBackfillStore) SaveBackfillCheckpoint(_ context.Context, cp *BackfillCheckpoint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copy := *cp
	m.cp[cp.Name] = new(copy)
	return nil
}

type fakeNVDEntry struct {
	CVE         string
	Published   time.Time
	LastMod     time.Time
	Description string
}

type fakeNVDServer struct {
	srv       *httptest.Server
	mu        sync.Mutex
	requests  []map[string]string
	failStart func(time.Time) bool
	failures  int
}

func newFakeNVDServer(t *testing.T, entries []fakeNVDEntry) *fakeNVDServer {
	t.Helper()
	f := &fakeNVDServer{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		params := map[string]string{}
		for k := range q {
			params[k] = q.Get(k)
		}
		f.requests = append(f.requests, params)
		fail := f.failStart
		f.mu.Unlock()

		startKey, endKey := "pubStartDate", "pubEndDate"
		if q.Get("lastModStartDate") != "" {
			startKey, endKey = "lastModStartDate", "lastModEndDate"
		}
		start := parseNVDTime(q.Get(startKey))
		end := parseNVDTime(q.Get(endKey))
		if fail != nil && start != nil && fail(*start) {
			f.mu.Lock()
			f.failures++
			f.mu.Unlock()
			http.Error(w, `{"error":"injected NVD failure"}`, http.StatusServiceUnavailable)
			return
		}
		var matched []fakeNVDEntry
		for _, e := range entries {
			at := e.Published
			if startKey == "lastModStartDate" {
				at = e.LastMod
			}
			if start != nil && at.Before(*start) {
				continue
			}
			if end != nil && !at.Before(*end) {
				continue
			}
			matched = append(matched, e)
		}
		writeFakeNVD(w, matched, q.Get("startIndex"))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func writeFakeNVD(w http.ResponseWriter, entries []fakeNVDEntry, startIndexRaw string) {
	startIndex, _ := strconv.Atoi(startIndexRaw)
	if startIndex > len(entries) {
		startIndex = len(entries)
	}
	page := entries[startIndex:]
	type vuln struct {
		CVE map[string]any `json:"cve"`
	}
	out := struct {
		ResultsPerPage  int    `json:"resultsPerPage"`
		StartIndex      int    `json:"startIndex"`
		TotalResults    int    `json:"totalResults"`
		Vulnerabilities []vuln `json:"vulnerabilities"`
	}{ResultsPerPage: len(page), StartIndex: startIndex, TotalResults: len(entries)}
	for _, e := range page {
		out.Vulnerabilities = append(out.Vulnerabilities, vuln{CVE: map[string]any{
			"id": e.CVE, "published": e.Published.Format("2006-01-02T15:04:05.000"),
			"lastModified": e.LastMod.Format("2006-01-02T15:04:05.000"),
			"vulnStatus":   "Analyzed",
			"descriptions": []map[string]string{{"lang": "en", "value": e.Description}},
			"metrics": map[string]any{"cvssMetricV31": []map[string]any{{
				"cvssData": map[string]any{"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"},
			}}},
			"configurations": []map[string]any{},
			"references":     []map[string]any{},
		}})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeNVDServer) requestParams() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]map[string]string, len(f.requests))
	copy(out, f.requests)
	return out
}

func TestBackfillFakeNVDPagesChunkingAndIdempotence(t *testing.T) {
	entries := []fakeNVDEntry{
		{CVE: "CVE-2025-1001", Published: mustTime(t, "2025-02-01T00:00:00Z"), LastMod: mustTime(t, "2025-02-02T00:00:00Z"), Description: "one"},
		{CVE: "CVE-2025-1002", Published: mustTime(t, "2025-05-15T00:00:00Z"), LastMod: mustTime(t, "2025-05-16T00:00:00Z"), Description: "two"},
	}
	fake := newFakeNVDServer(t, entries)
	fetcher := NewFetcher("")
	fetcher.NVDURL = fake.srv.URL
	fetcher.MinInterval = 0
	mem := &memBackfillStore{cp: map[string]*BackfillCheckpoint{}}
	imported := map[string]int{}
	opts := BackfillOptions{
		Name: "nvd-published", From: mustTime(t, "2025-01-01T00:00:00Z"),
		To: mustTime(t, "2025-06-01T00:00:00Z"), Fetcher: fetcher, Resume: true,
		Import: func(_ context.Context, page []Record) (int, error) {
			for _, r := range page {
				imported[r.ID]++
			}
			return len(page), nil
		},
	}
	cp, err := RunBackfill(t.Context(), mem, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Status != "completed" || cp.Imported != 2 || cp.ChunksDone != 2 || !cp.Cursor.Equal(opts.To) {
		t.Fatalf("checkpoint: %+v", cp)
	}
	reqs := fake.requestParams()
	if len(reqs) != 2 {
		t.Fatalf("requests=%d want 2: %+v", len(reqs), reqs)
	}
	for _, req := range reqs {
		if req["pubStartDate"] == "" || req["pubEndDate"] == "" {
			t.Fatalf("missing publication window: %+v", req)
		}
		start := parseNVDTime(req["pubStartDate"])
		end := parseNVDTime(req["pubEndDate"])
		if start == nil || end == nil || end.Sub(*start) > 120*24*time.Hour {
			t.Fatalf("invalid chunk window: %+v", req)
		}
	}

	// A completed checkpoint is a no-op unless reset; a reset replay is
	// idempotent because the importer upserts by CVE id.
	if _, err := RunBackfill(t.Context(), mem, opts); err != nil {
		t.Fatal(err)
	}
	if got := len(fake.requestParams()); got != 2 {
		t.Fatalf("completed resume fetched again: %d requests", got)
	}
	opts.Reset = true
	if _, err := RunBackfill(t.Context(), mem, opts); err != nil {
		t.Fatal(err)
	}
	if len(imported) != 2 || imported["CVE-2025-1001"] != 2 || imported["CVE-2025-1002"] != 2 {
		t.Fatalf("idempotent replay imported: %+v", imported)
	}
}

func TestBackfillResumeAfterFailure(t *testing.T) {
	entries := []fakeNVDEntry{
		{CVE: "CVE-2025-2001", Published: mustTime(t, "2025-02-01T00:00:00Z"), LastMod: mustTime(t, "2025-02-02T00:00:00Z"), Description: "one"},
		{CVE: "CVE-2025-2002", Published: mustTime(t, "2025-05-15T00:00:00Z"), LastMod: mustTime(t, "2025-05-16T00:00:00Z"), Description: "two"},
	}
	fake := newFakeNVDServer(t, entries)
	secondChunk := mustTime(t, "2025-05-01T00:00:00Z")
	fake.failStart = func(start time.Time) bool { return !start.Before(secondChunk) }
	fetcher := NewFetcher("")
	fetcher.NVDURL = fake.srv.URL
	fetcher.MinInterval = 0
	mem := &memBackfillStore{cp: map[string]*BackfillCheckpoint{}}
	imported := map[string]int{}
	opts := BackfillOptions{
		Name: "nvd-published", From: mustTime(t, "2025-01-01T00:00:00Z"),
		To: mustTime(t, "2025-06-01T00:00:00Z"), Fetcher: fetcher, Resume: true,
		Import: func(_ context.Context, page []Record) (int, error) {
			for _, r := range page {
				imported[r.ID]++
			}
			return len(page), nil
		},
	}
	if _, err := RunBackfill(t.Context(), mem, opts); err == nil {
		t.Fatal("expected injected failure")
	}
	cp, err := mem.LoadBackfillCheckpoint(t.Context(), "nvd-published")
	if err != nil {
		t.Fatal(err)
	}
	if cp.Status != "failed" || !cp.Cursor.Equal(secondChunk) || cp.ChunksDone != 1 || cp.Imported != 1 {
		t.Fatalf("failed checkpoint: %+v", cp)
	}
	fake.mu.Lock()
	fake.failStart = nil
	fake.mu.Unlock()
	before := len(fake.requestParams())
	cp, err = RunBackfill(t.Context(), mem, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Status != "completed" || cp.ChunksDone != 2 || cp.Imported != 2 {
		t.Fatalf("resumed checkpoint: %+v", cp)
	}
	reqs := fake.requestParams()[before:]
	if len(reqs) != 1 {
		t.Fatalf("resume made %d requests, want 1: %+v", len(reqs), reqs)
	}
	start := parseNVDTime(reqs[0]["pubStartDate"])
	if start == nil || !start.Equal(secondChunk) {
		t.Fatalf("resume started at %v want %v", start, secondChunk)
	}
	if len(imported) != 2 {
		t.Fatalf("imports after resume: %+v", imported)
	}
}

func TestBackfillRetriesTransientFailure(t *testing.T) {
	entries := []fakeNVDEntry{
		{CVE: "CVE-2025-3001", Published: mustTime(t, "2025-02-01T00:00:00Z"), LastMod: mustTime(t, "2025-02-02T00:00:00Z"), Description: "one"},
	}
	fake := newFakeNVDServer(t, entries)
	var once sync.Once
	fake.failStart = func(time.Time) bool {
		failed := false
		once.Do(func() { failed = true })
		return failed
	}
	fetcher := NewFetcher("")
	fetcher.NVDURL = fake.srv.URL
	fetcher.MinInterval = 0
	mem := &memBackfillStore{cp: map[string]*BackfillCheckpoint{}}
	opts := BackfillOptions{
		Name: "nvd-published", From: mustTime(t, "2025-01-01T00:00:00Z"),
		To: mustTime(t, "2025-03-01T00:00:00Z"), Fetcher: fetcher,
		Import:  func(_ context.Context, page []Record) (int, error) { return len(page), nil },
		Retries: 1, RetryBackoff: time.Millisecond,
	}
	cp, err := RunBackfill(t.Context(), mem, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Status != "completed" || cp.Imported != 1 {
		t.Fatalf("checkpoint: %+v", cp)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.failures != 1 {
		t.Fatalf("failures=%d want 1", fake.failures)
	}
}

func TestFetchNVDModifiedUsesLastModifiedWindow(t *testing.T) {
	entries := []fakeNVDEntry{
		{CVE: "CVE-2020-4001", Published: mustTime(t, "2020-01-01T00:00:00Z"), LastMod: mustTime(t, "2025-02-10T00:00:00Z"), Description: "old cve edited"},
		{CVE: "CVE-2020-4002", Published: mustTime(t, "2020-01-01T00:00:00Z"), LastMod: mustTime(t, "2024-02-10T00:00:00Z"), Description: "old edit"},
	}
	fake := newFakeNVDServer(t, entries)
	fetcher := NewFetcher("")
	fetcher.NVDURL = fake.srv.URL
	fetcher.MinInterval = 0
	var ids []string
	n, err := fetcher.FetchNVDModified(t.Context(),
		mustTime(t, "2025-01-01T00:00:00Z"), mustTime(t, "2025-03-01T00:00:00Z"),
		func(page []Record) error {
			for _, r := range page {
				ids = append(ids, r.ID)
			}
			return nil
		})
	if err != nil || n != 1 || len(ids) != 1 || ids[0] != "CVE-2020-4001" {
		t.Fatalf("modified fetch: n=%d ids=%v err=%v", n, ids, err)
	}
	reqs := fake.requestParams()
	if len(reqs) != 1 || reqs[0]["lastModStartDate"] == "" || reqs[0]["lastModEndDate"] == "" {
		t.Fatalf("requests: %+v", reqs)
	}
	if reqs[0]["pubStartDate"] != "" {
		t.Fatalf("modified fetch leaked publication params: %+v", reqs[0])
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(fmt.Errorf("parse time %q: %w", s, err))
	}
	return ts.UTC()
}
