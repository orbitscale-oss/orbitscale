package store

import (
	"context"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/cve"
	"github.com/orbitscale-oss/orbitscale/internal/model"
)

func yearRecord(id string, published time.Time) cve.Record {
	return cve.Record{
		ID: id, Description: "test " + id, Published: &published,
		CVSSScore: 7.5, Severity: "high",
		Affected: []cve.Affected{{Vendor: "nginx", Product: "nginx", VersionEndExcluding: "1.25.0", Vulnerable: true}},
	}
}

func TestCVEYearFilterFacetsAndCoverage(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	records := []cve.Record{
		yearRecord("CVE-2024-1001", time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)),
		yearRecord("CVE-2025-1001", time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)),
		yearRecord("CVE-2026-1001", time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)),
	}
	if n, err := st.UpsertCVEs(ctx, records); err != nil || n != 3 {
		t.Fatalf("import: n=%d err=%v", n, err)
	}
	page, err := st.ListCVEsPage(ctx, CVEOptions{Year: 2025, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Data) != 1 || page.Data[0].ID != "CVE-2025-1001" {
		t.Fatalf("year filter: %+v", page)
	}
	if len(page.Years) != 3 {
		t.Fatalf("facets must ignore year filter: %+v", page.Years)
	}
	counts := map[int]int64{}
	for _, y := range page.Years {
		counts[y.Year] = y.Count
	}
	if counts[2024] != 1 || counts[2025] != 1 || counts[2026] != 1 {
		t.Fatalf("year counts: %+v", counts)
	}
	multi, _, err := st.ListCVEs(ctx, CVEOptions{Years: []int{2025, 2026}, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(multi) != 2 {
		t.Fatalf("multi-year filter: %+v", multi)
	}
	cov, err := st.CVECoverage(ctx,
		time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if cov.Total != 3 || len(cov.Years) != 3 || len(cov.Missing) != 0 {
		t.Fatalf("coverage: %+v", cov)
	}
	if cov.PublishedMin == nil || cov.PublishedMax == nil ||
		cov.PublishedMin.Year() != 2024 || cov.PublishedMax.Year() != 2026 {
		t.Fatalf("published range: %+v", cov)
	}
	missing, err := st.CVECoverage(ctx,
		time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(missing.Missing) != 1 || missing.Missing[0] != 2027 {
		t.Fatalf("missing years: %+v", missing.Missing)
	}
}

func TestCVESyncStateBackoffAndSuccessReset(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	source := "test-nvd"
	if err := st.RecordCVESyncResult(ctx, source, 10, nil, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	state, err := st.GetCVESyncState(ctx, source)
	if err != nil || state == nil {
		t.Fatalf("state: %+v %v", state, err)
	}
	if state.ConsecutiveFailures != 0 || state.LastSuccessAt == nil || state.NextAttemptAt != nil || state.ImportedTotal != 10 {
		t.Fatalf("initial state: %+v", state)
	}
	firstSuccess := *state.LastSuccessAt
	now := time.Now().UTC()
	if err := st.RecordCVESyncResult(ctx, source, 2, context.DeadlineExceeded, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	state, _ = st.GetCVESyncState(ctx, source)
	if state.ConsecutiveFailures != 1 || state.NextAttemptAt == nil {
		t.Fatalf("first failure: %+v", state)
	}
	if state.NextAttemptAt.Before(now.Add(30*time.Second)) || state.NextAttemptAt.After(now.Add(2*time.Minute)) {
		t.Fatalf("first backoff out of range: %s", state.NextAttemptAt.Sub(now))
	}
	firstNext := *state.NextAttemptAt
	if state.LastSuccessAt == nil || !state.LastSuccessAt.Equal(firstSuccess) {
		t.Fatalf("failure must not advance last success: %+v", state)
	}
	if state.ImportedTotal != 12 {
		t.Fatalf("partial import not counted: %+v", state)
	}
	if err := st.RecordCVESyncResult(ctx, source, 0, context.DeadlineExceeded, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	state, _ = st.GetCVESyncState(ctx, source)
	if state.ConsecutiveFailures != 2 || state.NextAttemptAt == nil || !state.NextAttemptAt.After(firstNext) {
		t.Fatalf("second failure must back off further: %+v (first %s)", state, firstNext)
	}
	if err := st.RecordCVESyncResult(ctx, source, 5, nil, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	state, _ = st.GetCVESyncState(ctx, source)
	if state.ConsecutiveFailures != 0 || state.NextAttemptAt != nil || state.LastError != "" {
		t.Fatalf("success did not reset backoff: %+v", state)
	}
	if state.ImportedTotal != 17 {
		t.Fatalf("imported total: %+v", state)
	}
	states, err := st.CVESyncStates(ctx)
	if err != nil || len(states) != 1 || states[0].Source != source {
		t.Fatalf("states: %+v %v", states, err)
	}
}

func TestBackfillCheckpointRoundTrip(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cp := &cve.BackfillCheckpoint{
		Name: "nvd-published", RangeStart: start, RangeEnd: end,
		Cursor: start.AddDate(0, 0, 120), ChunkDays: 120, Status: "running",
		Imported: 42, ChunksDone: 1, ChunksTotal: 4,
		StartedAt: start, UpdatedAt: start,
	}
	if err := st.SaveBackfillCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	got, err := st.LoadBackfillCheckpoint(ctx, cp.Name)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Cursor.Equal(cp.Cursor) || got.Imported != 42 || got.Status != "running" || got.ChunksDone != 1 {
		t.Fatalf("checkpoint: %+v", got)
	}
	list, err := st.ListBackfillCheckpoints(ctx, 10)
	if err != nil || len(list) != 1 || list[0].Name != cp.Name {
		t.Fatalf("list: %+v %v", list, err)
	}
	if _, err := st.LoadBackfillCheckpoint(ctx, "missing"); err != cve.ErrBackfillCheckpointNotFound {
		t.Fatalf("missing checkpoint err=%v", err)
	}
}

func TestRematchCVEsIsTargeted(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	published := time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	record := cve.Record{
		ID: "CVE-2025-7777", Published: &published, CVSSScore: 9.8, Severity: "critical",
		Affected: []cve.Affected{{Vendor: "openbsd", Product: "openssh",
			VersionStartIncluding: "8.5p1", VersionEndExcluding: "9.8p1", Vulnerable: true}},
	}
	if _, err := st.UpsertCVEs(ctx, []cve.Record{record}); err != nil {
		t.Fatal(err)
	}
	hosts := []model.Host{
		{IP: "192.0.2.201", Services: []model.Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", Version: "9.6p1"}}},
		{IP: "192.0.2.202", Services: []model.Service{{Port: 80, Protocol: "http", Product: "nginx", Version: "1.24.0"}}},
	}
	if _, _, err := st.UpsertResults(ctx, "", hosts, "test"); err != nil {
		t.Fatal(err)
	}
	// Clear matches to prove the targeted rematch restores only affected work.
	if _, err := st.Pool.Exec(ctx, `DELETE FROM service_cves`); err != nil {
		t.Fatal(err)
	}
	n, err := st.RematchCVEs(ctx, []string{"CVE-2025-7777"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("targeted rematch services=%d want 1", n)
	}
	res, err := st.SearchHosts(ctx, SearchOptions{Query: "cve:CVE-2025-7777", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || res.Hosts[0].IP != "192.0.2.201" {
		t.Fatalf("targeted matches: %+v", res)
	}
	// A CVE edit can remove an old affected product. The targeted rematch must
	// also revisit services already matched to the CVE so stale rows are
	// deleted.
	updated := record
	updated.Affected = []cve.Affected{{Vendor: "nginx", Product: "nginx",
		VersionEndExcluding: "1.25.0", Vulnerable: true}}
	if _, err := st.UpsertCVEs(ctx, []cve.Record{updated}); err != nil {
		t.Fatal(err)
	}
	n, err = st.RematchCVEs(ctx, []string{"CVE-2025-7777"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("changed-CVE rematch services=%d want 2", n)
	}
	oldMatch, err := st.SearchHosts(ctx, SearchOptions{Query: "cve:CVE-2025-7777 ip:192.0.2.201", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if oldMatch.Total != 0 {
		t.Fatalf("stale OpenSSH match not removed: %+v", oldMatch)
	}
	newMatch, err := st.SearchHosts(ctx, SearchOptions{Query: "cve:CVE-2025-7777 ip:192.0.2.202", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if newMatch.Total != 1 {
		t.Fatalf("nginx match not created: %+v", newMatch)
	}
}
