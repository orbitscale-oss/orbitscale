package store

import (
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/artex"
)

func TestArtexSyncableJobsAreTenantScopedAndTerminalJobsStopPolling(t *testing.T) {
	st := exposureTestStore(t)
	orgA := makeTestOrg(t, st, "artex-a")
	orgB := makeTestOrg(t, st, "artex-b")
	scopeA := makeVerifiedScope(t, st, orgA.ID, "artex-a.test", "weekly")
	scopeB := makeVerifiedScope(t, st, orgB.ID, "artex-b.test", "weekly")
	ctx := t.Context()

	for _, job := range []struct {
		orgID   string
		scopeID string
		taskID  string
	}{
		{orgA.ID, scopeA.ID, "a-running"},
		{orgB.ID, scopeB.ID, "b-running"},
	} {
		if _, err := st.CreateArtexJob(ctx, job.orgID, job.scopeID, job.taskID, "test", "test goal"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.CreateArtexJob(ctx, orgA.ID, scopeA.ID, "a-timed-out", "test", "test goal"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateArtexJob(ctx, orgA.ID, "a-timed-out", "timed_out", "", true); err != nil {
		t.Fatal(err)
	}
	page, total, err := st.ListArtexJobs(ctx, orgA.ID, "", 1, 0)
	if err != nil || total != 2 || len(page) != 1 {
		t.Fatalf("job page total=%d rows=%+v err=%v", total, page, err)
	}
	page, total, err = st.ListArtexJobs(ctx, orgA.ID, "timed_out", 10, 0)
	if err != nil || total != 1 || len(page) != 1 || page[0].TaskID != "a-timed-out" {
		t.Fatalf("job status filter total=%d rows=%+v err=%v", total, page, err)
	}

	orgJobs, err := st.ListSyncableArtexJobsForOrg(ctx, orgA.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(orgJobs) != 1 || orgJobs[0].TaskID != "a-running" {
		t.Fatalf("org sync jobs=%+v", orgJobs)
	}
	allJobs, err := st.ListSyncableArtexJobs(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, job := range allJobs {
		seen[job.TaskID] = true
	}
	if !seen["a-running"] || !seen["b-running"] {
		t.Fatalf("all sync jobs=%+v", allJobs)
	}
	if seen["a-timed-out"] {
		t.Fatalf("fully synced timed-out job kept polling: %+v", allJobs)
	}
}

func TestArtexAssetsFindingsPaginationAndProjectionSafety(t *testing.T) {
	st := exposureTestStore(t)
	org := makeTestOrg(t, st, "artex-store")
	scope := makeVerifiedScope(t, st, org.ID, "artex-store.test", "weekly")
	ctx := t.Context()
	port := 443
	assets := []artex.Asset{
		{
			ID: 1, Type: "service", Domain: "public.artex-store.test", RootDomain: "artex-store.test",
			IP: "203.0.113.91", Port: &port, URL: "https://public.artex-store.test",
			LastSeen: "2026-12-01T12:34:56Z",
		},
		{
			ID: 2, Type: "service", Domain: "internal.artex-store.test",
			IP: "10.254.3.2", Port: &port, URL: "https://internal.artex-store.test",
		},
	}
	for range 2 {
		if count, err := st.UpsertArtexAssets(ctx, org.ID, scope.ID, "task-assets", assets); err != nil || count != 2 {
			t.Fatalf("upsert assets count=%d err=%v", count, err)
		}
	}
	page, total, err := st.ListArtexAssets(ctx, org.ID, "service", 1, 1)
	if err != nil || total != 2 || len(page) != 1 {
		t.Fatalf("asset page total=%d rows=%+v err=%v", total, page, err)
	}
	expectedSeen := time.Date(2026, 12, 1, 12, 34, 56, 0, time.UTC)
	if page[0].ExternalID != "1" || !page[0].LastSeen.Equal(expectedSeen) {
		t.Fatalf("asset observation time was replaced: %+v", page[0])
	}

	findings := []artex.Finding{
		{ID: 1, Name: "High issue", Severity: "high", Status: "open", Summary: "one", LastSeen: "2026-12-01T12:34:56Z"},
		{ID: 2, Name: "Low issue", Severity: "low", Status: "open", Summary: "two"},
	}
	if count, err := st.UpsertArtexFindings(ctx, org.ID, scope.ID, "task-assets", findings); err != nil || count != 2 {
		t.Fatalf("upsert findings count=%d err=%v", count, err)
	}
	gotFindings, total, err := st.ListArtexFindings(ctx, org.ID, "HIGH", 50, 0)
	if err != nil || total != 1 || len(gotFindings) != 1 || gotFindings[0].Name != "High issue" {
		t.Fatalf("finding filter total=%d rows=%+v err=%v", total, gotFindings, err)
	}
	if !gotFindings[0].LastSeen.Equal(expectedSeen) {
		t.Fatalf("finding observation time was replaced: %+v", gotFindings[0])
	}

	services, err := st.ProjectArtexAssets(ctx, org.ID, scope.ID, assets)
	if err != nil || services != 1 {
		t.Fatalf("projected services=%d err=%v", services, err)
	}
	var publicLinked, privateLinked int
	if err := st.Pool.QueryRow(ctx, `
		SELECT count(*) FROM org_assets oa JOIN hosts h ON h.id=oa.host_id
		WHERE oa.org_id=$1 AND host(h.ip)='203.0.113.91'`, org.ID).Scan(&publicLinked); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `
		SELECT count(*) FROM org_assets oa JOIN hosts h ON h.id=oa.host_id
		WHERE oa.org_id=$1 AND host(h.ip)='10.254.3.2'`, org.ID).Scan(&privateLinked); err != nil {
		t.Fatal(err)
	}
	if publicLinked != 1 || privateLinked != 0 {
		t.Fatalf("projected org assets public=%d private=%d", publicLinked, privateLinked)
	}
}

func TestArtexObservedAtAcceptsFrameworkTimestamp(t *testing.T) {
	got := artexObservedAt("2026-12-02 07:34:14.962521+00")
	want := time.Date(2026, 12, 2, 7, 34, 14, 962521000, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("observed_at=%s want %s", got, want)
	}
}
