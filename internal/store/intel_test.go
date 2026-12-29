package store

import (
	"context"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/intel"
)

func TestIntelDedupeMergeVisibilityAndFilters(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	if _, err := st.Pool.Exec(ctx, `TRUNCATE intel_item_cves, intel_items, intel_sync_runs, intel_sources CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureIntelSources(ctx, intel.DefaultSources()); err != nil {
		t.Fatal(err)
	}
	orgA, orgB := createTestOrg(t, st, "intel-a"), createTestOrg(t, st, "intel-b")

	day := func(n int) *time.Time {
		v := time.Date(2026, 11, n, 12, 0, 0, 0, time.UTC)
		return &v
	}
	ghsa := intel.Item{
		Source: "ghsa", SourceID: "GHSA-1", URL: "https://github.com/advisories/GHSA-1",
		Title: "Example RCE CVE-2026-1111", Summary: "remote code execution", Published: day(20),
		Severity: "high", CVSS: 8.1, Tags: []string{"npm"},
	}
	exploit := intel.Item{
		Source: "exploit-db", SourceID: "51001", URL: "https://www.exploit-db.com/exploits/51001",
		Title: "Example RCE exploit", Summary: "CVE-2026-1111 exploit", Published: day(21),
		ExploitAvailable: true, Tags: []string{"exploit"},
	}
	other := intel.Item{
		Source: "oss-security", SourceID: "lists/oss-security/2026/11/22/1",
		URL: "https://www.openwall.com/lists/oss-security/2026/11/22/1", Title: "Unrelated advisory",
		Published: day(22), Severity: "low",
	}
	private := intel.Item{
		OrgID: orgA, Source: "ghsa", SourceID: "GHSA-private", URL: "https://github.com/advisories/GHSA-private",
		Title: "Private org advisory CVE-2026-2222", Published: day(23), Severity: "medium",
		Tags: []string{"internal"},
	}
	res, err := st.UpsertIntelItems(ctx, []intel.Item{ghsa, exploit, other, private})
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 4 || res.Deduped != 1 {
		t.Fatalf("upsert result: %+v", res)
	}
	var afterBatch bool
	if err := st.Pool.QueryRow(ctx, `SELECT exploit_available FROM intel_items WHERE source='ghsa' AND source_id='GHSA-1'`).Scan(&afterBatch); err != nil {
		t.Fatal(err)
	}
	if !afterBatch {
		t.Fatal("canonical did not inherit exploit flag during cross-source merge")
	}

	// Re-ingesting the same source identity updates rather than duplicates.
	ghsa.Title = "Example RCE CVE-2026-1111 (updated)"
	res, err = st.UpsertIntelItems(ctx, []intel.Item{ghsa})
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated != 1 || res.Imported != 0 {
		t.Fatalf("dedupe update: %+v", res)
	}

	var ghsaID, exploitID string
	if err := st.Pool.QueryRow(ctx, `SELECT id::text FROM intel_items WHERE source='ghsa' AND source_id='GHSA-1'`).Scan(&ghsaID); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT id::text FROM intel_items WHERE source='exploit-db' AND source_id='51001'`).Scan(&exploitID); err != nil {
		t.Fatal(err)
	}
	var merged string
	if err := st.Pool.QueryRow(ctx, `SELECT coalesce(merged_into::text,'') FROM intel_items WHERE id=$1`, exploitID).Scan(&merged); err != nil {
		t.Fatal(err)
	}
	if merged != ghsaID {
		t.Fatalf("cross-source merge: got %q want %q", merged, ghsaID)
	}
	canonical, err := st.GetIntelItem(ctx, "", ghsaID)
	if err != nil {
		t.Fatal(err)
	}
	if !canonical.ExploitAvailable || canonical.Title != "Example RCE CVE-2026-1111 (updated)" {
		t.Fatalf("canonical did not inherit exploit/title: %+v", canonical)
	}
	if len(canonical.Related) != 1 || canonical.Related[0].Source != "exploit-db" {
		t.Fatalf("related duplicates: %+v", canonical.Related)
	}
	if len(canonical.CVEIDs) != 1 || canonical.CVEIDs[0] != "CVE-2026-1111" {
		t.Fatalf("cves: %v", canonical.CVEIDs)
	}

	// Global feed excludes the merged source row. Org A sees its private item,
	// org B does not.
	global, total, err := st.ListIntel(ctx, "", intel.Filters{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(global) != 2 {
		t.Fatalf("global feed total=%d items=%d", total, len(global))
	}
	orgAItems, totalA, err := st.ListIntel(ctx, orgA, intel.Filters{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if totalA != 3 || len(orgAItems) != 3 {
		t.Fatalf("org A feed total=%d items=%d", totalA, len(orgAItems))
	}
	_, totalB, err := st.ListIntel(ctx, orgB, intel.Filters{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if totalB != 2 {
		t.Fatalf("org B saw another org's private item: %d", totalB)
	}
	if _, err := st.GetIntelItem(ctx, orgB, privateID(t, st, orgA)); err == nil {
		t.Fatal("org B could read org A private intel")
	}

	// Filters: CVE, exploit, severity, source, since, search.
	cveItems, cveTotal, err := st.ListIntel(ctx, "", intel.Filters{CVE: "CVE-2026-1111"})
	if err != nil {
		t.Fatal(err)
	}
	if cveTotal != 1 || cveItems[0].ID != ghsaID {
		t.Fatalf("cve filter: total=%d %+v", cveTotal, cveItems)
	}
	exploitTrue := true
	exploitItems, exploitTotal, err := st.ListIntel(ctx, "", intel.Filters{Exploit: &exploitTrue})
	if err != nil {
		t.Fatal(err)
	}
	if exploitTotal != 1 || !exploitItems[0].ExploitAvailable {
		t.Fatalf("exploit filter: total=%d %+v", exploitTotal, exploitItems)
	}
	sevItems, sevTotal, err := st.ListIntel(ctx, "", intel.Filters{Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if sevTotal != 1 || sevItems[0].Source != "oss-security" {
		t.Fatalf("severity filter: total=%d %+v", sevTotal, sevItems)
	}
	srcItems, srcTotal, err := st.ListIntel(ctx, "", intel.Filters{Sources: []string{"exploit-db"}})
	if err != nil {
		t.Fatal(err)
	}
	if srcTotal != 1 || srcItems[0].Source != "exploit-db" {
		t.Fatalf("source filter should expose merged source rows: total=%d %+v", srcTotal, srcItems)
	}
	since := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	_, sinceTotal, err := st.ListIntel(ctx, "", intel.Filters{Since: &since})
	if err != nil {
		t.Fatal(err)
	}
	if sinceTotal != 1 {
		t.Fatalf("since filter total=%d", sinceTotal)
	}
	_, searchTotal, err := st.ListIntel(ctx, "", intel.Filters{Query: "Unrelated"})
	if err != nil {
		t.Fatal(err)
	}
	if searchTotal != 1 {
		t.Fatalf("search filter total=%d", searchTotal)
	}

	stats, err := st.IntelStats(ctx, orgA)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Total != 3 || stats.Exploit != 1 || stats.WithCVE != 2 || stats.Sources != int64(len(intel.DefaultSources())) {
		t.Fatalf("stats: %+v", stats)
	}

	// Midnight-only published timestamp is upgraded when exact time arrives.
	midnight := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	exact := time.Date(2026, 12, 20, 14, 32, 11, 0, time.UTC)
	item := intel.Item{
		Source: "oss-security", SourceID: "https://seclists.org/oss-sec/2026/q4/999",
		URL: "https://seclists.org/oss-sec/2026/q4/999", Title: "Midnight upgrade test",
		Published: &midnight,
	}
	if _, err := st.UpsertIntelItems(ctx, []intel.Item{item}); err != nil {
		t.Fatal(err)
	}
	item.Published = &exact
	if _, err := st.UpsertIntelItems(ctx, []intel.Item{item}); err != nil {
		t.Fatal(err)
	}
	var gotPub time.Time
	if err := st.Pool.QueryRow(ctx, `SELECT published FROM intel_items WHERE source='oss-security' AND source_id=$1`, item.SourceID).Scan(&gotPub); err != nil {
		t.Fatal(err)
	}
	if !gotPub.UTC().Equal(exact) {
		t.Fatalf("expected midnight timestamp to upgrade to %v, got %v", exact, gotPub.UTC())
	}
}

func createTestOrg(t *testing.T, st *Store, slug string) string {
	t.Helper()
	var id string
	err := st.Pool.QueryRow(t.Context(), `
		INSERT INTO orgs (name, slug) VALUES ($1,$1) RETURNING id::text`, slug).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, id)
	})
	return id
}

func privateID(t *testing.T, st *Store, orgID string) string {
	t.Helper()
	var id string
	if err := st.Pool.QueryRow(t.Context(), `
		SELECT id::text FROM intel_items WHERE org_id=$1 AND source_id='GHSA-private'`, orgID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
