package api

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/intel"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type fakeIntelSyncer struct {
	mu      sync.Mutex
	sources []string
	mode    string
	calls   int
	err     error
}

func (f *fakeIntelSyncer) SyncSources(_ context.Context, ids []string, mode string) ([]intel.SyncResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.sources = append([]string{}, ids...)
	f.mode = mode
	results := make([]intel.SyncResult, 0, len(ids))
	for _, id := range ids {
		results = append(results, intel.SyncResult{Source: id, Mode: mode, Status: "ok"})
	}
	return results, f.err
}

func TestAPIIntelFeedVisibilityFiltersAndAdminSync(t *testing.T) {
	ts, st, srv := testIntelAPI(t)
	ctx := t.Context()
	if _, err := st.Pool.Exec(ctx, `TRUNCATE intel_item_cves, intel_items, intel_sync_runs, intel_sources CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureIntelSources(ctx, intel.DefaultSources()); err != nil {
		t.Fatal(err)
	}
	orgA, err := st.CreateExposureOrg(ctx, "Intel A", "intel-a")
	if err != nil {
		t.Fatal(err)
	}
	orgB, err := st.CreateExposureOrg(ctx, "Intel B", "intel-b")
	if err != nil {
		t.Fatal(err)
	}
	orgAID := orgA.ID
	orgBID := orgB.ID
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id IN ($1, $2)`, orgAID, orgBID)
	})
	keyA, _, err := st.CreateKeyInOrg(ctx, orgA.ID, "intel-a", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	keyB, _, err := st.CreateKeyInOrg(ctx, orgB.ID, "intel-b", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}

	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	global := intel.Item{
		Source: "ghsa", SourceID: "GHSA-api", URL: "https://github.com/advisories/GHSA-api",
		Title: "Global advisory CVE-2026-3333", Summary: "example global intelligence",
		Published: &day, Severity: "high", CVSS: 8.2,
	}
	private := intel.Item{
		OrgID: orgAID, Source: "ghsa", SourceID: "GHSA-api-private", URL: "https://github.com/advisories/GHSA-api-private",
		Title: "Tenant A private advisory CVE-2026-4444", Summary: "private intelligence",
		Published: &day, Severity: "critical", ExploitAvailable: true,
	}
	if _, err := st.UpsertIntelItems(ctx, []intel.Item{global, private}); err != nil {
		t.Fatal(err)
	}

	code, body, _ := request(t, http.DefaultClient, ts, "GET", "/v1/intel?org_id="+orgAID, keyA, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("list intel: %d %v", code, body)
	}
	if total := body["page"].(map[string]any)["total"].(float64); total != 2 {
		t.Fatalf("org A total=%v", total)
	}
	items := body["data"].([]any)
	if len(items) != 2 {
		t.Fatalf("items=%d", len(items))
	}
	var globalID, privateID string
	for _, raw := range items {
		item := raw.(map[string]any)
		if item["source_id"] == "GHSA-api" {
			globalID = item["id"].(string)
		}
		if item["source_id"] == "GHSA-api-private" {
			privateID = item["id"].(string)
		}
	}
	if globalID == "" || privateID == "" {
		t.Fatalf("ids not returned: %v", items)
	}

	// Org B sees the global item but not org A's private item.
	code, body, _ = request(t, http.DefaultClient, ts, "GET", "/v1/intel?org_id="+orgBID, keyB, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("org B list: %d %v", code, body)
	}
	if total := body["page"].(map[string]any)["total"].(float64); total != 1 {
		t.Fatalf("org B total=%v", total)
	}
	if code, body, _ := request(t, http.DefaultClient, ts, "GET", "/v1/intel/"+privateID+"?org_id="+orgBID, keyB, nil, nil); code != http.StatusNotFound {
		t.Fatalf("org B read private item: %d %v", code, body)
	}
	if code, body, _ := request(t, http.DefaultClient, ts, "GET", "/v1/intel/"+globalID+"?org_id="+orgBID, keyB, nil, nil); code != http.StatusOK {
		t.Fatalf("org B read global item: %d %v", code, body)
	}

	// Filters: severity, exploit, cve, q.
	cases := []struct {
		path  string
		total float64
	}{
		{"/v1/intel?org_id=" + orgAID + "&severity=critical", 1},
		{"/v1/intel?org_id=" + orgAID + "&exploit=true", 1},
		{"/v1/intel?org_id=" + orgAID + "&cve=CVE-2026-3333", 1},
		{"/v1/intel?org_id=" + orgAID + "&q=private", 1},
		{"/v1/intel?org_id=" + orgAID + "&source=ghsa", 2},
	}
	for _, tc := range cases {
		code, body, _ := request(t, http.DefaultClient, ts, "GET", tc.path, keyA, nil, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", tc.path, code, body)
		}
		if total := body["page"].(map[string]any)["total"].(float64); total != tc.total {
			t.Fatalf("%s total=%v want %v", tc.path, total, tc.total)
		}
	}

	code, body, _ = request(t, http.DefaultClient, ts, "GET", "/v1/intel/sources", keyA, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("sources: %d %v", code, body)
	}
	if len(body["data"].([]any)) != len(intel.DefaultSources()) {
		t.Fatalf("sources: %v", body["data"])
	}
	code, body, _ = request(t, http.DefaultClient, ts, "GET", "/v1/intel/stats?org_id="+orgAID, keyA, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("stats: %d %v", code, body)
	}
	stats := body["data"].(map[string]any)
	if stats["total"].(float64) != 2 || stats["exploit"].(float64) != 1 {
		t.Fatalf("stats: %v", stats)
	}

	// Sync requires an admin key, and the configured syncer receives the call.
	code, body, _ = request(t, http.DefaultClient, ts, "POST", "/v1/intel/sync", "", map[string]any{"source": "ghsa"}, nil)
	if code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("unauthenticated sync: %d %v", code, body)
	}
	adminKey, _, err := st.CreateKey(ctx, "intel-admin", []string{store.ScopeAdmin}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeIntelSyncer{}
	srv.SetIntelSyncer(fake)
	code, body, _ = request(t, http.DefaultClient, ts, "POST", "/v1/intel/sync?wait=true", adminKey,
		map[string]any{"source": "ghsa", "mode": "backfill", "wait": true}, nil)
	if code != http.StatusOK {
		t.Fatalf("admin sync: %d %v", code, body)
	}
	if fake.calls != 1 || fake.mode != "backfill" || len(fake.sources) != 1 || fake.sources[0] != "ghsa" {
		t.Fatalf("syncer not called correctly: %+v", fake)
	}

	// A failing sync returns partial results rather than a bare 500.
	fake.err = errors.New("one source failed")
	code, body, _ = request(t, http.DefaultClient, ts, "POST", "/v1/intel/sync?wait=true", adminKey,
		map[string]any{"source": "ghsa"}, nil)
	if code != http.StatusBadGateway {
		t.Fatalf("partial sync: %d %v", code, body)
	}

	// Extensible registry: register another public RSS feed.
	code, body, _ = request(t, http.DefaultClient, ts, "POST", "/v1/intel/sources", adminKey, map[string]any{
		"id": "vendor-rss", "name": "Vendor RSS", "kind": "rss",
		"url": "https://example.com/security.rss", "min_interval_seconds": 900,
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create source: %d %v", code, body)
	}
	if code, body, _ := request(t, http.DefaultClient, ts, "POST", "/v1/intel/sources", adminKey, map[string]any{
		"id": "bad id", "name": "Bad", "kind": "rss", "url": "https://example.com/rss",
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("invalid source: %d %v", code, body)
	}
}
