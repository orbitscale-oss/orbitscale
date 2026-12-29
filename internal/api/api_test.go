package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func testAPI(t *testing.T) (*httptest.Server, *store.Store, string) {
	t.Helper()
	url := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run API integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `TRUNCATE target_prefixes, target_exclusions, crawl_programs, target_sources, webhook_deliveries, webhooks, agents, events, scan_tasks, scans, services, hosts, audit_log, service_cves, cve_affected, cves, cve_sync_runs, cve_sync_state, cve_backfill_checkpoints RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	key, _, err := st.CreateKey(ctx, "test", store.AllScopes, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(st, config.Config{
		Addr: "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000,
	}, log)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); st.Close() })
	return ts, st, key
}

func doReq(t *testing.T, ts *httptest.Server, method, path, key string, body any) (int, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func TestAPIAuthAndSearch(t *testing.T) {
	ts, _, key := testAPI(t)
	if code, _ := doReq(t, ts, "GET", "/v1/health", "", nil); code != 200 {
		t.Fatalf("health: %d", code)
	}
	if code, _ := doReq(t, ts, "GET", "/v1/schema", "", nil); code != 200 {
		t.Fatalf("schema: %d", code)
	}
	if code, body := doReq(t, ts, "POST", "/v1/search", "", map[string]any{"query": "port:80"}); code != 401 {
		t.Fatalf("unauth search: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/search?q=prot:80", key, nil); code != 400 {
		t.Fatalf("invalid query: %d %v", code, body)
	} else if body["error"].(map[string]any)["code"] != "invalid_query" {
		t.Fatalf("invalid query body: %v", body)
	}

	hosts := []model.Host{
		{IP: "192.0.2.10", Country: "DE", Services: []model.Service{{Port: 80, Protocol: "http", Product: "nginx", HTTP: &model.HTTP{Status: 200, Title: "Hello"}}}},
		{IP: "192.0.2.11", Country: "US", Services: []model.Service{{Port: 443, Protocol: "https", Product: "Caddy", TLS: &model.TLS{SubjectCN: "x.example"}}}},
	}
	if code, body := doReq(t, ts, "POST", "/v1/ingest/hosts", key, map[string]any{"hosts": hosts, "source": "test"}); code != 200 {
		t.Fatalf("ingest: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/search?q=port:443", key, nil); code != 200 {
		t.Fatalf("search: %d %v", code, body)
	} else if body["page"].(map[string]any)["total"].(float64) != 1 {
		t.Fatalf("search body: %v", body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/facets?field=product", key, nil); code != 200 {
		t.Fatalf("facets: %d %v", code, body)
	}
	if code, _ := doReq(t, ts, "GET", "/v1/hosts/192.0.2.10", key, nil); code != 200 {
		t.Fatalf("host: %d", code)
	}
	if code, _ := doReq(t, ts, "GET", "/v1/stats", key, nil); code != 200 {
		t.Fatalf("stats: %d", code)
	}
	if code, _ := doReq(t, ts, "GET", "/v1/changes", key, nil); code != 200 {
		t.Fatalf("changes: %d", code)
	}
	if code, _ := doReq(t, ts, "GET", "/metrics", key, nil); code != 200 {
		t.Fatalf("metrics: %d", code)
	}
	if code, _ := doReq(t, ts, "GET", "/v1/audit", key, nil); code != 200 {
		t.Fatalf("audit: %d", code)
	}
}

func TestAPIScanLease(t *testing.T) {
	ts, _, key := testAPI(t)
	code, body := doReq(t, ts, "POST", "/v1/scans", key, map[string]any{
		"name": "test", "targets": []string{"10.0.0.0/30"}, "ports": "80",
	})
	if code != 201 {
		t.Fatalf("create scan: %d %v", code, body)
	}
	scan := body["data"].(map[string]any)
	id := scan["id"].(string)
	code, body = doReq(t, ts, "POST", "/v1/agent/lease", key, map[string]any{"agent_id": "a1", "limit": 10})
	if code != 200 {
		t.Fatalf("lease: %d %v", code, body)
	}
	tasks := body["data"].(map[string]any)["tasks"].([]any)
	if len(tasks) != 4 {
		t.Fatalf("tasks: %v", tasks)
	}
	taskID := tasks[0].(map[string]any)["id"].(string)
	code, body = doReq(t, ts, "POST", "/v1/agent/tasks/"+taskID+"/complete", key, map[string]any{
		"agent_id": "a1",
		"hosts":    []model.Host{{IP: "10.0.0.0", Services: []model.Service{{Port: 80, Protocol: "http", Product: "test"}}}},
		"source":   "test",
	})
	if code != 200 {
		t.Fatalf("complete: %d %v", code, body)
	}
	if code, _ := doReq(t, ts, "POST", "/v1/scans/"+id+"/cancel", key, nil); code != 200 {
		t.Fatalf("cancel: %d", code)
	}
}

func doRaw(t *testing.T, ts *httptest.Server, method, path, key, contentType string, body []byte) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func doRawResp(t *testing.T, ts *httptest.Server, method, path, key, contentType string, body []byte) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	return http.DefaultClient.Do(req)
}

func TestAPICVEs(t *testing.T) {
	ts, _, key := testAPI(t)
	read := func(name string) []byte {
		b, err := os.ReadFile("../cve/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if code, body := doRaw(t, ts, "POST", "/v1/cves/import?type=nvd", key, "application/json", read("nvd_sample.json")); code != 200 {
		t.Fatalf("nvd import: %d %v", code, body)
	}
	if code, body := doRaw(t, ts, "POST", "/v1/cves/import?type=kev", key, "application/json", read("kev_sample.json")); code != 200 {
		t.Fatalf("kev import: %d %v", code, body)
	}
	if code, body := doRaw(t, ts, "POST", "/v1/cves/import?type=epss", key, "text/csv", read("epss_sample.csv")); code != 200 {
		t.Fatalf("epss import: %d %v", code, body)
	}
	hosts := []model.Host{
		{IP: "192.0.2.80", Services: []model.Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", Version: "9.6p1"}}},
		{IP: "192.0.2.81", Services: []model.Service{{Port: 8080, Protocol: "http", Product: "log4j", Version: "2.14.1"}}},
	}
	if code, body := doReq(t, ts, "POST", "/v1/ingest/hosts", key, map[string]any{"hosts": hosts}); code != 200 {
		t.Fatalf("ingest: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/search?q=cve:CVE-2024-6387", key, nil); code != 200 {
		t.Fatalf("cve search: %d %v", code, body)
	} else if body["page"].(map[string]any)["total"].(float64) != 1 {
		t.Fatalf("cve search body: %v", body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/search?q=cve.severity:critical%20cve.kev:true", key, nil); code != 200 {
		t.Fatalf("critical search: %d %v", code, body)
	} else if body["page"].(map[string]any)["total"].(float64) != 1 {
		t.Fatalf("critical search body: %v", body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/cves?q=log4j", key, nil); code != 200 {
		t.Fatalf("list cves: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/cves/CVE-2024-6387", key, nil); code != 200 {
		t.Fatalf("get cve: %d %v", code, body)
	} else if body["data"].(map[string]any)["host_count"].(float64) != 1 {
		t.Fatalf("get cve body: %v", body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/vulns/stats", key, nil); code != 200 {
		t.Fatalf("vuln stats: %d %v", code, body)
	} else if body["data"].(map[string]any)["vulnerable_services"].(float64) != 2 {
		t.Fatalf("vuln stats body: %v", body)
	}
	if code, body := doReq(t, ts, "POST", "/v1/cves/rematch?limit=100", key, nil); code != 200 {
		t.Fatalf("rematch: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/enrich?ip=192.0.2.80", key, nil); code != 200 {
		t.Fatalf("enrich: %d %v", code, body)
	} else if body["data"].(map[string]any)["cve_count"].(float64) != 1 {
		t.Fatalf("enrich body: %v", body)
	}
}

func TestAPICVEYearFacetsAndSyncStatus(t *testing.T) {
	ts, _, key := testAPI(t)
	feed, err := os.ReadFile("../cve/testdata/nvd_years_sample.json")
	if err != nil {
		t.Fatal(err)
	}
	if code, body := doRaw(t, ts, "POST", "/v1/cves/import?type=nvd", key, "application/json", feed); code != 200 {
		t.Fatalf("nvd import: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/cves?year=2026", key, nil); code != 200 {
		t.Fatalf("year list: %d %v", code, body)
	} else {
		page := body["page"].(map[string]any)
		if page["total"].(float64) != 1 {
			t.Fatalf("year total: %v", body)
		}
		rows := body["data"].([]any)
		if len(rows) != 1 || rows[0].(map[string]any)["id"] != "CVE-2026-5001" {
			t.Fatalf("year rows: %v", body)
		}
		facets := body["facets"].(map[string]any)["years"].([]any)
		if len(facets) != 2 {
			t.Fatalf("year facets: %v", body)
		}
	}
	if code, body := doReq(t, ts, "GET", "/v1/cves?year=2025,2026", key, nil); code != 200 {
		t.Fatalf("multi-year list: %d %v", code, body)
	} else if body["page"].(map[string]any)["total"].(float64) != 2 {
		t.Fatalf("multi-year total: %v", body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/vulns/stats", key, nil); code != 200 {
		t.Fatalf("vuln stats: %d %v", code, body)
	} else {
		data := body["data"].(map[string]any)
		years := data["by_year"].([]any)
		if len(years) != 2 || data["published_min"] == nil || data["published_max"] == nil {
			t.Fatalf("stats years/range: %v", body)
		}
	}
	if code, body := doReq(t, ts, "GET", "/v1/admin/cve-sync", key, nil); code != 200 {
		t.Fatalf("admin cve sync: %d %v", code, body)
	} else {
		data := body["data"].(map[string]any)
		if data["sources"] == nil || data["coverage"] == nil || data["backfills"] == nil {
			t.Fatalf("admin cve sync body: %v", body)
		}
		cov := data["coverage"].(map[string]any)
		if cov["total"].(float64) != 2 {
			t.Fatalf("admin coverage: %v", body)
		}
	}
	if code, body := doReq(t, ts, "GET", "/metrics", key, nil); code != 200 {
		t.Fatalf("metrics: %d %v", code, body)
	}
	// Metrics are text; fetch again directly to assert the new series names.
	resp, err := doRawResp(t, ts, "GET", "/metrics", key, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	metricsBody, _ := io.ReadAll(resp.Body)
	for _, want := range []string{"orbitscale_cves_by_year", "orbitscale_cve_sync_last_success_timestamp", "orbitscale_cves_published_max_timestamp"} {
		if !bytes.Contains(metricsBody, []byte(want)) {
			t.Fatalf("metrics missing %s:\n%s", want, metricsBody)
		}
	}
}

func TestAPITargetsAndExclusions(t *testing.T) {
	ts, _, key := testAPI(t)
	code, body := doReq(t, ts, "POST", "/v1/targets", key, map[string]any{
		"name": "lab", "kind": "cidr", "value": "10.0.0.0/30", "refresh": false,
	})
	if code != 201 {
		t.Fatalf("create target: %d %v", code, body)
	}
	srcID := body["data"].(map[string]any)["id"].(string)
	if code, body := doReq(t, ts, "POST", "/v1/targets/"+srcID+"/refresh", key, nil); code != 200 {
		t.Fatalf("refresh target: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/targets", key, nil); code != 200 {
		t.Fatalf("list targets: %d %v", code, body)
	} else if len(body["data"].([]any)) != 1 {
		t.Fatalf("targets: %v", body)
	}
	if code, body := doReq(t, ts, "POST", "/v1/exclusions", key, map[string]any{"cidr": "10.0.0.3/32", "reason": "test"}); code != 201 {
		t.Fatalf("exclusion: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "GET", "/v1/exclusions", key, nil); code != 200 {
		t.Fatalf("list exclusions: %d %v", code, body)
	}
}

func TestAPIWebhooks(t *testing.T) {
	ts, _, key := testAPI(t)
	code, body := doReq(t, ts, "POST", "/v1/webhooks", key, map[string]any{
		"name": "ff", "url": "https://example.com/orbitscale", "events": []string{"service.changed"},
	})
	if code != 201 {
		t.Fatalf("create webhook: %d %v", code, body)
	}
	id := body["data"].(map[string]any)["id"].(string)
	if body["data"].(map[string]any)["secret"] == "" {
		t.Fatal("missing one-time secret")
	}
	code, body = doReq(t, ts, "GET", "/v1/webhooks", key, nil)
	if code != 200 || len(body["data"].([]any)) != 1 {
		t.Fatalf("list webhooks: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "DELETE", "/v1/webhooks/"+id, key, nil); code != 200 {
		t.Fatalf("delete webhook: %d %v", code, body)
	}
}

func TestAPIKeyAdmin(t *testing.T) {
	ts, _, key := testAPI(t)
	code, body := doReq(t, ts, "POST", "/v1/keys", key, map[string]any{"name": "reader", "scopes": []string{"search"}, "rate_limit": 60})
	if code != 201 {
		t.Fatalf("create key: %d %v", code, body)
	}
	newKey := body["data"].(map[string]any)["key"].(string)
	if code, _ := doReq(t, ts, "GET", "/v1/search", newKey, nil); code != 200 {
		t.Fatalf("reader search: %d", code)
	}
	if code, _ := doReq(t, ts, "POST", "/v1/scans", newKey, map[string]any{"targets": []string{"10.0.0.1"}}); code != 403 {
		t.Fatalf("reader scan should be forbidden: %d", code)
	}

	code, body = doReq(t, ts, "POST", "/v1/keys", key, map[string]any{
		"name": "scoped", "scopes": []string{"scan"}, "allowed_cidrs": []string{"127.0.0.0/8"},
	})
	if code != 201 {
		t.Fatalf("create scoped key: %d %v", code, body)
	}
	scoped := body["data"].(map[string]any)["key"].(string)
	code, body = doReq(t, ts, "POST", "/v1/scans", scoped, map[string]any{"targets": []string{"192.168.1.0/30"}})
	if code != 403 {
		t.Fatalf("scoped key target should be forbidden: %d %v", code, body)
	}
}

func TestAPIAgents(t *testing.T) {
	ts, _, key := testAPI(t)
	code, body := doReq(t, ts, "POST", "/v1/agents/register", key, map[string]any{
		"id": "agent-de-1", "egress_id": "vpn-de-1", "version": "test",
		"capabilities": map[string]any{"concurrency": 2},
	})
	if code != 200 {
		t.Fatalf("register: %d %v", code, body)
	}
	if code, body := doReq(t, ts, "POST", "/v1/agents/heartbeat", key, map[string]any{
		"agent_id": "agent-de-1", "egress_id": "vpn-de-1", "tasks_done": 3, "services_seen": 7,
	}); code != 200 {
		t.Fatalf("heartbeat: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/agents", key, nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, body)
	}
	agents := body["data"].([]any)
	if len(agents) != 1 {
		t.Fatalf("agents: %v", agents)
	}
	a := agents[0].(map[string]any)
	if a["egress_id"] != "vpn-de-1" || a["tasks_done"].(float64) != 3 {
		t.Fatalf("agent: %v", a)
	}
	code, body = doReq(t, ts, "GET", "/v1/agent/tasks?kind=checkup", key, nil)
	if code != 200 {
		t.Fatalf("agent tasks: %d %v", code, body)
	}
	if tasks, ok := body["data"].([]any); !ok || len(tasks) != 0 {
		t.Fatalf("agent tasks: %v", body)
	}
}
