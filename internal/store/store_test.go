package store

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/cve"
	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/targets"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run store integration tests")
	}
	ctx := t.Context()
	st, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = st.Pool.Exec(ctx, `TRUNCATE target_prefixes, target_exclusions, crawl_programs, target_sources, webhook_deliveries, webhooks, agents, events, scan_tasks, scans, services, hosts, audit_log, api_keys, service_cves, cve_affected, cves, cve_sync_runs, cve_sync_state, cve_backfill_checkpoints RESTART IDENTITY CASCADE`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

func TestAPIKeys(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	plain, key, err := st.CreateKey(ctx, "search-key", []string{ScopeSearch}, nil, 60)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != 64 || strings.Contains(plain, "_") {
		t.Fatalf("new key must be 64 alphanumeric characters, got %q", plain)
	}
	for _, r := range plain {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			t.Fatalf("new key contains non-alphanumeric character %q", r)
		}
	}
	rec, err := st.LookupKey(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID != key.ID || len(rec.Scopes) != 1 || rec.Scopes[0] != ScopeSearch {
		t.Fatalf("key record: %+v", rec)
	}
	if err := st.RevokeKey(ctx, key.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LookupKey(ctx, plain); err == nil {
		t.Fatal("revoked key still authenticates")
	}
	manual := "orbitscale_manual_test_secret"
	if _, err := st.CreateKeyWithValue(ctx, "manual", manual, []string{ScopeAgent}, nil, 60); err != nil {
		t.Fatal(err)
	}
	if rec, err := st.LookupKey(ctx, manual); err != nil || rec.Name != "manual" {
		t.Fatalf("manual key: %+v %v", rec, err)
	}
}

func sampleHosts() []model.Host {
	return []model.Host{
		{IP: "192.0.2.10", Hostnames: []string{"a.example.com"}, Country: "DE",
			Services: []model.Service{{Port: 80, Protocol: "http", Product: "nginx", Version: "1.24.0",
				HTTP: &model.HTTP{Status: 200, Title: "Test", Server: "nginx/1.24.0"}}}},
		{IP: "192.0.2.11", Hostnames: []string{"b.example.com"}, Country: "US", ASN: 13335, ASName: "Cloudflare", Tags: []string{"cdn"},
			Services: []model.Service{{Port: 443, Protocol: "https", Product: "nginx", Version: "1.25.1",
				TLS:  &model.TLS{SubjectCN: "b.example.com", IssuerCN: "Lets Encrypt", SHA256: "abc", NotAfter: time.Now().Add(30 * 24 * time.Hour)},
				HTTP: &model.HTTP{Status: 200, Title: "Admin Panel", Server: "nginx/1.25.1"}}}},
		{IP: "192.0.2.12", Country: "US", Tags: []string{"demo"},
			Services: []model.Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", Version: "9.6p1",
				SSH: &model.SSH{Product: "OpenSSH", Version: "9.6p1", OS: "Ubuntu"}}}},
	}
}

func TestSearchAndPagination(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	hs, ss, err := st.UpsertResults(ctx, "", sampleHosts(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if hs != 3 || ss != 3 {
		t.Fatalf("upserted hosts=%d services=%d", hs, ss)
	}
	cases := []struct {
		q    string
		want int64
	}{
		{"port:443", 1},
		{"country:US", 2},
		{"product:nginx", 2},
		{"has:tls", 1},
		{"has:tls tls.issuer_cn:lets", 1},
		{"NOT port:22", 2},
		{"ip:192.0.2.0/24", 3},
		{"tag:demo", 1},
		{"http.title:admin", 1},
		{"port:80,443", 2},
		{"", 3},
	}
	for _, c := range cases {
		res, err := st.SearchHosts(ctx, SearchOptions{Query: c.q, Limit: 50})
		if err != nil {
			t.Fatalf("%q: %v", c.q, err)
		}
		if res.Total != c.want {
			t.Fatalf("%q: total=%d want %d", c.q, res.Total, c.want)
		}
	}

	page1, err := st.SearchHosts(ctx, SearchOptions{Query: "", Limit: 2, Sort: "ip", Order: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page1.Hosts) != 2 || page1.NextCursor == "" || page1.Total != 3 {
		t.Fatalf("page1: %+v", page1)
	}
	page2, err := st.SearchHosts(ctx, SearchOptions{Query: "", Limit: 2, Sort: "ip", Order: "asc", Cursor: page1.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if len(page2.Hosts) != 1 || page2.Total != 3 || page2.Hosts[0].IP != "192.0.2.12" {
		t.Fatalf("page2: %+v", page2)
	}

	facets, err := st.Facets(ctx, FacetOptions{Field: "product"})
	if err != nil {
		t.Fatal(err)
	}
	if len(facets.Values) == 0 || facets.Values[0].Value != "nginx" || facets.Values[0].Count != 2 {
		t.Fatalf("facets: %+v", facets)
	}

	host, err := st.GetHost(ctx, "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	if host.Country != "US" || host.ASN != 13335 || len(host.Services) != 1 || host.Services[0].TLS == nil {
		t.Fatalf("host: %+v", host)
	}

	changes, err := st.ListChanges(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) < 6 {
		t.Fatalf("changes: %+v", changes)
	}
}

func TestCVEMatching(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	nvdFile, err := os.Open("../cve/testdata/nvd_sample.json")
	if err != nil {
		t.Fatal(err)
	}
	records, err := cve.ParseNVD(nvdFile)
	nvdFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := st.UpsertCVEs(ctx, records); err != nil || n != 2 {
		t.Fatalf("import CVEs: n=%d err=%v", n, err)
	}
	kevFile, _ := os.Open("../cve/testdata/kev_sample.json")
	kev, err := cve.ParseKEV(kevFile)
	kevFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := st.ApplyKEV(ctx, kev); err != nil || n != 2 {
		t.Fatalf("apply KEV: n=%d err=%v", n, err)
	}
	epssFile, _ := os.Open("../cve/testdata/epss_sample.csv")
	epss, err := cve.ParseEPSS(epssFile)
	epssFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := st.ApplyEPSS(ctx, epss); err != nil || n != 2 {
		t.Fatalf("apply EPSS: n=%d err=%v", n, err)
	}

	hosts := []model.Host{
		{IP: "192.0.2.50", Services: []model.Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", Version: "9.6p1"}}},
		{IP: "192.0.2.51", Services: []model.Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", Version: "9.8p1"}}},
		{IP: "192.0.2.52", Services: []model.Service{{Port: 8080, Protocol: "http", Product: "log4j", Version: "2.14.1"}}},
	}
	if _, _, err := st.UpsertResults(ctx, "", hosts, "test"); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		q    string
		want int64
	}{
		{"cve:CVE-2024-6387", 1},
		{"cve:CVE-2024-6387 cve.kev:true", 1},
		{"cve:CVE-2024-6387 cve.severity:high", 1},
		{"cve:CVE-2024-6387 cve.epss:>0.5", 1},
		{"cve:CVE-2024-6387 cve.cvss:>=8", 1},
		{"cve:CVE-2024-6387 cve.published:>2024-01-01", 1},
		{"vuln:true", 2},
		{"vuln:false", 1},
		{"cve.has_kev:true", 2},
		{"cve.max_cvss:>=9", 1},
		{"cve.count:>0", 2},
		{"cve.kev:true", 2},
		{"cve.severity:critical", 1},
		{"cve:CVE-2024-6387 cve.severity:critical", 0},
		{"cve:CVE-2021-44228 cve.severity:critical cve.kev:true", 1},
		{"cve:CVE-2024-6387 cve.kev_due:<2025-01-01", 1},
		{"cve:CVE-2024-6387 cve.kev_due:>2025-01-01", 0},
		{"NOT cve:CVE-2024-6387 vuln:true", 1},
	}
	for _, c := range cases {
		res, err := st.SearchHosts(ctx, SearchOptions{Query: c.q, Limit: 50})
		if err != nil {
			t.Fatalf("%q: %v", c.q, err)
		}
		if res.Total != c.want {
			t.Fatalf("%q: total=%d want %d", c.q, res.Total, c.want)
		}
	}
	h, err := st.GetHost(ctx, "192.0.2.50")
	if err != nil {
		t.Fatal(err)
	}
	if h.CVECount != 1 || !h.CVEHasKEV || len(h.Services[0].CVEs) != 1 || h.Services[0].CVEs[0].ID != "CVE-2024-6387" {
		t.Fatalf("host cves: %+v %+v", h, h.Services[0].CVEs)
	}
	if !strings.Contains(h.Services[0].CPE, "openbsd:openssh") {
		t.Fatalf("alias-derived CPE missing: %q", h.Services[0].CPE)
	}
	list, total, err := st.ListCVEs(ctx, CVEOptions{Limit: 10})
	if err != nil || total != 2 || len(list) != 2 {
		t.Fatalf("list cves: %d %d %v", len(list), total, err)
	}
	one, err := st.GetCVE(ctx, "CVE-2024-6387")
	if err != nil || one.ServiceCount != 1 || one.HostCount != 1 || len(one.Affected) == 0 {
		t.Fatalf("get cve: %+v %v", one, err)
	}
	vstats, err := st.VulnStats(ctx)
	if err != nil || vstats.VulnerableServices != 2 || vstats.KEVServices != 2 {
		t.Fatalf("vuln stats: %+v %v", vstats, err)
	}

	// Upgrading OpenSSH removes the match and the service becomes clean.
	hosts[0].Services[0].Version = "9.8p1"
	if _, _, err := st.UpsertResults(ctx, "", hosts[:1], "test"); err != nil {
		t.Fatal(err)
	}
	res, err := st.SearchHosts(ctx, SearchOptions{Query: "cve:CVE-2024-6387"})
	if err != nil || res.Total != 0 {
		t.Fatalf("after upgrade: %+v %v", res, err)
	}
}

func TestServiceChangeEvents(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	h := model.Host{IP: "192.0.2.30", Services: []model.Service{{
		Port: 80, Protocol: "http", Product: "before", Version: "1",
		HTTP: &model.HTTP{Status: 200, Title: "before"},
	}}}
	if _, _, err := st.UpsertResults(ctx, "", []model.Host{h}, "test"); err != nil {
		t.Fatal(err)
	}
	changes, err := st.ListChanges(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 {
		t.Fatalf("initial changes: %+v", changes)
	}
	last := changes[len(changes)-1].ID
	h.Services[0].Product = "after"
	h.Services[0].HTTP = &model.HTTP{Status: 200, Title: "after"}
	h.Services[0].LastSeen = h.Services[0].LastSeen.Add(time.Minute)
	if _, _, err := st.UpsertResults(ctx, "", []model.Host{h}, "test"); err != nil {
		t.Fatal(err)
	}
	changes, err = st.ListChanges(ctx, last, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Type != "service.changed" {
		t.Fatalf("changed event: %+v", changes)
	}
	res, err := st.SearchHosts(ctx, SearchOptions{Query: "product:after"})
	if err != nil || res.Total != 1 {
		t.Fatalf("search after change: %+v %v", res, err)
	}
	// A last_seen-only refresh must not emit another event.
	h.LastSeen = h.LastSeen.Add(time.Hour)
	if _, _, err := st.UpsertResults(ctx, "", []model.Host{h}, "test"); err != nil {
		t.Fatal(err)
	}
	id := changes[0].ID
	changes, err = st.ListChanges(ctx, id, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Fatalf("unexpected event on timestamp refresh: %+v", changes)
	}
}

func TestScanLifecycle(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	scan, err := st.CreateScan(ctx, "lifecycle", []string{"192.0.2.20", "192.0.2.21"},
		[]string{"192.0.2.20", "192.0.2.21"}, []int{80}, nil,
		map[string]any{"lease_ttl_seconds": 60}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := st.LeaseTasks(ctx, "agent-1", "direct", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 2 {
		t.Fatalf("tasks: %+v", tasks)
	}
	for i, task := range tasks {
		h := model.Host{IP: task.IP, Services: []model.Service{{
			Port: 80, Protocol: "http", Product: "test", HTTP: &model.HTTP{Status: 200, Title: "ok"},
		}}}
		got, err := st.CompleteTask(ctx, task.ID, "agent-1", []model.Host{h}, "probe")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && got.Status != "running" {
			t.Fatalf("scan finished too early: %+v", got)
		}
		if i == 1 && got.Status != "completed" {
			t.Fatalf("scan not completed: %+v", got)
		}
	}
	got, err := st.GetScan(ctx, scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Progress.Done != 2 || got.Status != "completed" || got.Progress.HostsSeen != 2 {
		t.Fatalf("scan: %+v", got)
	}
	res, err := st.SearchHosts(ctx, SearchOptions{Query: "ip:192.0.2.20"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 {
		t.Fatalf("search after scan: %+v", res)
	}
}

func TestWebhooksQueueAndDeliver(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	w, err := st.CreateWebhook(ctx, "test", "https://example.com/hook", "secret", []string{"host.new"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.UpsertResults(ctx, "", []model.Host{{IP: "192.0.2.70", Services: []model.Service{{Port: 80, Product: "test"}}}}, "test"); err != nil {
		t.Fatal(err)
	}
	deliveries, err := st.ClaimWebhookDeliveries(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(deliveries) != 1 || deliveries[0].WebhookID != w.ID || deliveries[0].Event.Type != "host.new" || deliveries[0].Secret != "secret" {
		t.Fatalf("deliveries: %+v", deliveries)
	}
	if err := st.FinishWebhookDelivery(ctx, deliveries[0], nil); err != nil {
		t.Fatal(err)
	}
	hooks, err := st.ListWebhooks(ctx)
	if err != nil || len(hooks) != 1 || hooks[0].LastSuccessAt == nil || hooks[0].FailureCount != 0 {
		t.Fatalf("hooks: %+v %v", hooks, err)
	}
}

func TestTargetSourcesAndExclusions(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	src, err := st.CreateTargetSource(ctx, "lab", "cidr", "10.0.0.0/30,10.0.1.0/30")
	if err != nil {
		t.Fatal(err)
	}
	prefixes := targets.ParseCIDRList(src.Value, "", 0, src.Name)
	if err := st.ReplaceTargetPrefixes(ctx, src.ID, prefixes, nil); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListTargetSources(ctx)
	if err != nil || len(list) != 1 || list[0].Prefixes != 2 {
		t.Fatalf("sources: %+v %v", list, err)
	}
	got, err := st.SourcePrefixes(ctx, src.ID)
	if err != nil || len(got) != 2 {
		t.Fatalf("prefixes: %v %v", got, err)
	}
	if err := st.CreateExclusion(ctx, "10.0.1.0/30", "test"); err != nil {
		t.Fatal(err)
	}
	excl, err := st.LoadExclusions(ctx)
	if err != nil || len(excl) != 1 || excl[0] != "10.0.1.0/30" {
		t.Fatalf("exclusions: %v %v", excl, err)
	}
}

func TestEgressTaskAssignment(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	scan, err := st.CreateScan(ctx, "egress", []string{"192.0.2.60"}, []string{"192.0.2.60"}, []int{80}, nil,
		map[string]any{"egress_id": "vpn-de-1"}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if tasks, err := st.LeaseTasks(ctx, "direct-agent", "direct", 10); err != nil || len(tasks) != 0 {
		t.Fatalf("direct agent must not get VPN task: %+v %v", tasks, err)
	}
	tasks, err := st.LeaseTasks(ctx, "vpn-agent", "vpn-de-1", 10)
	if err != nil || len(tasks) != 1 || tasks[0].ScanID != scan.ID {
		t.Fatalf("vpn agent: %+v %v", tasks, err)
	}
}

func TestTaskChunks(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	ips := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9", "10.0.0.10"}
	scan, err := st.CreateScan(ctx, "chunks", []string{"10.0.0.0/28"}, ips, []int{80}, nil,
		map[string]any{"chunk_size": 4}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if scan.Progress.Total != 3 || scan.Progress.HostsTotal != 10 || scan.Progress.Pending != 3 {
		t.Fatalf("progress: %+v", scan.Progress)
	}
	tasks, err := st.LeaseTasks(ctx, "a", "direct", 10)
	if err != nil || len(tasks) != 3 {
		t.Fatalf("tasks: %+v %v", tasks, err)
	}
	sizes := []int{len(tasks[0].IPs), len(tasks[1].IPs), len(tasks[2].IPs)}
	slices.Sort(sizes)
	if sizes[0] != 2 || sizes[1] != 4 || sizes[2] != 4 {
		t.Fatalf("chunk sizes %v: %+v", sizes, tasks)
	}
	got, err := st.GetScan(ctx, scan.ID)
	if err != nil || got.Progress.Total != 3 || got.Progress.HostsTotal != 10 {
		t.Fatalf("get scan: %+v %v", got, err)
	}
}

func TestPrune(t *testing.T) {
	st := testStore(t)
	ctx := t.Context()
	if _, _, err := st.UpsertResults(ctx, "", []model.Host{{IP: "192.0.2.200", Services: []model.Service{{Port: 80, Product: "old"}}}}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE services SET last_seen=now()-interval '400 days' WHERE port=80`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE hosts SET last_seen=now()-interval '400 days' WHERE ip='192.0.2.200'`); err != nil {
		t.Fatal(err)
	}
	res, err := st.Prune(ctx, time.Now().Add(-365*24*time.Hour), time.Now().Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Services != 1 || res.Hosts != 1 {
		t.Fatalf("prune: %+v", res)
	}
	stats, _ := st.Stats(ctx)
	if stats.Hosts != 0 || stats.Services != 0 {
		t.Fatalf("stats after prune: %+v", stats)
	}
}
