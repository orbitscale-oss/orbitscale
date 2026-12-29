package intel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestParseGitHubAdvisories(t *testing.T) {
	items, err := ParseGitHubAdvisories(fixture(t, "ghsa.json"), "ghsa")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items=%d", len(items))
	}
	first := items[0]
	if first.Source != "ghsa" || first.SourceID != "GHSA-xxxx-yyyy-zzzz" {
		t.Fatalf("identity: %+v", first)
	}
	if len(first.CVEIDs) != 1 || first.CVEIDs[0] != "CVE-2026-12345" {
		t.Fatalf("cves: %v", first.CVEIDs)
	}
	if first.Severity != "critical" || first.CVSS != 9.8 {
		t.Fatalf("severity/cvss: %s %.1f", first.Severity, first.CVSS)
	}
	if first.Author != "researcher" || !strings.Contains(first.Title, "Remote code execution") {
		t.Fatalf("author/title: %q %q", first.Author, first.Title)
	}
	if first.Published == nil || first.Published.UTC().Format("2006-01-02") != "2026-11-20" {
		t.Fatalf("published: %v", first.Published)
	}
	if len(first.Tags) == 0 || len(first.Refs) < 2 {
		t.Fatalf("tags/refs: %+v", first)
	}
	second := items[1]
	if second.Severity != "medium" {
		t.Fatalf("moderate should normalize to medium: %q", second.Severity)
	}
	if len(second.CVEIDs) != 0 {
		t.Fatalf("unexpected CVE extraction: %v", second.CVEIDs)
	}
}

func TestParseMailingLists(t *testing.T) {
	source := SourceState{SourceDef: SourceDef{ID: "oss-security", Kind: KindOpenwall, URL: "https://www.openwall.com/lists/oss-security/"}}
	items, err := ParseMailingList(fixture(t, "openwall.html"), source.URL, source.ID, "oss-security")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("openwall items=%d: %+v", len(items), items)
	}
	if items[0].SourceID != "lists/oss-security/2026/11/20/3" {
		t.Fatalf("source id: %q", items[0].SourceID)
	}
	if items[0].Published == nil || items[0].Published.Format("2006-01-02") != "2026-11-20" {
		t.Fatalf("published: %v", items[0].Published)
	}
	if len(items[0].CVEIDs) != 1 || items[0].CVEIDs[0] != "CVE-2026-12345" {
		t.Fatalf("cve extraction: %v", items[0].CVEIDs)
	}

	fdSource := SourceState{SourceDef: SourceDef{ID: "full-disclosure", Kind: KindSeclists, URL: "https://seclists.org/fulldisclosure/"}}
	fd, err := ParseMailingList(fixture(t, "fulldisclosure.html"), fdSource.URL, fdSource.ID, "full-disclosure")
	if err != nil {
		t.Fatal(err)
	}
	if len(fd) != 2 {
		t.Fatalf("fd items=%d: %+v", len(fd), fd)
	}
	if fd[0].SourceID != "fulldisclosure/2026/Nov/12" {
		t.Fatalf("fd source id: %q", fd[0].SourceID)
	}
	if len(fd[0].CVEIDs) != 1 || fd[0].CVEIDs[0] != "CVE-2026-99999" {
		t.Fatalf("fd cves: %v", fd[0].CVEIDs)
	}
}

func TestParseRSSAndAtom(t *testing.T) {
	items, err := ParseRSS(fixture(t, "exploitdb.xml"), "exploit-db")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items=%d", len(items))
	}
	first := items[0]
	if first.SourceID != "51001" || !first.ExploitAvailable {
		t.Fatalf("identity/exploit: %+v", first)
	}
	if first.Author != "researcher" || first.CVSS != 9.8 {
		t.Fatalf("author/cvss: %q %.1f", first.Author, first.CVSS)
	}
	if len(first.CVEIDs) != 1 || first.CVEIDs[0] != "CVE-2026-12345" {
		t.Fatalf("cves: %v", first.CVEIDs)
	}
	if first.Published == nil || first.Published.Format("2006-01-02") != "2026-11-21" {
		t.Fatalf("published: %v", first.Published)
	}

	atom, err := ParseRSS(fixture(t, "atom.xml"), "packetstorm")
	if err != nil {
		t.Fatal(err)
	}
	if len(atom) != 1 {
		t.Fatalf("atom items=%d", len(atom))
	}
	if atom[0].SourceID != "40001" || !atom[0].ExploitAvailable {
		t.Fatalf("atom identity: %+v", atom[0])
	}
	if len(atom[0].CVEIDs) != 1 || atom[0].CVEIDs[0] != "CVE-2026-54321" {
		t.Fatalf("atom cves: %v", atom[0].CVEIDs)
	}
}

func TestExtractCVEsDeduplicates(t *testing.T) {
	got := ExtractCVEs("CVE-2026-12345 and cve-2026-12345 plus CVE-2025-0001", "CVE-2026-99999")
	want := []string{"CVE-2025-0001", "CVE-2026-12345", "CVE-2026-99999"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestFetcherConditionalETag(t *testing.T) {
	var calls int
	var conditional string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		conditional = r.Header.Get("If-None-Match")
		if conditional == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Fri, 21 Nov 2026 12:00:00 GMT")
		_, _ = w.Write([]byte(`<rss><channel><item><title>one</title><link>https://example.com/1</link></item></channel></rss>`))
	}))
	defer ts.Close()
	fetcher := NewFetcher(ts.Client())
	fetcher.CheckRobots = false

	first, err := fetcher.Get(t.Context(), ts.URL, FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if first.NotModified || first.ETag != `"v1"` || len(first.Body) == 0 {
		t.Fatalf("first fetch: %+v", first)
	}
	second, err := fetcher.Get(t.Context(), ts.URL, FetchOptions{ETag: first.ETag, LastModified: first.LastModified})
	if err != nil {
		t.Fatal(err)
	}
	if !second.NotModified {
		t.Fatalf("second fetch should be 304: %+v", second)
	}
	if conditional != `"v1"` {
		t.Fatalf("conditional header=%q", conditional)
	}
	if calls != 2 {
		t.Fatalf("calls=%d", calls)
	}
}

type fakeSink struct {
	mu        sync.Mutex
	sources   map[string]SourceState
	runs      []int64
	items     []Item
	failures  []string
	fetches   int
	successes int
	nextRunID int64
}

func newFakeSink(sources ...SourceState) *fakeSink {
	m := map[string]SourceState{}
	for _, source := range sources {
		source.Enabled = true
		m[source.ID] = source
	}
	return &fakeSink{sources: m}
}

func (f *fakeSink) ListSources(context.Context) ([]SourceState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]SourceState, 0, len(f.sources))
	for _, source := range f.sources {
		out = append(out, source)
	}
	return out, nil
}

func (f *fakeSink) GetSource(_ context.Context, id string) (SourceState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	source, ok := f.sources[id]
	if !ok {
		return SourceState{}, errors.New("source not found")
	}
	return source, nil
}

func (f *fakeSink) RecordSourceFetch(_ context.Context, id, etag, lastModified string, cursor map[string]string, next time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	source := f.sources[id]
	source.ETag = etag
	source.LastModified = lastModified
	source.Cursor = cursor
	source.NextSyncAt = new(next)
	f.sources[id] = source
	f.fetches++
	return nil
}

func (f *fakeSink) RecordSourceSuccess(_ context.Context, id string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	source := f.sources[id]
	source.LastSuccessAt = new(at)
	f.sources[id] = source
	f.successes++
	return nil
}

func (f *fakeSink) RecordSourceFailure(_ context.Context, id, message string, failures int, next time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	source := f.sources[id]
	source.LastError = message
	source.ConsecutiveFailures = failures
	source.NextSyncAt = new(next)
	f.sources[id] = source
	f.failures = append(f.failures, id)
	return nil
}

func (f *fakeSink) StartSyncRun(context.Context, string, string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextRunID++
	id := f.nextRunID
	f.runs = append(f.runs, id)
	return id, nil
}

func (f *fakeSink) FinishSyncRun(context.Context, int64, SyncResult) error { return nil }

func (f *fakeSink) UpsertIntelItems(_ context.Context, items []Item) (UpsertResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items = append(f.items, items...)
	return UpsertResult{Imported: len(items)}, nil
}

func TestSyncerFailureIsolationAndBackfill(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(fixture(t, "exploitdb.xml"))
	}))
	defer good.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream down", http.StatusInternalServerError)
	}))
	defer bad.Close()

	sink := newFakeSink(
		SourceState{SourceDef: SourceDef{ID: "good", Kind: KindRSS, URL: good.URL, MinIntervalSeconds: 1}},
		SourceState{SourceDef: SourceDef{ID: "bad", Kind: KindRSS, URL: bad.URL, MinIntervalSeconds: 1}},
	)
	fetcher := NewFetcher(good.Client())
	fetcher.CheckRobots = false
	syncer := NewSyncer(sink, fetcher, SyncOptions{MaxItems: 10, Timeout: 5 * time.Second}, nil)
	results, err := syncer.SyncSources(t.Context(), nil, "incremental")
	if err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("expected isolated bad-source error, got %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results=%d", len(results))
	}
	if len(sink.items) != 2 {
		t.Fatalf("good source did not persist: %d", len(sink.items))
	}
	if len(sink.failures) != 1 || sink.failures[0] != "bad" {
		t.Fatalf("failures=%v", sink.failures)
	}
	if sink.sources["bad"].ConsecutiveFailures != 1 {
		t.Fatalf("backoff not recorded: %+v", sink.sources["bad"])
	}
	if sink.sources["bad"].NextSyncAt == nil || !sink.sources["bad"].NextSyncAt.After(time.Now()) {
		t.Fatalf("next sync not in the future: %+v", sink.sources["bad"].NextSyncAt)
	}
}

func TestSourceEndpointsBackfill(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	openwall := SourceState{SourceDef: SourceDef{ID: "oss-security", Kind: KindOpenwall, URL: "https://www.openwall.com/lists/oss-security"}}
	got := SourceEndpoints(openwall, "backfill", 3, now)
	want := []string{
		"https://www.openwall.com/lists/oss-security/2026/11/",
		"https://www.openwall.com/lists/oss-security/2026/10/",
		"https://www.openwall.com/lists/oss-security/2026/09/",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	gh := SourceState{SourceDef: SourceDef{ID: "ghsa", Kind: KindGitHubAdvisories, URL: "https://api.github.com/advisories"}}
	if endpoints := SourceEndpoints(gh, "backfill", 3, now); len(endpoints) != 3 || !strings.Contains(endpoints[2], "page=3") {
		t.Fatalf("github endpoints: %v", endpoints)
	}
}

func TestParsePacketStorm(t *testing.T) {
	items, err := ParsePacketStorm(fixture(t, "packetstorm.json"), "packetstorm")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items=%d", len(items))
	}
	exploit := items[0]
	if exploit.SourceID != "200001" || !exploit.ExploitAvailable {
		t.Fatalf("exploit identity: %+v", exploit)
	}
	if exploit.Author != "researcher" || len(exploit.CVEIDs) != 1 || exploit.CVEIDs[0] != "CVE-2026-76543" {
		t.Fatalf("exploit metadata: %+v", exploit)
	}
	if exploit.Published == nil || exploit.Published.Format("2006-01-02") != "2026-11-24" {
		t.Fatalf("published: %v", exploit.Published)
	}
	advisory := items[1]
	if advisory.ExploitAvailable {
		t.Fatalf("advisory should not be marked exploit: %+v", advisory)
	}
}

func TestFetcherPostFormAndPacketStormAuth(t *testing.T) {
	var gotSecret, gotForm string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method=%s", r.Method)
		}
		gotSecret = r.Header.Get("Apisecret")
		_ = r.ParseForm()
		gotForm = r.Form.Encode()
		_, _ = w.Write(fixture(t, "packetstorm.json"))
	}))
	defer ts.Close()
	fetcher := NewFetcher(ts.Client())
	fetcher.CheckRobots = false
	fetcher.PacketStormSecret = "secret-1"
	form := url.Values{"area": {"files"}, "section": {"main"}, "page": {"1"}, "output": {"json"}}
	res, err := fetcher.PostForm(t.Context(), ts.URL, form, map[string]string{"Apisecret": "secret-1"}, FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotSecret != "secret-1" || !strings.Contains(gotForm, "area=files") || !strings.Contains(gotForm, "page=1") {
		t.Fatalf("secret=%q form=%q", gotSecret, gotForm)
	}
	items, err := ParsePacketStorm(res.Body, "packetstorm")
	if err != nil || len(items) != 2 {
		t.Fatalf("parse: %d %v", len(items), err)
	}
}

func TestDateParsingFixesAndRDF(t *testing.T) {
	// Seclists message number #78 must never be interpreted as Dec 78 -> Feb 2027.
	seclistsHTML := []byte(`<html><body><ul>
		<li><a href="/fulldisclosure/2026/Dec/78">CVE-2026-88888: Gateway Auth Bypass</a> <em>Researcher Name (Dec 21)</em></li>
		<li><a href="/fulldisclosure/2026/Dec/55">Fallback Without Day</a></li>
	</ul></body></html>`)
	fd, err := ParseMailingList(seclistsHTML, "https://seclists.org/fulldisclosure/2026/Dec/", "full-disclosure", "full-disclosure")
	if err != nil {
		t.Fatal(err)
	}
	if len(fd) != 2 {
		t.Fatalf("fd items=%d", len(fd))
	}
	if fd[0].Published == nil || fd[0].Published.Format("2006-01-02") != "2026-12-21" {
		t.Fatalf("seclists #78 date=%v want 2026-12-21", fd[0].Published)
	}
	if fd[1].Published == nil || fd[1].Published.Format("2006-01-02") != "2026-12-01" {
		t.Fatalf("seclists fallback date=%v want 2026-12-01", fd[1].Published)
	}

	// CISA 2-digit year RFC822 and single-digit day RFC1123.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"Wed, 23 Dec 26 12:00:00 +0000", "2026-12-23T12:00:00Z"},
		{"Tue, 2 Dec 2026 08:05:09 GMT", "2026-12-02T08:05:09Z"},
		{"Mon,  2 Dec 2026 08:05:09 +0000", "2026-12-02T08:05:09Z"},
		{"2026-12-26 17:45:10 +0000", "2026-12-26T17:45:10Z"},
	} {
		got := ParseTime(tc.raw)
		if got == nil || got.Format(time.RFC3339) != tc.want {
			t.Fatalf("ParseTime(%q) = %v, want %s", tc.raw, got, tc.want)
		}
	}

	// Future dates beyond now+24h are stripped by Normalize.
	future := time.Now().UTC().Add(30 * 24 * time.Hour)
	norm := Normalize(Item{Source: "full-disclosure", URL: "https://example.com/future", Title: "Future item", Published: &future})
	if norm.Published != nil {
		t.Fatalf("expected future published date to be cleared, got %v", norm.Published)
	}

	// RSS 1.0 / RDF with dc:date (Debian DSA shape) and dated seclists RSS feedID non-collision.
	rdfXML := []byte(`<?xml version="1.0" encoding="utf-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <item rdf:about="https://www.debian.org/security/2026/dsa-6091">
    <title>DSA-6091-1 linux - security update</title>
    <link>https://www.debian.org/security/2026/dsa-6091</link>
    <description>Multiple vulnerabilities including CVE-2026-44444.</description>
    <dc:date>2026-12-24</dc:date>
  </item>
</rdf:RDF>`)
	dsa, err := ParseRSS(rdfXML, "debian-dsa")
	if err != nil {
		t.Fatal(err)
	}
	if len(dsa) != 1 || dsa[0].Published == nil || dsa[0].Published.Format("2006-01-02") != "2026-12-24" {
		t.Fatalf("debian rdf parse: %+v", dsa)
	}
	if len(dsa[0].CVEIDs) != 1 || dsa[0].CVEIDs[0] != "CVE-2026-44444" {
		t.Fatalf("debian cves: %v", dsa[0].CVEIDs)
	}

	seclistsRSS := []byte(`<?xml version="1.0"?><rss version="2.0"><channel>
		<item><title>CVE-2026-77777 RCE</title><link>https://seclists.org/oss-sec/2026/q4/272</link><pubDate>Sat, 26 Dec 2026 23:15:09 GMT</pubDate></item>
	</channel></rss>`)
	oss, err := ParseRSS(seclistsRSS, "oss-security")
	if err != nil || len(oss) != 1 {
		t.Fatalf("seclists rss: %d %v", len(oss), err)
	}
	if oss[0].SourceID == "272" {
		t.Fatalf("dated archive link should not collapse to bare trailing digits: %q", oss[0].SourceID)
	}
	if oss[0].Published == nil || oss[0].Published.Format(time.RFC3339) != "2026-12-26T23:15:09Z" {
		t.Fatalf("seclists rss timestamp: %v", oss[0].Published)
	}

	// Shared link + unique guid (ZDI Upcoming shape) preserves distinct URLs.
	zdiXML := []byte(`<?xml version="1.0"?><rss version="2.0"><channel>
		<item><title>ZDI-CAN-100: VendorA</title><guid isPermaLink="false">ZDI-CAN-100</guid><link>https://www.zerodayinitiative.com/advisories/upcoming/</link><pubDate>Wed, 23 Dec 2026 00:00:00 -0600</pubDate></item>
		<item><title>ZDI-CAN-101: VendorB</title><guid isPermaLink="false">ZDI-CAN-101</guid><link>https://www.zerodayinitiative.com/advisories/upcoming/</link><pubDate>Wed, 23 Dec 2026 00:00:00 -0600</pubDate></item>
	</channel></rss>`)
	zdi, err := ParseRSS(zdiXML, "zdi-upcoming")
	if err != nil || len(zdi) != 2 {
		t.Fatalf("zdi upcoming: %d %v", len(zdi), err)
	}
	if zdi[0].URL == zdi[1].URL || !strings.HasSuffix(zdi[0].URL, "#ZDI-CAN-100") {
		t.Fatalf("expected distinct fragment URLs, got %q and %q", zdi[0].URL, zdi[1].URL)
	}
}

func TestParseVendorJSONAndBOMRSS(t *testing.T) {
	// MSRC RSS begins with UTF-8 BOM and uses trailing "Z" timezone.
	bomRSS := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel><item>
  <guid>CVE-2026-142748</guid>
  <link>https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748</link>
  <title>CVE-2026-142748 .NET RCE</title>
  <description>CVSSv3 Score: 9.8 critical vulnerability in .NET.</description>
  <pubDate>Wed, 23 Dec 2026 22:21:23 Z</pubDate>
</item></channel></rss>`)...)
	msrc, err := ParseSource(KindRSS, bomRSS, SourceState{SourceDef: SourceDef{ID: "msrc-updates"}})
	if err != nil || len(msrc) != 1 {
		t.Fatalf("msrc bom rss: %d %v", len(msrc), err)
	}
	if msrc[0].CVSS != 9.8 || msrc[0].Severity != "critical" || msrc[0].Published == nil {
		t.Fatalf("msrc item=%+v", msrc[0])
	}
	if !hasTag(msrc[0].Tags, "microsoft") {
		t.Fatalf("expected microsoft default tag, got %v", msrc[0].Tags)
	}

	// Kubernetes JSON Feed 1.1
	k8sJSON := []byte(`{"items":[{"id":"CVE-2026-153061","title":"CAPZ credential leak","external_url":"https://www.cve.org/cverecord?id=CVE-2026-153061","content_text":"Rated High (8.5) CVE-2026-153061","date_published":"2026-12-19T00:01:08Z"}]}`)
	k8s, err := ParseSource(KindJSONFeed, k8sJSON, SourceState{SourceDef: SourceDef{ID: "kubernetes-cve"}})
	if err != nil || len(k8s) != 1 || len(k8s[0].CVEIDs) != 1 || !hasTag(k8s[0].Tags, "kubernetes") {
		t.Fatalf("k8s parse: %+v err=%v", k8s, err)
	}

	// Red Hat Security Data API
	rhJSON := []byte(`[{"CVE":"CVE-2026-159352","severity":"important","public_date":"2026-12-25T04:15:10Z","bugzilla_description":"gdal heap overflow","cvss3_score":"8.8","CWE":"CWE-122"}]`)
	rh, err := ParseSource(KindRedHatCVE, rhJSON, SourceState{SourceDef: SourceDef{ID: "redhat-cve"}})
	if err != nil || len(rh) != 1 || rh[0].CVSS != 8.8 || rh[0].Severity != "high" {
		t.Fatalf("redhat parse: %+v err=%v", rh, err)
	}

	// Palo Alto Networks JSON
	panJSON := []byte(`[{"ID":"CVE-2026-0343","baseSeverity":"HIGH","baseScore":8.6,"title":"PAN-OS RCE","product":["PAN-OS"],"date":"2026-12-09T22:20:00.000Z","problem":[{"lang":"en","value":"Authenticated RCE."}]}]`)
	pan, err := ParseSource(KindPaloAltoJSON, panJSON, SourceState{SourceDef: SourceDef{ID: "paloalto-psirt"}})
	if err != nil || len(pan) != 1 || pan[0].CVSS != 8.6 || !hasTag(pan[0].Tags, "PAN-OS") {
		t.Fatalf("paloalto parse: %+v err=%v", pan, err)
	}

	// cURL OSV JSON list
	curlJSON := []byte(`[{"id":"CURL-CVE-2026-125700","aliases":["CVE-2026-125700"],"summary":"duphandle UAF","published":"2026-12-09T08:00:00Z","database_specific":{"package":"curl","www":"https://curl.se/docs/CVE-2026-125700.html","severity":"Low"}}]`)
	curlItems, err := ParseSource(KindOSVList, curlJSON, SourceState{SourceDef: SourceDef{ID: "curl-vulns"}})
	if err != nil || len(curlItems) != 1 || curlItems[0].CVEIDs[0] != "CVE-2026-125700" {
		t.Fatalf("curl osv parse: %+v err=%v", curlItems, err)
	}

	// Rocky Errata API
	rockyJSON := []byte(`{"advisories":[{"type":"TYPE_SECURITY","name":"RLSA-2026:121964","synopsis":"Important: nodejs security update","severity":"SEVERITY_IMPORTANT","publishedAt":"2026-12-20T00:00:00Z","cves":[{"name":"CVE-2026-11111","cvss3BaseScore":"8.1"}]}]}`)
	rocky, err := ParseSource(KindRockyErrata, rockyJSON, SourceState{SourceDef: SourceDef{ID: "rocky-errata"}})
	if err != nil || len(rocky) != 1 || rocky[0].CVSS != 8.1 || rocky[0].Severity != "high" {
		t.Fatalf("rocky parse: %+v err=%v", rocky, err)
	}

	// CISA KEV JSON
	kevJSON := []byte(`{"vulnerabilities":[{"cveID":"CVE-2026-156442","vendorProject":"Quantum","product":"CatDV","vulnerabilityName":"CatDV SQLi","dateAdded":"2026-12-23","shortDescription":"SQLi","knownRansomwareCampaignUse":"Known"}]}`)
	kev, err := ParseSource(KindCISAKEV, kevJSON, SourceState{SourceDef: SourceDef{ID: "cisa-kev"}})
	if err != nil || len(kev) != 1 || !kev[0].ExploitAvailable || !hasTag(kev[0].Tags, "ransomware") {
		t.Fatalf("kev parse: %+v err=%v", kev, err)
	}

	// Go VulnDB JSON
	goJSON := []byte(`[{"id":"GO-2026-9999","modified":"2026-12-26T10:00:00Z","aliases":["CVE-2026-99999","GHSA-aaaa-bbbb-cccc"]}]`)
	goItems, err := ParseSource(KindGoVulnDB, goJSON, SourceState{SourceDef: SourceDef{ID: "govulndb"}})
	if err != nil || len(goItems) != 1 || goItems[0].CVEIDs[0] != "CVE-2026-99999" {
		t.Fatalf("govulndb parse: %+v err=%v", goItems, err)
	}
}
