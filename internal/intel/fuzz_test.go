package intel

import "testing"

func FuzzParseSource(f *testing.F) {
	kinds := []string{
		"rss", "github_advisories", "json_feed", "redhat_cve",
		"paloalto_json", "osv_list", "rocky_errata", "cisa_kev", "govulndb",
	}
	f.Add(uint8(0), []byte(`<rss><channel><item><title>CVE-2026-0001</title><link>https://example.test/1</link></item></channel></rss>`))
	f.Add(uint8(1), []byte(`[{"ghsa_id":"GHSA-1","cve_id":"CVE-2026-0001","summary":"test"}]`))
	f.Add(uint8(7), []byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0001","vendorProject":"acme","product":"app"}]}`))
	f.Fuzz(func(t *testing.T, kindIdx uint8, body []byte) {
		if len(body) > 64*1024 {
			return
		}
		kind := kinds[int(kindIdx)%len(kinds)]
		_, _ = ParseSource(kind, body, SourceState{ID: "fuzz", Name: "fuzz", URL: "https://example.test/feed"})
	})
}
