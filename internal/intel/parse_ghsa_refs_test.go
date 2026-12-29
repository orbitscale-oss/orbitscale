package intel

import "testing"

func TestGitHubReferenceShapes(t *testing.T) {
	body := []byte(`[
	  {"ghsa_id":"GHSA-test","cve_id":"CVE-2026-0001","html_url":"https://github.com/advisories/GHSA-test","summary":"test","description":"test","severity":"high","published_at":"2026-01-01T00:00:00Z","references":["https://example.com/string",{"url":"https://example.com/object","title":"Object"}]}
	]`)
	items, err := ParseGitHubAdvisories(body, "ghsa")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("items=%d", len(items))
	}
	if len(items[0].Refs) < 3 {
		t.Fatalf("refs=%#v", items[0].Refs)
	}
}
