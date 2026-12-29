package orchestrator

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type fakeHTTPResult struct {
	status  int
	headers map[string]string
	body    string
	err     error
}

type fakeRT struct {
	routes   map[string]fakeHTTPResult
	requests []*http.Request
}

func (f *fakeRT) RoundTrip(req *http.Request) (*http.Response, error) {
	f.requests = append(f.requests, req.Clone(req.Context()))
	key := strings.ToLower(req.URL.Hostname() + req.URL.Path)
	result, ok := f.routes[key]
	if !ok {
		return &http.Response{StatusCode: 404, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("not found")), Request: req}, nil
	}
	if result.err != nil {
		return nil, result.err
	}
	header := http.Header{}
	for k, v := range result.headers {
		header.Set(k, v)
	}
	return &http.Response{StatusCode: result.status, Header: header, Body: io.NopCloser(strings.NewReader(result.body)), Request: req}, nil
}

func fakeActiveValidator(rt *fakeRT) *ActiveValidator {
	return &ActiveValidator{Client: &http.Client{Transport: rt}}
}

func TestActiveValidationHeadersAndFalsePositive(t *testing.T) {
	rt := &fakeRT{routes: map[string]fakeHTTPResult{
		"example.test/": {status: 200, headers: map[string]string{"Content-Type": "text/html"}, body: "<html>ok</html>"},
	}}
	v := fakeActiveValidator(rt)
	finding := &store.OrchestratorFinding{
		ID: "f1", Asset: "example.test", URL: "https://example.test", ScopeID: "scope-1",
		Title: "Missing HSTS and CSP on example.test", Summary: "No HSTS and no Content-Security-Policy header.",
	}
	res := v.validateFor(t.Context(), "org", finding, nil)
	if res.Verdict != "confirmed" || res.Method != "headers" {
		t.Fatalf("expected confirmed headers, got %+v", res)
	}
	rt.routes["example.test/"] = fakeHTTPResult{status: 200, headers: map[string]string{
		"Content-Type": "text/html", "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Content-Security-Policy": "default-src 'self'",
	}}
	res = v.validateFor(t.Context(), "org", finding, nil)
	if res.Verdict != "false_positive" {
		t.Fatalf("expected false_positive when headers are present, got %+v", res)
	}
}

func TestActiveValidationCORSAndCookie(t *testing.T) {
	rt := &fakeRT{routes: map[string]fakeHTTPResult{
		"app.example.test/api/users/": {status: 200, headers: map[string]string{
			"Content-Type": "application/json", "Access-Control-Allow-Origin": "https://evil.example.com", "Access-Control-Allow-Credentials": "true",
		}, body: `{"users":[]}`},
		"bearblog.test/accounts/login/": {status: 200, headers: map[string]string{
			"Content-Type": "text/html", "Set-Cookie": `sessionid=""; Path=/; SameSite=Lax`,
		}, body: "<html>login</html>"},
	}}
	v := fakeActiveValidator(rt)
	cors := &store.OrchestratorFinding{
		ID: "f2", Asset: "app.example.test", URL: "https://app.example.test", ScopeID: "scope-1",
		Title:   "Reflected-Origin CORS with credentials on Stacker API",
		Summary: "curl -H 'Origin: https://evil.example.com' https://app.example.test/api/users/ returns Access-Control-Allow-Origin reflected and credentials true.",
	}
	if res := v.validateFor(t.Context(), "org", cors, nil); res.Verdict != "confirmed" || res.Method != "cors" {
		t.Fatalf("cors: %+v", res)
	}
	cookie := &store.OrchestratorFinding{
		ID: "f3", Asset: "bearblog.test", URL: "https://bearblog.test/accounts/login/", ScopeID: "scope-1",
		Title:   "Bear Blog session cookie (sessionid) lacks Secure and HttpOnly",
		Summary: "Cookie: sessionid=test; response sets sessionid without Secure/HttpOnly.",
	}
	if res := v.validateFor(t.Context(), "org", cookie, nil); res.Verdict != "confirmed" || res.Method != "cookie" {
		t.Fatalf("cookie: %+v", res)
	}
}

func TestActiveValidationRSCProof(t *testing.T) {
	rt := &fakeRT{routes: map[string]fakeHTTPResult{
		"alpha.example.test/admin/members": {status: 200, headers: map[string]string{"Content-Type": "text/x-component"}, body: `{"members":[{"email":"a@b.c","telegram":"x","isProfilePublic":false}]}`},
	}}
	v := fakeActiveValidator(rt)
	obs := store.OrchestratorObservation{
		ID: "o1", Framework: "strix", Asset: "alpha.example.test", URL: "https://alpha.example.test",
		Summary: "Unauthenticated access to complete member database via Next.js RSC payload on /admin pages",
		Raw: map[string]any{"finding": map[string]any{
			"evidence": "curl -H \"RSC: 1\" https://alpha.example.test/admin/members returns HTTP 200 text/x-component containing member records with email and telegram fields",
			"summary":  "GET /admin/members with RSC: 1 returns all member records.",
		}},
	}
	finding := &store.OrchestratorFinding{
		ID: "f4", Asset: "alpha.example.test", URL: "https://alpha.example.test", ScopeID: "scope-1",
		Title:   "Unauthenticated access to complete member database via Next.js RSC payload on /admin pages",
		Summary: "GET /admin/members with RSC: 1 returns all member records.",
	}
	res := v.validateFor(t.Context(), "org", finding, []store.OrchestratorObservation{obs})
	if res.Verdict != "confirmed" || res.Method != "http" {
		t.Fatalf("rsc: %+v", res)
	}
	if len(rt.requests) == 0 || rt.requests[0].Header.Get("RSC") != "1" {
		t.Fatalf("expected RSC: 1 replay header, requests=%v", rt.requests)
	}
	// Authentication rejection can be access control, missing credentials, or WAF
	// behavior; it must not auto-mark an unauthenticated claim false positive.
	for _, status := range []int{401, 403, 404} {
		rt.routes["alpha.example.test/admin/members"] = fakeHTTPResult{status: status, headers: map[string]string{"Content-Type": "text/plain"}, body: "rejected"}
		res = v.validateFor(t.Context(), "org", finding, []store.OrchestratorObservation{obs})
		if res.Verdict != "inconclusive" {
			t.Fatalf("status %d: expected inconclusive, got %+v", status, res)
		}
	}
}

func TestActiveValidationUpvoteGETReplayedLive(t *testing.T) {
	rt := &fakeRT{routes: map[string]fakeHTTPResult{
		"write.bearblog.dev/upvote/": {status: 200, headers: map[string]string{"Content-Type": "text/plain"}, body: "Upvoted"},
	}}
	v := fakeActiveValidator(rt)
	finding := &store.OrchestratorFinding{
		ID: "f5", Asset: "app.bearblog.dev", URL: "https://app.bearblog.dev/upvote/", ScopeID: "scope-1",
		Title:   "CSRF-free state-mutating GET endpoint /upvote/ on Bear Blog tenant subdomains",
		Summary: "GET /upvote/ performs the upvote; do NOT execute against production.",
	}
	res := v.validateFor(t.Context(), "org", finding, nil)
	if res.Verdict != "confirmed" || res.Method != "http" {
		t.Fatalf("expected confirmed live upvote reproduction, got %+v", res)
	}
	if len(rt.requests) == 0 {
		t.Fatalf("expected live GET /upvote/ request")
	}
}

func TestActiveValidationCode(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "org-1", "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	workflow := "jobs:\n  lint:\n    uses: acme/shared/.github/workflows/lint.yml@main\n"
	file := filepath.Join(repoDir, ".github", "workflows", "lint.yml")
	if err := os.WriteFile(file, []byte(workflow), 0o644); err != nil {
		t.Fatal(err)
	}
	v := &ActiveValidator{Client: &http.Client{Transport: &fakeRT{}}, RepoRoot: root}
	finding := &store.OrchestratorFinding{
		ID: "f6", Repository: "repo", FilePath: ".github/workflows/lint.yml", VulnClass: "github-workflow-security",
		Title: "Reusable workflow pinned to mutable branch ref (@main)",
	}
	obs := store.OrchestratorObservation{Raw: map[string]any{"finding": map[string]any{"line_numbers": []any{float64(3)}}}}
	res := v.validateFor(t.Context(), "org-1", finding, []store.OrchestratorObservation{obs})
	if res.Verdict != "confirmed" || res.Method != "code" {
		t.Fatalf("workflow code: %+v", res)
	}
	// Pin it: the claim must be rejected.
	if err := os.WriteFile(file, []byte("jobs:\n  lint:\n    uses: acme/shared/.github/workflows/lint.yml@0123456789012345678901234567890123456789\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = v.validateFor(t.Context(), "org-1", finding, []store.OrchestratorObservation{obs})
	if res.Verdict != "false_positive" {
		t.Fatalf("pinned workflow should be false_positive: %+v", res)
	}
	// Missing file inside an existing repository is a contradiction, not a confirmation.
	finding.FilePath = ".github/workflows/missing.yml"
	res = v.validateFor(t.Context(), "org-1", finding, nil)
	if res.Verdict != "false_positive" {
		t.Fatalf("missing file: %+v", res)
	}
}

func TestActiveValidationResolvesCodeReviewFrameworkRoots(t *testing.T) {
	root := t.TempDir()
	deepsecRoot := filepath.Join(root, "deepsec")
	deepauditRoot := filepath.Join(root, "deepaudit")
	metisRoot := filepath.Join(root, "metis")
	for _, dir := range []string{
		filepath.Join(deepsecRoot, "org-1", "repo"),
		filepath.Join(deepauditRoot, "repo"),
		filepath.Join(metisRoot, "org-1", "repo"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	v := &ActiveValidator{
		Client: &http.Client{Transport: &fakeRT{}}, RepoRoot: deepsecRoot,
		RepoRoots: map[string]string{
			"deepsec": deepsecRoot, "deepaudit": deepauditRoot, "metis": metisRoot,
		},
	}
	cases := []struct {
		framework string
		want      string
	}{
		{"deepaudit", filepath.Join(deepauditRoot, "repo")},
		{"metis", filepath.Join(metisRoot, "org-1", "repo")},
		{"deepsec", filepath.Join(deepsecRoot, "org-1", "repo")},
	}
	for _, tc := range cases {
		finding := &store.OrchestratorFinding{
			ID: "f-root", Repository: "repo", FilePath: "app.py",
			Sources: []store.OrchestratorFindingSource{{Framework: tc.framework, TaskID: "t1"}},
		}
		obs := []store.OrchestratorObservation{{Framework: tc.framework, TaskID: "t1"}}
		if got := v.resolveRepoDir("org-1", finding, obs, "repo"); got != tc.want {
			t.Fatalf("%s repo dir=%q want %q", tc.framework, got, tc.want)
		}
	}
}
