package proof

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type fakeResolver struct {
	records map[string][]string
	err     error
}

func (f fakeResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.records[name], nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNormalizeDomain(t *testing.T) {
	good := map[string]string{
		"Example.COM.":     "example.com",
		" sub.acme.co.uk ": "sub.acme.co.uk",
	}
	for raw, want := range good {
		got, err := NormalizeDomain(raw)
		if err != nil || got != want {
			t.Fatalf("NormalizeDomain(%q)=%q,%v want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "localhost", "https://example.com", "example.com/path", "*.example.com", "1.2.3.4", "exa mple.com", "-bad.example.com"} {
		if got, err := NormalizeDomain(raw); err == nil {
			t.Fatalf("NormalizeDomain(%q) unexpectedly succeeded: %q", raw, got)
		}
	}
}

func TestVerifyDNS(t *testing.T) {
	const challenge = "abc123"
	v := New(Options{Resolver: fakeResolver{records: map[string][]string{
		"_orbitscale-challenge.example.com": {"some-other-record", "orbitscale-verification=" + challenge},
	}}})
	res, err := v.Verify(t.Context(), "Example.com", challenge, MethodDNS)
	if err != nil || !res.Success || res.Method != MethodDNS || res.Domain != "example.com" {
		t.Fatalf("dns result: %+v err=%v", res, err)
	}
	bad := New(Options{Resolver: fakeResolver{records: map[string][]string{
		"_orbitscale-challenge.example.com": {"orbitscale-verification=wrong"},
	}}})
	res, err = bad.Verify(t.Context(), "example.com", challenge, MethodDNS)
	if err == nil || res.Success {
		t.Fatalf("wrong challenge accepted: %+v", res)
	}
	failing := New(Options{Resolver: fakeResolver{err: errors.New("nxdomain")}})
	if _, err := failing.Verify(t.Context(), "example.com", challenge, MethodDNS); err == nil {
		t.Fatal("resolver error accepted")
	}
}

func TestVerifyHTTP(t *testing.T) {
	const challenge = "deadbeef"
	var redirect bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != HTTPPath {
			http.NotFound(w, r)
			return
		}
		if redirect {
			http.Redirect(w, r, "http://evil.example"+HTTPPath, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "orbitscale-verification="+challenge+"\n")
	}))
	defer ts.Close()
	host := strings.TrimPrefix(ts.URL, "http://")
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cp := req.Clone(req.Context())
		cp.URL.Scheme = "http"
		cp.URL.Host = host
		return http.DefaultTransport.RoundTrip(cp)
	})}
	v := New(Options{Resolver: fakeResolver{}, HTTPClient: client})
	res, err := v.Verify(t.Context(), "example.com", challenge, MethodHTTP)
	if err != nil || !res.Success {
		t.Fatalf("http result: %+v err=%v", res, err)
	}
	redirect = true
	if _, err := v.Verify(t.Context(), "example.com", challenge, MethodHTTP); err == nil {
		t.Fatal("cross-domain redirect accepted")
	}
}

func TestAutoFallsBackToHTTP(t *testing.T) {
	const challenge = "cafebabe"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, challenge)
	}))
	defer ts.Close()
	host := strings.TrimPrefix(ts.URL, "http://")
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cp := req.Clone(req.Context())
		cp.URL.Scheme = "http"
		cp.URL.Host = host
		return http.DefaultTransport.RoundTrip(cp)
	})}
	v := New(Options{Resolver: fakeResolver{records: map[string][]string{}}, HTTPClient: client})
	res, err := v.Verify(t.Context(), "example.com", challenge, MethodAuto)
	if err != nil || !res.Success || res.Method != MethodHTTP {
		t.Fatalf("auto result: %+v err=%v", res, err)
	}
}

func TestChallengeAndRedirects(t *testing.T) {
	a, err := Challenge()
	if err != nil || len(a) != 32 {
		t.Fatalf("challenge: %q %v", a, err)
	}
	b, _ := Challenge()
	if a == b {
		t.Fatal("challenge collision")
	}
	cases := map[string]string{
		"":                 "/ui/",
		"/ui/scopes":       "/ui/scopes",
		"https://evil.com": "/ui/",
		"//evil.com":       "/ui/",
		"javascript:alert": "/ui/",
	}
	for raw, want := range cases {
		if got := SafeRedirect(raw); got != want {
			t.Fatalf("SafeRedirect(%q)=%q want %q", raw, got, want)
		}
	}
	ins := InstructionsFor("Example.com", a)
	if ins.DNSName != "_orbitscale-challenge.example.com" || ins.DNSValue != "orbitscale-verification="+a || ins.HTTPURL != "https://example.com"+HTTPPath {
		t.Fatalf("instructions: %+v", ins)
	}
	u, _ := url.Parse(ins.HTTPURL)
	if u.Path != HTTPPath {
		t.Fatalf("http path: %s", u.Path)
	}
}
