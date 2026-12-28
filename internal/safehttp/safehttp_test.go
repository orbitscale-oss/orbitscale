package safehttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestValidateURLRejectsUnsafeDestinations(t *testing.T) {
	cases := []string{
		"file:///etc/passwd",
		"gopher://example.com/",
		"https://user:pass@example.com/",
		"http://127.0.0.1:8080/",
		"http://10.0.0.1/",
		"http://[::1]/",
		"http://169.254.169.254/latest/meta-data/",
		"http://0.0.0.0/",
		"http://[64:ff9b::a9fe:a9fe]/",
		"http://[64:ff9b:1::1]/",
		"http://[::127.0.0.1]/",
		"http://[100::1]/",
		"http://[2001::1]/",
		"http://[2002:7f00:0001::1]/",
	}
	for _, raw := range cases {
		if err := ValidateURL(raw); err == nil {
			t.Errorf("expected %s to be rejected", raw)
		}
	}
	if err := ValidateURL("https://example.com/hooks/abc"); err != nil {
		t.Fatalf("public URL rejected: %v", err)
	}
}

func TestPolicyAllowList(t *testing.T) {
	p := NewPolicy(Options{AllowHosts: []string{"idp.internal", "10.0.0.0/8"}})
	if !p.Allows("idp.internal", netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("allow-listed hostname should be allowed")
	}
	if !p.Allows("anything", netip.MustParseAddr("10.9.8.7")) {
		t.Fatal("allow-listed CIDR should be allowed")
	}
	if p.Allows("evil.example", netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("private address should be blocked")
	}
	if p.Allows("evil.example", netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("documentation address should be blocked")
	}
	if !p.Allows("example.com", netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("public address should be allowed")
	}
}

func TestClientBlocksLoopback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret"))
	}))
	defer server.Close()
	client := New(Options{Timeout: 2 * time.Second})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(req); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("expected blocked destination sentinel, got %v", err)
	}
}

func TestClientAllowPrivate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	client := New(Options{Timeout: 2 * time.Second, AllowPrivate: true})
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}
