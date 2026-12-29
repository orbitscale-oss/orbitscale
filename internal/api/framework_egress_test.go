package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
)

func TestFrameworkEgressDisabledWhenUnset(t *testing.T) {
	t.Setenv("ORBITSCALE_FRAMEWORK_EGRESS_INTERFACE", "")
	frameworkEgressIPCache.mu.Lock()
	frameworkEgressIPCache.ip = ""
	frameworkEgressIPCache.iface = ""
	frameworkEgressIPCache.mu.Unlock()
	for _, iface := range []string{"", "direct", "none", "  "} {
		ip, resolved := frameworkPublicEgressIPForInterface(t.Context(), iface)
		if ip != "" || resolved != "" {
			t.Fatalf("iface=%q resolved=%q/%q", iface, ip, resolved)
		}
	}
	rec := httptest.NewRecorder()
	s := &Server{cfg: config.Config{AgentEgressID: "edge-1"}}
	s.handleFrameworkEgress(rec, httptest.NewRequest(http.MethodGet, "/v1/frameworks/egress", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	data := payload["data"].(map[string]any)
	if data["enabled"] != false || data["status"] != "disabled" || data["interface"] != "" || data["ip"] != "" {
		t.Fatalf("disabled response=%+v", data)
	}
	if data["id"] != "edge-1" {
		t.Fatalf("id=%v", data["id"])
	}
}

func TestFrameworkEgressConfiguredMissingInterfaceReportsUnavailable(t *testing.T) {
	rec := httptest.NewRecorder()
	s := &Server{cfg: config.Config{FrameworkEgressInterface: "wg-does-not-exist"}}
	s.handleFrameworkEgress(rec, httptest.NewRequest(http.MethodGet, "/v1/frameworks/egress", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	data := payload["data"].(map[string]any)
	if data["enabled"] != true || data["status"] != "unavailable" ||
		data["configured_interface"] != "wg-does-not-exist" || data["ip"] != "" {
		t.Fatalf("unavailable response=%+v", data)
	}
}

func TestFrameworkEgressUsesConfiguredHTTPProxies(t *testing.T) {
	oldURL := frameworkEgressProbeURL
	defer func() { frameworkEgressProbeURL = oldURL }()
	targetIP := "203.0.113.77"
	frameworkEgressProbeURL = "http://egress-probe.invalid/ip"
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "bad method", http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(targetIP))
	}))
	defer proxy.Close()
	frameworkEgressIPCache.mu.Lock()
	frameworkEgressIPCache.ip = ""
	frameworkEgressIPCache.iface = ""
	frameworkEgressIPCache.source = ""
	frameworkEgressIPCache.fetchedAt = time.Time{}
	frameworkEgressIPCache.mu.Unlock()
	t.Cleanup(func() {
		frameworkEgressIPCache.mu.Lock()
		frameworkEgressIPCache.ip = ""
		frameworkEgressIPCache.iface = ""
		frameworkEgressIPCache.source = ""
		frameworkEgressIPCache.fetchedAt = time.Time{}
		frameworkEgressIPCache.mu.Unlock()
	})

	rec := httptest.NewRecorder()
	s := &Server{cfg: config.Config{AgentEgress: "direct|" + proxy.URL + "|not a proxy", AgentEgressID: "pool"}}
	s.handleFrameworkEgress(rec, httptest.NewRequest(http.MethodGet, "/v1/frameworks/egress", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	data := payload["data"].(map[string]any)
	if data["ip"] != targetIP || data["status"] != "active" || data["enabled"] != true || data["id"] != "pool" {
		t.Fatalf("proxy egress response=%+v", data)
	}
	if got := frameworkEgressProxies("http://127.0.0.1:8891|http://127.0.0.1:8892"); len(got) != 2 {
		t.Fatalf("proxy list=%v", got)
	}
	if got := frameworkEgressProxies("direct"); len(got) != 0 {
		t.Fatalf("direct proxy list=%v", got)
	}
}
