package api

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
)

func hardeningServer(cfg config.Config) *Server {
	cfg = cfg.WithDefaults()
	return &Server{
		cfg:            cfg,
		log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		stats:          newRuntimeMetrics(),
		trustedProxies: parseTrustedProxies(cfg.TrustedProxies),
	}
}

func TestSecurityHeadersAndRequestID(t *testing.T) {
	s := hardeningServer(config.Config{Env: "test"})
	handler := s.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/schema", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status=%d", rec.Code)
	}
	want := map[string]string{
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Referrer-Policy":            "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin",
	}
	for key, value := range want {
		if got := rec.Header().Get(key); got != value {
			t.Errorf("%s=%q want %q", key, got, value)
		}
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("missing CSP")
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Error("missing request id")
	}
}

func TestHSTSOnlyForHTTPSOrProduction(t *testing.T) {
	plain := hardeningServer(config.Config{Env: "test"})
	rec := httptest.NewRecorder()
	plain.securityHeaders(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS emitted for plain development request")
	}
	secure := hardeningServer(config.Config{Env: "production"})
	rec = httptest.NewRecorder()
	secure.securityHeaders(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("HSTS missing in production")
	}
}

func TestCORSPreflightAllowedAndDenied(t *testing.T) {
	s := hardeningServer(config.Config{Env: "test", CORSAllowedOrigins: []string{"https://ui.example"}})
	handler := s.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("preflight should not reach handler")
	}))

	req := httptest.NewRequest(http.MethodOptions, "/v1/search", nil)
	req.Header.Set("Origin", "https://ui.example")
	req.Header.Set("Access-Control-Request-Method", "GET")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight status=%d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://ui.example" {
		t.Fatalf("allow-origin=%q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	req = httptest.NewRequest(http.MethodOptions, "/v1/search", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Access-Control-Request-Method", "GET")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied preflight status=%d", rec.Code)
	}
}

func TestRequestBodyLimitReturns413(t *testing.T) {
	s := hardeningServer(config.Config{Env: "test", MaxRequestBodyBytes: 1024})
	handler := s.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := decodeJSON(w, r, &payload, 32); err != nil {
			writeDecodeErr(w, r, err)
		}
	}))
	body := bytes.Repeat([]byte("a"), 128)
	payload := append([]byte(`{"x":"`), append(body, []byte(`"}`)...)...)
	req := httptest.NewRequest(http.MethodPost, "/v1/search", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLoadSheddingReturns503WithRetryAfter(t *testing.T) {
	s := hardeningServer(config.Config{Env: "test", MaxInflight: 1})
	entered := make(chan struct{})
	release := make(chan struct{})
	handler := s.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		w.WriteHeader(http.StatusOK)
	}))

	firstDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/stats", nil))
		firstDone <- rec.Code
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not enter handler")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/stats", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("shed status=%d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
	close(release)
	if code := <-firstDone; code != http.StatusOK {
		t.Fatalf("first status=%d", code)
	}
}

func TestRequestTimeoutPropagatesDeadline(t *testing.T) {
	s := hardeningServer(config.Config{Env: "test", RequestTimeout: 25 * time.Millisecond})
	handler := s.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Context().Deadline(); !ok {
			t.Error("request context has no deadline")
		}
		select {
		case <-r.Context().Done():
			writeErr(w, r, http.StatusGatewayTimeout, "request_timeout", "deadline exceeded", "")
		case <-time.After(time.Second):
			t.Error("deadline did not fire")
		}
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/stats", nil))
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestClientIPHonorsTrustedProxyChain(t *testing.T) {
	s := hardeningServer(config.Config{
		Env: "test", TrustProxy: true, TrustedProxies: []string{"10.0.0.0/8"},
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.6")
	if got := s.clientIP(req); got != "203.0.113.9" {
		t.Fatalf("client ip=%q", got)
	}

	req.RemoteAddr = "198.51.100.7:1234"
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	if got := s.clientIP(req); got != "198.51.100.7" {
		t.Fatalf("untrusted peer spoofed client ip=%q", got)
	}

	if !isTrustedProxy(netip.MustParseAddr("10.1.1.1"), s.trustedProxies) {
		t.Fatal("trusted proxy not recognized")
	}
}

func TestRuntimeMetricsRecordsLimits(t *testing.T) {
	s := hardeningServer(config.Config{Env: "test"})
	s.stats.begin()
	s.stats.end(http.StatusOK, 5*time.Millisecond)
	s.stats.rateLimited("org")
	s.stats.loadShed("global")
	var out strings.Builder
	s.stats.writePrometheus(&out)
	for _, want := range []string{
		"orbitscale_http_requests_total 1",
		"orbitscale_http_rate_limited_total 1",
		"orbitscale_http_load_shed_total 1",
		"orbitscale_http_limit_events_total{kind=\"rate_limit\",scope=\"org\"} 1",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("metrics missing %q:\n%s", want, out.String())
		}
	}
}

func TestConcurrentLimitRejectsWithoutQueueing(t *testing.T) {
	resetConcurrencyLimits()
	release, ok := acquireConcurrency("unit", 1)
	if !ok {
		t.Fatal("first slot not acquired")
	}
	if _, ok := acquireConcurrency("unit", 1); ok {
		t.Fatal("second slot should be rejected")
	}
	release()
	release2, ok := acquireConcurrency("unit", 1)
	if !ok {
		t.Fatal("slot not reusable after release")
	}
	release2()
}

func TestReadinessWithoutStoreIsUnavailable(t *testing.T) {
	s := hardeningServer(config.Config{Env: "test"})
	rec := httptest.NewRecorder()
	s.writeHealth(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil), true)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
}
