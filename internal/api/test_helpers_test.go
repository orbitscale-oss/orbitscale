package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"log/slog"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func resetRateLimiters() {
	limiterMu.Lock()
	limiters = map[string]*limiterEntry{}
	lastLimiterSweep = (limiterEntry{}).lastSeen
	limiterMu.Unlock()
}

func request(t *testing.T, client *http.Client, ts *httptest.Server, method, path, key string, body any, headers map[string]string) (int, map[string]any, *http.Response) {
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
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out, resp
}

func testIntelAPI(t *testing.T) (*httptest.Server, *store.Store, *Server) {
	t.Helper()
	dbURL := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run API integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	resetRateLimiters()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(st, config.Config{Addr: "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000, PublicURL: "http://127.0.0.1:8080", Env: "test"}, log)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); st.Close() })
	return ts, st, srv
}
