package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// isolatedDatabase creates a throwaway schema inside the test database so this
// package's hardening tests never contend with the shared orbitscale_test database
// used by parallel workstreams. The role running tests may not have CREATEDB,
// so schema isolation is used instead.
func isolatedDatabase(t *testing.T) string {
	t.Helper()
	base := strings.TrimSpace(os.Getenv("ORBITSCALE_TEST_DATABASE_URL"))
	if base == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run API integration tests")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	var buf [5]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	schema := "w4_" + hex.EncodeToString(buf[:])
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		_ = conn.Close(ctx)
		t.Fatalf("create isolated schema: %v", err)
	}
	_ = conn.Close(ctx)
	t.Cleanup(func() {
		conn, err := pgx.Connect(context.WithoutCancel(t.Context()), base)
		if err != nil {
			t.Logf("cleanup connect: %v", err)
			return
		}
		defer conn.Close(context.WithoutCancel(t.Context()))
		if _, err := conn.Exec(context.WithoutCancel(t.Context()), "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Logf("drop isolated schema: %v", err)
		}
	})
	q := u.Query()
	q.Set("options", "-c search_path="+schema+",public")
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return u.String()
}

func TestHardeningReadinessMetricsAndAuditExport(t *testing.T) {
	dbURL := isolatedDatabase(t)
	ctx := t.Context()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	key, _, err := st.CreateKey(ctx, "hardening", store.AllScopes, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(st, config.Config{Env: "test", PublicURL: "http://127.0.0.1:8080"}, log)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	get := func(path string) (int, string, http.Header) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), resp.Header
	}

	code, body, header := get("/readyz")
	if code != http.StatusOK {
		t.Fatalf("readyz=%d %s", code, body)
	}
	if header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", header)
	}

	code, body, _ = get("/metrics")
	if code != http.StatusOK {
		t.Fatalf("metrics=%d %s", code, body)
	}
	for _, want := range []string{
		"orbitscale_store_metrics_up 1",
		"orbitscale_checkups_total",
		"orbitscale_graph_nodes_total",
		"orbitscale_policies_total",
		"orbitscale_validations_total",
		"orbitscale_usage_events_30d",
		"orbitscale_http_requests_total",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q", want)
		}
	}

	// Audit export must include the row, redact secrets, and advertise CSV.
	st.Audit(ctx, "tester@example.com", "unit.export", "target-1", map[string]any{
		"webhook_url": "https://hooks.example/services/T000/B000/secret",
		"email":       "person@example.com",
		"count":       2,
	})
	code, body, header = get("/v1/audit/export?format=csv&redact=1&limit=10")
	if code != http.StatusOK {
		t.Fatalf("audit csv=%d %s", code, body)
	}
	if !strings.HasPrefix(header.Get("Content-Type"), "text/csv") {
		t.Fatalf("content-type=%q", header.Get("Content-Type"))
	}
	if !strings.Contains(body, "unit.export") || !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("csv body=%s", body)
	}

	code, body, _ = get("/v1/audit/export?format=json&limit=10")
	if code != http.StatusOK {
		t.Fatalf("audit json=%d %s", code, body)
	}
	var envelope map[string]any
	if err := json.Unmarshal([]byte(body), &envelope); err != nil {
		t.Fatalf("json export: %v", err)
	}
	if envelope["data"] == nil {
		t.Fatalf("json export missing data: %v", envelope)
	}

	srv.SetReady(false)
	code, body, header = get("/readyz")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("draining readyz=%d %s", code, body)
	}
	if header.Get("Retry-After") == "" {
		t.Fatal("draining readyz missing Retry-After")
	}
	srv.SetReady(true)

	// A separate low-rate key must receive 429 with Retry-After.
	limited, _, err := st.CreateKey(ctx, "limited", []string{store.ScopeSearch}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	resetRateLimiters()
	var saw429 bool
	for range 10 {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/stats", nil)
		req.Header.Set("Authorization", "Bearer "+limited)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("429 missing Retry-After")
			}
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("per-key rate limit never rejected a request")
	}

	// Pathological queries are rejected before reaching Postgres.
	expensive := strings.TrimSuffix(strings.Repeat("port:80 OR ", 120), " OR ")
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/search?q="+url.QueryEscape(expensive), nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "query_too_expensive") {
		t.Fatalf("expensive query status=%d body=%s", resp.StatusCode, raw)
	}
}
