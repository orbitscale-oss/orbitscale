package artexsync

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/artex"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestSyncJobImportsUsageAndSanitizesFailures(t *testing.T) {
	dbURL := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run ARTEX sync integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("artex-sync-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, org.ID)
		st.Close()
	})
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: name + ".test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}

	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/tasks/task-good", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"id": "task-good", "status": "running",
			"tokens": map[string]any{
				"input_tokens": 1234, "output_tokens": 321,
				"cache_read_tokens": 77, "cache_write_tokens": 5,
			},
		})
	})
	upstream.HandleFunc("GET /api/tasks/task-bad", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, `{"error":"cannot reach http://%s/api/tasks","token":"backend-secret"}`, r.Host)
	})
	upstream.HandleFunc("GET /api/assets", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("task_id") != "task-good" || (r.URL.Query().Get("type") != "" && r.URL.Query().Get("type") != "service") {
			writeJSON(w, http.StatusOK, map[string]any{"assets": []any{}, "total": 0})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"assets": []any{map[string]any{
				"id": 9, "type": "service", "domain": "app." + name + ".test",
				"ip": "203.0.113.19", "port": 443, "url": "https://app." + name + ".test",
			}},
			"total": 1,
		})
	})
	upstream.HandleFunc("GET /api/exploration/findings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, []any{map[string]any{
			"id": 8, "name": "Exposed endpoint", "severity": "medium",
			"status": "verified", "summary": "test finding",
		}})
	})
	server := httptest.NewServer(upstream)
	defer server.Close()

	client := artex.New(artex.Config{BaseURL: server.URL, Token: "test-token", HTTP: server.Client()})
	syncer := &Syncer{Client: client, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	job, err := st.CreateArtexJob(ctx, org.ID, scope.ID, "task-good", "test", "test goal")
	if err != nil {
		t.Fatal(err)
	}
	assets, findings, err := syncer.SyncJob(ctx, *job)
	if err != nil {
		t.Fatal(err)
	}
	if assets != 1 || findings != 1 {
		t.Fatalf("sync assets=%d findings=%d", assets, findings)
	}
	usageRows, aggregate, err := st.ListFrameworkUsage(ctx, org.ID, "artex", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(usageRows) != 1 || aggregate.InputTokens != 1234 || aggregate.OutputTokens != 321 ||
		aggregate.CacheReadTokens != 77 || aggregate.TotalTokens != 1555 {
		t.Fatalf("usage rows=%+v aggregate=%+v", usageRows, aggregate)
	}
	if usageRows[0].ScopeID != scope.ID {
		t.Fatalf("usage scope=%q want %q", usageRows[0].ScopeID, scope.ID)
	}

	bad, err := st.CreateArtexJob(ctx, org.ID, scope.ID, "task-bad", "test", "test goal")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := syncer.SyncJob(ctx, *bad); err == nil {
		t.Fatal("bad task sync unexpectedly succeeded")
	}
	bad, err = st.GetArtexJob(ctx, org.ID, "task-bad")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bad.LastError, server.URL) || strings.Contains(bad.LastError, "backend-secret") {
		t.Fatalf("stored sync error leaked backend details: %s", bad.LastError)
	}
}

func TestEnrichAssetIPsIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		testEnrichAssetIPsIsBounded(t)
	})
}

func testEnrichAssetIPsIsBounded(t *testing.T) {
	t.Helper()
	assets := make([]artex.Asset, 40)
	for i := range assets {
		assets[i] = artex.Asset{ID: artex.ID(i + 1), Domain: fmt.Sprintf("host-%d.example.test", i)}
	}
	var active atomic.Int32
	var peak atomic.Int32
	var lookups atomic.Int32
	started := make(chan struct{}, len(assets))
	lookup := func(ctx context.Context, host string) ([]string, error) {
		lookups.Add(1)
		current := active.Add(1)
		for {
			previous := peak.Load()
			if current <= previous || peak.CompareAndSwap(previous, current) {
				break
			}
		}
		started <- struct{}{}
		<-ctx.Done()
		active.Add(-1)
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		enrichAssetIPsWith(ctx, assets, 5*time.Second, lookup)
		close(done)
	}()
	for range 16 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("DNS workers did not reach the concurrency limit")
		}
	}
	select {
	case <-started:
		t.Fatal("DNS enrichment exceeded its 16-worker limit")
	case <-time.After(25 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("DNS enrichment did not stop after cancellation")
	}
	if peak.Load() > 16 {
		t.Fatalf("DNS enrichment exceeded concurrency limit: peak=%d", peak.Load())
	}
	if lookups.Load() != 16 {
		t.Fatalf("enrichment launched %d lookups after reaching the limit", lookups.Load())
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
