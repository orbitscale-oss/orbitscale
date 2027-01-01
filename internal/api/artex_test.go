package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/artex"
	"github.com/orbitscale-oss/orbitscale/internal/artexsync"
	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestArtexAPIIsTenantScopedRedactedAndSafetyGated(t *testing.T) {
	dbURL := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run ARTEX API integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("artex-api-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	other, err := st.CreateExposureOrg(ctx, name+"-other", name+"-other")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupAPIOrg(st, org.ID)
		cleanupAPIOrg(st, other.ID)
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
	pendingScope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: "pending-" + name + ".test", Status: "pending",
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	otherScope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: other.ID, Domain: name + "-other.test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	tenantKey, _, err := st.CreateKeyInOrg(ctx, org.ID, "artex-tenant", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	requests := map[string]int{}
	var createCalls int
	var createdGoal string
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, `{"error":"health failed at http://%s/api/health","access_token":"health-secret"}`, r.Host)
	})
	upstream.HandleFunc("GET /api/tasks/task-a", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, map[string]any{
			"id": "task-a", "name": "Orbitscale A", "status": "paused",
			"goal":        "Map the authorized target and record evidence.",
			"console_url": "http://" + r.Host + "/ui/tasks/task-a",
			"tokens":      map[string]any{"input_tokens": 900, "output_tokens": 100},
		})
	})
	upstream.HandleFunc("GET /api/tasks/task-b", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, map[string]any{"id": "task-b", "status": "running"})
	})
	upstream.HandleFunc("GET /api/tasks/created", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, map[string]any{
			"id": "created", "status": "running",
			"tokens": map[string]any{"input_tokens": 10, "output_tokens": 5},
		})
	})
	upstream.HandleFunc("GET /api/tasks/task-a/credentials", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, map[string]any{"credentials": []any{map[string]any{
			"username": "operator", "password": "operator-password",
		}}})
	})
	upstream.HandleFunc("GET /api/tasks/task-a/", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, []any{})
	})
	upstream.HandleFunc("POST /api/tasks/task-a/control", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, map[string]any{
			"paused": true, "console_url": "http://" + r.Host + "/ui/tasks/task-a",
			"access_token": "control-secret",
		})
	})
	upstream.HandleFunc("POST /api/tasks", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Goal string `json:"goal"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		createCalls++
		createdGoal = body.Goal
		mu.Unlock()
		writeArtexTestJSON(w, map[string]any{"id": "created", "status": "running"})
	})
	upstream.HandleFunc("POST /api/tasks/created/scope", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["kind"] == "" || body["value"] == "" {
			http.Error(w, "scope kind and value required", http.StatusBadRequest)
			return
		}
		writeArtexTestJSON(w, map[string]any{"task_id": 1, "kind": body["kind"], "value": body["value"], "approved_by_operator": true})
	})
	upstream.HandleFunc("GET /api/tasks/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/tasks/"), "/")
		mu.Lock()
		requests[id]++
		mu.Unlock()
		writeArtexTestJSON(w, []any{})
	})
	upstream.HandleFunc("GET /api/assets", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, map[string]any{"assets": []any{}, "total": 0})
	})
	upstream.HandleFunc("GET /api/exploration/findings", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, []any{})
	})
	upstream.HandleFunc("GET /api/exploration/tokens", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, map[string]any{"total": map[string]any{"input_tokens": 900, "output_tokens": 100}})
	})
	upstream.HandleFunc("GET /api/exploration/activity/161", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("task") != "task-a" {
			http.Error(w, "missing task", http.StatusBadRequest)
			return
		}
		writeArtexTestJSON(w, map[string]any{"detail": "HTTP/1.1 200 OK\nAuthorization: Bearer bridge-token\nFull operator transcript from the activity detail endpoint."})
	})
	upstream.HandleFunc("GET /api/exploration/activity/history", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("task") != "task-a" || r.URL.Query().Get("session") != "intent:2791" {
			http.Error(w, "bad history query", http.StatusBadRequest)
			return
		}
		writeArtexTestJSON(w, map[string]any{
			"items":           []any{map[string]any{"seq": 161, "worker": "work#1", "intent_id": "2791", "kind": "tool_result", "summary": "Authorization: Bearer bridge-token result"}},
			"snapshot_cursor": 162, "earliest_cursor": 161, "has_more": false,
		})
	})
	upstream.HandleFunc("GET /api/exploration/", func(w http.ResponseWriter, r *http.Request) {
		writeArtexTestJSON(w, map[string]any{"items": []any{}})
	})
	upstreamServer := httptest.NewServer(upstream)
	defer upstreamServer.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(st, config.Config{Addr: "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000, FrameworkEvasion: true, FrameworkNoiseFilter: true}, log)
	client := artex.New(artex.Config{BaseURL: upstreamServer.URL, Token: "bridge-token", HTTP: upstreamServer.Client()})
	srv.SetArtex(client, &artexsync.Syncer{Client: client, Store: st, Log: log})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if _, err := st.CreateArtexJob(ctx, org.ID, scope.ID, "task-a", "A", "Map A"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateArtexJob(ctx, other.ID, otherScope.ID, "task-b", "B", "Map B"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateArtexJob(ctx, org.ID, "task-a", "paused", `Get "`+upstreamServer.URL+`/api/tasks/task-a": Authorization: Bearer bridge-token`, false); err != nil {
		t.Fatal(err)
	}

	code, body := doReq(t, ts, "GET", "/v1/artex/tasks", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("list jobs: %d %+v", code, body)
	}
	assertArtexResponseSafe(t, body, upstreamServer.URL, "bridge-token")
	if jobs := body["data"].([]any); len(jobs) != 1 || jobs[0].(map[string]any)["task_id"] != "task-a" {
		t.Fatalf("tenant jobs=%+v", jobs)
	}

	code, body = doReq(t, ts, "GET", "/v1/artex/status", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("status: %d %+v", code, body)
	}
	assertArtexResponseSafe(t, body, upstreamServer.URL, "health-secret", "bridge-token")

	code, body = doReq(t, ts, "POST", "/v1/artex/sync", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("sync: %d %+v", code, body)
	}
	if body["data"].(map[string]any)["jobs"].(float64) != 1 {
		t.Fatalf("sync touched another tenant: %+v", body)
	}
	mu.Lock()
	otherRequests := requests["task-b"]
	mu.Unlock()
	if otherRequests != 0 {
		t.Fatalf("tenant A sync requested tenant B task %d times", otherRequests)
	}
	if otherJob, err := st.GetArtexJob(ctx, other.ID, "task-b"); err != nil || otherJob.LastSyncedAt != nil {
		t.Fatalf("tenant B job was synced: %+v err=%v", otherJob, err)
	}

	code, body = doReq(t, ts, "POST", "/v1/artex/tasks/task-a/control", tenantKey, map[string]any{"action": "pause"})
	if code != http.StatusOK {
		t.Fatalf("control: %d %+v", code, body)
	}
	assertArtexResponseSafe(t, body, upstreamServer.URL, "control-secret")
	job, err := st.GetArtexJob(ctx, org.ID, "task-a")
	if err != nil || job.Status != "paused" {
		t.Fatalf("control erased task status: %+v err=%v", job, err)
	}

	code, body = doReq(t, ts, "GET", "/v1/artex/tasks/task-a/detail", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("detail: %d %+v", code, body)
	}
	assertArtexResponseSafe(t, body, upstreamServer.URL, "operator-password", "bridge-token")
	if detail := body["data"].(map[string]any); detail["task"] == nil || detail["tokens"] == nil {
		t.Fatalf("detail missing data: %+v", detail)
	}
	code, body = doReq(t, ts, "GET", "/v1/artex/tasks/task-a/activity/161", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("activity detail: %d %+v", code, body)
	}
	if detail, _ := body["data"].(map[string]any)["detail"].(string); !strings.Contains(detail, "Full operator transcript from the activity detail endpoint.") || strings.Contains(detail, "bridge-token") || !strings.Contains(detail, "Bearer [REDACTED]") {
		t.Fatalf("activity detail payload=%v", body["data"])
	}
	for _, bad := range []string{"not-a-seq", "0", "-1"} {
		code, _ = doReq(t, ts, "GET", "/v1/artex/tasks/task-a/activity/"+bad, tenantKey, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("invalid activity seq %q status=%d", bad, code)
		}
	}
	code, body = doReq(t, ts, "GET", "/v1/artex/tasks/task-a/history?session=intent:2791&limit=50", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("activity history: %d %+v", code, body)
	}
	items := body["data"].(map[string]any)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("history items=%+v", items)
	}
	summary, _ := items[0].(map[string]any)["summary"].(string)
	if !strings.Contains(summary, "Bearer [REDACTED]") || strings.Contains(summary, "bridge-token") {
		t.Fatalf("history summary was not redacted: %q", summary)
	}
	for _, badSession := range []string{"planx", "main:x", "intent:0", "intent:-1", "system"} {
		code, _ = doReq(t, ts, "GET", "/v1/artex/tasks/task-a/history?session="+url.QueryEscape(badSession), tenantKey, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("bad history session %q status=%d", badSession, code)
		}
	}
	for _, badLimit := range []string{"0", "-1", "abc", "501"} {
		code, _ = doReq(t, ts, "GET", "/v1/artex/tasks/task-a/history?session=plan&limit="+badLimit, tenantKey, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("bad history limit %q status=%d", badLimit, code)
		}
	}

	code, body = doReq(t, ts, "POST", "/v1/artex/tasks", tenantKey, map[string]any{
		"scope_id": pendingScope.ID, "goal": "Map the target.",
	})
	if code != http.StatusForbidden {
		t.Fatalf("pending scope accepted: %d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/artex/tasks", tenantKey, map[string]any{
		"scope_id": scope.ID, "goal": "Map the target.",
	})
	if code != http.StatusCreated {
		t.Fatalf("valid create: %d %+v", code, body)
	}
	createdJob := body["data"].(map[string]any)["job"].(map[string]any)
	if createdJob["status"] != "running" {
		t.Fatalf("create returned stale job status: %+v", createdJob)
	}
	if err := st.SetOrgKillSwitch(ctx, org.ID, true, "review test"); err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "POST", "/v1/artex/tasks", tenantKey, map[string]any{
		"scope_id": scope.ID, "goal": "Map the target.",
	})
	if code != http.StatusLocked {
		t.Fatalf("kill switch ignored: %d %+v", code, body)
	}
	mu.Lock()
	gotCreateCalls := createCalls
	mu.Unlock()
	if gotCreateCalls != 1 {
		t.Fatalf("unexpected ARTEX create calls: %d", gotCreateCalls)
	}
	if !strings.Contains(createdGoal, "Detection hygiene") || !strings.Contains(createdGoal, "ARTEX:") {
		t.Fatalf("ARTEX goal missing evasion directive: %q", createdGoal)
	}
	if !strings.Contains(createdGoal, scanpolicy.Header) {
		t.Fatalf("ARTEX goal missing noise filter directive: %q", createdGoal)
	}
}

func TestArtexTaskBundleRunsFrameworkCallsConcurrently(t *testing.T) {
	var active atomic.Int32
	var peak atomic.Int32
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/", func(w http.ResponseWriter, r *http.Request) {
		current := active.Add(1)
		for {
			previous := peak.Load()
			if current <= previous || peak.CompareAndSwap(previous, current) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
		active.Add(-1)
		writeArtexTestJSON(w, map[string]any{})
	})
	server := httptest.NewServer(upstream)
	defer server.Close()

	srv := &Server{artex: artex.New(artex.Config{BaseURL: server.URL, Token: "test", HTTP: server.Client()})}
	bundle := srv.artexTaskBundle(t.Context(), &store.ArtexJob{TaskID: "3", Status: "paused"})
	if bundle["task"] == nil {
		t.Fatalf("bundle missing task: %+v", bundle)
	}
	if peak.Load() < 2 {
		t.Fatalf("framework detail calls were serialized: peak=%d", peak.Load())
	}
}

func TestArtexTaskTimeoutHasNoOrbitscaleDefaultOrCap(t *testing.T) {
	const seventyTwoHours = 72 * 60 * 60
	for _, tc := range []struct {
		name    string
		seconds int
		want    int
	}{
		{name: "omitted is unbounded", seconds: 0, want: 0},
		{name: "negative is unbounded", seconds: -1, want: 0},
		{name: "small positive forwarded", seconds: 10, want: 10},
		{name: "72 hours", seconds: seventyTwoHours, want: seventyTwoHours},
		{name: "larger than old cap forwarded", seconds: seventyTwoHours + 1, want: seventyTwoHours + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := artexTaskTimeoutSeconds(tc.seconds)
			if err != nil {
				t.Fatalf("artexTaskTimeoutSeconds(%d): %v", tc.seconds, err)
			}
			if got != tc.want {
				t.Fatalf("artexTaskTimeoutSeconds(%d) = %d, want %d", tc.seconds, got, tc.want)
			}
		})
	}
}

func writeArtexTestJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func assertArtexResponseSafe(t *testing.T, body map[string]any, forbidden ...string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, value := range forbidden {
		if value != "" && strings.Contains(text, value) {
			t.Fatalf("ARTEX response leaked %q: %s", value, text)
		}
	}
}
