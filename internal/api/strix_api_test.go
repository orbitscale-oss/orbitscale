package api

import (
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
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
	"github.com/orbitscale-oss/orbitscale/internal/strixsync"
)

func TestStrixAPIScopeGatesKillSwitchAndPrivateResponse(t *testing.T) {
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
	name := fmt.Sprintf("strix-api-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	domain := name + ".test"
	pending, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: "pending-" + domain, Status: "pending",
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: domain, Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	tenantKey, _, err := st.CreateKeyInOrg(ctx, org.ID, "tenant", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}

	var createCalls atomic.Int32
	var detailCalls atomic.Int32
	var lastDetailQuery atomic.Value
	var sourceRepoSeen atomic.Bool
	var createInstruction atomic.Value
	bridgeToken := "bridge-test-token-never-public"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bridgeToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/repositories":
			writeStrixTestJSON(w, map[string]any{"repositories": []string{"web-app"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tasks":
			createCalls.Add(1)
			var createReq strix.CreateTaskRequest
			if json.NewDecoder(r.Body).Decode(&createReq) == nil {
				createInstruction.Store(createReq.Instruction)
				if createReq.SourceRepository == "web-app" && createReq.SourceNamespace != "" {
					sourceRepoSeen.Store(true)
				}
			}
			writeStrixTestJSON(w, strix.Task{
				ID: "strix-api-1", Name: "API test", Status: "queued",
				Targets:     []string{"https://" + domain},
				Instruction: "Private endpoint http://" + r.Host + "/admin and token " + bridgeToken,
				CreatedAt:   now, UpdatedAt: now,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/tasks/strix-api-1/detail":
			detailCalls.Add(1)
			lastDetailQuery.Store(r.URL.RawQuery)
			isUI := r.URL.Query().Get("view") == "ui"
			detail := strix.TaskDetail{
				Task: strix.Task{
					ID: "strix-api-1", Name: "API test", Status: "completed",
					Targets:     []string{"https://" + domain},
					Instruction: "Private endpoint http://" + r.Host + "/admin and token " + bridgeToken,
					CreatedAt:   now, UpdatedAt: now,
				},
				Events:      []any{map[string]any{"seq": 10, "msg": "recent"}},
				EventsTotal: 10,
				Findings: []strix.Finding{{
					ExternalID: "f-1", Name: "Finding 1", Severity: "high", Summary: "desc",
				}},
				Approvals: map[string]any{
					"pending": []any{}, "can_decide": false,
					"history": []any{map[string]any{
						"agent_id": "agent-1", "content": "Approved by Orbitscale",
					}},
				},
			}
			if !isUI {
				detail.Run = map[string]any{
					"bridge": "http://" + r.Host + "/v1/tasks",
					"token":  bridgeToken,
				}
				detail.Report = "Report http://" + r.Host + " token " + bridgeToken
				detail.Artifacts = map[string]any{"files": []any{}}
			}
			writeStrixTestJSON(w, detail)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tasks/strix-api-1/steer":
			writeStrixTestJSON(w, map[string]any{
				"ok": true, "delivered": true, "debug": "http://" + r.Host + " " + bridgeToken,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tasks/strix-api-1/approvals/decide":
			writeStrixTestJSON(w, map[string]any{
				"ok": true, "accepted": true, "debug": "http://" + r.Host + " " + bridgeToken,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(st, config.Config{
		Addr: "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000,
		PublicURL: "http://orbitscale.test", FrameworkEvasion: true, FrameworkNoiseFilter: true,
	}, log)
	client := strix.New(strix.Config{BaseURL: upstream.URL, Token: bridgeToken, Timeout: 5 * time.Second})
	srv.SetStrix(client, &strixsync.Syncer{Client: client, Store: st, Log: log})
	ts := httptest.NewServer(srv.Handler())
	defer func() {
		ts.Close()
		_, _ = st.SetExposureKillSwitch(ctx, false, "")
		cleanupAPIOrg(st, org.ID)
		st.Close()
	}()

	createBody := map[string]any{
		"scope_id": pending.ID,
		"targets":  []string{"https://pending-" + domain},
	}
	code, body := doReq(t, ts, "POST", "/v1/frameworks/strix/tasks", tenantKey, map[string]any{
		"targets": []string{"https://" + domain},
	})
	if code != http.StatusBadRequest || body["error"].(map[string]any)["code"] != "scope_required" {
		t.Fatalf("missing scope create=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/strix/assets?scope_id=bad", tenantKey, nil)
	if code != http.StatusBadRequest || body["error"].(map[string]any)["code"] != "invalid_scope_id" {
		t.Fatalf("invalid scope filter=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/strix/tasks", tenantKey, map[string]any{
		"scope_id": verified.ID, "timeout_seconds": -1,
	})
	if code != http.StatusBadRequest || body["error"].(map[string]any)["code"] != "invalid_timeout" {
		t.Fatalf("invalid timeout=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/strix/tasks", tenantKey, map[string]any{
		"scope_id": verified.ID, "max_turns": -1,
	})
	if code != http.StatusBadRequest || body["error"].(map[string]any)["code"] != "invalid_turns" {
		t.Fatalf("invalid turns=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/strix/tasks", tenantKey, createBody)
	if code != http.StatusForbidden || body["error"].(map[string]any)["code"] != "scope_not_ready" {
		t.Fatalf("pending scope create=%d %+v", code, body)
	}
	if createCalls.Load() != 0 {
		t.Fatal("pending-scope request reached the Strix bridge")
	}

	if _, err := st.SetExposureKillSwitch(ctx, true, "test stop"); err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/strix/status", tenantKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["kill_switch"] != true {
		t.Fatalf("kill-switch status=%d %+v", code, body)
	}
	encoded, _ := json.Marshal(body)
	if strings.Contains(string(encoded), upstream.URL) || strings.Contains(string(encoded), bridgeToken) {
		t.Fatalf("status leaked bridge details: %s", encoded)
	}
	createBody["scope_id"] = verified.ID
	createBody["targets"] = []string{"https://" + domain}
	createBody["max_turns"] = 100001
	createBody["timeout_seconds"] = 259200
	createBody["instruction"] = strings.Repeat("long instruction ", 2000)
	createBody["target_list"] = "https://" + domain + "\n"
	createBody["mcp_servers"] = []string{"demo"}
	createBody["mcp_exclude"] = []string{"other"}
	createBody["config"] = `{"env":{"STRIX_LLM":"openai/deepseek-v4.1-flash-1017"}}`
	createBody["mcp_config"] = `{"servers":{}}`
	createBody["skills_dirs"] = []string{"skills"}
	createBody["workspace_files"] = []map[string]any{{"path": "specs/openapi.yaml", "content": strings.Repeat("x", 3<<20)}}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/strix/tasks", tenantKey, createBody)
	if code != http.StatusLocked || body["error"].(map[string]any)["code"] != "kill_switch" {
		t.Fatalf("kill-switch create=%d %+v", code, body)
	}
	if createCalls.Load() != 0 {
		t.Fatal("kill-switch request reached the Strix bridge")
	}
	if _, err := st.SetExposureKillSwitch(ctx, false, ""); err != nil {
		t.Fatal(err)
	}

	code, body = doReq(t, ts, "GET", "/v1/frameworks/strix/options", tenantKey, nil)
	if code != http.StatusOK || !strings.Contains(fmt.Sprint(body["data"]), "web-app") {
		t.Fatalf("options=%d %+v", code, body)
	}
	createBody["source_repository"] = "web-app"

	code, body = doReq(t, ts, "POST", "/v1/frameworks/strix/tasks", tenantKey, createBody)
	if code != http.StatusCreated {
		t.Fatalf("create=%d %+v", code, body)
	}
	createdJob := body["data"].(map[string]any)["job"].(map[string]any)
	if createdJob["status"] != "completed" {
		t.Fatalf("create returned stale status: %+v", createdJob)
	}
	if createdJob["max_turns"] != float64(100001) || createdJob["timeout_seconds"] != float64(259200) {
		t.Fatalf("create dropped long-run limits: %+v", createdJob)
	}
	if !sourceRepoSeen.Load() {
		t.Fatal("source repository was not forwarded to the private bridge")
	}
	if instruction, _ := createInstruction.Load().(string); !strings.Contains(instruction, "Detection hygiene") || !strings.Contains(instruction, "Strix:") {
		t.Fatalf("Strix instruction missing evasion directive: %q", instruction)
	} else if !strings.Contains(instruction, scanpolicy.Header) {
		t.Fatalf("Strix instruction missing noise filter directive: %q", instruction)
	}
	encoded, _ = json.Marshal(body)
	for _, forbidden := range []string{upstream.URL, strings.TrimPrefix(upstream.URL, "http://"), bridgeToken} {
		if forbidden != "" && strings.Contains(string(encoded), forbidden) {
			t.Fatalf("browser response leaked %q: %s", forbidden, encoded)
		}
	}

	code, body = doReq(t, ts, "GET", "/v1/frameworks/strix/tasks?limit=10", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("list=%d %+v", code, body)
	}
	encoded, _ = json.Marshal(body)
	if strings.Contains(string(encoded), `"request"`) {
		t.Fatalf("task list exposed stored bridge request: %s", encoded)
	}
	if strings.Contains(string(encoded), upstream.URL) || strings.Contains(string(encoded), bridgeToken) {
		t.Fatalf("task list leaked bridge details: %s", encoded)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/strix/tasks/strix-api-1/steer", tenantKey, map[string]any{
		"agent_id": "agent-1", "message": "Focus on the in-scope API.",
	})
	if code != http.StatusOK {
		t.Fatalf("steer=%d %+v", code, body)
	}
	encoded, _ = json.Marshal(body)
	if strings.Contains(string(encoded), upstream.URL) || strings.Contains(string(encoded), bridgeToken) {
		t.Fatalf("steer leaked bridge details: %s", encoded)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/strix/tasks/strix-api-1/approvals/decide", tenantKey, map[string]any{
		"approval_id": "approval-1", "approved": true,
	})
	if code != http.StatusOK {
		t.Fatalf("approval decision=%d %+v", code, body)
	}
	encoded, _ = json.Marshal(body)
	if strings.Contains(string(encoded), upstream.URL) || strings.Contains(string(encoded), bridgeToken) {
		t.Fatalf("approval decision leaked bridge details: %s", encoded)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/strix/tasks/strix-api-1/approvals", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("approvals=%d %+v", code, body)
	}

	// Verify UI view omits heavy fields, preserves events_total, and caches terminal responses.
	beforeUI := detailCalls.Load()
	code, uiBody := doReq(t, ts, "GET", "/v1/frameworks/strix/tasks/strix-api-1?view=ui", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("ui detail=%d %+v", code, uiBody)
	}
	uiData := uiBody["data"].(map[string]any)
	for _, heavy := range []string{"run", "artifacts", "assets", "coverage", "report"} {
		if _, exists := uiData[heavy]; exists {
			t.Fatalf("ui view unexpectedly included %q", heavy)
		}
	}
	if uiData["events_total"].(float64) != 10 {
		t.Fatalf("ui events_total=%v want 10", uiData["events_total"])
	}
	if gotQ, _ := lastDetailQuery.Load().(string); gotQ != "view=ui&tail=300" {
		t.Fatalf("ui bridge query=%q want view=ui&tail=300", gotQ)
	}
	if detailCalls.Load() != beforeUI+1 {
		t.Fatalf("expected 1 bridge call for cold ui detail, got %d", detailCalls.Load()-beforeUI)
	}
	code, uiBody2 := doReq(t, ts, "GET", "/v1/frameworks/strix/tasks/strix-api-1?view=ui", tenantKey, nil)
	if code != http.StatusOK || uiBody2["data"].(map[string]any)["events_total"].(float64) != 10 {
		t.Fatalf("cached ui detail=%d %+v", code, uiBody2)
	}
	if detailCalls.Load() != beforeUI+1 {
		t.Fatalf("expected terminal ui detail cache hit, got %d bridge calls", detailCalls.Load()-beforeUI)
	}
	// Full view still returns run/report/artifacts without cache interference.
	code, fullBody := doReq(t, ts, "GET", "/v1/frameworks/strix/tasks/strix-api-1", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("full detail=%d %+v", code, fullBody)
	}
	fullData := fullBody["data"].(map[string]any)
	if _, ok := fullData["run"]; !ok {
		t.Fatalf("full detail missing run: %+v", fullData)
	}
	if _, ok := fullData["artifacts"]; !ok {
		t.Fatalf("full detail missing artifacts: %+v", fullData)
	}
	encoded, _ = json.Marshal(uiBody)
	if strings.Contains(string(encoded), upstream.URL) || strings.Contains(string(encoded), bridgeToken) {
		t.Fatalf("ui detail leaked bridge details: %s", encoded)
	}

	exportReq, err := http.NewRequest(http.MethodGet,
		ts.URL+"/v1/frameworks/strix/tasks/strix-api-1/export/markdown", nil)
	if err != nil {
		t.Fatal(err)
	}
	exportReq.Header.Set("Authorization", "Bearer "+tenantKey)
	exportResp, err := http.DefaultClient.Do(exportReq)
	if err != nil {
		t.Fatal(err)
	}
	exportRaw, _ := io.ReadAll(exportResp.Body)
	_ = exportResp.Body.Close()
	if exportResp.StatusCode != http.StatusOK ||
		!strings.HasPrefix(exportResp.Header.Get("Content-Type"), "text/markdown") {
		t.Fatalf("markdown export=%d %s", exportResp.StatusCode, exportRaw)
	}
	for _, forbidden := range []string{upstream.URL, bridgeToken} {
		if strings.Contains(string(exportRaw), forbidden) {
			t.Fatalf("report export leaked %q: %s", forbidden, exportRaw)
		}
	}

	otherName := fmt.Sprintf("strix-api-other-%d", time.Now().UnixNano())
	otherOrg, err := st.CreateExposureOrg(ctx, otherName, otherName)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupAPIOrg(st, otherOrg.ID)
	otherKey, _, err := st.CreateKeyInOrg(ctx, otherOrg.ID, "other", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := doReq(t, ts, "GET", "/v1/frameworks/strix/tasks/strix-api-1", otherKey, nil); code != http.StatusNotFound {
		t.Fatalf("cross-tenant detail status=%d want 404", code)
	}
	for _, request := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/v1/frameworks/strix/tasks/strix-api-1/steer", map[string]any{"agent_id": "agent-1", "message": "bad tenant"}},
		{http.MethodPost, "/v1/frameworks/strix/tasks/strix-api-1/approvals/decide", map[string]any{"approval_id": "approval-1", "approved": true}},
		{http.MethodGet, "/v1/frameworks/strix/tasks/strix-api-1/approvals", nil},
		{http.MethodGet, "/v1/frameworks/strix/tasks/strix-api-1/export/markdown", nil},
	} {
		if code, _ := doReq(t, ts, request.method, request.path, otherKey, request.body); code != http.StatusNotFound {
			t.Fatalf("cross-tenant %s %s=%d want 404", request.method, request.path, code)
		}
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/strix/assets?limit=10", otherKey, nil)
	if code != http.StatusOK || body["total"].(float64) != 0 {
		t.Fatalf("cross-tenant assets=%d %+v", code, body)
	}
}

func TestStrixNormalizationHasNoArtificialCaps(t *testing.T) {
	targets := make([]string, 0, 25)
	for i := range 25 {
		targets = append(targets, fmt.Sprintf("https://host%d.example.test/path/%d", i, i))
	}
	normalized, err := normalizeStrixTargets("example.test", targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(normalized) != 25 {
		t.Fatalf("normalized targets=%d want 25", len(normalized))
	}
	lines := extractStrixTargetListLines("# comment\nhttps://example.test\n\nhttps://api.example.test\n", nil)
	if len(lines) != 2 {
		t.Fatalf("target-list lines=%v", lines)
	}
}

func writeStrixTestJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
