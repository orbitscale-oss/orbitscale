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
	"sync"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
	"github.com/orbitscale-oss/orbitscale/internal/pentagisync"
	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestPentagiAPIApprovalDetailAndSecretBoundary(t *testing.T) {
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
	name := fmt.Sprintf("pentagi-api-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: name + ".test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	tenantKey, _, err := st.CreateKeyInOrg(ctx, org.ID, "tenant", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	otherOrg, err := st.CreateExposureOrg(ctx, name+"-other", name+"-other")
	if err != nil {
		t.Fatal(err)
	}
	otherKey, _, err := st.CreateKeyInOrg(ctx, otherOrg.ID, "other", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}

	var created int
	var frameworkInput string
	var inputMu sync.Mutex
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/v1/info", func(w http.ResponseWriter, r *http.Request) {
		writePentagiTestEnvelope(w, http.StatusOK, map[string]any{"type": "guest"})
	})
	upstream.HandleFunc("POST /api/v1/flows/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			writePentagiTestError(w, http.StatusUnauthorized)
			return
		}
		var body pentagi.CreateFlowRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(body.Input, name+".test") {
			t.Fatalf("missing scope in framework input: %s", body.Input)
		}
		inputMu.Lock()
		frameworkInput = body.Input
		inputMu.Unlock()
		created++
		writePentagiTestEnvelope(w, http.StatusCreated, pentagiFlow(77, "created"))
	})
	upstream.HandleFunc("GET /api/v1/flows/77", func(w http.ResponseWriter, r *http.Request) {
		writePentagiTestEnvelope(w, http.StatusOK, pentagiFlow(77, "running"))
	})
	upstream.HandleFunc("PUT /api/v1/flows/77", func(w http.ResponseWriter, r *http.Request) {
		writePentagiTestEnvelope(w, http.StatusOK, pentagiFlow(77, "failed"))
	})
	upstream.HandleFunc("GET /api/v1/flows/77/graph", func(w http.ResponseWriter, r *http.Request) {
		inputMu.Lock()
		input := frameworkInput
		inputMu.Unlock()
		writePentagiTestEnvelope(w, http.StatusOK, map[string]any{
			"id": 77, "status": "running",
			"tasks": []any{map[string]any{
				"id": 1, "title": "Discover", "status": "finished", "flow_id": 77,
				"input":  input,
				"result": `{"assets":[{"type":"service","value":"app.` + name + `.test:443","domain":"app.` + name + `.test","ip":"203.0.113.55","port":443,"service":"https","evidence":"login pentagi-api-user pentagi-api-password"}],"findings":[{"name":"Exposed admin","severity":"high","summary":"Public admin login","evidence":"pentagi-api-password in response"}]}`,
			}},
		})
	})
	upstream.HandleFunc("GET /api/v1/flows/77/tasks/", func(w http.ResponseWriter, r *http.Request) {
		inputMu.Lock()
		input := frameworkInput
		inputMu.Unlock()
		writePentagiTestEnvelope(w, http.StatusOK, map[string]any{
			"tasks": []any{map[string]any{"id": 1, "input": input}},
		})
	})
	for _, section := range []string{"termlogs", "agentlogs", "msglogs", "searchlogs", "vecstorelogs", "toolcalls"} {
		key := section
		upstream.HandleFunc("GET /api/v1/flows/77/"+section+"/", func(w http.ResponseWriter, r *http.Request) {
			writePentagiTestEnvelope(w, http.StatusOK, map[string]any{key: []any{}, "total": 0})
		})
	}
	for _, section := range []string{"containers", "files", "screenshots"} {
		key := section
		upstream.HandleFunc("GET /api/v1/flows/77/"+section+"/", func(w http.ResponseWriter, r *http.Request) {
			writePentagiTestEnvelope(w, http.StatusOK, map[string]any{key: []any{}})
		})
	}
	upstream.HandleFunc("GET /api/v1/flows/77/usage", func(w http.ResponseWriter, r *http.Request) {
		writePentagiTestEnvelope(w, http.StatusOK, map[string]any{
			"usage_stats_by_flow":     map[string]any{"total_usage_in": 10, "total_usage_out": 5},
			"toolcalls_stats_by_flow": map[string]any{"total_count": 2},
		})
	})
	upstream.HandleFunc("GET /api/v1/flows/77/assistants/", func(w http.ResponseWriter, r *http.Request) {
		writePentagiTestEnvelope(w, http.StatusOK, map[string]any{
			"assistants": []any{map[string]any{
				"id": 9, "title": "evidence reviewer", "status": "waiting", "flow_id": 77,
			}},
			"total": 1,
		})
	})
	upstream.HandleFunc("GET /api/v1/flows/77/assistantlogs/", func(w http.ResponseWriter, r *http.Request) {
		writePentagiTestEnvelope(w, http.StatusOK, map[string]any{"assistantlogs": []any{}, "total": 0})
	})
	upstream.HandleFunc("POST /api/v1/graphql", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(body.Query, "flowStatsByFlow"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"flowStatsByFlow": map[string]any{
					"totalTasksCount": 1, "totalSubtasksCount": 1, "totalAssistantsCount": 1,
				},
				"usageStatsByFlow": map[string]any{
					"totalUsageIn": 10, "totalUsageOut": 5,
					"totalUsageCacheIn": 0, "totalUsageCacheOut": 0,
					"totalUsageCostIn": 0.1, "totalUsageCostOut": 0.2,
				},
				"usageStatsByAgentTypeForFlow":   []any{},
				"usageStatsByModelAgentsForFlow": []any{},
				"toolcallsStatsByFlow": map[string]any{
					"totalCount": 2, "totalDurationSeconds": 4,
				},
				"toolcallsStatsByFunctionForFlow": []any{},
			}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
		}
	})
	upstreamServer := httptest.NewServer(upstream)
	defer upstreamServer.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(st, config.Config{
		FrameworkEvasion:     true,
		FrameworkNoiseFilter: true,
		Addr:                 "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000,
		PublicURL: "http://orbitscale.test",
	}, log)
	client := pentagi.New(pentagi.Config{BaseURL: upstreamServer.URL, Token: "test-token", Timeout: 5 * time.Second})
	srv.SetPentagi(client, &pentagisync.Syncer{Client: client, Store: st, Log: log},
		"custom", "deepseek-v4.1-flash-1017", "deepseek-v4.1-flash-1017")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	defer func() {
		cleanupAPIOrg(st, otherOrg.ID)
		cleanupAPIOrg(st, org.ID)
		st.Close()
	}()

	code, body := doReq(t, ts, "GET", "/v1/frameworks/pentagi/status", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("status: %d %+v", code, body)
	}
	encoded, _ := json.Marshal(body)
	if strings.Contains(string(encoded), upstreamServer.URL) {
		t.Fatalf("status leaked backend URL: %s", encoded)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/pentagi/tasks", tenantKey, map[string]any{
		"scope_id": scope.ID, "goal": "Reject a negative timeout",
		"approval_required": true, "timeout_seconds": -1,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("negative create timeout: %d %+v", code, body)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/pentagi/tasks", tenantKey, map[string]any{
		"scope_id": scope.ID, "goal": "Assess the authorized target", "approval_required": true,
		"timeout_seconds": 7 * 24 * 60 * 60, "max_tool_calls": 20,
		"credentials": []any{map[string]any{
			"label": "app login", "domain": scope.Domain,
			"username": "pentagi-api-user", "password": "pentagi-api-password",
		}},
	})
	if code != http.StatusCreated {
		t.Fatalf("create pending: %d %+v", code, body)
	}
	job := body["data"].(map[string]any)["job"].(map[string]any)
	pendingID := job["task_id"].(string)
	if !strings.HasPrefix(pendingID, "pending-") || created != 0 {
		t.Fatalf("approval gate did not hold: %s created=%d", pendingID, created)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/pentagi/tasks/"+pendingID+"/retry", tenantKey, nil)
	if code != http.StatusConflict || created != 0 {
		t.Fatalf("pending task retry bypassed approval: %d %+v created=%d", code, body, created)
	}
	if err := st.SetOrgKillSwitch(ctx, org.ID, true, "approval test stop"); err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/pentagi/tasks/"+pendingID+"/approve", tenantKey, nil)
	if code != http.StatusLocked || created != 0 {
		t.Fatalf("kill switch did not block approval: %d %+v created=%d", code, body, created)
	}
	if err := st.SetOrgKillSwitch(ctx, org.ID, false, ""); err != nil {
		t.Fatal(err)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/pentagi/tasks/"+pendingID+"/approve", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("approve: %d %+v", code, body)
	}
	if created != 1 || body["data"].(map[string]any)["task_id"] != "77" {
		t.Fatalf("approve result: created=%d %+v", created, body)
	}
	inputMu.Lock()
	createdInput := frameworkInput
	inputMu.Unlock()
	if !strings.Contains(createdInput, "Detection hygiene") || !strings.Contains(createdInput, "PentAGI:") {
		t.Fatalf("PentAGI input missing evasion directive: %q", createdInput)
	}
	if !strings.Contains(createdInput, scanpolicy.Header) {
		t.Fatalf("PentAGI input missing noise filter directive: %q", createdInput)
	}
	var storedAssetData, storedFindingEvidence string
	if err := st.Pool.QueryRow(ctx, `
		SELECT data::text FROM pentagi_assets WHERE org_id=$1 AND task_id='77' LIMIT 1`, org.ID).
		Scan(&storedAssetData); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `
		SELECT evidence FROM pentagi_findings WHERE org_id=$1 AND task_id='77' LIMIT 1`, org.ID).
		Scan(&storedFindingEvidence); err != nil {
		t.Fatal(err)
	}
	for _, stored := range []string{storedAssetData, storedFindingEvidence} {
		for _, secret := range []string{"pentagi-api-user", "pentagi-api-password"} {
			if strings.Contains(stored, secret) {
				t.Fatalf("sync stored target credential %q: %s", secret, stored)
			}
		}
	}

	code, body = doReq(t, ts, "GET", "/v1/frameworks/pentagi/tasks/77/detail", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("detail: %d %+v", code, body)
	}
	encoded, _ = json.Marshal(body)
	if strings.Contains(string(encoded), upstreamServer.URL) {
		t.Fatalf("detail leaked backend URL: %s", encoded)
	}
	for _, secret := range []string{"pentagi-api-user", "pentagi-api-password"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("detail leaked target credential %q: %s", secret, encoded)
		}
	}
	detail := body["data"].(map[string]any)
	if len(detail["assets"].([]any)) < 1 || len(detail["findings"].([]any)) != 1 {
		t.Fatalf("detail extraction: %+v", detail)
	}
	if len(detail["assistants"].([]any)) != 1 {
		t.Fatalf("detail assistants: %+v", detail["assistants"])
	}
	usage, _ := detail["usage"].(map[string]any)
	if usage["total_tokens"].(float64) != 15 {
		t.Fatalf("detail usage: %+v", detail["usage"])
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/pentagi/tasks/77/detail", otherKey, nil)
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant task detail: %d %+v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/pentagi/tasks", otherKey, nil)
	if code != http.StatusOK || len(body["data"].([]any)) != 0 {
		t.Fatalf("cross-tenant task list: %d %+v", code, body)
	}
	for _, path := range []string{
		"/v1/frameworks/pentagi/tasks/77/assets",
		"/v1/frameworks/pentagi/tasks/77/findings",
		"/v1/frameworks/pentagi/assets?task_id=77",
		"/v1/frameworks/pentagi/findings?task_id=77",
	} {
		code, body = doReq(t, ts, "GET", path, tenantKey, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %+v", path, code, body)
		}
		encoded, _ = json.Marshal(body)
		for _, secret := range []string{"pentagi-api-user", "pentagi-api-password"} {
			if strings.Contains(string(encoded), secret) {
				t.Fatalf("%s leaked target credential %q: %s", path, secret, encoded)
			}
		}
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/pentagi/tasks/77/retry", tenantKey, nil)
	if code != http.StatusCreated || created != 1 {
		t.Fatalf("retry bypassed approval: %d %+v created=%d", code, body, created)
	}
	retried := body["data"].(map[string]any)
	if !strings.HasPrefix(retried["task_id"].(string), "pending-") || retried["status"] != "pending_approval" {
		t.Fatalf("retry was not queued for approval: %+v", retried)
	}
	if err := st.SetOrgKillSwitch(ctx, org.ID, true, "control test stop"); err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/pentagi/tasks/77/control", tenantKey, map[string]any{"action": "input", "text": "continue"})
	if code != http.StatusLocked {
		t.Fatalf("kill switch did not block task input: %d %+v", code, body)
	}
	if err := st.SetOrgKillSwitch(ctx, org.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/pentagi/tasks/77/control", tenantKey, map[string]any{"action": "stop"})
	if code != http.StatusOK {
		t.Fatalf("control status: %d %+v", code, body)
	}
	stored, err := st.GetPentagiJob(ctx, org.ID, "77")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" {
		t.Fatalf("control ignored upstream status: %+v", stored)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/pentagi/tasks/77/analytics", tenantKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["usageStatsByFlow"] == nil {
		t.Fatalf("task analytics: %d %+v", code, body)
	}
}

func pentagiFlow(id int, status string) map[string]any {
	return map[string]any{
		"id": id, "status": status, "title": "PentAGI test",
		"model_provider_name": "custom", "model_provider_type": "custom",
		"created_at": time.Now().UTC(), "updated_at": time.Now().UTC(),
	}
}

func TestPentagiTimeoutUnlimitedAndUncapped(t *testing.T) {
	if got := pentagiTimeout(map[string]any{}); got != 0 {
		t.Fatalf("default timeout = %s, want 0 (unlimited)", got)
	}
	if got := pentagiTimeout(map[string]any{"timeout_seconds": float64(0)}); got != 0 {
		t.Fatalf("zero timeout = %s, want unlimited", got)
	}
	if got := pentagiTimeout(map[string]any{"timeout_seconds": float64(259200)}); got != 72*time.Hour {
		t.Fatalf("72h timeout = %s", got)
	}
	if got := pentagiTimeout(map[string]any{"timeout_seconds": float64(10 * 24 * 60 * 60)}); got != 240*time.Hour {
		t.Fatalf("long timeout was clamped: %s", got)
	}
}

func writePentagiTestEnvelope(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": data})
}

func writePentagiTestError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"status":"error","code":"Unauthorized"}`))
}
