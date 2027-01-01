package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/cairn"
	"github.com/orbitscale-oss/orbitscale/internal/cairnsync"
	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestCairnAPIFactGraphRedactionAndTenantIsolation(t *testing.T) {
	_, st, org, scope, tenantKey, _ := testExposureAPI(t)
	const cairnToken = "cairn-api-private-token"
	const dispatchProfile = "private-local-profile"
	var statusCalls int
	projectReqCh := make(chan cairn.CreateProjectRequest, 4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+cairnToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /projects":
			statusCalls++
			_ = json.NewEncoder(w).Encode([]cairn.ProjectSummary{{ProjectMeta: cairn.ProjectMeta{
				ID: "cairn-api-1", Title: "Cairn API", Status: "active", BootstrapEnabled: true,
			}}})
		case "POST /projects":
			var created cairn.CreateProjectRequest
			_ = json.NewDecoder(r.Body).Decode(&created)
			projectReqCh <- created
			_ = json.NewEncoder(w).Encode(cairn.ProjectDetail{
				Project: cairn.ProjectMeta{
					ID: "cairn-api-1", Title: "Cairn API", Status: "active",
					BootstrapEnabled: true, CreatedAt: "2026-01-02T03:04:05Z",
				},
				Facts: []cairn.Fact{
					{ID: "origin", Description: scope.Domain},
					{ID: "goal", Description: "map external surface"},
				},
				Hints: []cairn.Hint{{ID: "h001", Content: "scope note", Creator: dispatchProfile}},
			})
		case "GET /projects/cairn-api-1":
			worker := dispatchProfile
			_ = json.NewEncoder(w).Encode(cairn.ProjectDetail{
				Project: cairn.ProjectMeta{
					ID: "cairn-api-1", Title: "Cairn API", Status: "active",
					BootstrapEnabled: true, CreatedAt: "2026-01-02T03:04:05Z",
					Reason: &cairn.ProjectReason{Worker: worker, Trigger: "facts:2->3"},
				},
				Facts: []cairn.Fact{
					{ID: "origin", Description: scope.Domain},
					{ID: "goal", Description: "map external surface"},
					{ID: "f001", Description: "Confirmed admin endpoint https://" + scope.Domain + "/admin on 203.0.113.77. password: top-secret"},
				},
				Intents: []cairn.Intent{{
					ID: "i001", From: []string{"origin"}, Description: "probe admin",
					Creator: worker, Worker: &worker, CreatedAt: "2026-01-02T03:05:05Z",
				}},
				Hints: []cairn.Hint{{
					ID: "h001", Content: "private note token: " + cairnToken,
					Creator: worker, CreatedAt: "2026-01-02T03:04:05Z",
				}},
			})
		case "PUT /projects/cairn-api-1/status":
			var body struct {
				Status string `json:"status"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(cairn.ProjectMeta{ID: "cairn-api-1", Status: body.Status})
		case "POST /projects/cairn-api-1/hints":
			_ = json.NewEncoder(w).Encode(cairn.Hint{ID: "h002", Content: "focus", CreatedAt: "2026-01-02T03:06:05Z"})
		case "GET /settings":
			_ = json.NewEncoder(w).Encode(cairn.Settings{IntentTimeout: 5, ReasonTimeout: 7})
		case "PUT /settings":
			var body cairn.Settings
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(body)
		case "PUT /projects/cairn-api-1/title":
			_ = json.NewEncoder(w).Encode(cairn.ProjectMeta{
				ID: "cairn-api-1", Title: "Cairn API renamed", Status: "active",
			})
		case "POST /projects/cairn-api-1/complete":
			goal := "goal"
			_ = json.NewEncoder(w).Encode(cairn.Intent{
				ID: "i-complete", From: []string{"f001"}, To: &goal,
				Description: "confirmed", CreatedAt: "2026-01-02T03:07:05Z",
			})
		case "POST /projects/cairn-api-1/reopen":
			_ = json.NewEncoder(w).Encode(cairn.ReopenResult{
				Project: cairn.ProjectMeta{ID: "cairn-api-1", Title: "Cairn API renamed", Status: "active"},
				Fact:    cairn.Fact{ID: "f002", Description: "external feedback"},
				Intent:  cairn.Intent{ID: "i-reopen", Description: "external_feedback"},
			})
		case "DELETE /projects/cairn-api-1":
			w.WriteHeader(http.StatusNoContent)
		case "GET /projects/cairn-api-1/export":
			w.Header().Set("Content-Type", "text/plain")
			if r.URL.Query().Get("format") == "timeline" {
				_, _ = w.Write([]byte("[2026-01-02 03:04:05] PROJECT CREATED\n  origin: " + scope.Domain))
			} else {
				_, _ = w.Write([]byte("project:\n  title: Cairn API\n  origin: " + scope.Domain +
					"\n  goal: map external surface\nhints:\n  - content: scope note\n    creator: " +
					dispatchProfile + "\n"))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := cairn.New(cairn.Config{
		BaseURL: upstream.URL, Token: cairnToken, Timeout: 5 * time.Second,
		DispatchProfile: dispatchProfile,
	})
	srv := New(st, srvConfigForCairn(t), log)
	srv.SetCairn(client, &cairnsync.Syncer{Client: client, Store: st, Log: log})
	apiTS := httptest.NewServer(srv.Handler())
	defer apiTS.Close()

	code, body := doReq(t, apiTS, "GET", "/v1/frameworks/cairn/status", tenantKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["reachable"] != true || statusCalls == 0 {
		t.Fatalf("status=%d %+v calls=%d", code, body, statusCalls)
	}
	assertCairnResponsePrivate(t, body, upstream.URL, cairnToken, dispatchProfile)

	pending, err := st.CreateCheckupScope(t.Context(), store.CheckupScope{
		OrgID: org.ID, Domain: "pending-" + scope.Domain, Status: "pending",
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, apiTS, "POST", "/v1/frameworks/cairn/tasks", tenantKey, map[string]any{
		"scope_id": pending.ID, "goal": "map external surface",
	})
	if code != http.StatusForbidden || body["error"].(map[string]any)["code"] != "scope_not_ready" {
		t.Fatalf("pending create=%d %+v", code, body)
	}

	code, body = doReq(t, apiTS, "POST", "/v1/frameworks/cairn/tasks", tenantKey, map[string]any{
		"scope_id": scope.ID, "name": "Cairn API", "goal": "map external surface",
	})
	if code != http.StatusCreated {
		t.Fatalf("create=%d %+v", code, body)
	}
	assertCairnResponsePrivate(t, body, upstream.URL, cairnToken, dispatchProfile)
	job := body["data"].(map[string]any)["job"].(map[string]any)
	if job["task_id"] != "cairn-api-1" || job["status"] != "active" || job["fact_count"] != float64(3) {
		t.Fatalf("created job=%+v", job)
	}
	select {
	case created := <-projectReqCh:
		foundEvasion := false
		foundNoiseFilter := false
		for _, hint := range created.Hints {
			if strings.Contains(hint.Content, "Detection hygiene") && strings.Contains(hint.Content, "Cairn:") {
				foundEvasion = true
			}
			if strings.Contains(hint.Content, scanpolicy.Header) {
				foundNoiseFilter = true
			}
		}
		if !foundEvasion {
			t.Fatalf("Cairn hints missing evasion directive: %+v", created.Hints)
		}
		if !foundNoiseFilter {
			t.Fatalf("Cairn hints missing noise filter directive: %+v", created.Hints)
		}
	default:
		t.Fatal("Cairn project create request was not captured")
	}

	code, body = doReq(t, apiTS, "GET", "/v1/frameworks/cairn/tasks/cairn-api-1", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("detail=%d %+v", code, body)
	}
	assertCairnResponsePrivate(t, body, upstream.URL, cairnToken, dispatchProfile)
	payload := body["data"].(map[string]any)
	project := payload["project"].(map[string]any)
	if project["reasoning"] != true || len(project["intents"].([]any)) != 1 {
		t.Fatalf("project=%+v", project)
	}
	if payload["finding_total"] != float64(1) || payload["asset_total"] != float64(2) {
		t.Fatalf("imported totals=%+v", payload)
	}
	if code, _ := doReq(t, apiTS, "GET", "/v1/frameworks/cairn/tasks/cairn-api-1/proxy/projects", tenantKey, nil); code != http.StatusNotFound {
		t.Fatalf("raw Cairn proxy route exists: %d", code)
	}

	code, body = doReq(t, apiTS, "POST", "/v1/frameworks/cairn/tasks/cairn-api-1/control", tenantKey, map[string]any{"action": "stop"})
	if code != http.StatusOK || body["data"].(map[string]any)["status"] != "stopped" {
		t.Fatalf("stop=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "POST", "/v1/frameworks/cairn/tasks/cairn-api-1/hint", tenantKey, map[string]any{
		"content": "Focus on the admin endpoint",
	})
	if code != http.StatusCreated {
		t.Fatalf("hint=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "GET", "/v1/frameworks/cairn/settings", tenantKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["reason_timeout"] != float64(7) {
		t.Fatalf("settings=%d %+v", code, body)
	}
	adminKey, _, err := st.CreateKeyInOrg(t.Context(), org.ID, "cairn-admin",
		[]string{store.ScopeSearch, store.ScopeScan, store.ScopeAdmin}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, apiTS, "PUT", "/v1/frameworks/cairn/settings", adminKey, map[string]any{
		"intent_timeout": 9, "reason_timeout": 11,
	})
	if code != http.StatusOK || body["data"].(map[string]any)["reason_timeout"] != float64(11) {
		t.Fatalf("update settings=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "PUT", "/v1/frameworks/cairn/tasks/cairn-api-1/title", tenantKey, map[string]any{
		"title": "Cairn API renamed",
	})
	if code != http.StatusOK || body["data"].(map[string]any)["title"] != "Cairn API renamed" {
		t.Fatalf("title=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "POST", "/v1/frameworks/cairn/tasks/cairn-api-1/control", tenantKey, map[string]any{
		"action": "complete", "from": []string{"f001"}, "description": "confirmed",
	})
	if code != http.StatusOK || body["data"].(map[string]any)["status"] != "completed" {
		t.Fatalf("complete=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "POST", "/v1/frameworks/cairn/tasks/cairn-api-1/control", tenantKey, map[string]any{
		"action": "reopen", "description": "external feedback",
	})
	if code != http.StatusOK || body["data"].(map[string]any)["status"] != "active" {
		t.Fatalf("reopen=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "GET", "/v1/frameworks/cairn/tasks/cairn-api-1/events", tenantKey, nil)
	if code != http.StatusOK || body["total"].(float64) < 1 {
		t.Fatalf("events=%d %+v", code, body)
	}
	for _, format := range []string{"yaml", "timeline", "json"} {
		code, body = doReq(t, apiTS, "GET", "/v1/frameworks/cairn/tasks/cairn-api-1/export?format="+format, tenantKey, nil)
		if code != http.StatusOK {
			t.Fatalf("%s export=%d %+v", format, code, body)
		}
	}
	exportResp, err := doRawResp(t, apiTS, "GET",
		"/v1/frameworks/cairn/tasks/cairn-api-1/export?format=yaml", tenantKey, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	exportBody, _ := io.ReadAll(exportResp.Body)
	exportResp.Body.Close()
	assertCairnResponsePrivate(t, map[string]any{"data": string(exportBody)},
		upstream.URL, cairnToken, dispatchProfile)

	otherName := fmt.Sprintf("cairn-api-other-%d", time.Now().UnixNano())
	otherOrg, err := st.CreateExposureOrg(t.Context(), otherName, otherName)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupAPIOrg(st, otherOrg.ID)
	otherKey, _, err := st.CreateKeyInOrg(t.Context(), otherOrg.ID, "other", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := doReq(t, apiTS, "GET", "/v1/frameworks/cairn/tasks/cairn-api-1", otherKey, nil); code != http.StatusNotFound {
		t.Fatalf("cross-tenant detail=%d want 404", code)
	}
	code, body = doReq(t, apiTS, "GET", "/v1/frameworks/cairn/findings?task_id=cairn-api-1", otherKey, nil)
	if code != http.StatusOK || body["total"].(float64) != 0 {
		t.Fatalf("cross-tenant findings=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "GET", "/v1/frameworks/cairn/assets?task_id=cairn-api-1", tenantKey, nil)
	if code != http.StatusOK || body["total"].(float64) != 2 {
		t.Fatalf("tenant assets=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "POST", "/v1/frameworks/cairn/sync", otherKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["jobs"].(float64) != 0 {
		t.Fatalf("cross-tenant sync=%d %+v", code, body)
	}
	code, body = doReq(t, apiTS, "DELETE", "/v1/frameworks/cairn/tasks/cairn-api-1", tenantKey, nil)
	if code != http.StatusNoContent {
		t.Fatalf("delete=%d %+v", code, body)
	}
}

func assertCairnResponsePrivate(t *testing.T, body map[string]any, upstreamURL, token, profile string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	for _, forbidden := range []string{upstreamURL, strings.TrimPrefix(upstreamURL, "http://"), token, profile, "top-secret"} {
		if forbidden != "" && strings.Contains(string(raw), forbidden) {
			t.Fatalf("response leaked %q: %s", forbidden, raw)
		}
	}
}

func srvConfigForCairn(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		Addr: "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000,
		PublicURL: "http://orbitscale.test", FrameworkEvasion: true, FrameworkNoiseFilter: true,
	}
}
