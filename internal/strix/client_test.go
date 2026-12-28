package strix

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientRefreshesExpiredTokenAndParsesDetail(t *testing.T) {
	var logins atomic.Int32
	var unauthorized atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/login":
			logins.Add(1)
			writeTestJSON(t, w, map[string]any{
				"access_token": "fresh", "refresh_token": "refresh", "expires_in": 60,
			})
		default:
			if r.Header.Get("Authorization") != "Bearer fresh" {
				unauthorized.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/tasks":
				var req CreateTaskRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Fatal(err)
				}
				if len(req.Targets) != 1 || req.Targets[0] != "https://ext4.xyz" {
					t.Fatalf("targets=%v", req.Targets)
				}
				writeTestJSON(t, w, Task{ID: "strix-1", Status: "queued", Targets: req.Targets})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/tasks/strix-1/detail":
				writeTestJSON(t, w, TaskDetail{
					Task: Task{ID: "strix-1", RunName: "ext4", Status: "completed"},
					Findings: []Finding{{
						ExternalID: "vuln-0001", Name: "Example finding", Severity: "high",
					}},
					Assets: []Asset{{
						ExternalID: "asset-1", Type: "domain", Value: "ext4.xyz", Domain: "ext4.xyz",
					}},
				})
			default:
				http.NotFound(w, r)
			}
		}
	}))
	defer server.Close()

	client := New(Config{
		BaseURL: server.URL, Token: "expired", Username: "strix", Password: "secret",
		Timeout: 5 * time.Second,
	})
	task, err := client.CreateTask(t.Context(), CreateTaskRequest{
		Targets: []string{"https://ext4.xyz"}, ScanMode: "quick",
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.ID != "strix-1" || logins.Load() != 1 || unauthorized.Load() < 1 {
		t.Fatalf("task=%+v logins=%d unauthorized=%d", task, logins.Load(), unauthorized.Load())
	}
	detail, err := client.GetTaskDetail(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Task.Status != "completed" || len(detail.Findings) != 1 || len(detail.Assets) != 1 {
		t.Fatalf("detail=%+v", detail)
	}
}

func TestClientReloginsWhenBridgeRestartInvalidatesRefreshToken(t *testing.T) {
	var logins atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/login":
			n := logins.Add(1)
			access := "initial"
			if n > 1 {
				access = "fresh"
			}
			writeTestJSON(t, w, map[string]any{
				"access_token": access, "refresh_token": "stale-after-restart", "expires_in": 60,
			})
		case "/v1/auth/refresh":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid_refresh_token"}}`))
		case "/v1/tasks":
			if r.Header.Get("Authorization") != "Bearer fresh" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"unauthorized"}}`))
				return
			}
			writeTestJSON(t, w, Task{ID: "strix-retry", Status: "queued"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := New(Config{
		BaseURL: server.URL, Username: "strix", Password: "secret", Timeout: 5 * time.Second,
	})
	if err := client.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateTask(t.Context(), CreateTaskRequest{
		Targets: []string{"https://linktr.ee"},
	}); err != nil {
		t.Fatal(err)
	}
	if logins.Load() != 2 {
		t.Fatalf("login count=%d want 2", logins.Load())
	}
}

func TestParseRunArtifactsToleratesSparseLiveOutput(t *testing.T) {
	run := map[string]any{
		"targets_info": []any{
			map[string]any{"original": "https://ext4.xyz/app"},
			map[string]any{"target": "ext4.xyz"},
		},
	}
	findings := []map[string]any{
		{
			"id": "vuln-0001", "title": "SQL injection", "severity": "HIGH",
			"description": "A parameter is injectable.",
			"cwe":         "CWE-89", "endpoint": "https://ext4.xyz/api/search?q=1",
			"confidence": "high",
		},
		{"title": "ID without an explicit id"},
	}
	assets, findingsOut := ParseRunArtifacts(run, findings)
	if len(assets) < 3 {
		t.Fatalf("assets=%+v", assets)
	}
	if len(findingsOut) != 2 {
		t.Fatalf("findings=%+v", findingsOut)
	}
	if findingsOut[0].Severity != "high" || findingsOut[0].VulnClass != "CWE-89" {
		t.Fatalf("finding normalization=%+v", findingsOut[0])
	}
	if findingsOut[1].ExternalID == "" {
		t.Fatal("finding without upstream id did not receive a stable external id")
	}
}

func TestParseRunArtifactsStableFindingIDsAndEndpointPorts(t *testing.T) {
	run := map[string]any{
		"targets_info": []any{
			map[string]any{"original": "https://user:secret@ext4.xyz:8443/app"},
		},
	}
	rows := []map[string]any{
		{
			"title": "Same finding", "severity": "high",
			"description": "Stable identity", "endpoint": "https://ext4.xyz:8443/login",
		},
	}
	assetsA, findingsA := ParseRunArtifacts(run, rows)
	_, findingsB := ParseRunArtifacts(run, append([]map[string]any{nil}, rows...))
	if findingsA[0].ExternalID != findingsB[1].ExternalID {
		t.Fatalf("finding id changed with row order: %q != %q", findingsA[0].ExternalID, findingsB[1].ExternalID)
	}
	if strings.Contains(assetsA[0].Value, "secret") || strings.Contains(assetsA[0].URL, "user:") {
		t.Fatalf("embedded URL credentials were retained: %+v", assetsA[0])
	}
	if assetsA[0].Port == nil || *assetsA[0].Port != 8443 || assetsA[0].Service != "https" {
		t.Fatalf("endpoint port/service not projected: %+v", assetsA[0])
	}
	foundHTTPS := false
	for _, asset := range assetsA {
		if asset.Type == "endpoint" && asset.URL == "https://ext4.xyz:8443/login" {
			foundHTTPS = asset.Port != nil && *asset.Port == 8443
		}
	}
	if !foundHTTPS {
		t.Fatalf("finding endpoint was not projected with its port: %+v", assetsA)
	}
}

func TestParseRunArtifactsUsesDefaultWebPorts(t *testing.T) {
	run := map[string]any{"targets_info": []any{
		map[string]any{"original": "https://ext4.xyz/app"},
		map[string]any{"original": "http://api.ext4.xyz"},
	}}
	assets, _ := ParseRunArtifacts(run, nil)
	ports := map[string]int{}
	for _, asset := range assets {
		if asset.Port != nil {
			ports[asset.URL] = *asset.Port
		}
	}
	if ports["https://ext4.xyz/app"] != 443 || ports["http://api.ext4.xyz"] != 80 {
		t.Fatalf("default web ports=%v assets=%+v", ports, assets)
	}
}

func TestParseRunArtifactsRecordsTargetAndRedactsURLSecrets(t *testing.T) {
	target := "https://linktr.ee/login?state=private-csrf&client_id=public-client&code_challenge=public-challenge"
	assets, _ := ParseRunArtifacts(map[string]any{
		"targets_info": []any{map[string]any{"original": target}},
	}, nil)
	if len(assets) != 1 {
		t.Fatalf("assets=%+v", assets)
	}
	if strings.Contains(assets[0].Value, "private-csrf") {
		t.Fatalf("query credential leaked: %+v", assets[0])
	}
	for _, public := range []string{"client_id=public-client", "code_challenge=public-challenge"} {
		if !strings.Contains(assets[0].Value, public) {
			t.Fatalf("public query value %q was removed: %s", public, assets[0].Value)
		}
	}
	if assets[0].Data["target"] != target {
		t.Fatalf("target evidence=%v", assets[0].Data["target"])
	}
}

func TestRedactURLSecretsInTextPreservesPunctuation(t *testing.T) {
	text := "Observed (https://example.test/callback?code=secret&view=full), then stopped."
	got := RedactURLSecretsInText(text)
	if strings.Contains(got, "code=secret") {
		t.Fatalf("URL secret leaked: %s", got)
	}
	if !strings.Contains(got, "view=full") {
		t.Fatalf("non-sensitive query value removed: %s", got)
	}
}

func TestRedactRuntimeHostsInText(t *testing.T) {
	text := "curl http://127.0.0.1:48080/event --proxy localhost:8080 and [::1]:8790"
	got := RedactRuntimeHostsInText(text)
	for _, forbidden := range []string{"127.0.0.1", "localhost", "[::1]"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("runtime host %q leaked: %s", forbidden, got)
		}
	}
}

func TestParseUsageAggregatesDetailsAndModels(t *testing.T) {
	run := map[string]any{"llm_usage": map[string]any{
		"requests":      3,
		"input_tokens":  float64(1200),
		"output_tokens": "300",
		"total_tokens":  float64(1500),
		"cost":          0.25,
		"input_tokens_details": []any{
			map[string]any{"cached_tokens": float64(400), "cache_write_tokens": float64(20)},
			map[string]any{"cached_tokens": float64(100), "cache_write_tokens": float64(10)},
		},
		"output_tokens_details": []any{map[string]any{"reasoning_tokens": float64(50)}},
		"agents": []any{
			map[string]any{"model": "deepseek-v4.1-flash-1017", "requests": 2, "input_tokens": 800, "output_tokens": 200, "total_tokens": 1000},
			map[string]any{"model": "deepseek-v4.1-flash-1017", "requests": 1, "input_tokens": 400, "output_tokens": 100, "total_tokens": 500},
		},
	}}
	usage := ParseUsage(run)
	if usage.InputTokens != 1200 || usage.OutputTokens != 300 || usage.TotalTokens != 1500 {
		t.Fatalf("usage=%+v", usage)
	}
	if usage.CacheRead != 500 || usage.CacheWrite != 30 || usage.ReasoningTokens != 50 {
		t.Fatalf("detail usage=%+v", usage)
	}
	if len(usage.Models) != 1 || usage.Models[0].Requests != 3 || usage.Model != "deepseek-v4.1-flash-1017" {
		t.Fatalf("models=%+v", usage.Models)
	}
	if usage.Models[0].CostUSD <= 0 {
		t.Fatalf("model cost was not estimated: %+v", usage.Models[0])
	}
}

func writeTestJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Fatal(err)
	}
}

func TestClientFetchesUsageAndApprovalHistory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/tasks/strix-usage/usage":
			writeTestJSON(t, w, Usage{Model: "deepseek-v4.1-flash-1017", Requests: 2, TotalTokens: 42, CostUSD: 0.01})
		case "/v1/tasks/strix-usage/approvals/history":
			writeTestJSON(t, w, map[string]any{"approvals": map[string]any{"history": []any{map[string]any{"content": "Approved"}}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := New(Config{BaseURL: server.URL, Token: "ok", Timeout: 5 * time.Second})
	usage, err := client.GetTaskUsage(t.Context(), "strix-usage")
	if err != nil || usage.TotalTokens != 42 {
		t.Fatalf("usage=%+v err=%v", usage, err)
	}
	history, err := client.ApprovalHistory(t.Context(), "strix-usage")
	if err != nil || history["approvals"] == nil {
		t.Fatalf("history=%+v err=%v", history, err)
	}
}

func TestGetTaskDetailBoundedKeepsRecentEventsAndLogTail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/tasks/t1/detail" {
			http.NotFound(w, r)
			return
		}
		writeTestJSON(t, w, map[string]any{
			"task": map[string]any{"id": "t1", "status": "running"},
			"events": []any{
				map[string]any{"seq": 1, "message": "old"},
				map[string]any{"seq": 2, "message": "middle"},
				map[string]any{"seq": 3, "message": "recent"},
			},
			"logs":   "prefix-0123456789-tail",
			"assets": []any{map[string]any{"external_id": "a1", "value": "example.test"}},
		})
	}))
	defer server.Close()
	client := New(Config{BaseURL: server.URL, Token: "tok"})
	detail, err := client.GetTaskDetailBounded(t.Context(), "t1", 2, 9)
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.Events) != 2 || detail.Events[0].(map[string]any)["seq"].(float64) != 2 || detail.Events[1].(map[string]any)["seq"].(float64) != 3 {
		t.Fatalf("events=%v", detail.Events)
	}
	const fullLogs = "prefix-0123456789-tail"
	if detail.Logs != fullLogs[len(fullLogs)-9:] {
		t.Fatalf("logs tail=%q want=%q", detail.Logs, fullLogs[len(fullLogs)-9:])
	}
	if len(detail.Assets) != 1 || detail.Assets[0].Value != "example.test" {
		t.Fatalf("assets=%v", detail.Assets)
	}
	if detail.EventsTotal != 3 {
		t.Fatalf("events_total=%d want=3", detail.EventsTotal)
	}
}

func TestGetTaskUIDetailSendsQueryAndPreservesEventsTotal(t *testing.T) {
	var gotQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/tasks/t1/detail" {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		writeTestJSON(t, w, map[string]any{
			"task":         map[string]any{"id": "t1", "status": "completed"},
			"events_total": 42,
			"events":       []any{map[string]any{"seq": 41}, map[string]any{"seq": 42}},
		})
	}))
	defer server.Close()
	client := New(Config{BaseURL: server.URL, Token: "tok"})
	detail, err := client.GetTaskUIDetail(t.Context(), "t1", 300, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if gotQuery != "view=ui&tail=300" {
		t.Fatalf("query=%q want=%q", gotQuery, "view=ui&tail=300")
	}
	if detail.EventsTotal != 42 || len(detail.Events) != 2 {
		t.Fatalf("events_total=%d len=%d", detail.EventsTotal, len(detail.Events))
	}
}
