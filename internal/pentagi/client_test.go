package pentagi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientRefreshesSessionAndCreatesFlow(t *testing.T) {
	var logins atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/info", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{"type": "guest"})
	})
	mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["mail"] != "operator@example.test" || body["password"] != "secret" {
			t.Fatalf("login body: %+v", body)
		}
		logins.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "pentagi", Value: "ok", Path: "/"})
		writeTestEnvelope(w, http.StatusOK, map[string]any{})
	})
	mux.HandleFunc("POST /api/v1/flows/", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("pentagi")
		if err != nil || cookie.Value != "ok" {
			writeTestError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		var body CreateFlowRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Provider != "custom" || !strings.Contains(body.Input, "example.test") {
			t.Fatalf("create body: %+v", body)
		}
		writeTestEnvelope(w, http.StatusCreated, map[string]any{
			"id": 17, "status": "created", "title": "untitled",
			"model_provider_name": "custom", "model_provider_type": "custom",
		})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := New(Config{
		BaseURL: ts.URL, Username: "operator@example.test", Password: "secret",
		Timeout: 5 * time.Second,
	})
	if err := client.Health(t.Context()); err != nil {
		t.Fatal(err)
	}
	flow, err := client.CreateFlow(t.Context(), CreateFlowRequest{
		Input: "assess example.test", Provider: "custom",
	})
	if err != nil {
		t.Fatal(err)
	}
	if flow.ID != 17 || flow.Status != "created" {
		t.Fatalf("flow: %+v", flow)
	}
	if logins.Load() != 1 {
		t.Fatalf("logins=%d, want 1", logins.Load())
	}
}

func TestClientDetailToleratesSectionsAndListEnvelopes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/flows/42", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{
			"id": 42, "status": "running", "title": "live", "model_provider_name": "custom",
		})
	})
	mux.HandleFunc("GET /api/v1/flows/42/graph", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{
			"id": 42,
			"tasks": []any{map[string]any{
				"id": 7, "title": "Discover", "status": "running", "flow_id": 42,
				"input": "map example.test",
				"subtasks": []any{map[string]any{
					"id": 9, "title": "DNS", "status": "finished", "task_id": 7,
					"description": "resolve example.test",
					"result":      `{"assets":[{"type":"domain","value":"example.test"}]}`,
				}},
			}},
		})
	})
	for _, path := range []string{
		"/api/v1/flows/42/termlogs/", "/api/v1/flows/42/agentlogs/",
		"/api/v1/flows/42/assistantlogs/",
		"/api/v1/flows/42/assistants/",
		"/api/v1/flows/42/msglogs/", "/api/v1/flows/42/searchlogs/",
		"/api/v1/flows/42/vecstorelogs/", "/api/v1/flows/42/toolcalls/",
	} {
		key := strings.Trim(strings.TrimPrefix(path, "/api/v1/flows/42/"), "/")
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			writeTestEnvelope(w, http.StatusOK, map[string]any{
				key:     []any{map[string]any{"id": 1, "text": "https://example.test", "task_id": 7}},
				"total": 1,
			})
		})
	}
	for _, path := range []string{
		"/api/v1/flows/42/containers/", "/api/v1/flows/42/files/",
		"/api/v1/flows/42/screenshots/",
	} {
		key := strings.Trim(strings.TrimPrefix(path, "/api/v1/flows/42/"), "/")
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			writeTestEnvelope(w, http.StatusOK, map[string]any{key: []any{}})
		})
	}
	mux.HandleFunc("GET /api/v1/flows/42/usage", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{
			"usage_stats_by_flow":     map[string]any{"total_usage_in": 12, "total_usage_out": 8},
			"toolcalls_stats_by_flow": map[string]any{"total_count": 3},
		})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	client := New(Config{BaseURL: ts.URL, Token: "test", Timeout: 5 * time.Second})

	detail, err := client.Detail(t.Context(), "42")
	if err != nil {
		t.Fatal(err)
	}
	if detail.Flow.ID != 42 || len(detail.Tasks) != 1 || len(detail.Subtasks) != 1 {
		t.Fatalf("detail: %+v", detail)
	}
	if len(detail.TermLogs) != 1 || len(detail.AgentLogs) != 1 {
		t.Fatalf("list sections: term=%d agent=%d", len(detail.TermLogs), len(detail.AgentLogs))
	}
	if len(detail.Errors) != 0 {
		t.Fatalf("detail errors: %+v", detail.Errors)
	}
}

func TestClientGraphQLAnalyticsAndAssistantCreation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/graphql", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Variables["id"] != "42" {
			t.Fatalf("graphql variables: %+v", body.Variables)
		}
		if !strings.Contains(body.Query, "usageStatsByFlow") ||
			!strings.Contains(body.Query, "toolcallsStatsByFunctionForFlow") {
			t.Fatalf("unexpected graphql document: %s", body.Query)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"usageStatsByFlow":     map[string]any{"totalUsageIn": 12, "totalUsageOut": 8},
				"toolcallsStatsByFlow": map[string]any{"totalCount": 3},
			},
		})
	})
	mux.HandleFunc("POST /api/v1/flows/0/assistants/", func(w http.ResponseWriter, r *http.Request) {
		var body CreateAssistantRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Provider != "custom" || !body.UseAgents || body.Input != "explain the evidence" {
			t.Fatalf("assistant request: %+v", body)
		}
		writeTestEnvelope(w, http.StatusCreated, map[string]any{
			"flow": map[string]any{"id": 42, "status": "created"},
			"id":   9, "status": "created", "title": "Assistant",
		})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	client := New(Config{BaseURL: ts.URL, Token: "test", Timeout: 5 * time.Second})

	analytics, err := client.Analytics(t.Context(), "42")
	if err != nil {
		t.Fatal(err)
	}
	usage := analytics["usageStatsByFlow"].(map[string]any)
	if usage["totalUsageIn"] != float64(12) {
		t.Fatalf("analytics: %+v", analytics)
	}
	assistant, err := client.CreateAssistant(t.Context(), "0", CreateAssistantRequest{
		Input: "explain the evidence", Provider: "custom", UseAgents: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	flow := assistant["flow"].(map[string]any)
	if flow["id"] != float64(42) {
		t.Fatalf("assistant flow: %+v", assistant)
	}
}

func TestClientDetailPaginatesAllRows(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/flows/55", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{"id": 55, "status": "running", "title": "paged"})
	})
	mux.HandleFunc("GET /api/v1/flows/55/graph", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{"id": 55, "tasks": []any{}})
	})
	mux.HandleFunc("GET /api/v1/flows/55/termlogs/", func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		rows := make([]any, 0)
		if page == "1" {
			for i := range 500 {
				rows = append(rows, map[string]any{"id": i, "text": "page1"})
			}
		} else if page == "2" {
			rows = append(rows, map[string]any{"id": 500, "text": "page2"}, map[string]any{"id": 501, "text": "page2"})
		}
		writeTestEnvelope(w, http.StatusOK, map[string]any{"termlogs": rows, "total": 502})
	})
	for _, section := range []string{
		"agentlogs", "assistantlogs", "msglogs", "searchlogs", "vecstorelogs",
		"toolcalls", "assistants", "containers", "files", "screenshots",
	} {
		key := section
		path := "/api/v1/flows/55/" + section + "/"
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			writeTestEnvelope(w, http.StatusOK, map[string]any{key: []any{}})
		})
	}
	mux.HandleFunc("GET /api/v1/flows/55/usage", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	client := New(Config{BaseURL: ts.URL, Token: "test", Timeout: 5 * time.Second})
	detail, err := client.Detail(t.Context(), "55")
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.TermLogs) != 502 {
		t.Fatalf("paginated rows = %d, want 502", len(detail.TermLogs))
	}
	if len(detail.Errors) != 0 {
		t.Fatalf("pagination errors: %+v", detail.Errors)
	}
}

func TestExtractStructuredAssetsFindingsAndTextURLs(t *testing.T) {
	detail := &Detail{
		Tasks: []Task{{
			ID: 1, Status: "finished",
			Result: "Confirmed host https://app.example.test/login and 203.0.113.9:8443\n" +
				"```json\n" + `{"assets":[{"type":"service","value":"app.example.test:443","domain":"app.example.test","ip":"203.0.113.9","port":443,"service":"https"}],"findings":[{"name":"Exposed admin login","severity":"HIGH","summary":"Admin login is publicly reachable","evidence":"HTTP 200"}]}` + "\n```",
		}},
		TermLogs: []map[string]any{{"text": "contact 10.0.0.5 and 203.0.113.10"}},
	}
	assets, findings := Extract(detail)
	if len(findings) != 1 || findings[0].Severity != "high" || findings[0].ExternalID == "" {
		t.Fatalf("findings: %+v", findings)
	}
	seen := map[string]bool{}
	for _, asset := range assets {
		seen[asset.Type+":"+asset.Value] = true
		if asset.ExternalID == "" {
			t.Fatalf("asset missing id: %+v", asset)
		}
	}
	for _, want := range []string{
		"url:https://app.example.test/login",
		"domain:app.example.test",
		"service:203.0.113.9:8443",
		"service:app.example.test:443",
	} {
		if !seen[want] {
			t.Fatalf("missing %q in %+v", want, seen)
		}
	}
	for key := range seen {
		if strings.Contains(key, "10.0.0.5") {
			t.Fatalf("private IP was imported: %s", key)
		}
	}
}

func TestExtractScopedIgnoresSchemaAndThirdPartySources(t *testing.T) {
	detail := &Detail{
		Tasks: []Task{{
			ID:    1,
			Input: `Finish with {"assets":[{"type":"url","value":"string"}],"findings":[{"name":"string","severity":"info|low|high","summary":"string","evidence":"string"}]}`,
			Result: "source https://crt.sh/?q=ext4.xyz target https://www.ext4.xyz/ " +
				"www.ext4.xyz A=[203.0.113.77]",
		}},
	}
	assets, findings := ExtractScoped(detail, "ext4.xyz")
	if len(findings) != 0 {
		t.Fatalf("schema finding was imported: %+v", findings)
	}
	seen := map[string]bool{}
	for _, asset := range assets {
		seen[asset.Type+":"+asset.Value] = true
	}
	if !seen["url:https://www.ext4.xyz/"] || !seen["domain:www.ext4.xyz"] || !seen["ip:203.0.113.77"] {
		t.Fatalf("target observations missing: %+v", seen)
	}
	for key := range seen {
		if strings.Contains(key, "crt.sh") || strings.Contains(key, "string") {
			t.Fatalf("out-of-scope/schema asset imported: %s", key)
		}
	}
}

func TestExtractScopedFindsBarePublicIPsAfterDNSMappingPass(t *testing.T) {
	detail := &Detail{
		Tasks: []Task{{
			ID: 1,
			Result: "www.linktr.ee A=[203.0.113.77]\n" +
				"www.linktr.ee TLS service on 203.0.113.78:8443\n" +
				"unrelated 198.51.100.8:443",
		}},
	}
	assets, _ := ExtractScoped(detail, "linktr.ee")
	seen := map[string]Asset{}
	for _, asset := range assets {
		seen[asset.Type+":"+asset.Value] = asset
	}
	if _, ok := seen["domain:www.linktr.ee"]; !ok {
		t.Fatalf("DNS mapping was not imported: %+v", seen)
	}
	if _, ok := seen["ip:203.0.113.77"]; !ok {
		t.Fatalf("mapped IP was not imported: %+v", seen)
	}
	service, ok := seen["service:203.0.113.78:8443"]
	if !ok || service.IP != "203.0.113.78" || service.Domain != "www.linktr.ee" ||
		service.Port == nil || *service.Port != 8443 {
		t.Fatalf("bare scoped service was not imported: %+v", seen)
	}
	for key := range seen {
		if strings.Contains(key, "198.51.100.8") {
			t.Fatalf("out-of-scope bare IP was imported: %s", key)
		}
	}
}

func TestExtractScopedRejectsUnrelatedStructuredServices(t *testing.T) {
	detail := &Detail{
		Tasks: []Task{{
			ID: 1,
			Result: `{"assets":[
				{"type":"service","value":"198.51.100.9:443","ip":"198.51.100.9","domain":"unrelated.test","port":443},
				{"type":"service","value":"app.example.test:8443","domain":"app.example.test","ip":"203.0.113.44","port":8443},
				{"type":"service","value":"api.example.test:443","port":443},
				{"type":"host","value":"unrelated.test","domain":"unrelated.test"},
				{"type":"ip","value":"8.8.8.8","ip":"8.8.8.8"}
			]}`,
		}},
	}
	assets, _ := ExtractScoped(detail, "example.test")
	if len(assets) != 2 {
		t.Fatalf("assets=%+v, want only the in-scope service", assets)
	}
	if assets[0].Domain != "api.example.test" {
		t.Fatalf("unexpected in-scope asset: %+v", assets[0])
	}
}

func TestClientSanitizesPrivateConnectorDetails(t *testing.T) {
	const token = "test-token-with-private-value"
	var crossHostHits atomic.Int32
	crossHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		crossHostHits.Add(1)
		_, _ = w.Write([]byte("should not be followed"))
	}))
	defer crossHost.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/flows/42", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{
			"id": 42, "status": "running", "title": "live",
		})
	})
	mux.HandleFunc("GET /api/v1/flows/42/files/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "connector=%s token=%s login=https://user:pass@example.test", tsURL(r), token)
	})
	mux.HandleFunc("GET /api/v1/fail", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, `{"error":"upstream %s rejected %s"}`, tsURL(r), token)
	})
	mux.HandleFunc("GET /api/v1/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, crossHost.URL+"/collect", http.StatusFound)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	client := New(Config{BaseURL: ts.URL, Token: token, Timeout: 5 * time.Second})

	raw, err := client.Raw(t.Context(), http.MethodGet, "/api/v1/flows/42/files/", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw.Body)
	for _, secret := range []string{ts.URL, token, "user:pass@"} {
		if strings.Contains(body, secret) {
			t.Fatalf("raw response leaked %q: %s", secret, body)
		}
	}
	if !strings.Contains(body, "https://[REDACTED]@example.test") {
		t.Fatalf("credential URL was not sanitized: %s", body)
	}

	_, err = client.Raw(t.Context(), http.MethodGet, "/api/v1/fail", "", nil)
	if err == nil || strings.Contains(err.Error(), ts.URL) || strings.Contains(err.Error(), token) {
		t.Fatalf("API error leaked connector details: %v", err)
	}
	if _, err := client.Raw(t.Context(), http.MethodGet, "/api/v1/redirect", "", nil); err == nil {
		t.Fatal("cross-host redirect should be rejected")
	}
	if crossHostHits.Load() != 0 {
		t.Fatal("client followed a cross-host redirect")
	}
}

func tsURL(r *http.Request) string {
	return "http://" + r.Host
}

func writeTestEnvelope(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": data})
}

func writeTestError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"status":"error","code":%q}`, code)
}

func TestDetailBoundedFetchesOnlyNewestBoundedPage(t *testing.T) {
	var requestedMu sync.Mutex
	var requested []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/flows/77", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{"id": 77, "status": "running"})
	})
	mux.HandleFunc("GET /api/v1/flows/77/graph", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{"id": 77, "tasks": []any{}})
	})
	for _, section := range []string{
		"termlogs", "agentlogs", "assistantlogs", "msglogs", "searchlogs",
		"vecstorelogs", "toolcalls", "assistants", "containers", "files", "screenshots",
	} {
		key := section
		path := "/api/v1/flows/77/" + section + "/"
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			requestedMu.Lock()
			requested = append(requested, r.URL.RawQuery)
			requestedMu.Unlock()
			rows := make([]any, 0, DefaultDetailLimits.PageSize)
			for i := range DefaultDetailLimits.PageSize {
				rows = append(rows, map[string]any{"id": 1000 - i, "text": "recent"})
			}
			writeTestEnvelope(w, http.StatusOK, map[string]any{key: rows, "total": 10000})
		})
	}
	mux.HandleFunc("GET /api/v1/flows/77/usage", func(w http.ResponseWriter, r *http.Request) {
		writeTestEnvelope(w, http.StatusOK, map[string]any{})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	client := New(Config{BaseURL: ts.URL, Token: "test", Timeout: 5 * time.Second})
	detail, err := client.DetailBounded(t.Context(), "77")
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.TermLogs) != DefaultDetailLimits.PageSize || detail.TermLogs[0]["id"].(float64) != 1000 {
		t.Fatalf("bounded termlogs=%d", len(detail.TermLogs))
	}
	wantQuery := fmt.Sprintf("pageSize=%d", DefaultDetailLimits.PageSize)
	if len(requested) == 0 || !strings.Contains(requested[0], wantQuery) || strings.Contains(strings.Join(requested, " "), "page=2") {
		t.Fatalf("bounded requests=%v", requested)
	}
}
