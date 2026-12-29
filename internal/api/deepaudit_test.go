package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/deepaudit"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type deepauditMockState struct {
	mu              sync.Mutex
	creates         []map[string]any
	projectPayloads []map[string]any
	resumeBodies    []map[string]any
	cancelCalls     int
	startCalls      int
	reportCalls     int
	projectCreates  int
	createTaskCount int
}

func deepauditMockServer(t *testing.T) (*httptest.Server, *deepauditMockState) {
	t.Helper()
	state := &deepauditMockState{}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("username") != "admin@example.test" || r.Form.Get("password") != "secret-pass" {
			http.Error(w, `{"detail":"bad credentials"}`, http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"api-token","token_type":"bearer"}`)
	})
	mux.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer api-token" {
			http.Error(w, `{"detail":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/api/v1/")
		switch {
		case p == "projects/" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			state.mu.Lock()
			state.projectCreates++
			id := fmt.Sprintf("proj-%d", state.projectCreates)
			state.projectPayloads = append(state.projectPayloads, body)
			state.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": id, "name": body["name"], "source_type": body["source_type"],
				"repository_url": body["repository_url"], "default_branch": body["default_branch"],
				"description": body["description"],
			})
		case p == "projects/" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `[{"id":"proj-1","name":"repo-one"}]`)
		case strings.HasPrefix(p, "projects/") && strings.Contains(p, "/permanent") && r.Method == http.MethodDelete:
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "permanent": true})
		case strings.HasPrefix(p, "projects/") && strings.HasSuffix(p, "/files") && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `[{"path":"app/main.py","size":42},{"path":"app/util.py","size":10}]`)
		case strings.HasPrefix(p, "projects/") && strings.HasSuffix(p, "/branches") && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `["main","dev"]`)
		case strings.HasPrefix(p, "projects/") && strings.HasSuffix(p, "/zip") && r.Method == http.MethodPost:
			_, _ = io.Copy(io.Discard, r.Body)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "ZIP uploaded"})
		case strings.HasPrefix(p, "projects/") && strings.HasSuffix(p, "/zip") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"project_id": "proj-1", "size": 12})
		case strings.HasPrefix(p, "projects/") && strings.HasSuffix(p, "/zip") && r.Method == http.MethodDelete:
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})
		case strings.HasPrefix(p, "projects/") && strings.HasSuffix(p, "/scan") && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"task_id": "scan-1"})
		case p == "projects/proj-1" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"id":"proj-1","name":"repo-one","source_type":"repository"}`)
		case strings.HasPrefix(p, "projects/proj-") && r.Method == http.MethodGet:
			id := strings.TrimPrefix(p, "projects/")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "name": "repo-one", "source_type": "repository"})
		case strings.HasPrefix(p, "projects/proj-") && (r.Method == http.MethodPut || r.Method == http.MethodPatch):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "proj-1", "name": body["name"], "source_type": "repository"})
		case strings.HasPrefix(p, "projects/proj-") && r.Method == http.MethodDelete:
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})
		case p == "config/me" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"id":"cfg-1","llmConfig":{"llmProvider":"openai_compatible","llmApiKey":"sk-secret-upstream-key","llmBaseUrl":"https://llm.example.test/v1"},"otherConfig":{"githubToken":"ghp_secret"}}`)
		case p == "config/defaults" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"llmConfig":{"llmProvider":"openai_compatible","llmModel":"deepseek-v4.1-flash-1017"}}`)
		case p == "config/llm-providers" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"providers":[{"id":"openai_compatible"}]}`)
		case p == "prompts" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"items":[],"total":0}`)
		case p == "rules" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"items":[],"total":0}`)
		case p == "agent-tasks/" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			state.mu.Lock()
			state.createTaskCount++
			state.creates = append(state.creates, body)
			id := fmt.Sprintf("task-%d", state.createTaskCount)
			state.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": id, "project_id": body["project_id"], "status": "pending",
				"name": body["name"], "engine_mode": body["engine_mode"],
				"audit_profile": body["audit_profile"],
			})
		case p == "agent-tasks/" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `[{"id":"task-1","status":"pending"}]`)
		case strings.HasPrefix(p, "agent-tasks/"):
			parts := strings.Split(strings.TrimPrefix(p, "agent-tasks/"), "/")
			taskID := parts[0]
			action := ""
			if len(parts) > 1 {
				action = parts[1]
			}
			switch {
			case action == "" && r.Method == http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": taskID, "project_id": "proj-1", "status": "completed",
					"name": "full audit", "tokens_used": 123456, "tokens_prompt": 100000,
					"tokens_completion": 23456, "tokens_cached": 1000,
					"findings_count": 1, "quality_score": 88.5, "security_score": 72.0,
					"estimated_cost_usd": 0.12, "error_message": "",
				})
			case action == "" && r.Method == http.MethodDelete:
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "deleted", "task_id": taskID})
			case action == "findings" && len(parts) == 2 && r.Method == http.MethodGet:
				skip := r.URL.Query().Get("skip")
				if skip != "" && skip != "0" {
					_, _ = io.WriteString(w, `[]`)
					return
				}
				_, _ = io.WriteString(w, `[{"id":"f1","task_id":"`+taskID+`","title":"SQL injection","severity":"high","status":"new","vulnerability_type":"sql_injection","file_path":"app/main.py","line_start":10,"description":"unsafe query","suggestion":"parametrize","cwe_id":"CWE-89"}]`)
			case action == "findings" && len(parts) == 3 && r.Method == http.MethodGet:
				_, _ = io.WriteString(w, `{"id":"`+parts[2]+`","task_id":"`+taskID+`","title":"SQL injection","severity":"high","status":"new"}`)
			case action == "findings" && len(parts) == 3 && r.Method == http.MethodPatch:
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": parts[2], "task_id": taskID, "title": "SQL injection",
					"severity": "high", "status": body["status"],
				})
			case action == "summary" && r.Method == http.MethodGet:
				_, _ = io.WriteString(w, `{"task_id":"`+taskID+`","status":"completed","statistics":{"findings_count":1}}`)
			case action == "report" && r.Method == http.MethodGet:
				state.mu.Lock()
				state.reportCalls++
				state.mu.Unlock()
				switch r.URL.Query().Get("format") {
				case "json":
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"id":"`+taskID+`","findings":[]}`)
				case "pdf":
					w.Header().Set("Content-Type", "application/pdf")
					_, _ = io.WriteString(w, "%PDF-1.4\nreport")
				default:
					w.Header().Set("Content-Type", "text/markdown")
					_, _ = io.WriteString(w, "# DeepAudit Report\n")
				}
			case action == "export" && r.Method == http.MethodGet:
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":"`+taskID+`","export":true}`)
			case action == "events" && len(parts) > 2 && parts[2] == "list" && r.Method == http.MethodGet:
				if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
					limit, err := strconv.Atoi(rawLimit)
					if err != nil || limit < 1 || limit > 1000 {
						http.Error(w, `{"detail":"Input should be less than or equal to 1000"}`, http.StatusUnprocessableEntity)
						return
					}
				}
				_, _ = io.WriteString(w, `[{"id":"e1","task_id":"`+taskID+`","event_type":"finding","sequence":1,"message":"found"}]`)
			case action == "events" && len(parts) > 2 && parts[2] == "export" && r.Method == http.MethodGet:
				w.Header().Set("Content-Type", "text/markdown")
				_, _ = io.WriteString(w, "# events\n")
			case action == "events" && len(parts) > 2 && parts[2] == "export" && r.Method == http.MethodGet:
				w.Header().Set("Content-Type", "text/markdown")
				_, _ = io.WriteString(w, "# activity\n")
			case action == "stream" && r.Method == http.MethodGet:
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "event: finding\ndata: {\"sequence\":1,\"message\":\"found\"}\n\n")
			case action == "tree" && r.Method == http.MethodGet:
				_, _ = io.WriteString(w, `{"task_id":"`+taskID+`","nodes":[]}`)
			case action == "resume" && r.Method == http.MethodPost:
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				state.mu.Lock()
				state.resumeBodies = append(state.resumeBodies, body)
				state.mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "resumed", "task_id": taskID})
			case action == "cancel" && r.Method == http.MethodPost:
				state.mu.Lock()
				state.cancelCalls++
				state.mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "cancelled", "task_id": taskID})
			case action == "start" && r.Method == http.MethodPost:
				state.mu.Lock()
				state.startCalls++
				state.mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "started", "task_id": taskID})
			case action == "checkpoints" && r.Method == http.MethodGet:
				_, _ = io.WriteString(w, `[]`)
			default:
				http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
			}
		default:
			http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, state
}

func deepauditTestAPI(t *testing.T, upstreamURL string) (*httptest.Server, *store.Store, *Server, string, string, string) {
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
	org, err := st.CreateExposureOrg(ctx, fmt.Sprintf("deepaudit-%d", time.Now().UnixNano()), fmt.Sprintf("deepaudit-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: "deepaudit.example.test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
		ProofKind: "dns", ProofToken: "challenge",
	})
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := st.CreateKeyInOrg(ctx, org.ID, "deepaudit-test", store.AllScopes, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(st, config.Config{
		Addr: "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000,
		PublicURL: "http://orbitscale.test",
	}, log)
	repoRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoRoot, "local-repo", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "local-repo", "src", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	client := deepaudit.New(deepaudit.Config{
		BaseURL: upstreamURL, Email: "admin@example.test", Password: "secret-pass",
		RepoRoot: repoRoot, WorkspaceRoot: t.TempDir(), ZipStagingRoot: t.TempDir(),
		Model: deepaudit.DefaultModel, LLMBaseURL: deepaudit.DefaultLLMBaseURL, Timeout: 15 * time.Second,
	})
	srv.SetDeepaudit(client)
	srv.registerDeepauditRoutes()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_, _ = st.Pool.Exec(ctx, `DELETE FROM orgs WHERE id=$1`, org.ID)
		st.Close()
	})
	return ts, st, srv, key, org.ID, scope.ID
}

func doDeepauditRaw(t *testing.T, ts *httptest.Server, method, path, key, contentType string, body []byte) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func TestRedactDeepauditPublicValueAndPaths(t *testing.T) {
	server := &Server{}
	client := deepaudit.New(deepaudit.Config{
		BaseURL: "http://deepaudit.internal:8795", Token: "private-token",
		Email: "admin@example.test", Password: "private-password",
	})
	server.SetDeepaudit(client)
	value := server.publicDeepauditValue(map[string]any{
		"llmConfig": map[string]any{
			"llmApiKey": "sk-live-secret", "llmBaseUrl": "http://deepaudit.internal:8795/api/v1",
			"note": "private-token",
		},
		"llmModel": "deepseek-v4.1-flash-1017",
	})
	encoded, _ := json.Marshal(value)
	for _, forbidden := range []string{"sk-live-secret", "deepaudit.internal:8795", "private-token"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("public value leaked %q: %s", forbidden, encoded)
		}
	}
	if !strings.Contains(string(encoded), "llmModel") || !strings.Contains(string(encoded), "llmBaseUrl") {
		t.Fatalf("public value lost fields: %s", encoded)
	}
}

func TestDeepauditAPIEndToEndWithMockUpstream(t *testing.T) {
	upstream, mock := deepauditMockServer(t)
	ts, st, _, key, orgID, scopeID := deepauditTestAPI(t, upstream.URL)

	// Status and options.
	code, body := doReq(t, ts, "GET", "/v1/frameworks/deepaudit/status", key, nil)
	if code != http.StatusOK {
		t.Fatalf("status: %d %v", code, body)
	}
	data := body["data"].(map[string]any)
	if data["configured"] != true || data["reachable"] != true || data["no_artificial_limits"] != true {
		t.Fatalf("status data=%v", data)
	}
	if strings.Contains(fmt.Sprint(body), "secret-pass") || strings.Contains(fmt.Sprint(body), upstream.URL) {
		t.Fatalf("status leaked connector secret/url: %v", body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/options", key, nil)
	if code != http.StatusOK {
		t.Fatalf("options: %d %v", code, body)
	}
	options := body["data"].(map[string]any)
	if options["no_artificial_limits"] != true || options["model"] != deepaudit.DefaultModel {
		t.Fatalf("options=%v", options)
	}
	if len(options["local_repositories"].([]any)) != 1 {
		t.Fatalf("options local repositories=%v", options["local_repositories"])
	}

	// Local repository listing is available before any import.
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/repositories/local", key, nil)
	if code != http.StatusOK {
		t.Fatalf("local repositories: %d %v", code, body)
	}
	localRows := body["data"].([]any)
	if len(localRows) != 1 || localRows[0].(map[string]any)["id"] != "local:local-repo" {
		t.Fatalf("local repositories=%v", localRows)
	}

	// Add repository using the browser payload (url/branch aliases normalized).
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/repositories", key, map[string]any{
		"scope_id": scopeID, "name": "repo-one", "source_type": "repository",
		"url": "https://git.example.test/repo-one", "branch": "main",
	})
	if code != http.StatusCreated {
		t.Fatalf("create repository: %d %v", code, body)
	}
	repoData := body["data"].(map[string]any)
	if repoData["project_id"] != "proj-1" {
		t.Fatalf("repository data=%v", repoData)
	}
	if mock.projectCreates != 1 {
		t.Fatalf("project creates=%d", mock.projectCreates)
	}
	if len(mock.projectPayloads) != 1 || mock.projectPayloads[0]["repository_url"] != "https://git.example.test/repo-one" ||
		mock.projectPayloads[0]["default_branch"] != "main" {
		t.Fatalf("project create payload=%v", mock.projectPayloads)
	}
	if _, leaked := mock.projectPayloads[0]["url"]; leaked {
		t.Fatalf("url alias forwarded upstream: %v", mock.projectPayloads[0])
	}

	// Import a local repository as a zip project; it becomes tenant-owned.
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/repositories", key, map[string]any{
		"scope_id": scopeID, "local_repository": "local-repo", "name": "local-repo-import",
	})
	if code != http.StatusCreated {
		t.Fatalf("import local repository: %d %v", code, body)
	}
	imported := body["data"].(map[string]any)
	if imported["project_id"] != "proj-2" {
		t.Fatalf("imported repository=%v", imported)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/repositories?scope_id="+scopeID, key, nil)
	if code != http.StatusOK {
		t.Fatalf("list repositories: %d %v", code, body)
	}
	repos := body["data"].(map[string]any)["repositories"].([]any)
	if len(repos) < 3 {
		t.Fatalf("listed repositories=%v", repos)
	}
	// Repository detail/actions/update.
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/repositories/proj-2", key, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["project"].(map[string]any)["id"] != "proj-2" {
		t.Fatalf("get repository: %d %v", code, body)
	}
	code, body = doReq(t, ts, "PATCH", "/v1/frameworks/deepaudit/repositories/proj-2", key, map[string]any{"name": "updated"})
	if code != http.StatusOK || body["data"].(map[string]any)["project"].(map[string]any)["name"] != "updated" {
		t.Fatalf("update repository: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/repositories/proj-2/files", key, nil)
	if code != http.StatusOK || len(body["data"].([]any)) != 2 {
		t.Fatalf("repository files: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/repositories/proj-2/branches", key, nil)
	if code != http.StatusOK || len(body["data"].([]any)) != 2 {
		t.Fatalf("repository branches: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/repositories/proj-2/zip", key, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["project_id"] != "proj-1" {
		t.Fatalf("repository zip info: %d %v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/repositories/proj-2/scan", key, map[string]any{"engine_mode": "standard"})
	if code != http.StatusAccepted || body["data"].(map[string]any)["task_id"] != "scan-1" {
		t.Fatalf("repository scan: %d %v", code, body)
	}

	// Create task forwarding full options, without artificial caps.
	createPayload := map[string]any{
		"scope_id": scopeID, "repository_id": "proj-1", "name": "full audit",
		"engine_mode": "deep_codeql", "audit_profile": "deep",
		"max_concurrency": 64, "max_iterations": 999, "timeout_seconds": 0,
		"token_budget": int64(9_999_999_999), "verification_level": "generate_poc",
		"target_vulnerabilities": []string{"sql_injection", "xss"},
		"audit_scope":            map[string]any{"paths": []string{"app"}},
		"branch_name":            "main", "exclude_patterns": []string{"*.lock"},
		"target_files":  []string{"app/main.py"},
		"future_option": map[string]any{"preserved": true},
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks", key, createPayload)
	if code != http.StatusCreated {
		t.Fatalf("create task: %d %v", code, body)
	}
	createdData := body["data"].(map[string]any)
	taskObj := createdData["task"].(map[string]any)
	if taskObj["id"] != "task-1" {
		t.Fatalf("created task=%v", createdData)
	}
	if len(mock.creates) != 1 {
		t.Fatalf("upstream creates=%d", len(mock.creates))
	}
	forwarded := mock.creates[0]
	if forwarded["max_concurrency"].(float64) != 64 || forwarded["max_iterations"].(float64) != 999 ||
		forwarded["timeout_seconds"].(float64) != 0 || forwarded["future_option"] == nil {
		t.Fatalf("forwarded options lost: %#v", forwarded)
	}
	if _, leaked := forwarded["scope_id"]; leaked {
		t.Fatalf("orbitscale-only scope_id forwarded: %#v", forwarded)
	}
	jobObj := createdData["job"].(map[string]any)
	if jobObj["task_id"] != "task-1" || jobObj["project_id"] != "proj-1" {
		t.Fatalf("job=%v", jobObj)
	}

	// List and detail include stored imported rows and live upstream task.
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/tasks?limit=0", key, nil)
	if code != http.StatusOK {
		t.Fatalf("list tasks: %d %v", code, body)
	}
	tasks := body["data"].(map[string]any)["tasks"].([]any)
	if len(tasks) != 1 {
		t.Fatalf("tasks=%v", tasks)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/tasks/task-1", key, nil)
	if code != http.StatusOK {
		t.Fatalf("detail: %d %v", code, body)
	}
	detail := body["data"].(map[string]any)
	if detail["task"].(map[string]any)["status"] != "completed" {
		t.Fatalf("detail task=%v", detail["task"])
	}
	if len(detail["findings"].([]any)) != 1 || len(detail["assets"].([]any)) != 2 {
		t.Fatalf("detail findings/assets=%v / %v", detail["findings"], detail["assets"])
	}
	if detail["usage"].(map[string]any)["total_tokens"].(float64) != 123456 {
		t.Fatalf("usage=%v", detail["usage"])
	}

	// Findings, triage, events, stream, assets.
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/tasks/task-1/findings", key, nil)
	if code != http.StatusOK {
		t.Fatalf("findings: %d %v", code, body)
	}
	if len(body["data"].(map[string]any)["findings"].([]any)) != 1 {
		t.Fatalf("findings body=%v", body)
	}
	code, body = doReq(t, ts, "PATCH", "/v1/frameworks/deepaudit/tasks/task-1/findings/f1", key, map[string]any{"status": "confirmed"})
	if code != http.StatusOK {
		t.Fatalf("triage: %d %v", code, body)
	}
	finding, err := st.GetDeepauditFinding(t.Context(), orgID, "task-1", "f1")
	if err != nil || finding.Status != "confirmed" {
		t.Fatalf("stored finding=%+v err=%v", finding, err)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/tasks/task-1/events", key, nil)
	if code != http.StatusOK || len(body["data"].([]any)) != 1 {
		t.Fatalf("events: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/tasks/task-1/events?limit=2000&after=0", key, nil)
	if code != http.StatusOK || len(body["data"].([]any)) != 1 {
		t.Fatalf("events clamp/pagination: %d %v", code, body)
	}
	resp, streamRaw := doDeepauditRaw(t, ts, "GET", "/v1/frameworks/deepaudit/tasks/task-1/stream", key, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(streamRaw), "event: finding") {
		t.Fatalf("stream status=%d body=%s", resp.StatusCode, streamRaw)
	}
	resp, eventsExport := doDeepauditRaw(t, ts, "GET", "/v1/frameworks/deepaudit/tasks/task-1/events/export?format=markdown", key, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(eventsExport), "# events") {
		t.Fatalf("events export status=%d body=%s", resp.StatusCode, eventsExport)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/tasks/task-1/assets", key, nil)
	if code != http.StatusOK || len(body["data"].(map[string]any)["assets"].([]any)) != 2 {
		t.Fatalf("task assets: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/assets?task_id=task-1", key, nil)
	if code != http.StatusOK || len(body["data"].(map[string]any)["assets"].([]any)) != 2 {
		t.Fatalf("org assets: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/findings?task_id=task-1", key, nil)
	if code != http.StatusOK || len(body["data"].(map[string]any)["findings"].([]any)) != 1 {
		t.Fatalf("org findings: %d %v", code, body)
	}
	// Start, resume, cancel/stop, retry, sync.
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks/task-1/start", key, nil)
	if code != http.StatusOK || mock.startCalls != 1 {
		t.Fatalf("start: %d %v calls=%d", code, body, mock.startCalls)
	}
	// Resume, cancel, retry, sync.
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks/task-1/resume", key, map[string]any{
		"checkpoint_id": "cp-1", "additional_token_budget": 999999, "timeout_seconds": 0,
	})
	if code != http.StatusOK {
		t.Fatalf("resume: %d %v", code, body)
	}
	if len(mock.resumeBodies) != 1 || mock.resumeBodies[0]["additional_token_budget"].(float64) != 999999 {
		t.Fatalf("resume bodies=%v", mock.resumeBodies)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks/task-1/control", key, map[string]any{"action": "cancel"})
	if code != http.StatusOK || mock.cancelCalls != 1 {
		t.Fatalf("cancel: %d %v calls=%d", code, body, mock.cancelCalls)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks/task-1/stop", key, nil)
	if code != http.StatusOK || mock.cancelCalls != 2 {
		t.Fatalf("stop: %d %v calls=%d", code, body, mock.cancelCalls)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks/task-1/retry", key, map[string]any{"token_budget": int64(12345678901)})
	if code != http.StatusCreated {
		t.Fatalf("retry: %d %v", code, body)
	}
	if len(mock.creates) != 2 || mock.creates[1]["future_option"] == nil || mock.creates[1]["token_budget"].(float64) != 12345678901 {
		t.Fatalf("retry payload=%v", mock.creates)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks/task-1/sync", key, nil)
	if code != http.StatusOK {
		t.Fatalf("sync: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/usage?scope_id="+scopeID, key, nil)
	if code != http.StatusOK || len(body["data"].(map[string]any)["usage"].([]any)) < 1 {
		t.Fatalf("usage: %d %v", code, body)
	}

	// Launching directly from a local repository imports it and creates the task.
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks", key, map[string]any{
		"scope_id": scopeID, "repository": "local:local-repo", "name": "local audit",
	})
	if code != http.StatusCreated {
		t.Fatalf("create local task: %d %v", code, body)
	}
	localTask := body["data"].(map[string]any)
	if !strings.HasPrefix(localTask["task_id"].(string), "task-") || localTask["job"].(map[string]any)["project_id"] != "proj-3" {
		t.Fatalf("local task=%v", localTask)
	}
	// Permanent repository delete removes the tenant-owned link.
	code, body = doReq(t, ts, "DELETE", "/v1/frameworks/deepaudit/repositories/proj-2?permanent=1", key, nil)
	if code != http.StatusOK {
		t.Fatalf("delete repository: %d %v", code, body)
	}
	// Tenant isolation: second org cannot see or mutate first org's job/repo,
	// and cannot use the shared admin upstream through the global raw proxy.
	otherOrg, err := st.CreateExposureOrg(t.Context(), fmt.Sprintf("deepaudit-other-%d", time.Now().UnixNano()), fmt.Sprintf("deepaudit-other-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, otherOrg.ID)
	})
	otherKey, _, err := st.CreateKeyInOrg(t.Context(), otherOrg.ID, "other-test", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepaudit/tasks", otherKey, nil)
	if code != http.StatusOK {
		t.Fatalf("other list: %d %v", code, body)
	}
	if len(body["data"].(map[string]any)["tasks"].([]any)) != 0 {
		t.Fatalf("cross-tenant task list leaked: %v", body)
	}
	if code, _ := doReq(t, ts, "GET", "/v1/frameworks/deepaudit/tasks/task-1", otherKey, nil); code != http.StatusNotFound {
		t.Fatalf("cross-tenant detail code=%d", code)
	}
	if code, _ := doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks/task-1/cancel", otherKey, nil); code != http.StatusNotFound {
		t.Fatalf("cross-tenant cancel code=%d", code)
	}
	// Verify the connector's own auth token never leaks in public job data.
	if strings.Contains(fmt.Sprint(mock.creates), "api-token") {
		t.Fatal("unexpected token in forwarded payload")
	}
}
