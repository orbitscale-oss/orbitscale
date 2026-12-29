package deepaudit

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientLoginOptionsTaskControlExportAndUpload(t *testing.T) {
	var loginCalls atomic.Int32
	var createdPayload map[string]any
	var uploadedName string
	var uploadedBody string
	var authHeader string
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		loginCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("username") != "admin@example.test" || r.Form.Get("password") != "super-secret-pass" {
			http.Error(w, `{"detail":"bad credentials"}`, http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"upstream-token","token_type":"bearer"}`)
	})
	requireAuth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			authHeader = r.Header.Get("Authorization")
			if authHeader != "Bearer upstream-token" {
				http.Error(w, `{"detail":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("/api/v1/agent-tasks/", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent-tasks/":
			_ = json.NewDecoder(r.Body).Decode(&createdPayload)
			_, _ = io.WriteString(w, `{"id":"task-1","project_id":"proj-1","status":"pending","name":"audit"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/task-1":
			_, _ = io.WriteString(w, `{"id":"task-1","project_id":"proj-1","status":"completed","tokens_used":123456,"tokens_prompt":100000,"tokens_completion":23456}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/":
			_, _ = io.WriteString(w, `[{"id":"task-1","status":"completed"}]`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent-tasks/task-1/resume":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), `"additional_token_budget":999999`) {
				http.Error(w, "missing resume body", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"message":"resumed","task_id":"task-1","token_budget":999999}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent-tasks/task-1/cancel":
			_, _ = io.WriteString(w, `{"message":"cancelled","task_id":"task-1"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent-tasks/task-1/start":
			_, _ = io.WriteString(w, `{"message":"started","task_id":"task-1"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/task-1/findings/f1":
			_, _ = io.WriteString(w, `{"id":"f1","task_id":"task-1","status":"new"}`)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/agent-tasks/task-1/findings/f1":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), `"status":"confirmed"`) {
				http.Error(w, "missing status", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"id":"f1","task_id":"task-1","status":"confirmed"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/task-1/events/list":
			_, _ = io.WriteString(w, `{"events":[{"id":"e1","event_type":"finding"}],"total":1}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/task-1/events/export":
			w.Header().Set("Content-Type", "text/markdown")
			_, _ = io.WriteString(w, "# events")
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/task-1/report":
			if r.URL.Query().Get("format") != "markdown" {
				http.Error(w, "format", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "text/markdown")
			_, _ = io.WriteString(w, "# report")
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/task-1/export":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"findings":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/task-1/findings":
			_, _ = io.WriteString(w, `[{"id":"f1","title":"SQLi","severity":"high"}]`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent-tasks/task-1/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: progress\ndata: {\"sequence\":1}\n\n")
		default:
			http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
		}
	}))
	mux.HandleFunc("/api/v1/projects/", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/" {
			_, _ = io.WriteString(w, `[{"id":"proj-1","name":"repo"}]`)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/" {
			_, _ = io.WriteString(w, `{"id":"proj-1","name":"repo","source_type":"zip"}`)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/proj-1" {
			_, _ = io.WriteString(w, `{"id":"proj-1","name":"repo","source_type":"zip"}`)
			return
		}
		if r.Method == http.MethodPut && r.URL.Path == "/api/v1/projects/proj-1" {
			_, _ = io.WriteString(w, `{"id":"proj-1","name":"updated","source_type":"zip"}`)
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/api/v1/projects/proj-1" {
			_, _ = io.WriteString(w, `{"deleted":true}`)
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/api/v1/projects/proj-1/permanent" {
			_, _ = io.WriteString(w, `{"deleted":true,"permanent":true}`)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/proj-1/branches" {
			_, _ = io.WriteString(w, `["main","dev"]`)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/proj-1/zip" {
			_, _ = io.WriteString(w, `{"project_id":"proj-1","size":12}`)
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/api/v1/projects/proj-1/zip" {
			_, _ = io.WriteString(w, `{"deleted":true}`)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/proj-1/scan" {
			_, _ = io.WriteString(w, `{"task_id":"task-2"}`)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/proj-1/zip" {
			mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
				http.Error(w, "not multipart", http.StatusBadRequest)
				return
			}
			mr := multipart.NewReader(r.Body, params["boundary"])
			part, err := mr.NextPart()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			uploadedName = part.FileName()
			raw, _ := io.ReadAll(part)
			uploadedBody = string(raw)
			_, _ = io.WriteString(w, `{"message":"ZIP文件上传成功","file_size":`+jsonInt(len(raw))+`}`)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/proj-1/files" {
			_, _ = io.WriteString(w, `[{"path":"app/main.py","size":12}]`)
			return
		}
		http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
	}))
	upstream := httptest.NewServer(mux)
	defer upstream.Close()

	client := New(Config{
		BaseURL: upstream.URL, Email: "admin@example.test", Password: "super-secret-pass",
		Model: DefaultModel, Timeout: 10 * time.Second,
	})
	ctx := t.Context()
	if !client.Configured() {
		t.Fatal("client should be configured")
	}
	if err := client.Health(ctx); err != nil {
		t.Fatal(err)
	}
	// Full options/no caps are forwarded unchanged.
	payload := map[string]any{
		"project_id": "proj-1", "name": "full audit",
		"engine_mode": "deep_codeql", "audit_profile": "deep",
		"max_concurrency": 64, "max_iterations": 999,
		"timeout_seconds": 0, "token_budget": int64(9999999999),
		"verification_level":     "generate_poc",
		"target_vulnerabilities": []any{"sql_injection", "xss"},
		"audit_scope":            map[string]any{"extra": "value"},
		"exclude_patterns":       []any{"*.lock"},
		"target_files":           []any{"app/main.py"},
		"branch_name":            "main",
		"future_upstream_option": map[string]any{"nested": true},
	}
	created, err := client.CreateAgentTask(ctx, payload)
	if err != nil {
		t.Fatal(err)
	}
	if created.(map[string]any)["id"] != "task-1" {
		t.Fatalf("created=%v", created)
	}
	if createdPayload["max_concurrency"].(float64) != 64 || createdPayload["max_iterations"].(float64) != 999 ||
		createdPayload["timeout_seconds"].(float64) != 0 || createdPayload["future_upstream_option"] == nil {
		t.Fatalf("payload lost options: %#v", createdPayload)
	}
	if authHeader != "Bearer upstream-token" {
		t.Fatalf("auth header=%q", authHeader)
	}
	if _, err := client.ResumeAgentTask(ctx, "task-1", map[string]any{"additional_token_budget": 999999, "timeout_seconds": 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CancelAgentTask(ctx, "task-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartAgentTask(ctx, "task-1"); err != nil {
		t.Fatal(err)
	}
	if projects, err := client.ListProjects(ctx, url.Values{}); err != nil || !strings.Contains(toJSON(projects), "proj-1") {
		t.Fatalf("projects=%v err=%v", projects, err)
	}
	if project, err := client.GetProject(ctx, "proj-1"); err != nil || project.(map[string]any)["id"] != "proj-1" {
		t.Fatalf("project=%v err=%v", project, err)
	}
	if updated, err := client.UpdateProject(ctx, "proj-1", map[string]any{"name": "updated"}); err != nil || updated.(map[string]any)["name"] != "updated" {
		t.Fatalf("updated=%v err=%v", updated, err)
	}
	if branches, err := client.ProjectBranches(ctx, "proj-1"); err != nil || !strings.Contains(toJSON(branches), "dev") {
		t.Fatalf("branches=%v err=%v", branches, err)
	}
	if _, err := client.GetProjectZip(ctx, "proj-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ScanProject(ctx, "proj-1", map[string]any{"engine_mode": "standard"}); err != nil {
		t.Fatal(err)
	}
	if finding, err := client.GetTaskFinding(ctx, "task-1", "f1"); err != nil || finding.(map[string]any)["id"] != "f1" {
		t.Fatalf("finding=%v err=%v", finding, err)
	}
	if updatedFinding, err := client.UpdateTaskFinding(ctx, "task-1", "f1", map[string]any{"status": "confirmed"}); err != nil || updatedFinding.(map[string]any)["status"] != "confirmed" {
		t.Fatalf("updated finding=%v err=%v", updatedFinding, err)
	}
	if events, err := client.ListTaskEvents(ctx, "task-1", url.Values{}); err != nil || !strings.Contains(toJSON(events), "e1") {
		t.Fatalf("events=%v err=%v", events, err)
	}
	if resp, err := client.ExportTaskEvents(ctx, "task-1", url.Values{"format": []string{"markdown"}}); err != nil {
		t.Fatal(err)
	} else {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(raw), "# events") {
			t.Fatalf("events export=%q", raw)
		}
	}
	if _, err := client.DeleteProjectZip(ctx, "proj-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DeleteProject(ctx, "proj-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PermanentlyDeleteProject(ctx, "proj-1"); err != nil {
		t.Fatal(err)
	}
	if resp, err := client.StreamTaskEvents(ctx, "task-1", url.Values{}); err != nil {
		t.Fatal(err)
	} else {
		streamRaw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(streamRaw), "event: progress") {
			t.Fatalf("stream=%q", streamRaw)
		}
	}

	// Streaming zip upload preserves file name and full bytes.
	zipBody := strings.Repeat("zip-data-", 1024)
	uploadResp, err := client.UploadProjectZip(ctx, "proj-1", "repo.zip", strings.NewReader(zipBody))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(uploadResp.Body)
	_ = uploadResp.Body.Close()
	if uploadResp.StatusCode != http.StatusOK || uploadedName != "repo.zip" || uploadedBody != zipBody {
		t.Fatalf("upload status=%d name=%q len=%d", uploadResp.StatusCode, uploadedName, len(uploadedBody))
	}
}

func TestClientTokenRetryAfter401(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			_, _ = io.WriteString(w, `{"access_token":"fresh-token"}`)
		case "/api/v1/agent-tasks/":
			calls.Add(1)
			if r.Header.Get("Authorization") != "Bearer fresh-token" {
				http.Error(w, `{"detail":"stale token"}`, http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `[{"id":"t1"}]`)
		case "/health":
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	// Preseed a stale token; a 401 should trigger a credential login and retry.
	client := New(Config{
		BaseURL: upstream.URL, Token: "stale-token", Email: "admin@example.test", Password: "pass",
		Timeout: 5 * time.Second,
	})
	// With an explicit bridge token, the client never logs in through credentials;
	// build a separate credential client to assert refresh-and-retry behavior.
	if _, err := client.ListAgentTasks(t.Context(), url.Values{}); err == nil {
		t.Fatal("expected explicit static token rejection")
	}
	cred := New(Config{BaseURL: upstream.URL, Email: "admin@example.test", Password: "pass", Timeout: 5 * time.Second})
	// Prime with a stale token after a first login, then force refresh.
	cred.mu.Lock()
	cred.token = "stale-token"
	cred.mu.Unlock()
	result, err := cred.ListAgentTasks(t.Context(), url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.([]any)) != 1 {
		t.Fatalf("result=%v", result)
	}

}

func TestRedactionAndLocalRepositoryArchive(t *testing.T) {
	client := New(Config{
		BaseURL: "http://deepaudit.internal:8795", Token: "private-token-value",
		Email: "admin@example.test", Password: "private-password-value",
	})
	value := map[string]any{
		"llmApiKey": "sk-secret-key",
		"nested": map[string]any{
			"password":    "abc",
			"note":        "http://deepaudit.internal:8795/private-token-value",
			"tokenBudget": 100,
		},
	}
	redacted := toJSON(client.RedactValue(value))
	for _, forbidden := range []string{"sk-secret-key", "deepaudit.internal:8795", "private-token-value", `"password":"abc"`} {
		if strings.Contains(redacted, forbidden) {
			t.Fatalf("redaction leaked %q: %s", forbidden, redacted)
		}
	}
	if !strings.Contains(redacted, "tokenBudget") {
		t.Fatalf("tokenBudget should not be redacted: %s", redacted)
	}
	if !strings.Contains(client.PublicError(os.ErrNotExist), "") {
		t.Fatal("unreachable")
	}

	root := t.TempDir()
	repoDir := filepath.Join(root, "repo-a")
	if err := os.MkdirAll(filepath.Join(repoDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	local := New(Config{BaseURL: "http://x", RepoRoot: root, WorkspaceRoot: t.TempDir(), ZipStagingRoot: stage})
	list := local.LocalRepositories()
	if len(list) != 1 || list[0].Name != "repo-a" || list[0].ID != "local:repo-a" {
		t.Fatalf("local repos=%+v", list)
	}
	if _, err := local.ResolveLocalRepository("../etc"); err == nil {
		t.Fatal("path traversal accepted")
	}
	archive, cleanup, err := local.ArchiveLocalRepository(t.Context(), "org-1", "repo-a")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	info, err := os.Stat(archive)
	if err != nil || info.Size() == 0 {
		t.Fatalf("archive missing: %v", err)
	}
	// With no staging/workspace root configured, staging falls back to temp,
	// never a relative directory in the process working directory.
	fallback := New(Config{BaseURL: "http://x", RepoRoot: root})
	archive2, cleanup2, err := fallback.ArchiveLocalRepository(t.Context(), "org-1", "repo-a")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup2()
	if strings.HasPrefix(archive2, "zips") || !filepath.IsAbs(archive2) {
		t.Fatalf("unexpected fallback staging path: %q", archive2)
	}
}

func TestMapSliceUnwrapsEnvelopeArrays(t *testing.T) {
	for _, raw := range []any{
		[]any{map[string]any{"id": "1"}},
		map[string]any{"findings": []any{map[string]any{"id": "1"}}},
		map[string]any{"data": map[string]any{"items": []any{map[string]any{"id": "1"}}}},
	} {
		rows := mapSlice(raw)
		if len(rows) != 1 || rows[0]["id"] != "1" {
			t.Fatalf("mapSlice(%#v)=%#v", raw, rows)
		}
	}
}

func TestPublicErrorTokenOnlyDoesNotMangleMessage(t *testing.T) {
	client := New(Config{BaseURL: "http://deepaudit.internal:8795", Token: "private-token"})
	got := client.PublicError(&APIError{Status: 500, Message: "upstream failed cleanly"})
	if got != "upstream failed cleanly" {
		t.Fatalf("token-only public error mangled: %q", got)
	}
	if got := client.PublicError(errors.New("dial http://deepaudit.internal:8795 failed with private-token")); strings.Contains(got, "deepaudit.internal") || strings.Contains(got, "private-token") {
		t.Fatalf("public error leaked secret/url: %q", got)
	}
}

func toJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func jsonInt(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}
