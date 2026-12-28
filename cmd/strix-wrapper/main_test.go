package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thebigbone/orbitscale/internal/strix"
)

func TestLoadConfigPreservesArbitraryModelAndBase(t *testing.T) {
	t.Setenv("STRIX_LLM", "custom/any-model-v9")
	t.Setenv("STRIX_FALLBACK_LLM", "anthropic/claude-sonnet-4")
	t.Setenv("LLM_API_BASE", "https://llm.example.test/v1")
	cfg := loadConfig()
	if cfg.model != "custom/any-model-v9" {
		t.Fatalf("model=%q", cfg.model)
	}
	if cfg.fallbackModel != "anthropic/claude-sonnet-4" {
		t.Fatalf("fallbackModel=%q", cfg.fallbackModel)
	}
	if cfg.llmBase != "https://llm.example.test/v1" {
		t.Fatalf("llmBase=%q", cfg.llmBase)
	}
	if strings.Contains(cfg.llmBase, "surplusintelligence") {
		t.Fatal("LLM_API_BASE was rewritten to a provider endpoint")
	}
}

func TestRedactTextHidesProviderAndSecrets(t *testing.T) {
	t.Setenv("LLM_API_KEY", "sk-live-secret-value")
	m := &manager{cfg: config{
		dataDir: "/private/data", llmBase: "https://llm.example.test/v1", listen: ":8790",
	}}
	got := m.redactText("key=sk-live-secret-value host=llm.example.test base=https://llm.example.test/v1 dir=/private/data bridge=:8790 runtime=http://127.0.0.1:32770")
	for _, forbidden := range []string{
		"sk-live-secret-value", "llm.example.test", "/private/data", ":8790",
		"http://127.0.0.1:32770",
	} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("redaction leaked %q in %q", forbidden, got)
		}
	}
}

func TestProviderFromModelUsesConfiguredPrefixOrHost(t *testing.T) {
	if got := providerFromModel("acme/model-x", "https://llm.example.test/v1"); got != "acme" {
		t.Fatalf("provider=%q", got)
	}
	if got := providerFromModel("model-x", "https://api.openai.com/v1"); got != "api.openai.com" {
		t.Fatalf("provider=%q", got)
	}
}

func TestRecoverTaskAfterRestartPreservesRecoverableAndFinalizesSignals(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name       string
		status     string
		wantStatus string
		wantError  bool
	}{
		{name: "queued survives", status: "queued", wantStatus: "queued"},
		{name: "running requeued", status: "running", wantStatus: "queued", wantError: true},
		{name: "paused requeued", status: "paused", wantStatus: "queued", wantError: true},
		{name: "cancel finalized", status: "cancelling", wantStatus: "cancelled", wantError: true},
		{name: "timeout finalized", status: "timing_out", wantStatus: "timed_out", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rec := strix.Task{Status: test.status, Paused: test.status == "paused"}
			recoverTaskAfterRestart(&rec, now)
			if rec.Status != test.wantStatus {
				t.Fatalf("status=%q want %q", rec.Status, test.wantStatus)
			}
			if rec.Paused {
				t.Fatal("recovered task remained paused")
			}
			if test.wantError != (rec.LastError != "") {
				t.Fatalf("last_error=%q", rec.LastError)
			}
		})
	}
}

func TestNormalizeRequestAllowsLongRun(t *testing.T) {
	req, err := normalizeRequest(strix.CreateTaskRequest{
		Targets: []string{"https://linktr.ee"}, MaxTurns: 100000, TimeoutSeconds: 259200,
	})
	if err != nil {
		t.Fatal(err)
	}
	if req.MaxTurns != 100000 || req.TimeoutSeconds != 259200 {
		t.Fatalf("long-run limits changed: %+v", req)
	}
}

func TestSourceRepositoryIsResolvedUnderPrivateRoot(t *testing.T) {
	root := t.TempDir()
	namespace := "11111111-1111-4111-8111-111111111111"
	repo := filepath.Join(root, namespace, "web-app")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	m := &manager{cfg: config{repoRoot: root}}
	got, err := m.resolveRepository(namespace, "web-app")
	if err != nil {
		t.Fatal(err)
	}
	if got != repo {
		t.Fatalf("repository=%q want %q", got, repo)
	}
	for _, invalid := range []string{"", "../outside", "/etc", "../web-app"} {
		if _, err := m.resolveRepository(namespace, invalid); err == nil {
			t.Fatalf("repository %q was accepted", invalid)
		}
	}
	if _, err := m.resolveRepository("../../", "web-app"); err == nil {
		t.Fatal("invalid namespace was accepted")
	}
	rec := httptest.NewRecorder()
	m.listRepositories(rec, httptest.NewRequest(http.MethodGet, "/v1/repositories?namespace="+namespace, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "web-app") {
		t.Fatalf("repositories=%d %s", rec.Code, rec.Body.String())
	}
}

func TestCleanupTaskSandboxesUsesPersistedRunLabel(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "docker-args")
	dockerBin := filepath.Join(dir, "docker")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" >> %q
if [ "$1" = "ps" ]; then
  printf 'abcdefabcdef\nnot-a-container\n123456789abc\n'
  exit 0
fi
`, argsFile)
	if err := os.WriteFile(dockerBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	m := &manager{
		cfg: config{dockerBin: dockerBin},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	m.cleanupTaskSandboxes("strix-task-1")
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(raw), "ps\n-aq\n--filter\nlabel=strix-run-id=strix-task-1\nrm\n-f\nabcdefabcdef\n123456789abc\n"; got != want {
		t.Fatalf("docker args=%q want %q", got, want)
	}
}

func TestTaskCommandEnvironmentStripsWrapperCredentials(t *testing.T) {
	got := taskCommandEnvironment([]string{
		"PATH=/usr/bin",
		"LLM_API_KEY=model-key",
		"STRIX_WRAPPER_PASSWORD=bridge-password",
		"STRIX_WRAPPER_TOKEN=bridge-token",
		"ORBITSCALE_DATABASE_URL=postgres://private",
		"DATABASE_URL=postgres://private",
		"PGPASSWORD=private",
		"POSTGRES_PASSWORD=private",
	})
	joined := strings.Join(got, "\n")
	for _, forbidden := range []string{
		"bridge-password", "bridge-token", "ORBITSCALE_DATABASE_URL",
		"DATABASE_URL", "PGPASSWORD", "POSTGRES_PASSWORD",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("child environment retained %q: %s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "PATH=/usr/bin") || !strings.Contains(joined, "LLM_API_KEY=model-key") {
		t.Fatalf("required child environment missing: %s", joined)
	}
}

func TestTaskCommandEnvironmentNormalizesExtraHeaders(t *testing.T) {
	for name, base := range map[string][]string{
		"empty":   {"LLM_EXTRA_HEADERS="},
		"spaces":  {"LLM_EXTRA_HEADERS=  \t "},
		"missing": {"PATH=/usr/bin"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := taskEnvironmentValue(taskCommandEnvironment(base), "LLM_EXTRA_HEADERS"); got != "{}" {
				t.Fatalf("LLM_EXTRA_HEADERS=%q want {}", got)
			}
		})
	}
	base := []string{`LLM_EXTRA_HEADERS={"X-Tenant":"ext4"}`}
	if got := taskEnvironmentValue(taskCommandEnvironment(base), "LLM_EXTRA_HEADERS"); got != `{"X-Tenant":"ext4"}` {
		t.Fatalf("configured headers changed: %q", got)
	}
}

func taskEnvironmentValue(env []string, key string) string {
	value := ""
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok && k == key {
			value = v
		}
	}
	return value
}

func TestRedactDetailRemovesURLUserinfoFromAssets(t *testing.T) {
	m := &manager{cfg: config{dataDir: "/private/data"}}
	detail := strix.TaskDetail{
		Assets: []strix.Asset{{
			Type: "endpoint", Value: "https://user:password@example.test/app",
			URL: "https://user:password@example.test/app?state=private-csrf&view=full",
		}},
		Logs: "proxy=http://127.0.0.1:32770",
		Events: []any{
			map[string]any{"runtime": "http://localhost:48080/event"},
			map[string]any{"oauth": "https://example.test/login?code=private-code&client_id=public"},
			map[string]any{"host": "127.0.0.1:9000"},
		},
	}
	m.redactDetail(&detail)
	if strings.Contains(detail.Assets[0].Value+detail.Assets[0].URL, "user:password") {
		t.Fatalf("asset URL credentials leaked: %+v", detail.Assets[0])
	}
	if strings.Contains(detail.Assets[0].URL, "private-csrf") || !strings.Contains(detail.Assets[0].URL, "view=full") {
		t.Fatalf("asset query redaction=%q", detail.Assets[0].URL)
	}
	if strings.Contains(detail.Logs, "127.0.0.1") ||
		strings.Contains(fmt.Sprint(detail.Events), "localhost") ||
		strings.Contains(fmt.Sprint(detail.Events), "127.0.0.1") {
		t.Fatalf("private runtime endpoint leaked: logs=%q events=%v", detail.Logs, detail.Events)
	}
	if strings.Contains(fmt.Sprint(detail.Events), "private-code") || !strings.Contains(fmt.Sprint(detail.Events), "client_id=public") {
		t.Fatalf("event URL secret redaction=%v", detail.Events)
	}
}

func TestRetryRejectsActiveTask(t *testing.T) {
	m := &manager{
		cfg:      config{maxConcurrent: 1},
		tasks:    map[string]*task{"active": {rec: strix.Task{ID: "active", Status: "running"}}},
		taskFile: map[string]string{},
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/tasks/active/retry", strings.NewReader("{}"))
	req.SetPathValue("id", "active")
	rec := httptest.NewRecorder()
	m.retry(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(m.tasks) != 1 {
		t.Fatalf("active retry created a duplicate task: %d tasks", len(m.tasks))
	}
}

func TestControlCallUsesPrivateUnixSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		var request map[string]any
		_ = json.NewDecoder(conn).Decode(&request)
		_ = json.NewEncoder(conn).Encode(map[string]any{
			"ok": true, "operation": request["op"], "delivered": true,
		})
	}()
	out, err := controlCall(t.Context(), path, map[string]any{
		"op": "steer", "agent_id": "agent-1", "message": "continue",
	})
	if err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["operation"] != "steer" || out["delivered"] != true {
		t.Fatalf("control response=%+v", out)
	}
}

func TestCleanDiscoveredValueRemovesTranscriptPunctuation(t *testing.T) {
	for input, want := range map[string]string{
		"https://linktr.ee/login,":   "https://linktr.ee/login",
		"https://linktr.ee/api/;":    "https://linktr.ee/api/",
		"https://linktr.ee/blog`":    "https://linktr.ee/blog",
		"https://linktr.ee/auth/...": "",
		"  https://linktr.ee/;.,:` ": "https://linktr.ee/",
	} {
		if got := cleanDiscoveredValue(input); got != want {
			t.Fatalf("cleanDiscoveredValue(%q)=%q want %q", input, got, want)
		}
	}
}

func TestNormalizeRequestRemovesArtificialCaps(t *testing.T) {
	targets := make([]string, 0, 25)
	for i := range 25 {
		targets = append(targets, fmt.Sprintf("https://host%d.example.test/path/%d", i, i))
	}
	longInstruction := strings.Repeat("instruction ", 5000)
	largeWorkspace := strings.Repeat("A", 3<<20)
	req, err := normalizeRequest(strix.CreateTaskRequest{
		Name: strings.Repeat("n", 500), Targets: targets,
		Instruction: longInstruction, InstructionFile: longInstruction,
		MaxTurns: 100001, TimeoutSeconds: 999999999, MaxBudgetUSD: 0,
		ActionApprovalTimeout: 1000000000,
		WorkspaceFiles:        []strix.WorkspaceFile{{Path: "large.txt", Content: largeWorkspace}},
		TargetList:            "https://host1.example.test\n",
		SkillsDirs:            []string{"skills"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Targets) != 25 || req.MaxTurns != 100001 || req.TimeoutSeconds != 999999999 {
		t.Fatalf("limits were still imposed: %+v", req)
	}
	if len(req.Instruction) != len(longInstruction) || len(req.WorkspaceFiles[0].Content) != len(largeWorkspace) {
		t.Fatal("instruction or workspace content was truncated")
	}
	noTimeout, err := normalizeRequest(strix.CreateTaskRequest{
		Targets: []string{"https://example.test"}, TimeoutSeconds: 0, MaxTurns: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if noTimeout.TimeoutSeconds != 0 || noTimeout.MaxTurns != 0 {
		t.Fatalf("optional timeout/turns were forced: %+v", noTimeout)
	}
}

func TestPrepareTaskCommandStagesUpstreamCliOptions(t *testing.T) {
	dir := t.TempDir()
	task := &task{
		dir: dir,
		req: strix.CreateTaskRequest{
			Targets:         []string{"https://example.test"},
			TargetList:      "https://example.test\nhttps://api.example.test\n",
			Instruction:     "inline goal",
			InstructionFile: "detailed instructions",
			Config:          `{"env":{"STRIX_LLM":"openai/deepseek-v4.1-flash-1017"}}`,
			MCPConfig:       `{"servers":{"demo":{"command":"echo"}}}`,
			MCPServers:      []string{"demo"},
			MCPExclude:      []string{"other"},
			Skills:          []string{"idor"},
			SkillsDirs:      []string{"skills"},
			WorkspaceFiles: []strix.WorkspaceFile{
				{Path: "skills/custom/SKILL.md", Content: "# skill"},
				{Path: "specs/openapi.yaml", Content: "openapi: 3.1.0"},
			},
			ScanMode: "deep", ScopeMode: "full", MaxTurns: 1500,
		},
	}
	m := &manager{cfg: config{dataDir: dir}}
	args, err := m.prepareTaskCommand(task, "", false)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\x00")
	for _, flag := range []string{
		"--target-list", "--instruction-file", "--config", "--mcp-config",
		"--mcp-server", "--mcp-exclude", "--skills-dir", "--workspace-file",
	} {
		if !strings.Contains(joined, "\x00"+flag+"\x00") {
			t.Fatalf("missing %s in args %v", flag, args)
		}
	}
	if strings.Contains(joined, "\x00--instruction\x00") {
		t.Fatalf("both instruction and instruction-file were passed: %v", args)
	}
	// Verify staged files exist and are readable by the CLI.
	findArg := func(flag string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				return args[i+1]
			}
		}
		return ""
	}
	for _, flag := range []string{"--target-list", "--instruction-file", "--config", "--mcp-config"} {
		path := findArg(flag)
		if path == "" {
			t.Fatalf("missing value for %s", flag)
		}
		info, statErr := os.Stat(path)
		if statErr != nil || info.IsDir() {
			t.Fatalf("%s path %s missing: %v", flag, path, statErr)
		}
	}
	configPath := findArg("--config")
	if filepath.Ext(configPath) != ".json" {
		t.Fatalf("config staged without .json suffix: %s", configPath)
	}
	skillsDir := findArg("--skills-dir")
	if !strings.HasPrefix(skillsDir, filepath.Join(dir, "workspace")) {
		t.Fatalf("skills dir was not resolved into task workspace: %s", skillsDir)
	}
}

func TestDecodeJSONEnforcesBodyLimit(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"`+strings.Repeat("a", 64)+`"}`))
	var out struct{ Name string }
	err := decodeJSON(rec, req, &out, 16)
	if _, ok := errors.AsType[*http.MaxBytesError](err); !ok {
		t.Fatalf("expected MaxBytesError, got %T %v", err, err)
	}
	if out.Name != "" {
		t.Fatalf("oversized body was decoded: %+v", out)
	}
}

func TestRoutesRegistersEachPatternOnce(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config{dataDir: t.TempDir(), repoRoot: t.TempDir(), username: "u", password: "p", accessTTL: time.Minute, refreshTTL: time.Hour}
	mgr := newManager(cfg, log)
	handler := routes(mgr, newAuth(cfg), log)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/tasks/example/logs", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTimePtrUsesProvidedInstant(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got := timePtr(now)
	if got == nil || !got.Equal(now) || got == &now {
		t.Fatalf("timePtr=%v", got)
	}
}

func TestLoadConfigDoesNotClampConcurrency(t *testing.T) {
	t.Setenv("STRIX_MAX_CONCURRENT", "32")
	if cfg := loadConfig(); cfg.maxConcurrent != 32 {
		t.Fatalf("maxConcurrent=%d want 32", cfg.maxConcurrent)
	}
	t.Setenv("STRIX_MAX_CONCURRENT", "0")
	if cfg := loadConfig(); cfg.maxConcurrent != 0 {
		t.Fatalf("maxConcurrent=%d want 0 (unlimited)", cfg.maxConcurrent)
	}
	t.Setenv("STRIX_MAX_CONCURRENT", "17")
	if cfg := loadConfig(); cfg.maxConcurrent != 17 {
		t.Fatalf("maxConcurrent=%d want 17", cfg.maxConcurrent)
	}
}

func TestFrameworkProxyEnv(t *testing.T) {
	env := frameworkProxyEnv(config{
		frameworkProxy:   "http://127.0.0.1:8890",
		frameworkProxyCA: "/etc/orbitscale/framework-proxy-ca.pem",
	})
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"HTTP_PROXY=http://127.0.0.1:8890",
		"HTTPS_PROXY=http://127.0.0.1:8890",
		"NO_PROXY=localhost,127.0.0.1,::1",
		"SSL_CERT_FILE=/etc/orbitscale/framework-proxy-ca.pem",
		"REQUESTS_CA_BUNDLE=/etc/orbitscale/framework-proxy-ca.pem",
		"NODE_EXTRA_CA_CERTS=/etc/orbitscale/framework-proxy-ca.pem",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("proxy env missing %q: %s", want, joined)
		}
	}
	if got := frameworkProxyEnv(config{}); len(got) != 0 {
		t.Fatalf("empty proxy env=%v", got)
	}
}

func TestDetailUIViewAndTargetedSubEndpoints(t *testing.T) {
	dataDir := t.TempDir()
	taskID := "strix-ui-test"
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	rDir := filepath.Join(taskDir, "strix_runs", "run-1")
	stateDir := filepath.Join(rDir, ".state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rec := strix.Task{
		ID: taskID, RunName: "run-1", Status: "completed",
		Targets: []string{"https://example.test"}, CreatedAt: now, UpdatedAt: now, FinishedAt: &now,
	}
	rawRec, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(taskDir, "task.json"), rawRec, 0o600); err != nil {
		t.Fatal(err)
	}
	runJSON := `{"run_name":"run-1","status":"completed","llm_usage":{"requests":2,"input_tokens":100,"output_tokens":20,"total_tokens":120,"agents":[{"model":"openai/test-model","requests":2,"input_tokens":100,"output_tokens":20,"total_tokens":120}]}}`
	if err := os.WriteFile(filepath.Join(rDir, "run.json"), []byte(runJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	vulnsJSON := `[{"id":"vuln-1","title":"Test XSS","severity":"high","description":"Reflected XSS"}]`
	if err := os.WriteFile(filepath.Join(rDir, "vulnerabilities.json"), []byte(vulnsJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	agentsJSON := `{"statuses":{"a1":"completed"},"names":{"a1":"Root"}}`
	if err := os.WriteFile(filepath.Join(stateDir, "agents.json"), []byte(agentsJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rDir, "penetration_test_report.md"), []byte("# Report"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed SQLite agents.db with 4 messages.
	dbPath := filepath.Join(stateDir, "agents.db")
	py := `
import json, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("create table agent_messages (id integer primary key autoincrement, session_id text, message_data text, created_at text)")
for i in range(1, 5):
    con.execute("insert into agent_messages (session_id, message_data, created_at) values (?, ?, ?)", ("a1", json.dumps({"seq": i, "text": f"msg-{i} https://example.test/{i}"}), f"2026-01-01T00:00:0{i}Z"))
con.commit()
con.close()
`
	if out, err := exec.CommandContext(t.Context(), "python3", "-c", py, dbPath).CombinedOutput(); err != nil {
		t.Fatalf("seed sqlite: %v %s", err, out)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config{dataDir: dataDir, repoRoot: t.TempDir(), staticToken: "tok", accessTTL: time.Minute, refreshTTL: time.Hour}
	mgr := newManager(cfg, log)
	handler := routes(mgr, newAuth(cfg), log)

	doGet := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	uiResp := doGet("/v1/tasks/" + taskID + "/detail?view=ui&tail=2")
	if uiResp.Code != http.StatusOK {
		t.Fatalf("ui detail=%d %s", uiResp.Code, uiResp.Body.String())
	}
	var ui strix.TaskDetail
	if err := json.Unmarshal(uiResp.Body.Bytes(), &ui); err != nil {
		t.Fatal(err)
	}
	if ui.Run != nil || ui.Artifacts != nil || ui.Report != "" || len(ui.Assets) != 0 {
		t.Fatalf("ui view leaked heavy fields: run=%v artifacts=%v report=%q assets=%d", ui.Run != nil, ui.Artifacts != nil, ui.Report, len(ui.Assets))
	}
	if ui.EventsTotal != 4 || len(ui.Events) != 2 {
		t.Fatalf("events_total=%d len=%d", ui.EventsTotal, len(ui.Events))
	}
	firstMsg := ui.Events[0].(map[string]any)["message"].(map[string]any)["seq"].(float64)
	secondMsg := ui.Events[1].(map[string]any)["message"].(map[string]any)["seq"].(float64)
	if firstMsg != 3 || secondMsg != 4 {
		t.Fatalf("tail seqs=%v,%v want 3,4", firstMsg, secondMsg)
	}
	if len(ui.Findings) != 1 || ui.Findings[0].Name != "Test XSS" {
		t.Fatalf("findings=%+v", ui.Findings)
	}
	if len(ui.Agents) != 1 || ui.Usage.TotalTokens != 120 {
		t.Fatalf("agents=%d usage=%+v", len(ui.Agents), ui.Usage)
	}

	// Targeted sub-endpoints should return redacted data cleanly.
	if resp := doGet("/v1/tasks/" + taskID + "/findings"); resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "Test XSS") {
		t.Fatalf("findings=%d %s", resp.Code, resp.Body.String())
	}
	if resp := doGet("/v1/tasks/" + taskID + "/agents"); resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "Root") {
		t.Fatalf("agents=%d %s", resp.Code, resp.Body.String())
	}
	if resp := doGet("/v1/tasks/" + taskID + "/usage"); resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "120") {
		t.Fatalf("usage=%d %s", resp.Code, resp.Body.String())
	}
	if resp := doGet("/v1/tasks/" + taskID + "/events?tail=1"); resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "msg-4") || strings.Contains(resp.Body.String(), "msg-1") {
		t.Fatalf("events=%d %s", resp.Code, resp.Body.String())
	}
	// Full detail still returns Run, Report, Assets, and Artifacts.
	fullResp := doGet("/v1/tasks/" + taskID + "/detail")
	if fullResp.Code != http.StatusOK {
		t.Fatalf("full detail=%d %s", fullResp.Code, fullResp.Body.String())
	}
	var full strix.TaskDetail
	if err := json.Unmarshal(fullResp.Body.Bytes(), &full); err != nil {
		t.Fatal(err)
	}
	if full.Run == nil || full.Artifacts == nil || full.Report != "# Report" || len(full.Assets) == 0 {
		t.Fatalf("full view missing fields: run=%v artifacts=%v report=%q assets=%d", full.Run != nil, full.Artifacts != nil, full.Report, len(full.Assets))
	}
}
