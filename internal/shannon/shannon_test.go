package shannon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
}

type scriptedRunner struct {
	fn func(args ...string) (string, error)
}

func (r scriptedRunner) Run(_ context.Context, args ...string) (string, error) {
	return r.fn(args...)
}

func (f *fakeRunner) Run(_ context.Context, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{}, args...))
	f.mu.Unlock()
	if len(args) > 0 && args[0] == "run" {
		return "container-123\n", nil
	}
	if len(args) > 0 && args[0] == "exec" {
		return "SERVING\n", nil
	}
	if len(args) > 0 && args[0] == "inspect" && len(args) > 3 {
		return "workflow-id-v1\n", nil
	}
	return "ok\n", nil
}

func TestParseReportBuildsFindingsAndAssets(t *testing.T) {
	raw := []byte(`{
	  "report_meta": {
	    "target": "https://app.example.test",
	    "assessment_date": "2026-12-02",
	    "scope": "web",
	    "executive_summary": "One issue",
	    "exploit": true,
	    "coverage": {"status":"complete","limitations":[]}
	  },
	  "not_assessed": ["ssrf"],
	  "findings": [{
	    "finding_id":"INJ-01",
	    "title":"SQL injection",
	    "category":"Injection",
	    "severity":"high",
	    "status":"exploited",
	    "owasp_category":"A05:2025 - Injection",
	    "vulnerable_location":"POST /search",
	    "http_location":{"method":"POST","url":"https://app.example.test/api/search","parameter":"q"},
	    "overview":"Untrusted input reaches SQL.",
	    "impact":"Data disclosure.",
	    "remediation":"Parameterize queries.",
	    "proof_of_impact":[{"kind":"prose","text":"Returned a row."}]
	  }]
	}`)
	report, findings, assets, err := ParseReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if report["report_meta"] == nil || len(findings) != 1 || len(assets) != 2 {
		t.Fatalf("report=%v findings=%d assets=%d", report["report_meta"] != nil, len(findings), len(assets))
	}
	if findings[0].ExternalID != "INJ-01" || findings[0].Severity != "high" ||
		!strings.Contains(findings[0].Evidence, "Returned a row") {
		t.Fatalf("finding: %+v", findings[0])
	}
	if assets[0].Port == 0 || assets[1].Port == 0 {
		t.Fatalf("asset ports were not normalized: %+v", assets)
	}
}

func TestParseSARIFFallback(t *testing.T) {
	raw := []byte(`{
	  "version":"2.1.0",
	  "runs":[{
	    "tool":{"driver":{"rules":[{"id":"shannon/xss","shortDescription":{"text":"Cross-Site Scripting"}}]}},
	    "results":[{
	      "ruleId":"shannon/xss","level":"error",
	      "message":{"text":"Reflected XSS","markdown":"proof"},
	      "properties":{"findingId":"XSS-01","status":"exploited"},
	      "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/app.ts"}}}],
	      "webRequest":{"method":"GET","target":"https://app.example.test/search?q=x"}
	    }]
	  }]
	}`)
	_, findings, assets, err := ParseSARIF(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].ExternalID != "XSS-01" || len(assets) != 1 {
		t.Fatalf("findings=%+v assets=%+v", findings, assets)
	}
}

func TestParseReconMarkdownExtractsEndpointInventory(t *testing.T) {
	raw := `## 4. API Endpoint Inventory

| Method | Endpoint Path | Required Role | Object ID Parameters | Authorization Mechanism | Description & Code Pointer |
| --- | --- | --- | --- | --- | --- |
| GET | /api/users | authenticated | user_id | session | Lists users (api/users.go:12) |
| POST | https://app.example.test/api/admin | admin | none | role | Mutates settings |

## 5. Potential Input Vectors`
	assets := ParseReconMarkdown("https://app.example.test", raw)
	if len(assets) != 2 {
		t.Fatalf("assets: %+v", assets)
	}
	if assets[0].Method == "" || assets[0].Port != 443 || assets[0].Domain != "app.example.test" {
		t.Fatalf("asset normalization: %+v", assets[0])
	}
	if !strings.Contains(assets[0].Value, "/api/") && !strings.Contains(assets[1].Value, "/api/") {
		t.Fatalf("expected resolved API paths: %+v", assets)
	}
}

func TestAdapterCreatesOfficialWorkerAndRedactsCredentials(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	workspaces := filepath.Join(root, "workspaces")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"name":"test-app"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaces, 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	client := NewWithRunner(Config{
		WorkspaceRoot: workspaces, RepoRoot: repo, ComposeFile: "/tmp/compose.yml",
		APIKey: "test-secret", Image: "keygraph/shannon:latest",
		BaseURL:        "https://llm.example.test/v1",
		Model:          "anthropic:claude-3-5-sonnet-latest",
		FallbackModel:  "openai:gpt-4o-mini",
		HostOverrides:  map[string]string{"app.example.test": "192.0.2.44"},
		CommandTimeout: time.Second,
	}, runner)
	exploit := true
	auth := &Authentication{
		LoginType: "form", LoginURL: "https://app.example.test/login",
		Credentials:      Credentials{Username: "tester", Password: "supersecret"},
		SuccessCondition: &SuccessCondition{Type: "url_contains", Value: "/dashboard"},
	}
	task, err := client.CreateTask(t.Context(), TaskRequest{
		Name: "Smoke", TargetURL: "https://app.example.test", Repository: ".",
		Goal: "Test the application.", Exploit: &exploit, Authentication: auth,
		AgentTimeoutHours: 3, MaxConcurrency: 2,
		Report: ReportOptions{MinSeverity: "low"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.ContainerID != "container-123" || task.WorkflowID == "" || task.TaskQueue == "" {
		t.Fatalf("task: %+v", task)
	}
	safe := client.SafeConfig(*task)
	if !strings.Contains(strings.ToLower(safe["authentication"].(map[string]any)["credentials"].(map[string]any)["password"].(string)), "redacted") {
		t.Fatalf("password was not redacted: %#v", safe)
	}
	var runArgs []string
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "run" {
			runArgs = call
		}
	}
	joined := strings.Join(runArgs, " ")
	if !strings.Contains(joined, "keygraph/shannon:latest") ||
		!strings.Contains(joined, "apps/worker/dist/temporal/worker.js") ||
		!strings.Contains(joined, "/app/models.json:ro") ||
		!strings.Contains(joined, "SHANNON_AI_MODEL=anthropic:claude-3-5-sonnet-latest") ||
		!strings.Contains(joined, "SHANNON_AGENT_TIMEOUT_HOURS=3") ||
		!strings.Contains(joined, "SHANNON_MAX_CONCURRENCY=2") ||
		!strings.Contains(joined, "--add-host app.example.test:192.0.2.44") ||
		strings.Contains(joined, "secret") {
		t.Fatalf("docker run args: %v", runArgs)
	}
	if got, err := client.resolveModel("acme:model-x"); err != nil || got != "acme:model-x" {
		t.Fatalf("arbitrary provider/model rejected: %q %v", got, err)
	}
	if got, err := client.resolveModel("surplus:deepseek-v4.1-flash-1017"); err != nil || got != "surplus:deepseek-v4.1-flash-1017" {
		t.Fatalf("legacy Surplus config rejected: %q %v", got, err)
	}
	if _, err := client.resolveModel("anthropic:"); err == nil {
		t.Fatal("malformed provider/model was accepted")
	}
	modelsPath := filepath.Join(workspaces, task.Workspace, ".shannon", "models.json")
	modelsRaw, err := os.ReadFile(modelsPath)
	if err != nil {
		t.Fatal(err)
	}
	modelsText := string(modelsRaw)
	if !strings.Contains(modelsText, "https://llm.example.test/v1") ||
		!strings.Contains(modelsText, "claude-3-5-sonnet-latest") ||
		!strings.Contains(modelsText, "gpt-4o-mini") ||
		!strings.Contains(modelsText, "anthropic-messages") ||
		strings.Contains(modelsText, "glm-5.3") ||
		strings.Contains(modelsText, "opencode") {
		t.Fatalf("unexpected models config: %s", modelsRaw)
	}
}

func TestNewDefaultsAreProviderNeutral(t *testing.T) {
	client := NewWithRunner(Config{}, &fakeRunner{})
	if client.cfg.BaseURL != "https://api.openai.com/v1" {
		t.Fatalf("baseURL=%q", client.cfg.BaseURL)
	}
	if client.cfg.Model != "openai:gpt-4o-mini" || client.cfg.FallbackModel != client.cfg.Model {
		t.Fatalf("models=%q/%q", client.cfg.Model, client.cfg.FallbackModel)
	}
}

func TestTaskDefaultsDeferToNativeTimeout(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	workspaces := filepath.Join(root, "workspaces")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaces, 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	client := NewWithRunner(Config{
		WorkspaceRoot: workspaces, RepoRoot: root, APIKey: "test-secret",
	}, runner)
	task, err := client.CreateTask(t.Context(), TaskRequest{
		TargetURL: "https://app.example.test", Repository: "source",
		Goal: "Assess the application.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.AgentTimeoutHours != 0 {
		t.Fatalf("defaults: timeout=%d, want 0 (native)", task.AgentTimeoutHours)
	}
	var runArgs []string
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "run" {
			runArgs = call
		}
	}
	joined := strings.Join(runArgs, " ")
	if strings.Contains(joined, "SHANNON_AGENT_TIMEOUT_HOURS=") {
		t.Fatalf("native timeout should not be overridden: %v", runArgs)
	}
}

func TestLaunchAllowsNativeLimitsAndSpecialText(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	workspaces := filepath.Join(root, "workspaces")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaces, 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	client := NewWithRunner(Config{WorkspaceRoot: workspaces, RepoRoot: repo, APIKey: "secret"}, runner)
	exploit := false
	task, err := client.CreateTask(t.Context(), TaskRequest{
		TargetURL: "https://app.example.test", Repository: ".",
		Description: "staging <script> environment", Goal: "Assess <script> and ../paths.",
		RulesOfEngagement: "Use standard rules; <script> text is allowed by the upstream schema.",
		Report:            ReportOptions{Guidance: "Include <x> context."},
		Rules:             Rules{Focus: []Rule{{Type: "url_path", Value: "/api/<x>"}}},
		Exploit:           &exploit,
		// Zero means pass no override so Shannon uses its native defaults.
		AgentTimeoutHours: 0, MaxConcurrency: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.AgentTimeoutHours != 0 || task.MaxConcurrency != 0 {
		t.Fatalf("native settings were rewritten: %+v", task)
	}
	var runArgs []string
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "run" {
			runArgs = call
		}
	}
	joined := strings.Join(runArgs, " ")
	if strings.Contains(joined, "SHANNON_AGENT_TIMEOUT_HOURS=") ||
		strings.Contains(joined, "SHANNON_MAX_CONCURRENCY=") {
		t.Fatalf("native defaults should not be overridden: %v", runArgs)
	}
}

func TestUpdateConfigAppliesResumeSettings(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	client := NewWithRunner(Config{
		WorkspaceRoot: root, RepoRoot: root, APIKey: "x",
		Model: "surplus:deepseek-v4.1-flash-1017",
	}, &fakeRunner{})
	task := Task{
		ID: "orbitscale-update-abc", Workspace: "orbitscale-update-abc",
		Model: "surplus:deepseek-v4.1-flash-1017", AgentTimeoutHours: 12,
		MaxConcurrency: 4,
		TargetURL:      "https://app.example.test", Repository: "source",
	}
	if err := os.MkdirAll(filepath.Join(root, task.Workspace), 0o755); err != nil {
		t.Fatal(err)
	}
	exploit := false
	agentic := true
	if err := client.WriteConfig(&task, TaskRequest{
		TargetURL: "https://app.example.test", Repository: "source",
		Goal: "Assess the target.", Exploit: &exploit,
	}); err != nil {
		t.Fatal(err)
	}
	if err := client.UpdateConfig(&task, TaskRequest{
		TargetURL: "https://app.example.test", Repository: "source",
		Goal: "Resume the target.", Exploit: &agentic, AgenticSAST: &agentic,
		Model: "surplus:deepseek-v4.1-flash-1017", AgentTimeoutHours: 3,
		MaxConcurrency: 2,
		Report:         ReportOptions{MinSeverity: "high", MinConfidence: "medium", SARIF: &agentic},
	}); err != nil {
		t.Fatal(err)
	}
	if task.Model != "surplus:deepseek-v4.1-flash-1017" || task.AgentTimeoutHours != 3 ||
		task.MaxConcurrency != 2 {
		t.Fatalf("task settings were not updated: %+v", task)
	}
	safe := client.SafeConfig(task)
	if safe["exploit"] != "true" || safe["description"] != "Resume the target." {
		t.Fatalf("safe config=%+v", safe)
	}
	agenticConfig := asMap(safe["agentic_sast"])
	if agenticConfig["enabled"] != "true" {
		t.Fatalf("agentic_sast=%+v", agenticConfig)
	}
	report := asMap(safe["report"])
	if report["min_severity"] != "high" || report["min_confidence"] != "medium" {
		t.Fatalf("report config=%+v", report)
	}
}

func TestStatusFailsOrphanedRunningWorkspace(t *testing.T) {
	root := t.TempDir()
	workspace := "orbitscale-stale-abc"
	ws := filepath.Join(root, workspace)
	if err := os.MkdirAll(filepath.Join(ws, ".shannon"), 0o755); err != nil {
		t.Fatal(err)
	}
	session := `{"session":{"status":"in-progress"},"metrics":{"total_duration_ms":0,"total_agent_duration_ms":2300000,"total_operational_duration_ms":1000,"agents":{"recon":{"status":"success","total_input_tokens":10,"total_output_tokens":2}}}}`
	if err := os.WriteFile(filepath.Join(ws, ".shannon", "session.json"), []byte(session), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, scriptedRunner{fn: func(args ...string) (string, error) {
		switch {
		case args[0] == "exec" && containsArg(args, "describe"):
			return "", errors.New("workflow not found")
		case args[0] == "exec" && containsArg(args, "list"):
			return "", nil
		case args[0] == "inspect":
			return "exited 137", nil
		default:
			return "", nil
		}
	}})
	status, err := client.Status(t.Context(), Task{
		Workspace: workspace, WorkflowID: "missing-workflow", ContainerID: "dead-worker",
	})
	if err != nil {
		t.Fatal(err)
	}
	if status.Status != "failed" || status.Running {
		t.Fatalf("stale workspace status=%+v", status)
	}
	if status.ElapsedMS != 2_301_000 {
		t.Fatalf("elapsed=%d", status.ElapsedMS)
	}
	if len(status.Runs) != 1 || status.Runs[0].Status != "completed" {
		t.Fatalf("run status was not normalized: %+v", status.Runs)
	}
	if !strings.Contains(status.FailureMessage, "exit code 137") {
		t.Fatalf("failure=%q", status.FailureMessage)
	}
}

func TestTemporalCompletedDoesNotEraseSessionFailure(t *testing.T) {
	status := Status{Status: "failed", Running: false}
	applyTemporalStatus(&status, "Status COMPLETED\n")
	if status.Status != "failed" || status.Running {
		t.Fatalf("temporal completion erased session failure: %+v", status)
	}
	status = Status{Status: "failed", Running: false}
	applyTemporalListStatus(&status, "COMPLETED workflow-id start end\n")
	if status.Status != "failed" || status.Running {
		t.Fatalf("temporal list completion erased session failure: %+v", status)
	}
}

func TestResumeClearsPreviousStartupError(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	workspace := "orbitscale-retry-abc"
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	internal := filepath.Join(root, workspace, ".shannon")
	if err := os.MkdirAll(internal, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, workspace, "config.yaml"), []byte("exploit: \"true\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	startupError := filepath.Join(internal, startupErrorFilename)
	if err := os.WriteFile(startupError, []byte(`{"message":"model authentication failed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, &fakeRunner{})
	task := Task{
		ID: workspace, Workspace: workspace, WorkflowID: "old-workflow",
		TargetURL: "https://app.example.test", Repository: "source",
	}
	before, err := client.Status(t.Context(), task)
	if err != nil {
		t.Fatal(err)
	}
	if before.Status != "failed" || !strings.Contains(before.FailureMessage, "authentication") {
		t.Fatalf("expected persisted startup failure before retry: %+v", before)
	}
	updated, err := client.Resume(t.Context(), task)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(startupError); !os.IsNotExist(err) {
		t.Fatalf("stale startup error was not cleared before retry: %v", err)
	}
	after, err := client.Status(t.Context(), *updated)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status == "failed" && strings.Contains(after.FailureMessage, "authentication") {
		t.Fatalf("stale startup failure survived a successful retry launch: %+v", after)
	}
}

func TestValidateTaskRejectsURLOnlyAndNonSourceRepositoryBeforeRuntime(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	workspaces := filepath.Join(root, "workspaces")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# URL only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaces, 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	client := NewWithRunner(Config{
		WorkspaceRoot: workspaces, RepoRoot: root, APIKey: "test-secret",
	}, runner)
	req := TaskRequest{
		TargetURL: "https://app.example.test", Repository: "source",
		Goal: "Assess the application.",
	}
	if err := client.ValidateTask(req); err == nil || !strings.Contains(err.Error(), "source code") {
		t.Fatalf("README-only repository validation error=%v", err)
	}
	if _, err := client.CreateTask(t.Context(), req); err == nil {
		t.Fatal("README-only repository started a task")
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runtime was contacted before source validation: %v", runner.calls)
	}
}

func TestValidateTaskMatchesShannonConfigSchema(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, &fakeRunner{})
	base := TaskRequest{TargetURL: "https://app.example.test", Repository: "source", Goal: "Assess."}
	cases := []struct {
		name string
		req  TaskRequest
		want string
	}{
		{"auth success condition", TaskRequest{TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: base.Goal, Authentication: &Authentication{
				LoginType: "form", LoginURL: "https://app.example.test/login",
				Credentials: Credentials{Username: "tester"},
			}}, "success_condition"},
		{"unsupported rule type", TaskRequest{TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: base.Goal, Rules: Rules{Focus: []Rule{{Type: "bogus", Value: "x"}}}}, "unsupported Shannon rule type"},
		{"invalid report severity", TaskRequest{TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: base.Goal, Report: ReportOptions{MinSeverity: "nope"}}, "min_severity"},
		{"negative timeout", TaskRequest{TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: base.Goal, AgentTimeoutHours: -1}, "agent_timeout_hours"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := client.ValidateTask(test.req)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v want substring %q", err, test.want)
			}
		})
	}
	// Text that upstream accepts is not rejected by Orbitscale-specific
	// content filters; upstream schema ceilings remain enforced.
	special := TaskRequest{
		TargetURL: base.TargetURL, Repository: base.Repository,
		Goal: "Assess <script> and ../paths.", Description: "environment <x>",
		RulesOfEngagement: "Use <standard> rules.",
		Report:            ReportOptions{Guidance: "Include <x> context."},
	}
	if err := client.ValidateTask(special); err != nil {
		t.Fatalf("upstream-valid special text was rejected: %v", err)
	}
	for name, req := range map[string]TaskRequest{
		"description cap": {TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: strings.Repeat("g", maxDescriptionChars+1)},
		"rules cap": {TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: base.Goal, RulesOfEngagement: strings.Repeat("r", maxRulesChars+1)},
		"guidance cap": {TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: base.Goal, Report: ReportOptions{Guidance: strings.Repeat("x", maxReportGuidance+1)}},
		"timeout cap": {TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: base.Goal, AgentTimeoutHours: 13},
		"concurrency cap": {TargetURL: base.TargetURL, Repository: base.Repository,
			Goal: base.Goal, MaxConcurrency: 7},
	} {
		if err := client.ValidateTask(req); err == nil {
			t.Fatalf("%s: upstream-invalid request was accepted", name)
		}
	}
}

func TestTaskConfigOmitsEmptyOptionalSchemaFields(t *testing.T) {
	raw, err := MarshalConfigForTest(TaskRequest{TargetURL: "https://app.example.test", Repository: "source"})
	if err != nil {
		t.Fatal(err)
	}
	rendered := string(raw)
	if strings.Contains(rendered, "rules_of_engagement:") || strings.Contains(rendered, "description:") {
		t.Fatalf("empty optional fields should be omitted from Shannon config:\n%s", rendered)
	}
}

func TestSafeConfigRedactsNestedCredentialsAndHeaderRules(t *testing.T) {
	root := t.TempDir()
	workspace := "orbitscale-redact-abc"
	configPath := filepath.Join(root, workspace, "config.yaml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatal(err)
	}
	raw := `authentication:
  login_type: form
  credentials:
    username: tester
    password: supersecret
rules:
  focus:
    - type: header
      value: "Authorization: Bearer topsecret"
`
	if err := os.WriteFile(configPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, &fakeRunner{})
	safe := client.SafeConfig(Task{Workspace: workspace})
	rendered := strings.ToLower(strings.TrimSpace(string(mustJSON(t, safe))))
	if strings.Contains(rendered, "supersecret") || strings.Contains(rendered, "topsecret") ||
		!strings.Contains(rendered, "[redacted]") {
		t.Fatalf("safe config leaked credentials: %s", rendered)
	}
}

func TestUpdateConfigPreservesEnvironmentDescription(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	workspace := "orbitscale-update-abc"
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, workspace, "config.yaml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`description: |-
  Old goal

  Environment: staging
exploit: "true"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, &fakeRunner{})
	task := Task{
		Workspace: workspace, TargetURL: "https://app.example.test", Repository: "source",
		Description: "staging", Goal: "Old goal",
	}
	if err := client.UpdateConfig(&task, TaskRequest{Goal: "New goal"}); err != nil {
		t.Fatal(err)
	}
	safe := client.SafeConfig(task)
	description, _ := safe["description"].(string)
	if !strings.Contains(description, "New goal") || !strings.Contains(description, "Environment: staging") {
		t.Fatalf("updated description=%q", description)
	}
}

func TestUpdateConfigDescriptionOnlyUpdatesConfig(t *testing.T) {
	root := t.TempDir()
	workspace := "orbitscale-desc-abc"
	configPath := filepath.Join(root, workspace, "config.yaml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("description: |-\n  Old goal\n\n  Environment: old env\nexploit: \"true\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, &fakeRunner{})
	task := Task{
		Workspace: workspace, TargetURL: "https://app.example.test", Repository: "source",
		Description: "old env", Goal: "Old goal",
	}
	if err := client.UpdateConfig(&task, TaskRequest{Description: "new environment description"}); err != nil {
		t.Fatal(err)
	}
	safe := client.SafeConfig(task)
	description, _ := safe["description"].(string)
	if !strings.Contains(description, "Old goal") || !strings.Contains(description, "new environment description") {
		t.Fatalf("description-only update did not apply: %q", description)
	}
	if task.Description != "new environment description" {
		t.Fatalf("task description not updated: %+v", task)
	}
}

func TestPublicErrorRedactsBackendAndCredentialValues(t *testing.T) {
	root := t.TempDir()
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, &fakeRunner{})
	got := client.PublicError(errors.New("docker exec shannon-temporal:7233 password=hunter2 Authorization: Bearer target-token Cookie: sid=secret " + root))
	if strings.Contains(got, "shannon-temporal:7233") || strings.Contains(got, "hunter2") ||
		strings.Contains(got, "target-token") || strings.Contains(got, "sid=secret") ||
		strings.Contains(got, root) {
		t.Fatalf("public error leaked backend details: %s", got)
	}
}

func TestCancelReportsWorkflowCancellationFailure(t *testing.T) {
	root := t.TempDir()
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, scriptedRunner{fn: func(args ...string) (string, error) {
		if args[0] == "exec" && containsArg(args, "cancel") {
			return "", errors.New("temporal unavailable")
		}
		return "", nil
	}})
	result, err := client.Cancel(t.Context(), Task{WorkflowID: "workflow", ContainerID: "worker"})
	if err == nil || result["cancelled"] != false {
		t.Fatalf("cancel result=%v err=%v", result, err)
	}
}

func containsArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestHostAllowedAndOptionsDoNotLeakRoot(t *testing.T) {
	if !HostAllowed("example.test", "https://api.example.test/login") {
		t.Fatal("subdomain should be allowed")
	}
	if HostAllowed("example.test", "https://evilexample.test") {
		t.Fatal("suffix without dot boundary should be rejected")
	}
	root := t.TempDir()
	client := NewWithRunner(Config{WorkspaceRoot: root, RepoRoot: root, APIKey: "x"}, &fakeRunner{})
	options := client.Options(t.Context(), "")
	if _, ok := options["repository"]; ok {
		t.Fatal("options leaked the server repository path")
	}
	sanitized := client.sanitizeLog("Connecting to Temporal at shannon-temporal:7233\nSHANNON_AI_API_KEY=inf_secret\n" + root)
	if strings.Contains(sanitized, "shannon-temporal:7233") ||
		strings.Contains(sanitized, "inf_secret") ||
		strings.Contains(sanitized, root) {
		t.Fatalf("log leaked backend details: %s", sanitized)
	}
}

// TestLiveWorkspace exercises the real Docker/Temporal adapter against a live
// Shannon workspace. It is opt-in so normal CI never depends on a local daemon.
func TestLiveWorkspace(t *testing.T) {
	workspace := os.Getenv("ORBITSCALE_SHANNON_LIVE_WORKSPACE")
	targetURL := os.Getenv("ORBITSCALE_SHANNON_LIVE_TARGET_URL")
	if workspace == "" || targetURL == "" {
		t.Skip("set ORBITSCALE_SHANNON_LIVE_WORKSPACE, ORBITSCALE_SHANNON_LIVE_WORKSPACE_ROOT, ORBITSCALE_SHANNON_LIVE_REPO_ROOT, ORBITSCALE_SHANNON_LIVE_TARGET_URL, and ORBITSCALE_SHANNON_LIVE_WORKFLOW_ID")
	}
	client := New(Config{
		WorkspaceRoot:     os.Getenv("ORBITSCALE_SHANNON_LIVE_WORKSPACE_ROOT"),
		RepoRoot:          os.Getenv("ORBITSCALE_SHANNON_LIVE_REPO_ROOT"),
		TemporalContainer: firstNonEmpty(os.Getenv("ORBITSCALE_SHANNON_TEMPORAL_CONTAINER"), "shannon-temporal"),
		APIKey:            "live-adapter-test",
		CommandTimeout:    20 * time.Second,
	})
	task := Task{
		ID: workspace, Workspace: workspace,
		WorkflowID: os.Getenv("ORBITSCALE_SHANNON_LIVE_WORKFLOW_ID"),
		TargetURL:  targetURL, Repository: ".",
	}
	status, err := client.Status(t.Context(), task)
	if err != nil {
		t.Fatal(err)
	}
	if status.Status == "" {
		t.Fatal("empty live status")
	}
	bundle, err := client.Artifacts(task)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := client.Detail(t.Context(), task)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detail.Activity, "shannon-temporal:7233") ||
		strings.Contains(detail.Activity, "127.0.0.1:7233") {
		t.Fatal("detail activity leaked the Temporal backend address")
	}
	t.Logf("workspace=%s status=%s running=%t assets=%d findings=%d activity_bytes=%d",
		workspace, status.Status, status.Running, len(bundle.Assets), len(bundle.Findings), len(detail.Activity))
}

func TestValidationOnlyWorkerFlagsAndClearAuthentication(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	workspaces := filepath.Join(root, "workspaces")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaces, 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	client := NewWithRunner(Config{
		WorkspaceRoot: workspaces, RepoRoot: root, APIKey: "test-secret",
	}, runner)
	auth := &Authentication{
		LoginType: "form", LoginURL: "https://app.example.test/login",
		Credentials:      Credentials{Username: "tester", Password: "supersecret"},
		SuccessCondition: &SuccessCondition{Type: "url_contains", Value: "/dashboard"},
	}
	task, err := client.CreateTask(t.Context(), TaskRequest{
		TargetURL: "https://app.example.test", Repository: "source",
		Goal: "Validate model only.", Authentication: auth, ValidateModel: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !task.ValidateModel || task.ValidateAuth {
		t.Fatalf("validation flags not persisted: %+v", task)
	}
	lastRun := func() []string {
		var args []string
		for _, call := range runner.calls {
			if len(call) > 0 && call[0] == "run" {
				args = call
			}
		}
		return args
	}
	if args := lastRun(); !containsArg(args, "--validate-model") || containsArg(args, "--validate-auth") {
		t.Fatalf("model validation flags missing: %v", args)
	}
	if _, err := client.StartValidation(t.Context(), *task, "auth"); err != nil {
		t.Fatal(err)
	}
	if args := lastRun(); !containsArg(args, "--validate-auth") || containsArg(args, "--validate-model") {
		t.Fatalf("auth validation flags missing: %v", args)
	}
	if _, err := client.StartValidation(t.Context(), *task, "invalid"); err == nil {
		t.Fatal("invalid validation mode was accepted")
	}
	if err := client.UpdateConfig(task, TaskRequest{
		TargetURL: "https://app.example.test", Repository: "source",
		ClearAuthentication: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, exists := client.SafeConfig(*task)["authentication"]; exists {
		t.Fatal("clear_authentication did not remove stored credentials")
	}
	if err := client.ValidateTask(TaskRequest{
		TargetURL: "https://app.example.test", Repository: "source",
		ValidateAuth: true, ValidateModel: true, Authentication: auth,
	}); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("combined validation flags err=%v", err)
	}
}

func TestAdapterPassesFrameworkProxyToWorker(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "source")
	workspaces := filepath.Join(root, "workspaces")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"name":"test-app"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaces, 0o755); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "proxy-ca.pem")
	if err := os.WriteFile(ca, []byte("test-ca"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	client := NewWithRunner(Config{
		WorkspaceRoot: workspaces, RepoRoot: repo, APIKey: "test-secret",
		FrameworkProxy: "http://127.0.0.1:8890", FrameworkProxyCA: ca,
		CommandTimeout: time.Second,
	}, runner)
	if _, err := client.CreateTask(t.Context(), TaskRequest{
		TargetURL: "https://app.example.test", Repository: ".", Goal: "Test the application.",
	}); err != nil {
		t.Fatal(err)
	}
	var runArgs []string
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "run" {
			runArgs = call
		}
	}
	joined := strings.Join(runArgs, " ")
	for _, want := range []string{
		"HTTP_PROXY=http://127.0.0.1:8890",
		"HTTPS_PROXY=http://127.0.0.1:8890",
		"NO_PROXY=localhost,127.0.0.1,::1",
		ca + ":/app/.orbitscale-framework-proxy-ca.pem:ro",
		"SSL_CERT_FILE=/app/.orbitscale-framework-proxy-ca.pem",
		"NODE_EXTRA_CA_CERTS=/app/.orbitscale-framework-proxy-ca.pem",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("worker args missing %q: %v", want, runArgs)
		}
	}
}
