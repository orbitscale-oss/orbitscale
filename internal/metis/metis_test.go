package metis

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func fakeMetisScript() string {
	return `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "Metis 2.1.0-fake"
  exit 0
fi
if [ "$1" = "--help" ]; then
  echo "Metis fake help"
  exit 0
fi
stdin=$(cat)
{
  echo "ARGS:$*"
  echo "STDIN:$stdin"
  echo "KEY:$OPENAI_API_KEY"
  echo "PWD:$PWD"
} >> "$FAKE_CAPTURE"
if [ "$FAKE_FAIL" = "1" ]; then
  echo "Error: simulated failure"
  exit 0
fi
trace=""
prev=""
for token in "$@"; do
  if [ "$prev" = "--log-workflow-debug-path" ]; then
    trace="$token"
  fi
  prev="$token"
done
set -- $stdin
prev=""
for token in "$@"; do
  if [ "$prev" = "--output-file" ]; then
    mkdir -p "$(dirname "$token")"
    case "$token" in
      *.json)
        printf '%s' '{"reviews":[{"file":"src/main.go","reviews":[{"id":"finding-1","issue":"Reflected XSS","line_number":3,"severity":"HIGH","cwe":"CWE-79","reasoning":"user input reaches HTML","mitigation":"escape output","confidence":0.95}]}]}' > "$token"
        ;;
      *.sarif)
        printf '%s' '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Metis"}},"results":[]}]}' > "$token"
        ;;
      *.html)
        printf '%s' '<html><body>Metis report</body></html>' > "$token"
        ;;
      *.csv)
        printf '%s' 'File,Line,Severity
src/main.go,3,HIGH
' > "$token"
        ;;
    esac
  fi
  prev="$token"
done
if [ -n "$trace" ]; then
  mkdir -p "$(dirname "$trace")"
  cat > "$trace" <<'TRACE'
{"v":1,"record":"span.start","span_id":"s1","kind":"stage","name":"review","ts":"2026-01-01T00:00:00Z","explanation":"Review started","attributes":{"event":"execution_stage_start"}}
{"v":1,"record":"event","span_id":"s1","name":"usage","ts":"2026-01-01T00:00:01Z","explanation":"Model usage recorded","attributes":{"input_tokens":10,"output_tokens":5,"total_tokens":15,"model":"deepseek-v4.1-flash-1017"}}
TRACE
fi
case "$stdin" in
  *SLOW*) sleep 3 ;;
esac
echo "Metis run complete"
`
}

func writeFakeMetis(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "metis-fake")
	if err := os.WriteFile(path, []byte(fakeMetisScript()), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func testConfig(t *testing.T, binary string, capture string) Config {
	t.Helper()
	root := t.TempDir()
	repoRoot := filepath.Join(root, "repos")
	workspaceRoot := filepath.Join(root, "workspaces")
	if err := os.MkdirAll(repoRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaceRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	return Config{
		Binary: binary, RepoRoot: repoRoot, WorkspaceRoot: workspaceRoot,
		Model: "deepseek-v4.1-flash-1017", BaseURL: "https://api.surplusintelligence.ai/v1",
		APIKey: "metis-secret-token", EmbeddingModel: "text-embedding-3-large",
		EmbeddingBaseURL: "https://api.surplusintelligence.ai/v1",
		Backend:          "chroma", Checkpoints: true,
		Formats: []string{"json", "sarif", "html", "csv"}, LogLevel: "ERROR",
		ExtraEnv: []string{"FAKE_CAPTURE=" + capture},
	}
}

func TestRenderConfigDefaultAndIndexMode(t *testing.T) {
	cfg := Config{Checkpoints: true}
	raw, err := RenderConfig(cfg, CommandOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	provider := parsed["llm_provider"].(map[string]any)
	if provider["name"] != "openai" || provider["model"] != DefaultModel ||
		provider["base_url"] != DefaultBaseURL {
		t.Fatalf("provider=%+v", provider)
	}
	embedding := parsed["embedding_provider"].(map[string]any)
	if embedding["code_embedding_model"] != DefaultEmbeddingModel || embedding["base_url"] != DefaultBaseURL {
		t.Fatalf("embedding=%+v", embedding)
	}
	engine := parsed["metis_engine"].(map[string]any)
	if engine["review_checkpoints"] != true {
		t.Fatalf("checkpoints=%v", engine["review_checkpoints"])
	}
	stages := engine["execution"].(map[string]any)["stages"].(map[string]any)
	initNodes := stages["initialize"].(map[string]any)["nodes"].(map[string]any)
	if _, ok := initNodes["index"]; ok {
		t.Fatalf("review config unexpectedly selects index: %+v", initNodes)
	}
	for _, stage := range []string{"review", "triage"} {
		resultNode := stages[stage].(map[string]any)["nodes"].(map[string]any)["result"].(map[string]any)
		formats, _ := resultNode["formats"].([]any)
		if len(formats) != 1 || formats[0] != "sarif" {
			t.Fatalf("%s result formats=%+v", stage, resultNode["formats"])
		}
	}
	queryDefaults := parsed["query"].(map[string]any)
	if floatVal(queryDefaults["temperature"]) != 0 || int64Val(queryDefaults["max_tokens"]) != 5000 ||
		int64Val(queryDefaults["similarity_top_k"]) != 5 {
		t.Fatalf("query defaults=%+v", queryDefaults)
	}
	indexRaw, err := RenderConfig(cfg, CommandOptions{MaxWorkers: 64, MaxTokenLength: 10_000_000}, true)
	if err != nil {
		t.Fatal(err)
	}
	var indexParsed map[string]any
	if err := yaml.Unmarshal(indexRaw, &indexParsed); err != nil {
		t.Fatal(err)
	}
	indexEngine := indexParsed["metis_engine"].(map[string]any)
	if indexEngine["max_workers"] != 64 || indexEngine["max_token_length"] != 10_000_000 {
		t.Fatalf("no-cap engine settings lost: %+v", indexEngine)
	}
	indexNodes := indexEngine["execution"].(map[string]any)["stages"].(map[string]any)["initialize"].(map[string]any)["nodes"].(map[string]any)
	if _, ok := indexNodes["index"]; !ok {
		t.Fatalf("index mode missing index node: %+v", indexNodes)
	}
	temp := 1.25
	topK := 1000
	maxTokens := 10_000_000
	raw, err = RenderConfig(cfg, CommandOptions{
		Model: "model-override", ReasoningEffort: "xhigh", Temperature: &temp,
		MaxTokens: &maxTokens, SimilarityTopK: &topK,
		Checkpoints: boolPtr(false),
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	var custom map[string]any
	if err := yaml.Unmarshal(raw, &custom); err != nil {
		t.Fatal(err)
	}
	if custom["llm_provider"].(map[string]any)["model"] != "model-override" ||
		custom["query"].(map[string]any)["max_tokens"] != 10_000_000 ||
		custom["query"].(map[string]any)["similarity_top_k"] != 1000 ||
		custom["metis_engine"].(map[string]any)["review_checkpoints"] != false {
		t.Fatalf("custom config=%+v", custom)
	}
}

func boolPtr(value bool) *bool { return &value }

func TestConfigFromEnvNeutralDefaultsAndOverrides(t *testing.T) {
	for _, key := range []string{
		"ORBITSCALE_METIS_BASE_URL", "ORBITSCALE_METIS_MODEL",
		"ORBITSCALE_METIS_EMBEDDING_MODEL", "ORBITSCALE_METIS_EMBEDDING_BASE_URL",
	} {
		t.Setenv(key, "")
	}
	cfg := ConfigFromEnv()
	if cfg.BaseURL != "https://api.openai.com/v1" || cfg.Model != "gpt-4o-mini" ||
		cfg.EmbeddingBaseURL != "https://api.openai.com/v1" {
		t.Fatalf("neutral defaults=%+v", cfg)
	}
	t.Setenv("ORBITSCALE_METIS_BASE_URL", "https://llm.example.test/v1")
	t.Setenv("ORBITSCALE_METIS_MODEL", "custom-model")
	override := ConfigFromEnv()
	if override.BaseURL != "https://llm.example.test/v1" || override.Model != "custom-model" {
		t.Fatalf("override config=%+v", override)
	}
}

func TestResolveOptionsAllFlagsAndCommands(t *testing.T) {
	cfg := Config{
		Model: "deepseek-v4.1-flash-1017", BaseURL: "https://api.surplusintelligence.ai/v1",
		Backend: "chroma", Checkpoints: true,
		Formats:  []string{"json", "sarif", "html", "csv"},
		LogLevel: "ERROR",
	}
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	repoRoot := filepath.Join(workspace, "repo")
	if err := os.MkdirAll(repoRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	commands := []string{"init", "index", "review_code", "review_dir", "review_file", "review_patch", "update", "ask", "triage", "help", "version", "graph"}
	for _, command := range commands {
		req := RunRequest{TaskID: "task-1", OrgID: "org-1", Workspace: workspace, Command: command, RunID: "run-1"}
		req.Options = CommandOptions{
			ProjectSchema: "schema-x", ChromaDir: "custom/chroma", QdrantURL: "http://localhost:6333",
			Backend: "qdrant", LogFile: "logs/custom.log", LogLevel: "debug",
			LogWorkflowDebugDir: "traces/custom.ndjson", CustomPromptContent: "focus on auth",
			Verbose: true, Triage: true, IncludeTriaged: true,
			OutputFile: []string{"custom/out.json"}, OutputFiles: []string{"custom/out.csv"},
			Formats:    []string{"json", "sarif", "html", "csv"},
			MaxWorkers: 64, MaxTokenLength: 10_000_000,
			ReasoningEffort: "xhigh",
		}
		switch command {
		case "review_dir":
			req.Options.Target = "src"
		case "review_file":
			req.Options.Target = "src/main.go"
		case "review_patch":
			req.Options.Patch = "diff --git a/x b/x\n"
			req.Options.PatchName = "security fix.diff"
		case "update":
			req.Options.Target = "patches/changes.diff"
		case "ask":
			req.Options.Target = "what does auth do?\nExplain"
		case "triage":
			req.Options.Target = "artifacts/findings.json"
		}
		resolved, err := ResolveOptions(cfg, req, workspace, repoRoot)
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		joined := strings.Join(resolved.GlobalArgs, " ")
		for _, expected := range []string{
			"--config ", "--codebase-path ", "--backend qdrant", "--project-schema schema-x",
			"--chroma-dir ", "--qdrant-url http://localhost:6333", "--log-level DEBUG",
			"--log-workflow-debug-path ", "--custom-prompt ", "--verbose", "--triage",
			"--include-triaged", "--output-file ", "--output-files ",
		} {
			if !strings.Contains(joined, expected) {
				t.Fatalf("%s missing %q in %v", command, expected, resolved.GlobalArgs)
			}
		}
		if !strings.HasPrefix(resolved.ChromaDir, workspace) || !strings.HasPrefix(resolved.TracePath, workspace) {
			t.Fatalf("%s paths not workspace confined: chroma=%s trace=%s", command, resolved.ChromaDir, resolved.TracePath)
		}
		if command == "ask" && resolved.Options.Target != "" {
			// ask stores question, not target
		}
		if command == "review_file" && resolved.Options.Target != "src/main.go" {
			t.Fatalf("review_file target=%q", resolved.Options.Target)
		}
		if command == "review_patch" && resolved.Options.Target != "patches/security-fix.diff" {
			t.Fatalf("review_patch upload target=%q", resolved.Options.Target)
		}
	}
	// Every interactive command line must parse cleanly with quoting.
	for _, tc := range []struct {
		cmd, target, question string
		outputs               []string
		want                  string
	}{
		{"review_file", "path with space.go", "", []string{"artifacts/a.json"}, "review_file 'path with space.go' --output-file artifacts/a.json"},
		{"ask", "", "how does auth work?", []string{"artifacts/a.json"}, "ask 'how does auth work?' --output-file artifacts/a.json"},
		{"review_code", "", "", []string{"artifacts/a.json"}, "review_code --output-file artifacts/a.json"},
		{"init", "", "", nil, "init"},
		{"index", "", "", nil, "index"},
	} {
		line, err := BuildInteractiveLine(tc.cmd, tc.target, tc.question, tc.outputs, nil)
		if err != nil {
			t.Fatal(err)
		}
		if line != tc.want {
			t.Fatalf("line=%q want %q", line, tc.want)
		}
	}
	for _, bad := range [][]string{
		{"review_file", ""}, {"review_code", "target"}, {"ask", ""},
	} {
		if _, err := BuildInteractiveLine(bad[0], bad[1], "", nil, nil); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
	// Escaping paths outside the workspace must fail.
	if _, err := ResolveOptions(cfg, RunRequest{TaskID: "t", Workspace: workspace, Command: "review_code", Options: CommandOptions{OutputFile: []string{"../escape.json"}}}, workspace, repoRoot); err == nil {
		t.Fatal("workspace escape accepted for output file")
	}
}

func TestResolveOptionsTriageUploadedPatch(t *testing.T) {
	cfg := Config{Model: "m", BaseURL: "https://example.test/v1", Backend: "chroma", Checkpoints: true, Formats: []string{"json", "sarif"}}
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	repoRoot := filepath.Join(workspace, "repo")
	if err := os.MkdirAll(repoRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	req := RunRequest{
		TaskID: "task-triage", Workspace: workspace, Command: "triage", RunID: "run-1",
		Options: CommandOptions{Patch: `{"reviews":[]}`, PatchName: "findings.json", Formats: []string{"json", "sarif"}},
	}
	resolved, err := ResolveOptions(cfg, req, workspace, repoRoot)
	if err != nil {
		t.Fatalf("triage with uploaded patch: %v", err)
	}
	if resolved.Options.Target != "patches/findings.json" || resolved.PatchPath != "patches/findings.json" {
		t.Fatalf("triage patch target=%q patch=%q", resolved.Options.Target, resolved.PatchPath)
	}
}

func TestInspectMissingWorkspaceAndUpstreamArtifacts(t *testing.T) {
	client := New(Config{})
	if _, err := client.Inspect(filepath.Join(t.TempDir(), "missing"), "task"); err == nil {
		t.Fatal("missing workspace accepted")
	}
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "artifacts"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workspace, "traces"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := SaveMeta(workspace, &TaskMeta{TaskID: "task-1", Repository: "repo"}); err != nil {
		t.Fatal(err)
	}
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Metis"}},"results":[{"ruleId":"AI001","level":"error","message":{"text":"Encoded path XSS"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/my%20file.go"},"region":{"startLine":7,"snippet":{"text":"<script>"}}}}],"properties":{"metisFindingId":"f-1","metisUriEncoding":"percent","cwe":"CWE-79","severity":"HIGH","metisTriaged":true,"metisTriageStatus":"valid","reasoning":"tainted input"}}]}]}`
	if err := os.WriteFile(filepath.Join(workspace, "artifacts", "review.sarif"), []byte(sarif), 0o640); err != nil {
		t.Fatal(err)
	}
	trace := strings.Join([]string{
		`{"v":1,"record":"span.start","record_id":"r1","kind":"stage","name":"review","ts":"2026-01-01T00:00:00Z","explanation":"Review started","attributes":{"event":"execution_stage_start"}}`,
		`{"v":1,"record":"span.end","record_id":"r2","kind":"stage","name":"review","ts":"2026-01-01T00:00:01Z","explanation":"Review failed","status":"error","duration_ms":12.5,"error":{"message":"boom"},"attributes":{}}`,
		`{"v":1,"record":"event","record_id":"r3","name":"usage","ts":"2026-01-01T00:00:02Z","explanation":"Usage","attributes":{"input_tokens":10,"output_tokens":5,"total_tokens":15,"model":"m"}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(workspace, "traces", "run-1.ndjson"), []byte(trace+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	details, err := client.Inspect(workspace, "task-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(details.Findings) != 1 {
		t.Fatalf("findings=%+v", details.Findings)
	}
	finding := details.Findings[0]
	if finding.FilePath != "src/my file.go" || finding.Severity != "high" ||
		finding.CWE != "CWE-79" || finding.Status != "valid" || finding.Title != "Encoded path XSS" {
		t.Fatalf("finding=%+v", finding)
	}
	if details.Usage.TotalTokens != 15 || details.Usage.InputTokens != 10 || details.Usage.OutputTokens != 5 {
		t.Fatalf("usage=%+v", details.Usage)
	}
	hasError := false
	for _, event := range details.Events {
		if event.Kind == "error" && event.IsError && strings.Contains(event.Message, "finished with status error") {
			hasError = true
		}
	}
	if !hasError {
		t.Fatalf("missing trace error event: %+v", details.Events)
	}
}

func createTestRepo(t *testing.T, cfg Config, orgID, repo string) (string, string) {
	t.Helper()
	source := filepath.Join(cfg.RepoRoot, orgID, repo)
	if err := os.MkdirAll(filepath.Join(source, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "src", "main.go"), []byte("package main\nfunc main() {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "SLOW.txt"), []byte("slow\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	return source, repo
}

func waitForTerminal(t *testing.T, updates <-chan RunUpdate) RunUpdate {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		select {
		case update := <-updates:
			if terminalStatus(update.Status) {
				return update
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for fake runner")
		}
	}
}

func terminalStatus(status string) bool {
	switch status {
	case "completed", "failed", "stopped", "timed_out":
		return true
	}
	return false
}

func TestFakeRunnerCommandLifecycleAndInspection(t *testing.T) {
	binary := writeFakeMetis(t)
	capture := filepath.Join(t.TempDir(), "capture.log")
	cfg := testConfig(t, binary, capture)
	client := New(cfg)
	if err := client.Health(t.Context()); err != nil {
		t.Fatal(err)
	}
	source, repo := createTestRepo(t, cfg, "org-1", "app")
	workspace, err := client.PrepareWorkspace("org-1", "task-1", "Metis app", source, repo)
	if err != nil {
		t.Fatal(err)
	}
	meta := &TaskMeta{TaskID: "task-1", OrgID: "org-1", Name: "Metis app", Repository: repo, RepoPath: workspace + "/repo", Command: "review_file"}
	if err := SaveMeta(workspace, meta); err != nil {
		t.Fatal(err)
	}
	updates := make(chan RunUpdate, 16)
	req := RunRequest{
		TaskID: "task-1", OrgID: "org-1", Workspace: workspace, Command: "review_file",
		Target: "src/main.go", TimeoutSeconds: 0,
		Options: CommandOptions{
			Target: "src/main.go", Formats: []string{"json", "sarif", "html", "csv"},
			MaxTokens: intPtr(10_000_000), MaxTokenLength: 10_000_000,
			Concurrency: 64, MaxWorkers: 64, Triage: true, IncludeTriaged: true,
			Question: "anything",
		},
	}
	if err := client.StartRun(req, func(update RunUpdate) { updates <- update }); err != nil {
		t.Fatal(err)
	}
	terminal := waitForTerminal(t, updates)
	if terminal.Status != "completed" || terminal.LastError != "" {
		t.Fatalf("terminal=%+v", terminal)
	}
	if terminal.Details == nil || len(terminal.Details.Findings) != 1 {
		t.Fatalf("details findings=%+v", terminal.Details)
	}
	if client.IsRunning("task-1") {
		t.Fatal("task still marked running")
	}
	configRaw, err := os.ReadFile(filepath.Join(workspace, "metis.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(configRaw), "base_url: https://api.surplusintelligence.ai/v1") ||
		!strings.Contains(string(configRaw), "model: deepseek-v4.1-flash-1017") {
		t.Fatalf("generated config=%s", configRaw)
	}
	if strings.Contains(string(configRaw), "index:") {
		t.Fatalf("review config selected index capability: %s", configRaw)
	}
	captured, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	captureText := string(captured)
	for _, expected := range []string{
		"ARGS:", "--interactive", "--config " + filepath.Join(workspace, "metis.yaml"),
		"--codebase-path " + filepath.Join(workspace, "repo"),
		"--log-workflow-debug-path ",
		"STDIN:review_file src/main.go --output-file artifacts/",
		"--triage", "--include-triaged",
	} {
		if !strings.Contains(captureText, expected) {
			t.Fatalf("capture missing %q:\n%s", expected, captureText)
		}
	}
	details, err := client.Inspect(workspace, "task-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(details.Findings) != 1 || details.Findings[0].Severity != "high" ||
		details.Findings[0].CWE != "CWE-79" || details.Findings[0].FilePath != "src/main.go" {
		t.Fatalf("findings=%+v", details.Findings)
	}
	if len(details.Assets) < 2 || details.Usage.TotalTokens != 15 || details.Usage.InputTokens != 10 {
		t.Fatalf("assets/usage=%+v %+v", details.Assets, details.Usage)
	}
	if len(details.Events) < 3 || len(details.Reports) < 4 || len(details.Artifacts) < 4 {
		t.Fatalf("events=%d reports=%d artifacts=%d", len(details.Events), len(details.Reports), len(details.Artifacts))
	}
	logs := client.Logs(workspace)
	if len(logs) == 0 || !strings.Contains(logs[0].Content, "Metis run complete") {
		t.Fatalf("logs=%+v", logs)
	}
	for _, forbidden := range []string{"metis-secret-token", workspace, cfg.WorkspaceRoot, cfg.RepoRoot} {
		if strings.Contains(logs[0].Content, forbidden) {
			t.Fatalf("console leaked %q: %s", forbidden, logs[0].Content)
		}
	}
	if strings.Contains(string(configRaw), "metis-secret-token") {
		t.Fatal("api key written into trusted config")
	}
	// Run index command in same preserved workspace: config must select index.
	req.Command = "index"
	req.Target = ""
	req.Options.Target = ""
	req.Options.Formats = nil
	if err := client.StartRun(req, func(update RunUpdate) { updates <- update }); err != nil {
		t.Fatal(err)
	}
	indexTerminal := waitForTerminal(t, updates)
	if indexTerminal.Status != "completed" {
		t.Fatalf("index terminal=%+v", indexTerminal)
	}
	indexConfig, _ := os.ReadFile(filepath.Join(workspace, "metis.yaml"))
	if !strings.Contains(string(indexConfig), "index:") || !strings.Contains(string(indexConfig), "capabilities:\n        - index") && !strings.Contains(string(indexConfig), "- index") {
		t.Fatalf("index config=%s", indexConfig)
	}
	metaAfter, err := LoadMeta(workspace)
	if err != nil || len(metaAfter.Runs) != 2 {
		t.Fatalf("meta runs=%+v err=%v", metaAfter, err)
	}
	// Preserved repo copy survives subsequent runs.
	if _, err := os.Stat(filepath.Join(workspace, "repo", "src", "main.go")); err != nil {
		t.Fatalf("repo copy missing: %v", err)
	}
}

func intPtr(value int) *int { return &value }

func TestFakeRunnerFailureTimeoutAndCancel(t *testing.T) {
	binary := writeFakeMetis(t)
	// Failure detection.
	capture := filepath.Join(t.TempDir(), "capture.log")
	cfg := testConfig(t, binary, capture)
	cfg.ExtraEnv = append(cfg.ExtraEnv, "FAKE_FAIL=1")
	client := New(cfg)
	source, repo := createTestRepo(t, cfg, "org-2", "app")
	workspace, err := client.PrepareWorkspace("org-2", "task-fail", "fail", source, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveMeta(workspace, &TaskMeta{TaskID: "task-fail", OrgID: "org-2", Repository: repo, RepoPath: workspace + "/repo", Command: "review_code"}); err != nil {
		t.Fatal(err)
	}
	updates := make(chan RunUpdate, 16)
	if err := client.StartRun(RunRequest{TaskID: "task-fail", OrgID: "org-2", Workspace: workspace, Command: "review_code"}, func(u RunUpdate) { updates <- u }); err != nil {
		t.Fatal(err)
	}
	terminal := waitForTerminal(t, updates)
	if terminal.Status != "failed" || !strings.Contains(terminal.LastError, "simulated failure") {
		t.Fatalf("failure terminal=%+v", terminal)
	}
	// Timeout + cancel with a slow fake command.
	cfg2 := testConfig(t, binary, filepath.Join(t.TempDir(), "capture2.log"))
	client2 := New(cfg2)
	workspace2, err := client2.PrepareWorkspace("org-2", "task-slow", "slow", source, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveMeta(workspace2, &TaskMeta{TaskID: "task-slow", OrgID: "org-2", Repository: repo, RepoPath: workspace2 + "/repo", Command: "review_file"}); err != nil {
		t.Fatal(err)
	}
	updates2 := make(chan RunUpdate, 16)
	if err := client2.StartRun(RunRequest{
		TaskID: "task-slow", OrgID: "org-2", Workspace: workspace2, Command: "review_file",
		Target: "SLOW.txt", Options: CommandOptions{Target: "SLOW.txt"}, TimeoutSeconds: 1,
	}, func(u RunUpdate) { updates2 <- u }); err != nil {
		t.Fatal(err)
	}
	timeoutTerminal := waitForTerminal(t, updates2)
	if timeoutTerminal.Status != "timed_out" {
		t.Fatalf("timeout terminal=%+v", timeoutTerminal)
	}
	updates3 := make(chan RunUpdate, 16)
	if err := client2.StartRun(RunRequest{
		TaskID: "task-slow", OrgID: "org-2", Workspace: workspace2, Command: "review_file",
		Target: "SLOW.txt", Options: CommandOptions{Target: "SLOW.txt"}, TimeoutSeconds: 0,
	}, func(u RunUpdate) { updates3 <- u }); err != nil {
		t.Fatal(err)
	}
	runningCtx, runningCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer runningCancel()
	select {
	case update := <-updates3:
		if update.Status != "running" {
			t.Fatalf("initial update=%+v", update)
		}
	case <-runningCtx.Done():
		t.Fatal("metis did not publish running state")
	}
	if err := client2.CancelTask("task-slow"); err != nil {
		t.Fatal(err)
	}
	cancelTerminal := waitForTerminal(t, updates3)
	if cancelTerminal.Status != "stopped" {
		t.Fatalf("cancel terminal=%+v", cancelTerminal)
	}
}

func TestReadArtifactConfinedAndRepositoryValidation(t *testing.T) {
	binary := writeFakeMetis(t)
	cfg := testConfig(t, binary, filepath.Join(t.TempDir(), "capture.log"))
	client := New(cfg)
	source, repo := createTestRepo(t, cfg, "org-3", "app")
	repos := client.Repositories("org-3")
	if len(repos) != 1 || repos[0] != repo {
		t.Fatalf("repos=%v", repos)
	}
	if _, err := client.ResolveRepository("org-3", "../escape"); err == nil {
		t.Fatal("repo escape accepted")
	}
	if _, err := client.ResolveRepository("other-org", repo); err == nil {
		t.Fatal("cross-tenant repo accepted")
	}
	if _, err := client.AddRepository(t.Context(), "org-3", RepositoryRequest{URL: "http://internal.local/repo.git"}); err == nil {
		t.Fatal("non-https repository accepted")
	}
	workspace, err := client.PrepareWorkspace("org-3", "task-art", "art", source, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.WriteWorkspaceFile(workspace, "exports/out.txt", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	raw, contentType, err := client.ReadArtifact(workspace, "exports/out.txt")
	if err != nil || string(raw) != "hello" || !strings.HasPrefix(contentType, "text/plain") {
		t.Fatalf("artifact=%q %q %v", raw, contentType, err)
	}
	for _, bad := range []string{"../outside.txt", "/etc/passwd", "exports/../../outside"} {
		if _, _, err := client.ReadArtifact(workspace, bad); err == nil {
			t.Fatalf("unsafe artifact accepted: %s", bad)
		}
	}
}
