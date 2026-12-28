package deepsec

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildArgsCoversFullCLISurface(t *testing.T) {
	workspace := t.TempDir()
	repo := t.TempDir()
	args, err := BuildArgs(RunRequest{
		TaskID: "task-1", Workspace: workspace, RepoPath: repo, Command: "init",
		Options: CommandOptions{
			Model: "surplus/deepseek-v4.1-flash-1017", ThinkingLevel: "xhigh",
			Force: true, SkipInstall: true, PackageManager: "npm", Headless: true,
			Yes: true, NoTUI: true, Concurrency: 8, Output: "jsonl",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"init " + workspace + " " + repo, "--id task-1", "--force", "--skip-install", "--package-manager npm", "--model surplus/deepseek-v4.1-flash-1017", "--thinking-level xhigh", "--concurrency 8", "--output jsonl"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("init args missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "--project-id") || strings.Contains(joined, "--root") {
		t.Fatalf("init received unsupported flags: %s", joined)
	}

	processArgs, err := BuildArgs(RunRequest{
		TaskID: "task-1", Workspace: workspace, RepoPath: repo, Command: "process",
		Options: CommandOptions{
			RunID: "run-1", Agent: "pi", Model: "surplus/deepseek-v4.1-flash-1017",
			AIProvider: "surplus", AIBaseURL: "https://api.example/v1", AIAPIKeyEnv: "KEY",
			AIHeader: []string{"x-one=1", "x-two=2"}, MaxTurns: 150, ThinkingLevel: "xhigh",
			CyberAccessProgram: "daybreak_blue", Reinvestigate: intPtr(2), Limit: 10,
			Concurrency: 4, Filter: "src/", BatchSize: 5, Root: "/tmp/root",
			Manifest: "manifest.json", OnlySlugs: "xss,sqli", SkipSlugs: "noise",
			Diff: "origin/main", DiffStaged: true, DiffWorking: true,
			Files: "a.ts,b.ts", FilesFrom: "files.txt", NoIgnore: true, CommentOut: "comment.md",
			ExtraArgs: []string{"--custom", "value"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	processJoined := strings.Join(processArgs, " ")
	for _, want := range []string{"process", "--project-id task-1", "--run-id run-1", "--agent pi", "--model surplus/deepseek-v4.1-flash-1017", "--ai-provider surplus", "--ai-base-url https://api.example/v1", "--ai-api-key-env KEY", "--ai-header x-one=1", "--ai-header x-two=2", "--max-turns 150", "--thinking-level xhigh", "--cyber-access-program daybreak_blue", "--reinvestigate 2", "--limit 10", "--concurrency 4", "--filter src/", "--batch-size 5", "--root /tmp/root", "--manifest manifest.json", "--only-slugs xss,sqli", "--skip-slugs noise", "--diff origin/main", "--diff-staged", "--diff-working", "--files a.ts,b.ts", "--files-from files.txt", "--no-ignore", "--comment-out comment.md", "--custom value"} {
		if !strings.Contains(processJoined, want) {
			t.Fatalf("process args missing %q: %s", want, processJoined)
		}
	}

	exportArgs, err := BuildArgs(RunRequest{
		TaskID: "task-1", Workspace: workspace, Command: "export",
		Options: CommandOptions{
			Format: "md-dir", ProjectIDs: []string{"p1", "p2"}, MinSeverity: "HIGH",
			OnlySeverity: "CRITICAL", DiscoveredToday: true, Since: "2026-01-01T00:00:00Z",
			OnlyTruePositive: true, IncludeResolved: true, ExcludeFalsePositive: true,
			OnlySlugs: "xss", SkipSlugs: "noise", RequireOwner: true, OnlyAgent: "pi",
			OnlyMarker: 3, Out: "exports/out",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	exportJoined := strings.Join(exportArgs, " ")
	for _, want := range []string{"export", "--format md-dir", "--project-id p1,p2", "--min-severity HIGH", "--only-severity CRITICAL", "--discovered-today", "--since 2026-01-01T00:00:00Z", "--only-true-positive", "--include-resolved", "--exclude-false-positive", "--only-slugs xss", "--skip-slugs noise", "--require-owner", "--only-agent pi", "--only-marker 3", "--out exports/out"} {
		if !strings.Contains(exportJoined, want) {
			t.Fatalf("export args missing %q: %s", want, exportJoined)
		}
	}

	sandboxArgs, err := BuildArgs(RunRequest{
		TaskID: "task-1", Workspace: workspace, Command: "sandbox", Subcommand: "process",
		Options: CommandOptions{
			ProjectID: "task-1", Sandboxes: 12, VCPUs: 8, Detach: true, RunID: "r1",
			SnapshotID: "snap", SaveSnapshot: true, KeepAlive: true, TimeoutMS: 90000000,
			Limit: 5,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sandboxJoined := strings.Join(sandboxArgs, " ")
	for _, want := range []string{"sandbox", "--sandboxes 12", "--vcpus 8", "--detach", "--run-id r1", "--snapshot-id snap", "--save-snapshot", "--keep-alive", "--timeout 90000000", "process", "--limit 5"} {
		if !strings.Contains(sandboxJoined, want) {
			t.Fatalf("sandbox args missing %q: %s", want, sandboxJoined)
		}
	}

	for _, command := range []string{"setup", "init-project", "scan", "report", "revalidate", "enrich", "triage", "status", "metrics", "sandbox-all"} {
		req := RunRequest{TaskID: "task-1", Workspace: workspace, RepoPath: repo, Command: command, Subcommand: "report"}
		if _, err := BuildArgs(req); err != nil {
			t.Fatalf("command %s failed: %v", command, err)
		}
	}
	if _, err := BuildArgs(RunRequest{TaskID: "task-1", Workspace: workspace, Command: "not-a-command"}); err == nil {
		t.Fatal("unknown command accepted")
	}
}

func intPtr(v int) *int { return &v }

func testDeepsecClient(t *testing.T) *Client {
	t.Helper()
	root := t.TempDir()
	repoRoot := filepath.Join(root, "repos")
	workspaceRoot := filepath.Join(root, "workspaces")
	piDir := filepath.Join(root, "pi-agent")
	modules := filepath.Join(root, "node_modules")
	if err := os.MkdirAll(filepath.Join(modules, "deepsec"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modules, "deepsec", "package.json"), []byte(`{"name":"deepsec","version":"2.3.16"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoRoot, "org"), 0o750); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(repoRoot, "org", "app")
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaceRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	return New(Config{
		Binary: "/bin/true", RepoRoot: repoRoot, WorkspaceRoot: workspaceRoot,
		PiAgentDir: piDir, NodeModules: modules, BaseURL: "https://api.example/v1",
		Model: "surplus/deepseek-v4.1-flash-1017", APIKey: "secret-api-key",
	})
}

func TestPrepareWorkspacePreservesStateAndMetadata(t *testing.T) {
	client := testDeepsecClient(t)
	workspace, err := client.PrepareWorkspace("org", "task-1", "name", "/repo", "first goal", "app")
	if err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(workspace, "data", "task-1", "files", "src", "app.ts.json")
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stateFile, []byte(`{"filePath":"src/app.ts"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PrepareWorkspace("org", "task-1", "name", "/repo", "second goal", "app"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stateFile); err != nil {
		t.Fatalf("resume workspace wiped checkpoint: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(workspace, "data", "task-1", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg["promptAppend"] != "second goal" {
		t.Fatalf("config not merged: %s err=%v", raw, err)
	}
	meta := &TaskMeta{TaskID: "task-1", Repository: "app", RepoPath: "/repo", Goal: "second goal", Command: "process", Options: CommandOptions{Limit: 10}, TimeoutSeconds: 0}
	if err := SaveMeta(workspace, meta); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadMeta(workspace)
	if err != nil || loaded.Command != "process" || loaded.Options.Limit != 10 || loaded.TimeoutSeconds != 0 {
		t.Fatalf("meta=%+v err=%v", loaded, err)
	}
	reportDir := filepath.Join(workspace, "data", "task-1", "reports")
	if err := os.MkdirAll(reportDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reportDir, "report.md"), []byte("# report"), 0o600); err != nil {
		t.Fatal(err)
	}
	all, reports, _ := client.Artifacts(workspace, "task-1")
	if len(all) != 1 || len(reports) != 1 || reports[0].Name != "report.md" {
		t.Fatalf("artifacts=%+v reports=%+v", all, reports)
	}
	if _, _, err := client.ReadArtifact(workspace, "../escape"); err == nil {
		t.Fatal("artifact traversal accepted")
	}
}

func TestNeutralModelDefaultsAndConfigurableLimits(t *testing.T) {
	t.Setenv("ORBITSCALE_DEEPSEC_MODEL_CONTEXT_WINDOW", "")
	t.Setenv("ORBITSCALE_DEEPSEC_MODEL_MAX_TOKENS", "")
	client := New(Config{
		Binary: "/bin/true", RepoRoot: t.TempDir(), WorkspaceRoot: t.TempDir(),
		PiAgentDir: t.TempDir(), APIKey: "key", TaskTimeout: 2 * time.Hour,
	})
	cfg := client.Config()
	if cfg.TaskTimeout != 0 {
		t.Fatalf("default timeout was retained: %v", cfg.TaskTimeout)
	}
	if cfg.BaseURL != "https://api.openai.com/v1" || cfg.Model != "openai/gpt-4o-mini" {
		t.Fatalf("defaults are not provider-neutral: %+v", cfg)
	}
	if cfg.ModelContextWindow != 128000 || cfg.ModelMaxTokens != 32768 {
		t.Fatalf("generic model limits=%d/%d", cfg.ModelContextWindow, cfg.ModelMaxTokens)
	}
	if cfg.ThinkingLevel != "high" {
		t.Fatalf("thinking level=%q", cfg.ThinkingLevel)
	}
	if err := client.ensurePiAgentForModel("custom/model-x"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.PiAgentDir, "models.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Surplus Intelligence") || strings.Contains(string(raw), "deepseek-v4.1-flash-1017") {
		t.Fatalf("hardcoded provider/model leaked: %s", raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	providers := parsed["providers"].(map[string]any)
	custom := providers["custom"].(map[string]any)
	if custom["name"] != "custom" || custom["baseUrl"] != "https://api.openai.com/v1" {
		t.Fatalf("provider descriptor=%+v", custom)
	}
	models := custom["models"].([]any)
	model := models[0].(map[string]any)
	if model["id"] != "model-x" || model["contextWindow"].(float64) != 128000 || model["maxTokens"].(float64) != 32768 {
		t.Fatalf("models.json descriptor: %+v", model)
	}
}

func TestDeepsecLimitsFromEnvAndExplicitConfigAndLegacySurplus(t *testing.T) {
	t.Setenv("ORBITSCALE_DEEPSEC_MODEL_CONTEXT_WINDOW", "200000")
	t.Setenv("ORBITSCALE_DEEPSEC_MODEL_MAX_TOKENS", "64000")
	fromEnv := New(Config{
		Binary: "/bin/true", RepoRoot: t.TempDir(), WorkspaceRoot: t.TempDir(),
		PiAgentDir: t.TempDir(), APIKey: "key",
	})
	if fromEnv.Config().ModelContextWindow != 200000 || fromEnv.Config().ModelMaxTokens != 64000 {
		t.Fatalf("env limits not applied: %+v", fromEnv.Config())
	}
	legacy := New(Config{
		Binary: "/bin/true", RepoRoot: t.TempDir(), WorkspaceRoot: t.TempDir(),
		PiAgentDir: t.TempDir(), APIKey: "key",
		BaseURL:            "https://api.surplusintelligence.ai/v1",
		Model:              "surplus/deepseek-v4.1-flash-1017",
		ModelContextWindow: 1_048_576, ModelMaxTokens: 393_216,
	})
	if legacy.Config().ModelContextWindow != 1_048_576 || legacy.Config().ModelMaxTokens != 393_216 {
		t.Fatalf("explicit limits overwritten: %+v", legacy.Config())
	}
	if err := legacy.ensurePiAgentForModel(""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(legacy.Config().PiAgentDir, "models.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "surplus") || !strings.Contains(string(raw), "deepseek-v4.1-flash-1017") ||
		strings.Contains(string(raw), "Surplus Intelligence") {
		t.Fatalf("legacy provider descriptor: %s", raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	providers := parsed["providers"].(map[string]any)
	model := providers["surplus"].(map[string]any)["models"].([]any)[0].(map[string]any)
	if model["contextWindow"].(float64) != 1_048_576 || model["maxTokens"].(float64) != 393_216 {
		t.Fatalf("configured legacy limits lost: %+v", model)
	}
}

func TestStartRunStreamsLogsAndArtifactsWithoutTimeout(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "fake-deepsec.sh")
	script := `#!/bin/sh
echo '{"type":"setup_event","event":{"phase":"scaffold","type":"phase-start"}}'
echo '{"type":"complete","coverage":{"passed":true,"surfaces":{"covered":1,"total":1}},"process":{"analysisCount":0,"findingCount":0,"costUsd":0}}'
mkdir -p "data/task-1/reports"
echo "# Report" > "data/task-1/reports/report.md"
echo '{"filePath":"src/a.ts","findings":[{"findingId":"f1","title":"Finding","vulnSlug":"xss","severity":"HIGH","description":"desc","recommendation":"fix","lineNumbers":[1],"confidence":"high"}]}' > /tmp/deepsec-test-finding.json
mkdir -p "data/task-1/files/src"
cp /tmp/deepsec-test-finding.json "data/task-1/files/src/a.ts.json"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	client := testDeepsecClient(t)
	client.cfg.Binary = bin
	workspace, err := client.PrepareWorkspace("org", "task-1", "name", "/repo", "goal", "app")
	if err != nil {
		t.Fatal(err)
	}
	meta := &TaskMeta{TaskID: "task-1", Repository: "app", RepoPath: "/repo", Command: "init", Options: CommandOptions{Force: true}}
	if err := SaveMeta(workspace, meta); err != nil {
		t.Fatal(err)
	}
	updates := make(chan RunUpdate, 8)
	req := RunRequest{
		TaskID: "task-1", Workspace: workspace, RepoPath: "/repo", ProjectID: "task-1",
		Command: "init", Options: CommandOptions{Force: true}, TimeoutSeconds: 0,
	}
	if err := client.StartRun(req, func(update RunUpdate) { updates <- update }); err != nil {
		t.Fatal(err)
	}
	deadline, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	completed := false
	for !completed {
		select {
		case update := <-updates:
			if update.Status == "completed" {
				completed = true
			}
			if update.Status == "failed" {
				t.Fatalf("run failed: %+v", update)
			}
		case <-deadline.Done():
			t.Fatal("run did not complete")
		}
	}
	details, err := client.Inspect(workspace, "task-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(details.Findings) != 1 || len(details.Reports) != 1 || len(details.Console) == 0 {
		t.Fatalf("inspect missing data: %+v", details)
	}
	if len(details.Console[0].Content) == 0 || !strings.Contains(details.Console[0].Content, "complete") {
		t.Fatalf("raw console missing: %+v", details.Console)
	}
	if len(details.Events) == 0 {
		t.Fatal("events were not parsed")
	}
	// Verify cancellation of an active run is still supported.
	sleepBin := filepath.Join(root, "sleep-deepsec.sh")
	if err := os.WriteFile(sleepBin, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	client.cfg.Binary = sleepBin
	cancelUpdates := make(chan RunUpdate, 4)
	if err := client.StartRun(RunRequest{TaskID: "task-1", Workspace: workspace, Command: "scan", Options: CommandOptions{}}, func(update RunUpdate) {
		cancelUpdates <- update
	}); err != nil {
		t.Fatal(err)
	}
	runningCtx, runningCancel := context.WithTimeout(t.Context(), time.Second)
	defer runningCancel()
	select {
	case update := <-cancelUpdates:
		if update.Status != "running" {
			t.Fatalf("initial update=%+v", update)
		}
	case <-runningCtx.Done():
		t.Fatal("DeepSec did not publish running state")
	}
	if err := client.CancelTask("task-1"); err != nil {
		t.Fatal(err)
	}
	waitStoppedUpdate(t, cancelUpdates)
}

func waitStoppedUpdate(t *testing.T, updates <-chan RunUpdate) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		select {
		case update := <-updates:
			if update.Status == "stopped" {
				return
			}
			if update.Status == "failed" || update.Status == "timed_out" || update.Status == "completed" {
				t.Fatalf("unexpected terminal update after cancel: %+v", update)
			}
		case <-ctx.Done():
			t.Fatal("cancelled run did not publish stopped state")
		}
	}
}

func TestTransientDeepsecErrorClassificationAndRetry(t *testing.T) {
	if isTransientDeepsecError("Error: Pi assistant error: 402: insufficient_credit") {
		t.Fatal("insufficient credit must not be retried automatically")
	}
	if !isTransientDeepsecError("Error: Pi assistant error: 429: credit_contention") {
		t.Fatal("credit contention should be classified as transient")
	}
	oldDelay := initialDeepsecRetryDelay
	initialDeepsecRetryDelay = 5 * time.Millisecond
	t.Cleanup(func() { initialDeepsecRetryDelay = oldDelay })

	root := t.TempDir()
	counter := filepath.Join(root, "attempts")
	bin := filepath.Join(root, "flaky-deepsec.sh")
	script := `#!/bin/sh
count_file="` + counter + `"
count=0
[ -f "$count_file" ] && count=$(cat "$count_file")
count=$((count + 1))
echo "$count" > "$count_file"
if [ "$count" -eq 1 ]; then
  echo '{"type":"failure","code":"Error","message":"Pi assistant error: 429: {\"code\":\"credit_contention\",\"message\":\"temporarily unavailable\"}"}'
  exit 1
fi
echo '{"type":"complete","coverage":{"passed":true,"surfaces":{"covered":1,"total":1}},"process":{"analysisCount":0,"findingCount":0,"costUsd":0}}'
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	client := testDeepsecClient(t)
	client.cfg.Binary = bin
	workspace, err := client.PrepareWorkspace("org", "task-retry", "name", "/repo", "goal", "app")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveMeta(workspace, &TaskMeta{TaskID: "task-retry", Repository: "app", RepoPath: "/repo", Command: "init", Options: CommandOptions{Force: true}}); err != nil {
		t.Fatal(err)
	}
	updates := make(chan RunUpdate, 16)
	req := RunRequest{TaskID: "task-retry", Workspace: workspace, RepoPath: "/repo", ProjectID: "task-retry", Command: "init", Options: CommandOptions{Force: true}}
	if err := client.StartRun(req, func(u RunUpdate) { updates <- u }); err != nil {
		t.Fatal(err)
	}
	deadline, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	completed := false
	for !completed {
		select {
		case u := <-updates:
			if u.Status == "failed" {
				t.Fatalf("transient failure was not retried: %+v", u)
			}
			if u.Status == "completed" {
				completed = true
			}
		case <-deadline.Done():
			t.Fatal("retry did not complete")
		}
	}
	raw, err := os.ReadFile(counter)
	if err != nil || strings.TrimSpace(string(raw)) != "2" {
		t.Fatalf("attempt count=%q err=%v", raw, err)
	}
}

func TestProviderForModelUsesBaseURLWhenUnprefixed(t *testing.T) {
	if got := ProviderForModel("gpt-4o-mini", "https://api.openai.com/v1"); got != "openai" {
		t.Fatalf("openai provider=%q", got)
	}
	if got := ProviderForModel("deepseek-v4.1-flash-1017", "https://api.surplus.example/v1"); got != "surplus" {
		t.Fatalf("surplus provider=%q", got)
	}
	if got := ProviderForModel("deepseek-v4.1-flash-1017", "https://api.surplusintelligence.ai/v1"); got != "surplusintelligence" {
		t.Fatalf("surplusintelligence provider=%q", got)
	}
	if got := ProviderForModel("custom/model-x", "https://api.openai.com/v1"); got != "custom" {
		t.Fatalf("prefixed provider=%q", got)
	}
}

func TestReadArtifactRejectsSymlinkEscapeAndSkipsRotatedLogs(t *testing.T) {
	client := testDeepsecClient(t)
	workspace := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.ReadArtifact(workspace, "linkdir/secret.txt"); err == nil {
		t.Fatal("symlink escape was accepted")
	}
	if err := os.WriteFile(filepath.Join(workspace, "init.log.attempt-1"), []byte("retry log"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "report.md"), []byte("# report"), 0o600); err != nil {
		t.Fatal(err)
	}
	all, _, _ := client.Artifacts(workspace, "task-1")
	for _, artifact := range all {
		if strings.Contains(artifact.Name, "attempt") {
			t.Fatalf("rotated log listed as artifact: %+v", all)
		}
	}
	if raw, _, err := client.ReadArtifact(workspace, "report.md"); err != nil || string(raw) != "# report" {
		t.Fatalf("report read=%q err=%v", raw, err)
	}
}

func TestStartRunPublishesRunningBeforeReturning(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "sleep-deepsec.sh")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	client := testDeepsecClient(t)
	client.cfg.Binary = bin
	workspace, err := client.PrepareWorkspace("org", "task-sync", "name", "/repo", "goal", "app")
	if err != nil {
		t.Fatal(err)
	}
	updates := make(chan RunUpdate, 4)
	if err := client.StartRun(RunRequest{TaskID: "task-sync", Workspace: workspace, Command: "init"}, func(update RunUpdate) {
		updates <- update
	}); err != nil {
		t.Fatal(err)
	}
	runningCtx, runningCancel := context.WithTimeout(t.Context(), time.Second)
	defer runningCancel()
	select {
	case update := <-updates:
		if update.Status != "running" || update.Phase != "scan" {
			t.Fatalf("initial update=%+v", update)
		}
	case <-runningCtx.Done():
		t.Fatal("StartRun did not publish running state")
	}
	if err := client.StartRun(RunRequest{TaskID: "task-sync", Workspace: workspace, Command: "init"}, nil); err == nil {
		t.Fatal("duplicate running task accepted")
	}
	if err := client.CancelTask("task-sync"); err != nil {
		t.Fatal(err)
	}
	waitStoppedUpdate(t, updates)
}

func TestRevalidateArgsOnlyUseSupportedFlags(t *testing.T) {
	args, err := BuildArgs(RunRequest{
		TaskID: "task-1", Workspace: t.TempDir(), RepoPath: "/tmp/repo", Command: "revalidate",
		Options: CommandOptions{
			RunID: "run-1", MinSeverity: "HIGH", Limit: 5, Concurrency: 2,
			ReinvestigateAll: true, Diff: "origin/main", DiffStaged: true,
			Files: "a.ts", NoIgnore: true, CommentOut: "comment.md",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, unsupported := range []string{"--diff", "--reinvestigate", "--files", "--no-ignore", "--comment-out"} {
		if strings.Contains(joined, unsupported) {
			t.Fatalf("revalidate received unsupported %s: %s", unsupported, joined)
		}
	}
	for _, want := range []string{"revalidate", "--run-id run-1", "--min-severity HIGH", "--limit 5", "--concurrency 2", "--root /tmp/repo"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("revalidate missing %q: %s", want, joined)
		}
	}
}

func TestEnsurePiAgentMergesConcurrentTaskModels(t *testing.T) {
	client := testDeepsecClient(t)
	if err := client.ensurePiAgentForModel("custom/model-a"); err != nil {
		t.Fatal(err)
	}
	if err := client.ensurePiAgentForModel("custom/model-b"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(client.Config().PiAgentDir, "models.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{`"model-a"`, `"model-b"`, `"deepseek-v4.1-flash-1017"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("merged models.json missing %s: %s", want, text)
		}
	}
}
