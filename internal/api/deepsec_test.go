package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thebigbone/orbitscale/internal/deepsec"
)

func TestNormalizeDeepsecCommandAndOutPath(t *testing.T) {
	cases := map[string]string{
		"": "init", "full": "init", "init": "init", "process": "process",
		"report": "report", "sandbox": "sandbox",
	}
	for input, want := range cases {
		got, err := normalizeDeepsecCommand(input, "")
		if err != nil || got != want {
			t.Fatalf("normalize %q = %q err=%v want %q", input, got, err, want)
		}
	}
	if _, err := normalizeDeepsecCommand("nope", ""); err == nil {
		t.Fatal("unknown command accepted")
	}
	if err := validateDeepsecOutPath("export", "exports/out.json"); err != nil {
		t.Fatalf("relative export path rejected: %v", err)
	}
	for _, bad := range []string{"/etc/passwd", "../escape", "a/../../escape"} {
		if err := validateDeepsecOutPath("export", bad); err == nil {
			t.Fatalf("unsafe export path accepted: %q", bad)
		}
	}
}

func TestMergeCommandOptionsPreservesBase(t *testing.T) {
	base := deepsec.CommandOptions{Model: "surplus/deepseek-v4.1-flash-1017", Force: true, Limit: 5, Output: "jsonl"}
	override := deepsec.CommandOptions{Limit: 10, Format: "json"}
	merged := mergeCommandOptions(base, override)
	if merged.Model != base.Model || !merged.Force || merged.Output != "jsonl" || merged.Limit != 10 || merged.Format != "json" {
		t.Fatalf("merged=%+v", merged)
	}
}

func fakeDeepsecCLI() string {
	return `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "deepsec 2.3.16-fake"
  exit 0
fi
if [ -n "$DEEPSEC_FAKE_CAPTURE" ]; then
  printf '%s\n' "ARGS:$*" >> "$DEEPSEC_FAKE_CAPTURE"
fi
case "$*" in
  *"/slow"*) sleep 30 ;;
esac
project=""
out=""
prev=""
for token in "$@"; do
  if [ "$prev" = "--id" ] || [ "$prev" = "--project-id" ]; then
    project="$token"
  fi
  if [ "$prev" = "--out" ]; then
    out="$token"
  fi
  prev="$token"
done
if [ -z "$project" ]; then project="task-1"; fi
cmd="$1"
if [ "$cmd" = "init" ] || [ "$cmd" = "setup" ]; then
  if [ "$cmd" = "init" ]; then
    echo '{"type":"setup_event","event":{"phase":"scaffold","type":"phase-start"}}'
    echo '{"type":"setup_event","event":{"phase":"process","type":"phase-start"}}'
    echo '{"type":"setup_event","event":{"phase":"process","type":"log","message":"Reasoning: checking auth flow"}}'
  fi
  mkdir -p "data/$project/files/src" "data/$project/runs" "data/$project/reports"
  cat > "data/$project/files/src/app.go.json" <<'JSON'
{"filePath":"src/app.go","candidates":[{"vulnSlug":"xss","lineNumbers":[3]}],"analysisHistory":[{"numTurns":2,"costUsd":0.12,"usage":{"inputTokens":100,"outputTokens":50,"cacheReadInputTokens":10,"cacheCreationInputTokens":5}}],"findings":[{"findingId":"f1","title":"Reflected XSS","vulnSlug":"xss","severity":"HIGH","description":"desc","recommendation":"escape output","confidence":"high","lineNumbers":[3]}]}
JSON
  cat > "data/$project/runs/run1.json" <<'JSON'
{"runId":"run1","type":"scan","phase":"done","createdAt":"2026-01-01T00:00:00Z","completedAt":"2026-01-01T00:00:01Z","stats":{"filesScanned":1}}
JSON
  printf '# DeepSec report\n' > "data/$project/reports/report.md"
  echo '{"type":"complete","coverage":{"passed":true,"surfaces":{"covered":1,"total":1}},"process":{"analysisCount":1,"findingCount":1,"costUsd":0.12}}'
elif [ "$cmd" = "export" ]; then
  target="${out:-exports/out.json}"
  mkdir -p "$(dirname "$target")"
  printf '{"findings":[{"title":"Reflected XSS"}]}\n' > "$target"
  echo "export complete"
elif [ "$cmd" = "process" ] || [ "$cmd" = "revalidate" ]; then
  echo "process complete"
else
  echo "$cmd complete"
fi
`
}

func waitDeepsecTask(t *testing.T, ts *httptest.Server, taskID, key string, want func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	var last map[string]any
	for time.Now().Before(deadline) {
		code, body := doReq(t, ts, "GET", "/v1/frameworks/deepsec/tasks/"+taskID, key, nil)
		if code == http.StatusOK {
			last, _ = body["data"].(map[string]any)
			if last != nil && want(last) {
				return last
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for DeepSec task %s; last=%+v", taskID, last)
	return nil
}

func deepsecTaskStatus(data map[string]any) string {
	job, _ := data["job"].(map[string]any)
	status, _ := job["status"].(string)
	return status
}

func TestDeepSecAPIRuntimeLifecycleWithFakeCLI(t *testing.T) {
	ts, _, org, _, key, _, srv := testExposureAPIWithServer(t)
	t.Setenv("ORBITSCALE_DEEPSEC_MODEL_CONTEXT_WINDOW", "")
	t.Setenv("ORBITSCALE_DEEPSEC_MODEL_MAX_TOKENS", "")
	root := t.TempDir()
	repoRoot := filepath.Join(root, "repos")
	workspaceRoot := filepath.Join(root, "workspaces")
	piDir := filepath.Join(root, "pi-agent")
	modules := filepath.Join(root, "node_modules")
	capture := filepath.Join(root, "capture.log")
	for _, dir := range []string{filepath.Join(modules, "deepsec"), filepath.Join(repoRoot, org.ID, "app", "src"), filepath.Join(repoRoot, org.ID, "slow"), workspaceRoot, piDir} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(modules, "deepsec", "package.json"), []byte(`{"name":"deepsec","version":"2.3.16"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, org.ID, "app", "src", "app.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, org.ID, "slow", "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "deepsec-fake")
	if err := os.WriteFile(bin, []byte(fakeDeepsecCLI()), 0o755); err != nil {
		t.Fatal(err)
	}
	client := deepsec.New(deepsec.Config{
		Binary: bin, RepoRoot: repoRoot, WorkspaceRoot: workspaceRoot,
		PiAgentDir: piDir, NodeModules: modules,
		BaseURL: "https://api.openai.com/v1", Model: "gpt-4o-mini",
		APIKey: "deepsec-secret-api-key", ThinkingLevel: "high", Concurrency: 3,
		ExtraEnv: []string{"DEEPSEC_FAKE_CAPTURE=" + capture},
	})
	srv.SetDeepsec(client)

	code, body := doReq(t, ts, "GET", "/v1/frameworks/deepsec/status", key, nil)
	if code != http.StatusOK {
		t.Fatalf("status=%d %+v", code, body)
	}
	statusData := body["data"].(map[string]any)
	if statusData["configured"] != true || statusData["reachable"] != true || statusData["no_artificial_limits"] != true {
		t.Fatalf("status data=%+v", statusData)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepsec/options", key, nil)
	if code != http.StatusOK {
		t.Fatalf("options=%d %+v", code, body)
	}
	options := body["data"].(map[string]any)
	repos := options["repositories"].([]any)
	if len(repos) != 2 || repos[0] != "app" || repos[1] != "slow" {
		t.Fatalf("repositories=%+v", repos)
	}
	if options["model"] != "gpt-4o-mini" || options["context_window"] != float64(128000) || options["max_tokens"] != float64(32768) {
		t.Fatalf("options=%+v", options)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/repositories", key, map[string]any{"url": "http://internal.example/repo.git"})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid repository accepted: %d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks", key, map[string]any{"repository": "app", "timeout_seconds": -1})
	if code != http.StatusBadRequest || body["error"].(map[string]any)["code"] != "invalid_timeout" {
		t.Fatalf("negative timeout accepted: %d %+v", code, body)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks", key, map[string]any{
		"repository": "app", "name": "DeepSec runtime test", "goal": "Focus on authentication", "command": "init", "timeout_seconds": 0,
	})
	if code != http.StatusCreated {
		t.Fatalf("create=%d %+v", code, body)
	}
	created := body["data"].(map[string]any)
	job := created["job"].(map[string]any)
	taskID := job["task_id"].(string)
	if taskID == "" || job["repository"] != "app" {
		t.Fatalf("created job=%+v", job)
	}
	detail := waitDeepsecTask(t, ts, taskID, key, func(data map[string]any) bool {
		status := deepsecTaskStatus(data)
		return status == "completed" || status == "failed"
	})
	if deepsecTaskStatus(detail) != "completed" {
		t.Fatalf("task did not complete: %+v", detail)
	}
	findings := detail["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings=%+v", findings)
	}
	finding := findings[0].(map[string]any)
	if finding["title"] != "Reflected XSS" || finding["severity"] != "high" || finding["vuln_class"] != "xss" {
		t.Fatalf("finding=%+v", finding)
	}
	usage := detail["usage"].(map[string]any)
	if usage["total_tokens"] != float64(165) || usage["cost_usd"] != 0.12 || usage["files_analyzed"] != float64(1) {
		t.Fatalf("usage=%+v", usage)
	}
	if len(detail["runs"].([]any)) != 1 || len(detail["reports"].([]any)) != 1 || len(detail["events"].([]any)) < 4 {
		t.Fatalf("runs/reports/events=%+v %+v %+v", detail["runs"], detail["reports"], detail["events"])
	}
	detailRaw, _ := json.Marshal(detail)
	for _, forbidden := range []string{"deepsec-secret-api-key", repoRoot, workspaceRoot, piDir, root} {
		if strings.Contains(string(detailRaw), forbidden) {
			t.Fatalf("detail leaked %q: %s", forbidden, detailRaw)
		}
	}
	rawCapture, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	captured := string(rawCapture)
	for _, want := range []string{
		"init ", "--id " + taskID, "--model gpt-4o-mini", "--ai-provider openai",
		"--thinking-level high", "--concurrency 3", "--skip-install", "--headless", "--yes", "--no-tui", "--output jsonl",
	} {
		if !strings.Contains(captured, want) {
			t.Fatalf("init argv missing %q: %s", want, captured)
		}
	}

	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepsec/tasks/"+taskID+"/artifacts", key, nil)
	if code != http.StatusOK || len(body["data"].(map[string]any)["artifacts"].([]any)) < 1 {
		t.Fatalf("artifacts=%d %+v", code, body)
	}
	resp, err := doRawResp(t, ts, "GET", "/v1/frameworks/deepsec/tasks/"+taskID+"/artifacts/data/"+taskID+"/reports/report.md", key, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	artifactBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(artifactBytes) != "# DeepSec report" {
		t.Fatalf("artifact=%d %q", resp.StatusCode, artifactBytes)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/deepsec/tasks/"+taskID+"/report?format=md", key, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["content"] != "# DeepSec report" {
		t.Fatalf("report=%d %+v", code, body)
	}
	resp, err = doRawResp(t, ts, "GET", "/v1/frameworks/deepsec/tasks/"+taskID+"/stream?max_seconds=1", key, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	streamBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(streamBytes), "snapshot") || !strings.Contains(string(streamBytes), `"done":true`) {
		t.Fatalf("stream=%d %s", resp.StatusCode, streamBytes)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks/"+taskID+"/retry", key, map[string]any{"command": "scan"})
	if code != http.StatusOK {
		t.Fatalf("retry scan=%d %+v", code, body)
	}
	waitDeepsecTask(t, ts, taskID, key, func(data map[string]any) bool { return deepsecTaskStatus(data) == "completed" })
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks/"+taskID+"/commands", key, map[string]any{"command": "status"})
	if code != http.StatusOK {
		t.Fatalf("command status=%d %+v", code, body)
	}
	waitDeepsecTask(t, ts, taskID, key, func(data map[string]any) bool { return deepsecTaskStatus(data) == "completed" })
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks/"+taskID+"/commands", key, map[string]any{"command": "not-a-command"})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid command accepted: %d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks/"+taskID+"/retry", key, map[string]any{"timeout_seconds": -1})
	if code != http.StatusBadRequest {
		t.Fatalf("negative retry timeout accepted: %d %+v", code, body)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks/"+taskID+"/export", key, map[string]any{"format": "json", "out": "exports/out.json"})
	if code != http.StatusAccepted {
		t.Fatalf("export=%d %+v", code, body)
	}
	detail = waitDeepsecTask(t, ts, taskID, key, func(data map[string]any) bool { return deepsecTaskStatus(data) == "completed" })
	foundExport := false
	for _, row := range detail["exports"].([]any) {
		artifact := row.(map[string]any)
		if artifact["path"] == "exports/out.json" {
			foundExport = true
		}
	}
	if !foundExport {
		t.Fatalf("export artifact missing: %+v", detail["exports"])
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks/"+taskID+"/export", key, map[string]any{"out": "../escape.json"})
	if code != http.StatusBadRequest {
		t.Fatalf("unsafe export path accepted: %d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks/"+taskID+"/resume", key, nil)
	if code != http.StatusOK {
		t.Fatalf("resume=%d %+v", code, body)
	}
	waitDeepsecTask(t, ts, taskID, key, func(data map[string]any) bool { return deepsecTaskStatus(data) == "completed" })
	rawCapture, _ = os.ReadFile(capture)
	captured = string(rawCapture)
	for _, want := range []string{
		"scan --project-id " + taskID, "status --project-id " + taskID,
		"export --format json --project-id " + taskID + " --out exports/out.json",
	} {
		if !strings.Contains(captured, want) {
			t.Fatalf("captured args missing %q: %s", want, captured)
		}
	}
	if strings.Count(captured, "ARGS:export ") < 2 {
		t.Fatalf("resume did not re-run export command: %s", captured)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks", key, map[string]any{
		"repository": "slow", "name": "DeepSec slow", "command": "init", "timeout_seconds": 0,
	})
	if code != http.StatusCreated {
		t.Fatalf("slow create=%d %+v", code, body)
	}
	slowID := body["data"].(map[string]any)["job"].(map[string]any)["task_id"].(string)
	waitDeepsecTask(t, ts, slowID, key, func(data map[string]any) bool { return deepsecTaskStatus(data) == "running" })
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks/"+slowID+"/stop", key, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["job"].(map[string]any)["status"] != "stopped" {
		t.Fatalf("stop=%d %+v", code, body)
	}
	waitDeepsecTask(t, ts, slowID, key, func(data map[string]any) bool { return deepsecTaskStatus(data) == "stopped" })
}
