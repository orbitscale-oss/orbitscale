package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thebigbone/orbitscale/internal/metis"
	"github.com/thebigbone/orbitscale/internal/store"
)

func apiFakeMetisScript() string {
	return `#!/bin/sh
if [ "$1" = "--version" ]; then echo "Metis 2.1.0-fake"; exit 0; fi
if [ "$1" = "--help" ]; then echo "Metis fake help"; exit 0; fi
stdin=$(cat)
echo "ARGS:$*" >> "$FAKE_CAPTURE"
echo "STDIN:$stdin" >> "$FAKE_CAPTURE"
echo "KEY:$OPENAI_API_KEY" >> "$FAKE_CAPTURE"
trace=""
prev=""
for token in "$@"; do
  if [ "$prev" = "--log-workflow-debug-path" ]; then trace="$token"; fi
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
  *SLOW*) sleep 30 ;;
esac
echo "Metis run complete"
`
}

func writeAPIFakeMetis(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "metis-fake")
	if err := os.WriteFile(path, []byte(apiFakeMetisScript()), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func waitMetisStatus(t *testing.T, ts *httptest.Server, taskID, key string, want func(string) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last map[string]any
	for time.Now().Before(deadline) {
		code, body := doReq(t, ts, "GET", "/v1/frameworks/metis/tasks/"+taskID, key, nil)
		if code == http.StatusOK {
			last = body["data"].(map[string]any)
			status, _ := last["status"].(string)
			if want(status) {
				return last
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Metis task %s status; last=%+v", taskID, last)
	return nil
}

func TestMetisAPIFullLifecycleAndTenantIsolation(t *testing.T) {
	ts, st, org, _, tenantKey, _, srv := testExposureAPIWithServer(t)
	root := t.TempDir()
	repoRoot := filepath.Join(root, "repos")
	workspaceRoot := filepath.Join(root, "workspaces")
	capture := filepath.Join(root, "capture.log")
	if err := os.MkdirAll(repoRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspaceRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	binary := writeAPIFakeMetis(t, root)
	client := metis.New(metis.Config{
		Binary: binary, RepoRoot: repoRoot, WorkspaceRoot: workspaceRoot,
		Model: "deepseek-v4.1-flash-1017", BaseURL: "https://api.surplusintelligence.ai/v1",
		APIKey: "metis-api-secret", EmbeddingModel: "text-embedding-3-large",
		EmbeddingBaseURL: "https://api.surplusintelligence.ai/v1",
		Backend:          "chroma", Checkpoints: true,
		Formats: []string{"json", "sarif", "html", "csv"}, LogLevel: "ERROR",
		ExtraEnv: []string{"FAKE_CAPTURE=" + capture},
	})
	srv.WireMetis(client)

	repoName := "src-repo"
	repoDir := filepath.Join(repoRoot, org.ID, repoName)
	if err := os.MkdirAll(filepath.Join(repoDir, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "main.go"), []byte("package main\nvar user = \"<script>\"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "SLOW.txt"), []byte("slow\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	// Status, options, repositories.
	code, body := doReq(t, ts, "GET", "/v1/frameworks/metis/status", tenantKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["configured"] != true || body["data"].(map[string]any)["reachable"] != true {
		t.Fatalf("status=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/metis/options", tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("options=%d %+v", code, body)
	}
	options := body["data"].(map[string]any)
	if options["no_artificial_limits"] != true || options["default_timeout_seconds"] != float64(0) {
		t.Fatalf("options=%+v", options)
	}
	repos := options["repositories"].([]any)
	if len(repos) != 1 || repos[0] != repoName {
		t.Fatalf("repos=%+v", repos)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/metis/repositories", tenantKey, nil)
	if code != http.StatusOK || body["total"] != float64(1) {
		t.Fatalf("repositories=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/repositories", tenantKey, map[string]any{"url": "http://internal.example/repo.git"})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid repository accepted: %d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/repositories", tenantKey, map[string]any{"path": repoName})
	if code != http.StatusCreated || body["data"].(map[string]any)["name"] != repoName {
		t.Fatalf("existing repository add=%d %+v", code, body)
	}

	// Create a review_file task with no timeout and huge model token settings.
	createBody := map[string]any{
		"repository": repoName, "name": "Metis API Review", "command": "review_file",
		"target": "src/main.go", "timeout_seconds": 0,
		"formats":    []string{"json", "sarif", "html", "csv"},
		"model":      "deepseek-v4.1-flash-1017",
		"max_tokens": 10000000, "max_token_length": 10000000,
		"concurrency": 64, "max_workers": 64,
		"triage": true, "include_triaged": true,
		"verbose": true,
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks", tenantKey, createBody)
	if code != http.StatusCreated {
		t.Fatalf("create=%d %+v", code, body)
	}
	created := body["data"].(map[string]any)
	job := created["job"].(map[string]any)
	taskID := job["task_id"].(string)
	if taskID == "" || job["repository"] != repoName {
		t.Fatalf("created job=%+v", job)
	}
	detail := waitMetisStatus(t, ts, taskID, tenantKey, func(status string) bool { return metisTerminalStatus(status) })
	if detail["status"] != "completed" {
		t.Fatalf("task status=%+v", detail)
	}
	if len(detail["findings"].([]any)) != 1 || len(detail["assets"].([]any)) < 2 {
		t.Fatalf("findings/assets=%+v %+v", detail["findings"], detail["assets"])
	}
	usage := detail["usage"].(map[string]any)
	if usage["total_tokens"] != float64(15) || usage["input_tokens"] != float64(10) {
		t.Fatalf("usage=%+v", usage)
	}
	if len(detail["events"].([]any)) < 3 || len(detail["reports"].([]any)) < 4 || len(detail["artifacts"].([]any)) < 4 {
		t.Fatalf("events/reports/artifacts counts=%d/%d/%d", len(detail["events"].([]any)), len(detail["reports"].([]any)), len(detail["artifacts"].([]any)))
	}
	// Redaction: API key and host paths never appear in detail, raw config or logs.
	detailRaw, _ := json.Marshal(detail)
	for _, forbidden := range []string{"metis-api-secret", repoRoot, workspaceRoot, root} {
		if strings.Contains(string(detailRaw), forbidden) {
			t.Fatalf("detail leaked %q: %s", forbidden, detailRaw)
		}
	}
	// Trusted config is generated in the workspace without the API key.
	savedJob, err := st.GetMetisJob(t.Context(), org.ID, taskID)
	if err != nil {
		t.Fatal(err)
	}
	workspace := savedJob.Workspace
	configRaw, err := os.ReadFile(filepath.Join(workspace, "metis.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(configRaw), "base_url: https://api.surplusintelligence.ai/v1") ||
		!strings.Contains(string(configRaw), "review_checkpoints: true") ||
		strings.Contains(string(configRaw), "metis-api-secret") {
		t.Fatalf("metis.yaml=%s", configRaw)
	}
	// Verify options forwarding and no caps in captured argv/stdin.
	captured, _ := os.ReadFile(capture)
	for _, expected := range []string{"--interactive", "--backend chroma", "--triage", "--include-triaged", "review_file src/main.go", "--output-file artifacts/"} {
		if !strings.Contains(string(captured), expected) {
			t.Fatalf("capture missing %q: %s", expected, captured)
		}
	}

	// List, paging (no caps), events, findings, assets, usage.
	code, body = doReq(t, ts, "GET", "/v1/frameworks/metis/tasks?limit=0", tenantKey, nil)
	if code != http.StatusOK || body["total"].(float64) < 1 || len(body["data"].([]any)) != int(body["total"].(float64)) {
		t.Fatalf("list all=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/metis/tasks?limit=1", tenantKey, nil)
	if code != http.StatusOK || len(body["data"].([]any)) != 1 {
		t.Fatalf("list limit1=%d %+v", code, body)
	}
	for _, path := range []string{
		"/v1/frameworks/metis/tasks/" + taskID + "/events",
		"/v1/frameworks/metis/tasks/" + taskID + "/findings",
		"/v1/frameworks/metis/tasks/" + taskID + "/assets",
	} {
		code, body = doReq(t, ts, "GET", path, tenantKey, nil)
		if code != http.StatusOK {
			t.Fatalf("%s=%d %+v", path, code, body)
		}
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/metis/tasks/"+taskID+"/events?limit=1", tenantKey, nil)
	if code != http.StatusOK || len(body["data"].([]any)) != 1 || body["total"].(float64) < 2 {
		t.Fatalf("events paging=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/metis/tasks/"+taskID+"/findings?severity=high&status=reported&q=XSS", tenantKey, nil)
	if code != http.StatusOK || body["total"].(float64) != 1 {
		t.Fatalf("findings filters=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/metis/tasks/"+taskID+"/assets?type=source_file", tenantKey, nil)
	if code != http.StatusOK || body["total"].(float64) < 1 {
		t.Fatalf("assets filter=%d %+v", code, body)
	}
	// Terminal SSE stream returns a snapshot followed by an end event.
	streamReq, err := http.NewRequest("GET", ts.URL+"/v1/frameworks/metis/tasks/"+taskID+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	streamReq.Header.Set("Authorization", "Bearer "+tenantKey)
	streamReq.Header.Set("Accept", "text/event-stream")
	streamResp, err := http.DefaultClient.Do(streamReq)
	if err != nil {
		t.Fatal(err)
	}
	streamRaw, _ := io.ReadAll(streamResp.Body)
	_ = streamResp.Body.Close()
	if streamResp.StatusCode != http.StatusOK || !strings.Contains(string(streamRaw), "event: snapshot") ||
		!strings.Contains(string(streamRaw), "event: end") {
		t.Fatalf("stream=%d %s", streamResp.StatusCode, streamRaw)
	}

	// Sync, control resume/retry, and commands.
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks/"+taskID+"/sync", tenantKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["findings"].(float64) != 1 {
		t.Fatalf("sync=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks/"+taskID+"/control", tenantKey, map[string]any{"action": "resume"})
	if code != http.StatusOK {
		t.Fatalf("control resume=%d %+v", code, body)
	}
	detail = waitMetisStatus(t, ts, taskID, tenantKey, func(status string) bool { return metisTerminalStatus(status) })
	if detail["status"] != "completed" || len(detail["runs"].([]any)) < 2 {
		t.Fatalf("after resume runs=%d status=%s", len(detail["runs"].([]any)), detail["status"])
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks/"+taskID+"/retry", tenantKey, map[string]any{"command": "review_file", "target": "src/main.go"})
	if code != http.StatusOK {
		t.Fatalf("retry=%d %+v", code, body)
	}
	detail = waitMetisStatus(t, ts, taskID, tenantKey, func(status string) bool { return metisTerminalStatus(status) })
	if detail["status"] != "completed" || len(detail["runs"].([]any)) < 3 {
		t.Fatalf("after retry runs=%d status=%s", len(detail["runs"].([]any)), detail["status"])
	}

	// Running stop via control.
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks", tenantKey, map[string]any{
		"repository": repoName, "name": "Slow Metis", "command": "review_file", "target": "SLOW.txt", "timeout_seconds": 0,
	})
	if code != http.StatusCreated {
		t.Fatalf("slow create=%d %+v", code, body)
	}
	slowID := body["data"].(map[string]any)["job"].(map[string]any)["task_id"].(string)
	waitMetisStatus(t, ts, slowID, tenantKey, func(status string) bool { return status == "running" || metisTerminalStatus(status) })
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks/"+slowID+"/control", tenantKey, map[string]any{"action": "stop"})
	if code != http.StatusOK || body["data"].(map[string]any)["status"] != "stopped" {
		t.Fatalf("stop=%d %+v", code, body)
	}
	waitMetisStatus(t, ts, slowID, tenantKey, func(status string) bool { return status == "stopped" })

	// A dedicated cancel route stops a running task too.
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks", tenantKey, map[string]any{
		"repository": repoName, "name": "Cancel Metis", "command": "review_file", "target": "SLOW.txt", "timeout_seconds": 0,
	})
	if code != http.StatusCreated {
		t.Fatalf("cancel create=%d %+v", code, body)
	}
	cancelID := body["data"].(map[string]any)["job"].(map[string]any)["task_id"].(string)
	waitMetisStatus(t, ts, cancelID, tenantKey, func(status string) bool { return status == "running" || metisTerminalStatus(status) })
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks/"+cancelID+"/cancel", tenantKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["status"] != "stopped" {
		t.Fatalf("cancel=%d %+v", code, body)
	}
	waitMetisStatus(t, ts, cancelID, tenantKey, func(status string) bool { return status == "stopped" })

	// Removing the preserved workspace must still serve synced findings/assets/events from the store.
	if err := os.RemoveAll(workspace); err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/metis/tasks/"+taskID, tenantKey, nil)
	if code != http.StatusOK {
		t.Fatalf("detail without workspace=%d %+v", code, body)
	}
	fallback := body["data"].(map[string]any)
	if len(fallback["findings"].([]any)) != 1 || len(fallback["assets"].([]any)) < 2 || len(fallback["events"].([]any)) < 1 {
		t.Fatalf("stored fallback=%+v", fallback)
	}
	for _, path := range []string{
		"/v1/frameworks/metis/tasks/" + taskID + "/findings",
		"/v1/frameworks/metis/tasks/" + taskID + "/assets",
		"/v1/frameworks/metis/tasks/" + taskID + "/events",
	} {
		code, body = doReq(t, ts, "GET", path, tenantKey, nil)
		if code != http.StatusOK || body["total"].(float64) < 1 {
			t.Fatalf("fallback %s=%d %+v", path, code, body)
		}
	}

	// Tenant isolation: other org cannot read/mutate task or see imported rows.
	otherOrg, err := st.CreateExposureOrg(t.Context(), fmt.Sprintf("metis-other-%d", time.Now().UnixNano()), "other")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupAPIOrg(st, otherOrg.ID) })
	otherKey, _, err := st.CreateKeyInOrg(t.Context(), otherOrg.ID, "metis-other", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/v1/frameworks/metis/tasks/" + taskID,
		"/v1/frameworks/metis/tasks/" + taskID + "/events",
		"/v1/frameworks/metis/tasks/" + taskID + "/findings",
	} {
		if code, _ := doReq(t, ts, "GET", path, otherKey, nil); code != http.StatusNotFound {
			t.Fatalf("cross-tenant GET %s = %d", path, code)
		}
	}

}

func TestMetisWiringHelpersRegisterOnlyOnceAndSkipUnconfigured(t *testing.T) {
	_, st, _, _, tenantKey, _, srv := testExposureAPIWithServer(t)
	client := metis.New(metis.Config{RepoRoot: filepath.Join(t.TempDir(), "repos"), WorkspaceRoot: filepath.Join(t.TempDir(), "ws"), Model: "m", BaseURL: "https://api.surplusintelligence.ai/v1"})
	// Unconfigured client (no API key) still registers status/options routes.
	srv.WireMetis(client)
	srv.WireMetis(client) // must not panic on duplicate registration
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	code, body := doReq(t, ts, "GET", "/v1/frameworks/metis/status", tenantKey, nil)
	if code != http.StatusOK || body["data"].(map[string]any)["configured"] != false {
		t.Fatalf("status=%d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/metis/tasks", tenantKey, map[string]any{"repository": "x"})
	if code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured create=%d %+v", code, body)
	}
	_ = st
}
