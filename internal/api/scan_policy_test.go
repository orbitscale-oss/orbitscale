package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/deepaudit"
	"github.com/orbitscale-oss/orbitscale/internal/deepsec"
	"github.com/orbitscale-oss/orbitscale/internal/metis"
	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/shannon"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
	"github.com/orbitscale-oss/orbitscale/internal/strixsync"
)

func TestFrameworkNoiseFilterHelpers(t *testing.T) {
	enabled := &Server{cfg: config.Config{FrameworkNoiseFilter: true}}
	disabled := &Server{cfg: config.Config{}}

	got := enabled.appendFrameworkNoiseFilter("Assess the target.")
	if !strings.HasPrefix(got, "Assess the target.\n\n"+scanpolicy.Header) {
		t.Fatalf("enabled append=%q", got)
	}
	if again := enabled.appendFrameworkNoiseFilter(got); again != got {
		t.Fatalf("append not idempotent: %q", again)
	}
	if plain := disabled.appendFrameworkNoiseFilter("Assess the target."); plain != "Assess the target." {
		t.Fatalf("disabled append=%q", plain)
	}

	bounded := enabled.appendBoundedFrameworkNoiseFilter("", shannon.MaxReportGuidanceChars)
	if !strings.Contains(bounded, scanpolicy.CompactHeader) {
		t.Fatalf("bounded missing compact header: %q", bounded)
	}
	if len([]rune(bounded)) > shannon.MaxReportGuidanceChars {
		t.Fatalf("bounded exceeds Shannon report.guidance ceiling: %d", len([]rune(bounded)))
	}
	operatorGuidance := "Prioritize cross-tenant authorization bugs and payment flows in the report."
	withOperator := enabled.appendBoundedFrameworkNoiseFilter(operatorGuidance, shannon.MaxReportGuidanceChars)
	if !strings.HasPrefix(withOperator, operatorGuidance+"\n\n"+scanpolicy.CompactHeader) {
		t.Fatalf("bounded dropped directive with normal operator guidance: %q", withOperator)
	}
	if overflow := enabled.appendBoundedFrameworkNoiseFilter("short", 10); overflow != "short" {
		t.Fatalf("bounded overflow mutated input: %q", overflow)
	}
	if plain := disabled.appendBoundedFrameworkNoiseFilter("short", shannon.MaxReportGuidanceChars); plain != "short" {
		t.Fatalf("disabled bounded=%q", plain)
	}
}

func TestMetisNoiseFilterPreservesRepoPromptGatesCommandsAndRetries(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, ".metis.md"), []byte("Focus on wallet signer invariants."), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{cfg: config.Config{FrameworkNoiseFilter: true}}

	// Review commands merge repo .metis.md + goal + noise filter.
	reviewOpts := metis.CommandOptions{}
	srv.applyMetisNoiseFilter("review_code", repoDir, "Audit checkout auth.", &reviewOpts)
	if !strings.Contains(reviewOpts.CustomPromptContent, "Focus on wallet signer invariants.") ||
		!strings.Contains(reviewOpts.CustomPromptContent, "Audit checkout auth.") ||
		!strings.Contains(reviewOpts.CustomPromptContent, scanpolicy.Header) {
		t.Fatalf("unexpected review CustomPromptContent: %q", reviewOpts.CustomPromptContent)
	}

	// Non-review commands (index, update, init) do not materialize custom prompts.
	indexOpts := metis.CommandOptions{}
	srv.applyMetisNoiseFilter("index", repoDir, "Audit checkout auth.", &indexOpts)
	if indexOpts.CustomPromptContent != "" {
		t.Fatalf("index should not receive custom prompt: %q", indexOpts.CustomPromptContent)
	}

	// Retry override with new CustomPromptContent preserves the noise filter and stays idempotent.
	retryOpts := metis.CommandOptions{CustomPrompt: "prompts/custom.md", CustomPromptContent: "Re-check RBAC."}
	srv.applyMetisNoiseFilter("review_dir", repoDir, "", &retryOpts)
	if !strings.HasPrefix(retryOpts.CustomPromptContent, "Re-check RBAC.\n\n"+scanpolicy.Header) {
		t.Fatalf("retry override missing filter: %q", retryOpts.CustomPromptContent)
	}
	before := retryOpts.CustomPromptContent
	srv.applyMetisNoiseFilter("review_dir", repoDir, "", &retryOpts)
	if retryOpts.CustomPromptContent != before {
		t.Fatalf("retry noise filter not idempotent")
	}

	// Explicit external CustomPrompt file path is respected without overwriting.
	pinnedOpts := metis.CommandOptions{CustomPrompt: "repo/custom-prompt.md"}
	srv.applyMetisNoiseFilter("review_code", repoDir, "", &pinnedOpts)
	if pinnedOpts.CustomPromptContent != "" {
		t.Fatalf("explicit CustomPrompt file path should not be overwritten: %+v", pinnedOpts)
	}
}

func TestStrixInstructionFileOrderingAndIdempotency(t *testing.T) {
	ts, st, _, scope, key, _, srv := testExposureAPIWithServer(t)
	srv.cfg.FrameworkEvasion = true
	srv.cfg.FrameworkNoiseFilter = true

	var captured atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/tasks" {
			var req strix.CreateTaskRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			captured.Store(req)
			_ = json.NewEncoder(w).Encode(map[string]any{"task": strix.Task{
				ID: "strix-if-1", Name: req.Name, Targets: req.Targets,
				Instruction: req.Instruction, InstructionFile: req.InstructionFile, Status: "queued",
			}})
			return
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := strix.New(strix.Config{BaseURL: upstream.URL, Token: "tok", Timeout: 5 * time.Second})
	srv.SetStrix(client, &strixsync.Syncer{Client: client, Store: st, Log: log})

	code, body := doReq(t, ts, "POST", "/v1/frameworks/strix/tasks", key, map[string]any{
		"scope_id":         scope.ID,
		"instruction_file": "Operator file instructions first.",
	})
	if code != http.StatusCreated {
		t.Fatalf("create=%d %+v", code, body)
	}
	got := captured.Load().(strix.CreateTaskRequest)
	if got.Instruction != "" {
		t.Fatalf("expected empty instruction when instruction_file provided, got %q", got.Instruction)
	}
	if !strings.HasPrefix(got.InstructionFile, "Operator file instructions first.\n\n") ||
		!strings.Contains(got.InstructionFile, scanpolicy.Header) {
		t.Fatalf("instruction_file ordering/filter broken: %q", got.InstructionFile)
	}
}

func TestShannonDeepsecAndDeepauditNoiseFilterIntegration(t *testing.T) {
	ts, st, org, scope, key, _, srv := testExposureAPIWithServer(t)
	srv.cfg.FrameworkNoiseFilter = true
	srv.cfg.FrameworkEvasion = true

	// 1. Shannon: report.guidance gets compact filter and clear_report clears options cleanly.
	shannonRoot := t.TempDir()
	shannonRepos := filepath.Join(shannonRoot, "repos")
	if err := os.MkdirAll(filepath.Join(shannonRepos, org.ID, "app"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shannonRepos, org.ID, "app", "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &apiShannonRunner{}
	shannonClient := shannon.NewWithRunner(shannon.Config{
		WorkspaceRoot:     filepath.Join(shannonRoot, "ws"),
		RepoRoot:          shannonRepos,
		ComposeFile:       filepath.Join(shannonRoot, "docker-compose.yml"),
		TemporalContainer: "shannon-temporal",
		APIKey:            "test-key",
	}, runner)
	srv.SetShannon(shannonClient, nil)

	code, body := doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks", key, map[string]any{
		"scope_id":   scope.ID,
		"target_url": "https://" + scope.Domain,
		"repository": "app",
		"report":     map[string]any{"guidance": "Highlight multi-tenant auth bypasses first."},
	})
	if code != http.StatusCreated {
		t.Fatalf("shannon create=%d %+v", code, body)
	}
	jobMap := body["data"].(map[string]any)["job"].(map[string]any)
	taskID := jobMap["task_id"].(string)
	storedJob, err := st.GetShannonJob(t.Context(), org.ID, taskID)
	if err != nil {
		t.Fatal(err)
	}
	reportMap, _ := storedJob.Options["report"].(map[string]any)
	guidance, _ := reportMap["guidance"].(string)
	if !strings.HasPrefix(guidance, "Highlight multi-tenant auth bypasses first.\n\n"+scanpolicy.CompactHeader) {
		t.Fatalf("shannon guidance missing compact filter: %q", guidance)
	}
	code, body = doReq(t, ts, "PUT", "/v1/frameworks/shannon/tasks/"+taskID+"/config", key, map[string]any{
		"clear_report": true,
		"report":       map[string]any{"guidance": "should be cleared"},
	})
	if code != http.StatusOK {
		t.Fatalf("shannon config put=%d %+v", code, body)
	}
	storedJob, err = st.GetShannonJob(t.Context(), org.ID, taskID)
	if err != nil {
		t.Fatal(err)
	}
	reportMap, _ = storedJob.Options["report"].(map[string]any)
	if g, _ := reportMap["guidance"].(string); g != "" {
		t.Fatalf("shannon clear_report did not clear stored guidance: %q", g)
	}

	// 2. DeepSec: config.json promptAppend receives noise filter while job.Goal stays clean.
	dsRoot := t.TempDir()
	dsRepos := filepath.Join(dsRoot, "repos")
	dsWS := filepath.Join(dsRoot, "ws")
	dsPi := filepath.Join(dsRoot, "pi")
	dsMods := filepath.Join(dsRoot, "node_modules")
	for _, dir := range []string{filepath.Join(dsMods, "deepsec"), filepath.Join(dsRepos, org.ID, "app", "src"), dsWS, dsPi} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(dsMods, "deepsec", "package.json"), []byte(`{"name":"deepsec","version":"2.3.16"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dsRepos, org.ID, "app", "src", "app.go"), []byte("package main\n"), 0o600)
	dsBin := filepath.Join(dsRoot, "deepsec-fake")
	_ = os.WriteFile(dsBin, []byte(fakeDeepsecCLI()), 0o755)
	dsClient := deepsec.New(deepsec.Config{
		Binary: dsBin, RepoRoot: dsRepos, WorkspaceRoot: dsWS,
		PiAgentDir: dsPi, NodeModules: dsMods,
		BaseURL: "https://api.openai.com/v1", Model: "gpt-4o-mini",
		APIKey: "k", ThinkingLevel: "high", Concurrency: 1,
	})
	srv.SetDeepsec(dsClient)
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepsec/tasks", key, map[string]any{
		"repository": "app", "goal": "Audit API handlers.", "command": "init",
	})
	if code != http.StatusCreated {
		t.Fatalf("deepsec create=%d %+v", code, body)
	}
	dsJob := body["data"].(map[string]any)["job"].(map[string]any)
	dsTaskID := dsJob["task_id"].(string)
	if dsJob["goal"] != "Audit API handlers." {
		t.Fatalf("deepsec display goal should remain clean, got %q", dsJob["goal"])
	}
	cfgRaw, err := os.ReadFile(filepath.Join(dsWS, org.ID, dsTaskID, "data", dsTaskID, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var dsCfg map[string]any
	if err := json.Unmarshal(cfgRaw, &dsCfg); err != nil {
		t.Fatal(err)
	}
	promptAppend, _ := dsCfg["promptAppend"].(string)
	if !strings.HasPrefix(promptAppend, "Audit API handlers.\n\n"+scanpolicy.Header) {
		t.Fatalf("deepsec promptAppend missing noise filter: %q", promptAppend)
	}

	// 3. DeepAudit: maps goal -> description, strips goal from upstream payload, does not inject no-op noise blob.
	daUpstream, daState := deepauditMockServer(t)
	defer daUpstream.Close()
	daClient := deepaudit.New(deepaudit.Config{
		BaseURL: daUpstream.URL, Email: "admin@example.test", Password: "secret-pass",
		RepoRoot: filepath.Join(t.TempDir(), "repos"), WorkspaceRoot: filepath.Join(t.TempDir(), "ws"),
		ZipStagingRoot: filepath.Join(t.TempDir(), "zips"), Timeout: 5 * time.Second,
	})
	srv.SetDeepaudit(daClient, nil)
	if _, err := st.UpsertDeepauditRepository(t.Context(), org.ID, scope.ID, store.DeepauditRepository{
		ProjectID: "proj-1", Name: "repo-one", SourceType: "repository",
	}); err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/deepaudit/tasks", key, map[string]any{
		"scope_id": scope.ID, "repository": "proj-1", "goal": "Audit payment handlers.",
	})
	if code != http.StatusCreated {
		t.Fatalf("deepaudit create=%d %+v", code, body)
	}
	daState.mu.Lock()
	created := daState.creates[len(daState.creates)-1]
	daState.mu.Unlock()
	if _, hasGoal := created["goal"]; hasGoal {
		t.Fatalf("deepaudit payload should strip unknown goal field: %+v", created)
	}
	if created["description"] != "Audit payment handlers." {
		t.Fatalf("deepaudit description should map goal without no-op noise blob: %q", created["description"])
	}
}
