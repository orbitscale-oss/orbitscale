package orbverify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestVerifyBriefIncludesNoiseExclusionPolicy(t *testing.T) {
	enabled := verifyBrief(RunRequest{OrgID: "org-1", ScopeID: "scope-1", TaskID: "task-1"}, 2, nil, "gpt-4o-mini", true)
	if !strings.Contains(enabled, scanpolicy.Header) {
		t.Fatalf("verifyBrief missing noise exclusion header: %s", enabled)
	}
	if !strings.Contains(enabled, "Missing HTTP security headers") || !strings.Contains(enabled, "Open redirects") {
		t.Fatalf("verifyBrief missing excluded classes: %s", enabled)
	}
	disabled := verifyBrief(RunRequest{OrgID: "org-1", ScopeID: "scope-1", TaskID: "task-1"}, 2, nil, "gpt-4o-mini", false)
	if strings.Contains(disabled, scanpolicy.Header) {
		t.Fatalf("verifyBrief should omit noise exclusion header when disabled: %s", disabled)
	}
	t.Setenv("ORBITSCALE_FRAMEWORK_NOISE_FILTER", "false")
	if cfg := ConfigFromEnv(); !cfg.DisableNoiseFilter {
		t.Fatal("ConfigFromEnv should respect ORBITSCALE_FRAMEWORK_NOISE_FILTER=false")
	}
	t.Setenv("ORBITSCALE_FRAMEWORK_NOISE_FILTER", "")
	if cfg := ConfigFromEnv(); cfg.DisableNoiseFilter {
		t.Fatal("ConfigFromEnv should enable noise filter by default")
	}
}

func TestNormalizeVerdictAndConfidence(t *testing.T) {
	cases := map[string]string{
		"confirmed": "confirmed", "TRUE_POSITIVE": "confirmed", "false-positive": "false_positive",
		"rejected": "false_positive", "likely": "likely", "needs review": "inconclusive", "": "inconclusive",
	}
	for input, want := range cases {
		if got := normalizeVerdict(input); got != want {
			t.Fatalf("normalizeVerdict(%q)=%q want %q", input, got, want)
		}
	}
	if clampConfidence(-4) != 0 || clampConfidence(180) != 100 {
		t.Fatal("confidence clamping failed")
	}
}

func TestNormalizeFinalCoversEveryCandidateAndMerges(t *testing.T) {
	candidates := []Candidate{
		{ID: "candidate-0001", Fingerprint: "fp1", Title: "SQLi", Severity: "high", VulnClass: "sqli", Repository: "repo", FilePath: "a.go"},
		{ID: "candidate-0002", Fingerprint: "fp2", Title: "Auth bypass", Severity: "critical", VulnClass: "auth", Repository: "repo", FilePath: "b.go"},
		{ID: "candidate-0003", Fingerprint: "fp3", Title: "Unused", Severity: "low", VulnClass: "info"},
	}
	workers := map[string]WorkerResult{
		"candidate-0001": {CandidateID: "candidate-0001", Verdict: "confirmed", Confidence: 88, Summary: "real", Report: "# report"},
		"candidate-0002": {CandidateID: "candidate-0002", Verdict: "confirmed", Confidence: 91, Summary: "real2", PoC: "steps"},
		"candidate-0003": {CandidateID: "candidate-0003", Verdict: "false_positive", Confidence: 70, Summary: "no issue"},
	}
	raw := []FinalFinding{
		{WorkerResult: WorkerResult{Verdict: "confirmed", Confidence: 90, Summary: "merged"}, CandidateIDs: []string{"candidate-0001", "candidate-0002"}, Title: "Merged auth path", Severity: "critical", ExternalID: "candidate-0001"},
	}
	final := normalizeFinal(raw, candidates, workers)
	if len(final) != 2 {
		t.Fatalf("expected merged finding + fallback for candidate-0003, got %d: %+v", len(final), final)
	}
	covered := map[string]bool{}
	for _, f := range final {
		for _, id := range f.CandidateIDs {
			covered[id] = true
		}
		if f.ExternalID == "" || f.Title == "" {
			t.Fatalf("missing final fields: %+v", f)
		}
		if f.Report == "" {
			t.Fatalf("missing fallback report: %+v", f)
		}
	}
	for _, c := range candidates {
		if !covered[c.ID] {
			t.Fatalf("candidate %s was dropped", c.ID)
		}
	}
}

func TestProviderModel(t *testing.T) {
	cases := []struct {
		input, provider, id string
	}{
		{"custom/model-y", "custom", "model-y"},
		{"acme/custom-model", "acme", "custom-model"},
		{"gpt-4o-mini", "openai", "gpt-4o-mini"},
	}
	for _, tc := range cases {
		provider, id := providerModel(tc.input)
		if provider != tc.provider || id != tc.id {
			t.Fatalf("providerModel(%q)=%s/%s want %s/%s", tc.input, provider, id, tc.provider, tc.id)
		}
	}
}

func TestModelsJSONIsProviderNeutral(t *testing.T) {
	raw, err := modelsJSON("https://llm.example.test/v1", "acme", "model-x")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, forbidden := range []string{"api.openai.com", "DeepSeek", "deepseek"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("models.json retained %q: %s", forbidden, text)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	provider := parsed["providers"].(map[string]any)["acme"].(map[string]any)
	if provider["name"] != "acme" || provider["baseUrl"] != "https://llm.example.test/v1" || provider["api"] != "openai-completions" {
		t.Fatalf("provider=%+v", provider)
	}
	model := provider["models"].([]any)[0].(map[string]any)
	if model["id"] != "model-x" || model["contextWindow"].(float64) != 128000 || model["maxTokens"].(float64) != 32768 {
		t.Fatalf("model=%+v", model)
	}
}

func TestConfigFromEnvAndNormalizeDefaults(t *testing.T) {
	t.Setenv("ORBITSCALE_ORBVERIFY_AI_BASE_URL", "")
	t.Setenv("ORBITSCALE_ORBVERIFY_MODEL", "")
	cfg := ConfigFromEnv().Normalize()
	if cfg.BaseURL != "https://api.openai.com/v1" || cfg.Model != "openai/gpt-4o-mini" {
		t.Fatalf("defaults=%+v", cfg)
	}
	custom := Config{BaseURL: "https://llm.example.test/v1", Model: "acme/model-x"}.Normalize()
	if custom.BaseURL != "https://llm.example.test/v1" || custom.Model != "acme/model-x" {
		t.Fatalf("custom config rewritten: %+v", custom)
	}
	for _, fw := range AvailableFrameworks {
		if fw == "orbverify" {
			t.Fatal("AvailableFrameworks must not include orbverify (self-ingestion loop)")
		}
	}
}

func TestEvidenceGateDowngradesUngroundedAndVerifiesRepoAndTrace(t *testing.T) {
	ws := t.TempDir()
	repoDir := filepath.Join(ws, "repos", "app-1")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	src := "package main\nfunc handler(q string) {\n\tdb.Query(\"SELECT * FROM users WHERE id=\" + q)\n}\n"
	if err := os.WriteFile(filepath.Join(repoDir, "handler.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Ungrounded confirmed verdict -> auto-downgraded to likely and confidence capped at 75.
	noRepo := Candidate{ID: "candidate-0001", Title: "SQLi"}
	ungrounded := enforceEvidenceGate(ws, noRepo, WorkerResult{
		CandidateID: "candidate-0001", Verdict: "confirmed", Confidence: 95,
		Summary: "looks like SQLi",
	})
	if ungrounded.Verdict != "likely" || ungrounded.Confidence != 75 || ungrounded.EvidenceTier != "summary_only" || ungrounded.DowngradedReason == "" {
		t.Fatalf("expected downgrade for ungrounded confirmed: %+v", ungrounded)
	}

	// 2. Hallucinated line number -> citation rejected -> downgraded to likely.
	withRepo := Candidate{ID: "candidate-0002", Title: "SQLi", RepoSnapshot: "repos/app-1", FilePath: "handler.go"}
	badLine := enforceEvidenceGate(ws, withRepo, WorkerResult{
		CandidateID: "candidate-0002", Verdict: "confirmed", Confidence: 92,
		EvidenceRefs: []any{map[string]any{"file_path": "handler.go", "line": 999, "excerpt": "db.Query"}},
	})
	if badLine.Verdict != "likely" || badLine.CitationsVerified != 0 || badLine.CitationsTotal != 1 {
		t.Fatalf("expected bad line citation to downgrade: %+v", badLine)
	}

	// 3. Valid source citation -> stays confirmed with source_verified tier.
	grounded := enforceEvidenceGate(ws, withRepo, WorkerResult{
		CandidateID: "candidate-0002", Verdict: "confirmed", Confidence: 94,
		EvidenceRefs: []any{map[string]any{"file_path": "handler.go", "line": 3, "excerpt": "db.Query(\"SELECT * FROM users WHERE id=\" + q)"}},
	})
	if grounded.Verdict != "confirmed" || grounded.EvidenceTier != "source_verified" || grounded.CitationsVerified != 1 || grounded.DowngradedReason != "" {
		t.Fatalf("expected grounded source citation to stay confirmed: %+v", grounded)
	}

	// 4. Hydrated trace transcript verification -> stays confirmed with trace_verified tier.
	tracePayload := `{"events":[{"seq":1,"kind":"tool_result","tool":"http","summary":"GET /admin","text":"HTTP/1.1 200 OK\nX-Admin-Secret: leaked-token-99"}]}`
	candWeb := Candidate{
		ID: "candidate-0003", Title: "Admin leak", URL: "https://example.test/admin",
		Sources: []any{map[string]any{"framework": "artex", "task_id": "t-1"}},
	}
	relTrace, evCount := hydrateTraceEvidence(ws, candWeb, map[string]store.OrchestratorTraceBundle{
		"artex:t-1": {Framework: "artex", TaskID: "t-1", Trace: []byte(tracePayload)},
	})
	if relTrace == "" || evCount != 1 {
		t.Fatalf("expected 1 hydrated trace event, got path=%q count=%d", relTrace, evCount)
	}
	candWeb.TraceEventsFile = relTrace
	candWeb.TraceEventCount = evCount
	traceGrounded := enforceEvidenceGate(ws, candWeb, WorkerResult{
		CandidateID: "candidate-0003", Verdict: "confirmed", Confidence: 90,
		EvidenceRefs: []any{map[string]any{"source": relTrace, "excerpt": "X-Admin-Secret: leaked-token-99"}},
	})
	if traceGrounded.Verdict != "confirmed" || traceGrounded.EvidenceTier != "trace_verified" || traceGrounded.CitationsVerified != 1 {
		t.Fatalf("expected trace-grounded verdict to stay confirmed: %+v", traceGrounded)
	}
}

func TestResolveRepoSnapshotSupportsOwnerRepoAndBlocksTraversal(t *testing.T) {
	root := t.TempDir()
	orgID := "11111111-1111-1111-1111-111111111111"
	nested := filepath.Join(root, orgID, "acme", "service")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	client := New(Config{RepoRoots: map[string]string{"deepsec": root}}, nil, nil)
	got := client.resolveRepoSnapshot(orgID, Candidate{
		Repository: "acme/service",
		Sources:    []any{map[string]any{"framework": "deepsec"}},
	})
	if got == "" {
		t.Fatal("expected owner/repo snapshot to resolve")
	}
	if bad := client.resolveRepoSnapshot(orgID, Candidate{Repository: "../etc"}); bad != "" {
		t.Fatalf("expected traversal path to be rejected, got %q", bad)
	}
}

func TestFlexIntAndFencedJSONExtraction(t *testing.T) {
	raw := "Here is the verdict:\n```json\n{\"candidate_id\":\"candidate-0001\",\"verdict\":\"confirmed\",\"confidence\":\"88.6%\",\"summary\":\"ok\"}\n```\nDone."
	var wire workerResultWire
	if err := extractJSONText(raw, &wire); err != nil {
		t.Fatal(err)
	}
	res := wire.toResult()
	if res.Confidence != 89 || res.Verdict != "confirmed" {
		t.Fatalf("unexpected decoded wire result: %+v", res)
	}
}

func TestRunPiUsesPromptFileStreamsToolsAndCapturesUsage(t *testing.T) {
	ws := t.TempDir()
	fakePi := filepath.Join(ws, "fake-pi.sh")
	script := `#!/bin/sh
set -eu
out_file="$PWD/workers/candidate-0001.json"
mkdir -p "$(dirname "$out_file")"
printf '{"type":"tool_execution_start","toolName":"read","args":{"path":"prompts/worker-1.md"}}\n'
printf '{"candidate_id":"candidate-0001","verdict":"likely","confidence":72,"summary":"verified via fake pi"}\n' > "$out_file"
printf '{"type":"turn_end","message":{"role":"assistant","content":"done"}}\n'
printf '{"type":"message_end","message":{"role":"assistant","content":"done","usage":{"input":1200,"output":300,"cost":{"total":0.0125}}}}\n'
`
	if err := os.WriteFile(fakePi, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	client := New(Config{
		Binary:        fakePi,
		WorkspaceRoot: ws,
		BaseURL:       "https://llm.example.test/v1",
		Model:         "openai/test-model",
		APIKey:        "test-key",
		WorkerTimeout: 15 * time.Second,
	}, nil, nil)

	// 200 KiB prompt would overflow Linux 128 KiB argv limit if passed directly.
	hugePrompt := strings.Repeat("A", 200*1024)
	var mu sync.Mutex
	var events []Event
	watchPath := filepath.Join(ws, "workers", "candidate-0001.json")
	_, usage, err := client.runPi(t.Context(), ws, "worker-1", "candidate-0001", hugePrompt, watchPath, "verdict", true, "read,write", 15*time.Second, Callbacks{
		OnEvent: func(ev Event) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("runPi failed: %v", err)
	}
	if usage.InputTokens != 1200 || usage.OutputTokens != 300 || usage.Turns != 1 || usage.CostUSD <= 0 {
		t.Fatalf("expected complete usage capture on clean exit, got %+v", usage)
	}
	mu.Lock()
	evCount := len(events)
	mu.Unlock()
	if evCount == 0 {
		t.Fatal("expected streamed tool_execution_start event")
	}

	// Verify checkpoint cache reuse works on matching evidence hash and skips mismatches.
	cachedPath := filepath.Join(ws, "workers", "cached.json")
	_ = writeJSONFile(cachedPath, WorkerResult{CandidateID: "candidate-0001", EvidenceHash: "abc123", Verdict: "confirmed", Confidence: 90, Summary: "ok"})
	if _, ok := client.loadCachedWorker(cachedPath, "abc123"); !ok {
		t.Fatal("expected matching evidence hash to reuse cached worker")
	}
	if _, ok := client.loadCachedWorker(cachedPath, "different"); ok {
		t.Fatal("expected mismatched evidence hash not to reuse cached worker")
	}
}
