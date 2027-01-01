package orchestrator

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// ChainAgentConfig configures the Pi agent team that evaluates exploit chains.
type ChainAgentConfig struct {
	Binary             string
	WorkspaceRoot      string
	BaseURL            string
	Model              string
	APIKey             string
	ThinkingLevel      string
	Workers            int
	Timeout            time.Duration
	DisableNoiseFilter bool
}

// ChainAgent orchestrates a Pi planner, parallel Pi workers, and a Pi evaluator.
type ChainAgent struct {
	cfg ChainAgentConfig
}

// EnableChainAgents wires the Pi chain-agent orchestrator into the engine.
func (e *Engine) EnableChainAgents(cfg ChainAgentConfig) {
	if e == nil {
		return
	}
	if strings.TrimSpace(cfg.Binary) == "" {
		cfg.Binary = "pi"
	}
	if strings.TrimSpace(cfg.WorkspaceRoot) == "" {
		cfg.WorkspaceRoot = "/var/lib/orbitscale/orchestrator/chains"
	}
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.openai.com/v1"
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = "openai/gpt-4o-mini"
	}
	if strings.TrimSpace(cfg.ThinkingLevel) == "" {
		cfg.ThinkingLevel = "high"
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 3
	}
	if cfg.Workers > 6 {
		cfg.Workers = 6
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Minute
	}
	e.Chain = &ChainAgent{cfg: cfg}
}

type chainAgentWorkerPlan struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Focus  string   `json:"focus"`
	Prompt string   `json:"prompt"`
	Files  []string `json:"files"`
}

type chainAgentPlan struct {
	Workers []chainAgentWorkerPlan `json:"workers"`
}

type piUsage struct {
	Requests     int64
	InputTokens  int64
	OutputTokens int64
	CacheRead    int64
	CacheWrite   int64
	CostUSD      float64
}

func (u *piUsage) add(other piUsage) {
	u.Requests += other.Requests
	u.InputTokens += other.InputTokens
	u.OutputTokens += other.OutputTokens
	u.CacheRead += other.CacheRead
	u.CacheWrite += other.CacheWrite
	u.CostUSD += other.CostUSD
}

type piRunResult struct {
	Text   string
	Usage  piUsage
	Stdout string
	Stderr string
	Path   string
}

func chainAgentProviderModel(model string) (string, string) {
	model = strings.TrimSpace(model)
	for _, sep := range []string{"/", ":"} {
		if provider, id, ok := strings.Cut(model, sep); ok && provider != "" && id != "" {
			return provider, id
		}
	}
	return "openai", model
}

func sanitizeChainID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	re := regexp.MustCompile(`[^a-z0-9_-]+`)
	value = re.ReplaceAllString(value, "-")
	value = strings.Trim(value, "-")
	if value == "" {
		value = "worker"
	}
	if len(value) > 40 {
		value = value[:40]
	}
	return value
}

func chainModelsJSON(baseURL, provider, modelID string) ([]byte, error) {
	models := map[string]any{
		"providers": map[string]any{
			provider: map[string]any{
				"name":       provider,
				"baseUrl":    baseURL,
				"apiKey":     "$ORBITSCALE_CHAIN_AI_API_KEY",
				"authHeader": true,
				"api":        "openai-completions",
				"models": []map[string]any{{
					"id":            modelID,
					"name":          modelID,
					"reasoning":     true,
					"input":         []string{"text"},
					"contextWindow": 128000,
					"maxTokens":     32768,
				}},
			},
		},
	}
	return json.MarshalIndent(models, "", "  ")
}

func filterPiEnv() []string {
	allow := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "TEMP": true, "TMP": true,
		"USER": true, "LOGNAME": true, "SHELL": true, "LANG": true, "LC_ALL": true,
		"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "NODE_EXTRA_CA_CERTS": true,
		"HTTPS_PROXY": true, "HTTP_PROXY": true, "NO_PROXY": true,
	}
	out := make([]string, 0, len(allow)+2)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if allow[key] {
			out = append(out, entry)
		}
	}
	return out
}

func parsePiUsageMap(raw map[string]any) piUsage {
	var u piUsage
	if raw == nil {
		return u
	}
	u.Requests = 1
	u.InputTokens = int64(lookupFloat(raw, "input_tokens", "input"))
	u.OutputTokens = int64(lookupFloat(raw, "output_tokens", "output"))
	u.CacheRead = int64(lookupFloat(raw, "cache_read_tokens", "cacheRead"))
	u.CacheWrite = int64(lookupFloat(raw, "cache_write_tokens", "cacheWrite"))
	if cost := lookupMap(raw, "cost"); cost != nil {
		u.CostUSD = lookupFloat(cost, "total", "cost")
		if u.CostUSD == 0 {
			u.CostUSD = lookupFloat(cost, "input") + lookupFloat(cost, "output") + lookupFloat(cost, "cacheRead") + lookupFloat(cost, "cacheWrite")
		}
	}
	return u
}

func parsePiJSONL(raw []byte) (string, piUsage) {
	var finalText string
	var usage piUsage
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event map[string]any
		if json.Unmarshal([]byte(line), &event) != nil {
			continue
		}
		eventType := lookupString(event, "type")
		switch eventType {
		case "message_end", "turn_end":
			msg := lookupMap(event, "message")
			if msg == nil {
				continue
			}
			if !strings.EqualFold(lookupString(msg, "role"), "assistant") {
				continue
			}
			if eventType == "message_end" {
				usage.add(parsePiUsageMap(lookupMap(msg, "usage")))
			}
			if text := assistantMessageText(msg); text != "" {
				finalText = text
			}
		case "agent_end":
			messages := chainAnySlice(event["messages"])
			for _, rawMsg := range messages {
				msg := anyMap(rawMsg)
				if msg != nil && strings.EqualFold(lookupString(msg, "role"), "assistant") {
					if text := assistantMessageText(msg); text != "" {
						finalText = text
					}
				}
			}
		}
	}
	return finalText, usage
}

func assistantMessageText(msg map[string]any) string {
	if msg == nil {
		return ""
	}
	if content, ok := msg["content"].(string); ok {
		return strings.TrimSpace(content)
	}
	parts := []string{}
	for _, rawPart := range chainAnySlice(msg["content"]) {
		part := anyMap(rawPart)
		if part == nil {
			continue
		}
		if strings.EqualFold(lookupString(part, "type"), "text") {
			if text := lookupString(part, "text"); text != "" {
				parts = append(parts, text)
			}
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func validChainAgentWatchFile(path, key string, requireNonEmpty bool) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return false
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return false
	}
	if key == "" {
		return true
	}
	val, ok := doc[key]
	if !ok {
		return false
	}
	if requireNonEmpty && len(chainAnySlice(val)) == 0 {
		return false
	}
	return true
}

func (a *ChainAgent) runPi(ctx context.Context, workspace, role, prompt, watchPath, watchKey string, requireNonEmpty bool, tools string) (piRunResult, error) {
	provider, modelID := chainAgentProviderModel(a.cfg.Model)
	runCtx := ctx
	cancel := func() {}
	if a.cfg.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, a.cfg.Timeout)
	}
	defer cancel()
	args := []string{
		"--provider", provider,
		"--model", modelID,
		"--thinking", a.cfg.ThinkingLevel,
		"--mode", "json",
		"--print",
		"--no-session",
		"--no-extensions",
		"--no-skills",
		"--no-prompt-templates",
		"--no-themes",
		"--no-context-files",
		"--tools", tools,
		prompt,
	}
	execCtx, cancelExec := context.WithCancel(runCtx)
	defer cancelExec()
	cmd := exec.CommandContext(execCtx, a.cfg.Binary, args...)
	cmd.Dir = workspace
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(filterPiEnv(),
		"PI_CODING_AGENT_DIR="+workspace,
		"PI_OFFLINE=1",
		"ORBITSCALE_CHAIN_AI_API_KEY="+a.cfg.APIKey,
	)
	logDir := filepath.Join(workspace, "logs")
	_ = os.MkdirAll(logDir, 0o750)
	safeRole := sanitizeChainID(role)
	stdoutPath := filepath.Join(logDir, safeRole+".stdout.jsonl")
	stderrPath := filepath.Join(logDir, safeRole+".stderr.log")
	stdoutFile, err := os.OpenFile(stdoutPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return piRunResult{}, err
	}
	stderrFile, err := os.OpenFile(stderrPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = stdoutFile.Close()
		return piRunResult{}, err
	}
	cmd.Stdout = stdoutFile
	cmd.Stderr = stderrFile
	if err := cmd.Start(); err != nil {
		_ = stdoutFile.Close()
		_ = stderrFile.Close()
		return piRunResult{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	watchHit := false
	var runErr error
	if strings.TrimSpace(watchPath) != "" {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
	waitLoop:
		for {
			select {
			case runErr = <-done:
				break waitLoop
			case <-ticker.C:
				if validChainAgentWatchFile(watchPath, watchKey, requireNonEmpty) {
					watchHit = true
					if cmd.Process != nil {
						_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
					}
					cancelExec()
					waitTimer := time.NewTimer(3 * time.Second)
					select {
					case runErr = <-done:
						waitTimer.Stop()
					case <-waitTimer.C:
						runErr = errors.New("agent did not exit after output was written")
					}
					break waitLoop
				}
			}
		}
	} else {
		runErr = <-done
	}
	_ = stdoutFile.Close()
	_ = stderrFile.Close()
	if watchHit {
		runErr = nil
	}
	rawOut, _ := os.ReadFile(stdoutPath)
	rawErr, _ := os.ReadFile(stderrPath)
	text, usage := parsePiJSONL(rawOut)
	res := piRunResult{Text: text, Usage: usage, Stdout: string(rawOut), Stderr: string(rawErr)}
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return res, fmt.Errorf("chain agent %s timed out: %w", role, runCtx.Err())
		}
		msg := strings.TrimSpace(string(rawErr))
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		return res, fmt.Errorf("chain agent %s failed: %w: %s", role, runErr, msg)
	}
	return res, nil
}

func extractJSONFile(path string, out any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return errors.New("empty JSON file")
	}
	if err := json.Unmarshal(raw, out); err == nil {
		return nil
	}
	// Tolerate a single fenced code block if the agent accidentally wrapped it.
	text := string(raw)
	if start := strings.Index(text, "{"); start >= 0 {
		if end := strings.LastIndex(text, "}"); end > start {
			if err := json.Unmarshal([]byte(text[start:end+1]), out); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("invalid JSON in %s", path)
}

func extractJSONText(text string, out any) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return errors.New("empty agent response")
	}
	if err := json.Unmarshal([]byte(text), out); err == nil {
		return nil
	}
	if start := strings.Index(text, "{"); start >= 0 {
		if end := strings.LastIndex(text, "}"); end > start {
			if err := json.Unmarshal([]byte(text[start:end+1]), out); err == nil {
				return nil
			}
		}
	}
	return errors.New("agent response did not contain valid JSON")
}

func chainWorkspaceBrief(orgID, runID, scopeID string, run *store.OrchestratorRun, traces []store.OrchestratorTraceBundle, findings []store.OrchestratorFinding, noiseFilter bool) string {
	goal := ""
	if run != nil {
		goal = lookupString(run.Options, "goal")
	}
	if goal == "" {
		goal = "Evaluate every plausible multi-step exploit chain across the stored framework traces and findings."
	}
	var b strings.Builder
	b.WriteString("# Orbitscale chain evaluation workspace\n\n")
	b.WriteString(fmt.Sprintf("- Org: `%s`\n- Run: `%s`\n- Scope: `%s`\n- Traces: %d\n- Findings: %d\n", orgID, runID, firstNonEmpty(scopeID, "(all scopes)"), len(traces), len(findings)))
	b.WriteString("- Goal: " + goal + "\n\n")
	b.WriteString("## Files\n")
	b.WriteString("- `manifest.json`: trace index, finding count, model/worker metadata.\n")
	b.WriteString("- `findings.json`: canonical findings with provenance observations and latest validation verdict/reasoning.\n")
	b.WriteString("- `graph.json`: deterministic asset/evidence graph seed extracted from traces.\n")
	b.WriteString("- `traces/<trace_id>.json`: complete framework trace documents and normalized events.\n")
	b.WriteString("- `plan.json`: output from the Chain Planner.\n")
	b.WriteString("- `workers/worker-<id>.json`: output from each Chain Worker.\n")
	b.WriteString("- `chains.json`: final output from the Chain Evaluator.\n\n")
	b.WriteString("## Required chains.json schema\n\n")
	b.WriteString("```json\n")
	b.WriteString(`{
  "chains": [
    {
      "title": "short chain title",
      "thesis": "why these steps form a directional chain",
      "summary": "what the attacker can do and which evidence supports it",
      "severity": "critical|high|medium|low|info",
      "impact_score": 0,
      "confidence": 0,
      "status": "validated|partially_validated|candidate|rejected|inconclusive",
      "steps": [
        {
          "order": 1,
          "kind": "finding|trace|edge",
          "title": "step title",
          "summary": "what happens at this step",
          "relation": "enables|leaks|authenticates|exposes|contains|cname_to|...",
          "finding_ids": ["actual finding id from findings.json"],
          "observation_ids": ["actual observation id from findings.json"],
          "trace_id": "actual trace id from manifest.json",
          "evidence_refs": [
            {"framework": "...", "task_id": "...", "trace_id": "...", "source_finding_id": "...", "finding_id": "...", "excerpt": "short quote or event reference"}
          ],
          "state": "confirmed|corroborated|observed|rejected|unknown",
          "confidence": 0,
          "missing_proof": ""
        }
      ],
      "prerequisites": [{"kind": "scope|evidence|access", "description": "..."}],
      "missing_links": [{"step": 1, "reason": "..."}],
      "evidence_refs": []
    }
  ]
}
`)
	b.WriteString("```\n\n")
	b.WriteString("## Rules\n")
	b.WriteString("- A chain must be directional and have at least 2 steps: attacker-accessible entry/exposure -> enabler/transition -> terminal capability/impact.\n")
	b.WriteString("- Do not report mere duplicate findings, corroboration, or two findings on the same asset as a chain unless the traces show one step enabling the next.\n")
	b.WriteString("- Use only actual finding IDs, observation IDs, trace IDs, task IDs, and source finding IDs from the workspace files. Never invent identifiers or evidence.\n")
	b.WriteString("- Use findings.json validation_state/verdict/reasoning to evaluate each link. A link contradicted by validation is rejected; an untested link is observed/unknown, not confirmed.\n")
	b.WriteString("- Status rules: validated only when every required step is confirmed; partially_validated when at least one step is confirmed and none rejected; candidate when observed/unknown only; rejected when any required step is rejected; inconclusive when evidence is insufficient.\n")
	b.WriteString("- Explain the exploit path, structural flaw, and attacker capability in the summary/thesis.\n")
	if noiseFilter {
		b.WriteString("- Do not construct chains from excluded standalone non-security or out-of-scope noise unless an excluded item genuinely enables a real in-scope security or financial impact.\n\n")
		b.WriteString("## Excluded non-security and out-of-scope classes\n\n")
		b.WriteString(scanpolicy.Directive() + "\n")
	}
	return b.String()
}

func (a *ChainAgent) defaultPlan(traceFiles []string, workerCount int) chainAgentPlan {
	if workerCount <= 0 {
		workerCount = 3
	}
	focuses := []struct{ name, focus, prompt string }{
		{"Credential & auth chains", "Tracing leaked secrets, tokens, signatures, sessions, and authentication transitions into downstream access.",
			"Read all findings and traces. Find credential/secret/session/token exposures and trace whether they enable any later auth bypass, access-control, admin, or data-access step. Evaluate each link against validation results."},
		{"Network & web exposure chains", "Tracing HTTP/API/DNS/subdomain/redirect/takeover paths from external entry points to impact.",
			"Read all findings and traces. Find externally reachable endpoints, DNS/CNAME relationships, redirects, and web/API issues that enable a later impact. Evaluate each link against validation results."},
		{"Code, supply-chain & repo chains", "Tracing repository/workflow/code/package findings into deploy or runtime impact.",
			"Read all findings and traces. Find source/code/supply-chain/workflow issues and trace whether they enable a downstream code execution, access, or deployment compromise. Evaluate each link against validation results."},
		{"Cross-framework pivot chains", "Tracing multi-asset pivots across all frameworks, tasks, and scopes in the workspace.",
			"Read all findings and traces. Find cross-asset or cross-framework pivot chains where evidence from one asset/finding enables the next. Evaluate each link against validation results."},
	}
	plan := chainAgentPlan{}
	for i := range workerCount {
		item := focuses[i%len(focuses)]
		plan.Workers = append(plan.Workers, chainAgentWorkerPlan{
			ID: fmt.Sprintf("w%d", i+1), Name: item.name, Focus: item.focus, Prompt: item.prompt,
			Files: append([]string(nil), traceFiles...),
		})
	}
	return plan
}

func (a *ChainAgent) normalizePlan(plan chainAgentPlan, traceFiles []string) chainAgentPlan {
	if len(plan.Workers) == 0 {
		return a.defaultPlan(traceFiles, a.cfg.Workers)
	}
	maxWorkers := a.cfg.Workers
	if maxWorkers <= 0 {
		maxWorkers = 3
	}
	seen := map[string]bool{}
	out := chainAgentPlan{}
	for i, w := range plan.Workers {
		if len(out.Workers) >= maxWorkers {
			break
		}
		id := sanitizeChainID(firstNonEmpty(w.ID, fmt.Sprintf("w%d", i+1)))
		if seen[id] {
			id = fmt.Sprintf("%s-%d", id, i+1)
		}
		seen[id] = true
		w.ID = id
		if strings.TrimSpace(w.Name) == "" {
			w.Name = id
		}
		if strings.TrimSpace(w.Prompt) == "" {
			w.Prompt = "Evaluate all plausible exploit chains grounded in the workspace traces and findings, then write the required JSON to workers/worker-" + id + ".json."
		}
		if len(w.Files) == 0 {
			w.Files = append([]string(nil), traceFiles...)
		}
		out.Workers = append(out.Workers, w)
	}
	return out
}

func chainAgentFindingsDocument(findings []store.OrchestratorFinding, observations map[string][]store.OrchestratorObservation, validations map[string][]store.OrchestratorValidation) []map[string]any {
	out := make([]map[string]any, 0, len(findings))
	for i := range findings {
		f := findings[i]
		var raw map[string]any
		if b, err := json.Marshal(f); err == nil {
			_ = json.Unmarshal(b, &raw)
		}
		if raw == nil {
			raw = map[string]any{"id": f.ID, "title": f.Title}
		}
		obs := observations[f.ID]
		if obs == nil {
			obs = []store.OrchestratorObservation{}
		}
		raw["observations"] = obs
		vlist := validations[f.ID]
		if len(vlist) > 0 {
			latest := vlist[0]
			raw["latest_validation"] = map[string]any{
				"id": latest.ID, "verdict": latest.Verdict, "summary": latest.Summary,
				"method": latest.Kind, "validator_version": latest.ValidatorVersion,
				"result": latest.Result, "completed_at": latest.CompletedAt,
			}
		}
		out = append(out, raw)
	}
	return out
}

func writeJSONFile(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o600)
}

func chainAgentTraceFile(trace store.OrchestratorTraceBundle) []byte {
	var doc map[string]any
	if json.Unmarshal(trace.Trace, &doc) != nil || doc == nil {
		doc = map[string]any{}
	}
	var rawEvents []any
	if len(trace.Events) > 0 {
		_ = json.Unmarshal(trace.Events, &rawEvents)
	}
	if len(rawEvents) == 0 {
		rawEvents = chainAnySlice(doc["events"])
	}
	compactEvents := make([]map[string]any, 0, len(rawEvents))
	for i, rawEvent := range rawEvents {
		ev := anyMap(rawEvent)
		if ev == nil {
			continue
		}
		summary := firstNonEmpty(lookupString(ev, "summary", "label", "title"), lookupString(ev, "kind"))
		text := firstNonEmpty(lookupString(ev, "text", "message"), lookupString(ev, "detail"))
		detail := lookupString(ev, "detail")
		if strings.TrimSpace(text) == "" && strings.TrimSpace(detail) == "" && strings.TrimSpace(summary) == "" {
			raw := anyMap(ev["raw"])
			if raw != nil {
				text = firstNonEmpty(lookupString(raw, "stdout", "stderr", "output", "body", "content", "command", "result"))
			}
		}
		if strings.TrimSpace(text) == "" && strings.TrimSpace(detail) == "" && strings.TrimSpace(summary) == "" {
			continue
		}
		item := map[string]any{
			"seq": i + 1, "kind": firstNonEmpty(lookupString(ev, "kind"), "event"),
			"summary": truncateRunes(redactChainText(summary), 280),
			"text":    truncateRunes(redactChainText(firstNonEmpty(text, detail)), 1000),
		}
		for _, key := range []string{"ts", "role", "worker", "session", "tool", "tool_use_id", "intent_id"} {
			if v := lookupString(ev, key); v != "" {
				item[key] = v
			}
		}
		if detail != "" && detail != text {
			item["detail"] = truncateRunes(redactChainText(detail), 1000)
		}
		if isErr, ok := ev["is_error"].(bool); ok && isErr {
			item["is_error"] = true
		}
		compactEvents = append(compactEvents, item)
	}
	summary := map[string]any{
		"schema_version": 1,
		"trace_id":       trace.ID, "framework": firstNonEmpty(trace.Framework, lookupString(doc, "framework")),
		"task_id":     firstNonEmpty(trace.TaskID, lookupString(doc, "task_id")),
		"task_name":   firstNonEmpty(trace.TaskName, lookupString(doc, "task_name")),
		"task_status": firstNonEmpty(trace.TaskStatus, lookupString(doc, "task_status")),
		"scope_id":    trace.ScopeID, "scope_domain": trace.ScopeDomain,
		"collected_at": trace.CollectedAt.UTC().Format(time.RFC3339),
		"trace_sha256": trace.SHA256,
		"tokens":       doc["tokens"],
		"event_count":  len(compactEvents),
		"events":       compactEvents,
	}
	if assets := chainAnySlice(doc["assets"]); len(assets) > 0 {
		compactAssets := make([]any, 0, min(len(assets), 200))
		for _, raw := range assets {
			if len(compactAssets) >= 200 {
				break
			}
			m := anyMap(raw)
			if m == nil {
				continue
			}
			item := map[string]any{}
			for _, key := range []string{"type", "value", "host", "ip", "port", "url", "domain", "service", "label"} {
				if v := m[key]; v != nil {
					item[key] = v
				}
			}
			if len(item) > 0 {
				compactAssets = append(compactAssets, item)
			}
		}
		summary["assets"] = compactAssets
	}
	raw, _ := json.Marshal(summary)
	return append(raw, '\n')
}

func (a *ChainAgent) prepareWorkspace(ctx context.Context, e *Engine, orgID, runID, scopeID string, run *store.OrchestratorRun, traces []store.OrchestratorTraceBundle, findings []store.OrchestratorFinding, observations map[string][]store.OrchestratorObservation, graph *chainGraphDraft) (string, []string, error) {
	root := filepath.Join(a.cfg.WorkspaceRoot, orgID, runID)
	if err := os.RemoveAll(root); err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(filepath.Join(root, "traces"), 0o750); err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(filepath.Join(root, "workers"), 0o750); err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(filepath.Join(root, "logs"), 0o750); err != nil {
		return "", nil, err
	}
	provider, modelID := chainAgentProviderModel(a.cfg.Model)
	modelsRaw, err := chainModelsJSON(a.cfg.BaseURL, provider, modelID)
	if err != nil {
		return "", nil, err
	}
	if err := os.WriteFile(filepath.Join(root, "models.json"), modelsRaw, 0o600); err != nil {
		return "", nil, err
	}
	traceFiles := make([]string, 0, len(traces))
	traceMetas := make([]map[string]any, 0, len(traces))
	for _, trace := range traces {
		name := sanitizeChainID(trace.ID)
		if name == "worker" || name == "" {
			name = aliasHash(trace.ID)[:12]
		}
		rel := "traces/" + name + ".json"
		if err := os.WriteFile(filepath.Join(root, rel), chainAgentTraceFile(trace), 0o600); err != nil {
			return "", nil, err
		}
		traceFiles = append(traceFiles, rel)
		traceMetas = append(traceMetas, map[string]any{
			"trace_id": trace.ID, "framework": trace.Framework, "task_id": trace.TaskID,
			"task_name": trace.TaskName, "task_status": trace.TaskStatus, "scope_id": trace.ScopeID,
			"scope_domain": trace.ScopeDomain, "sha256": trace.SHA256, "file": rel,
		})
	}
	// Latest validations for every finding (cached verdict + reasoning).
	validations := map[string][]store.OrchestratorValidation{}
	for i := range findings {
		f := &findings[i]
		vals, _, err := e.Store.ListOrchestratorValidations(ctx, store.OrchestratorValidationFilter{OrgID: orgID, FindingID: f.ID, Limit: 3})
		if err == nil && len(vals) > 0 {
			validations[f.ID] = vals
		}
	}
	findingsDoc := chainAgentFindingsDocument(findings, observations, validations)
	if err := writeJSONFile(filepath.Join(root, "findings.json"), findingsDoc); err != nil {
		return "", nil, err
	}
	graphDoc := map[string]any{"nodes": []map[string]any{}, "edges": []map[string]any{}}
	if graph != nil {
		nodes := make([]map[string]any, 0, len(graph.nodes))
		for _, node := range graph.nodes {
			nodes = append(nodes, map[string]any{
				"kind": node.Kind, "key": node.Key, "label": node.Label,
				"confidence": node.Confidence,
			})
		}
		edges := make([]map[string]any, 0, len(graph.edges))
		for _, edge := range graph.edges {
			src := graph.nodes[edge.SrcDraftKey]
			dst := graph.nodes[edge.DstDraftKey]
			if src == nil || dst == nil {
				continue
			}
			edges = append(edges, map[string]any{
				"src_kind": src.Kind, "src_key": src.Key, "dst_kind": dst.Kind, "dst_key": dst.Key,
				"relation": edge.Relation, "label": edge.Label, "confidence": edge.Confidence,
			})
		}
		graphDoc["nodes"] = nodes
		graphDoc["edges"] = edges
	}
	if err := writeJSONFile(filepath.Join(root, "graph.json"), graphDoc); err != nil {
		return "", nil, err
	}
	if err := writeJSONFile(filepath.Join(root, "manifest.json"), map[string]any{
		"org_id": orgID, "run_id": runID, "scope_id": scopeID,
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"model":        a.cfg.Model, "provider": provider, "model_id": modelID,
		"worker_limit": a.cfg.Workers, "trace_count": len(traces), "finding_count": len(findings),
		"traces": traceMetas,
	}); err != nil {
		return "", nil, err
	}
	if err := os.WriteFile(filepath.Join(root, "brief.md"), []byte(chainWorkspaceBrief(orgID, runID, scopeID, run, traces, findings, !a.cfg.DisableNoiseFilter)), 0o600); err != nil {
		return "", nil, err
	}
	return root, traceFiles, nil
}

func workerPrompt(assignment chainAgentWorkerPlan, workerID string) string {
	var b strings.Builder
	b.WriteString("You are Chain Worker " + workerID + " (" + firstNonEmpty(assignment.Name, "worker") + ") for Orbitscale.\n")
	b.WriteString("Workspace root is the current directory. Read brief.md, manifest.json, findings.json, graph.json, and the traces under traces/ using your tools. You may use grep/read to inspect evidence; do not modify input files.\n")
	if strings.TrimSpace(assignment.Focus) != "" {
		b.WriteString("Focus: " + assignment.Focus + "\n")
	}
	if len(assignment.Files) > 0 {
		b.WriteString("Priority files/traces: " + strings.Join(assignment.Files, ", ") + "\n")
	}
	if strings.TrimSpace(assignment.Prompt) != "" {
		b.WriteString("Assignment:\n" + assignment.Prompt + "\n")
	}
	b.WriteString("Task: find every plausible directional multi-step exploit chain for your focus across ALL stored framework traces and findings, then evaluate each link against the latest validation verdicts in findings.json. Do not invent evidence or IDs. Discard duties that are only duplicate findings or corroboration without directional enablement. Be efficient: trace files are compact event summaries; use grep/read with focused queries, avoid printing entire files, cap yourself to roughly 15 tool calls, and write the final workers/worker-<id>.json early, and stop immediately after writing it (no further tool calls).\n")
	b.WriteString("Write the final JSON exactly as specified in the `Required chains.json schema` section of brief.md, wrapped as {\"chains\":[...]} to the file `workers/worker-" + workerID + ".json` using the write tool. Do not only return it in chat. If no valid chain exists, write {\"chains\":[]}.\n")
	return b.String()
}

func parseWorkerChains(path string, finalText string) []map[string]any {
	var doc struct {
		Chains []map[string]any `json:"chains"`
	}
	if err := extractJSONFile(path, &doc); err != nil {
		if textErr := extractJSONText(finalText, &doc); textErr != nil {
			return nil
		}
	}
	return doc.Chains
}

// Run orchestrates the Pi planner, worker fan-out, and evaluator, returning
// normalized chain rows ready for persistence.
func (a *ChainAgent) Run(ctx context.Context, e *Engine, orgID, runID, scopeID string, run *store.OrchestratorRun, traces []store.OrchestratorTraceBundle, findings []store.OrchestratorFinding, observations map[string][]store.OrchestratorObservation, graph *chainGraphDraft, emit func(store.OrchestratorRunEvent)) ([]store.OrchestratorChain, map[string]any, error) {
	if a == nil || e == nil {
		return nil, nil, errors.New("chain agent is not configured")
	}
	root, traceFiles, err := a.prepareWorkspace(ctx, e, orgID, runID, scopeID, run, traces, findings, observations, graph)
	if err != nil {
		return nil, nil, err
	}
	if emit != nil {
		emit(store.OrchestratorRunEvent{
			RunID: runID, Session: "chains", Worker: "planner", Kind: "tool_use", Label: "Chain planner",
			Tool: a.cfg.Model, Message: fmt.Sprintf("Planning chain evaluation across %d traces and %d findings", len(traces), len(findings)),
		})
	}
	plannerPrompt := fmt.Sprintf(`You are the Chain Planner for Orbitscale.
Workspace root is the current directory. Read brief.md, manifest.json, findings.json, graph.json, and inspect traces under traces/ using read/grep/find/ls as needed.
You must plan up to %d parallel Chain Worker agents to evaluate exploit chains across ALL traces and findings in this workspace. Each worker receives a focus and prompt and will write its candidate chains to workers/worker-<id>.json.
Workers must find directional multi-step chains grounded in actual trace evidence and evaluate links using findings.json validation state. Distribute the work so every framework trace and finding area is covered, balance the workload evenly across workers, and keep each worker mandate narrow enough to finish quickly.
Write `+"`plan.json`"+` with exactly this shape using the write tool:
{"workers":[{"id":"w1","name":"short name","focus":"what this worker investigates","prompt":"detailed instructions for this worker","files":["traces/<trace_id>.json"]}]}
Use at most %d workers and actual trace file paths from manifest.json. Be concise and write plan.json promptly using at most ~6 tool calls; do not dump whole trace files. Do not create chains.json yourself in this stage.`, a.cfg.Workers, a.cfg.Workers)
	planRes, planErr := a.runPi(ctx, root, "planner", plannerPrompt, filepath.Join(root, "plan.json"), "workers", true, "read,write,grep,find,ls")
	if planErr != nil {
		if emit != nil {
			emit(store.OrchestratorRunEvent{RunID: runID, Session: "chains", Worker: "planner", Kind: "error", Label: "Chain planner failed", IsError: true, Message: planErr.Error()})
		}
		return nil, nil, planErr
	}
	var plan chainAgentPlan
	if err := extractJSONFile(filepath.Join(root, "plan.json"), &plan); err != nil {
		if textErr := extractJSONText(planRes.Text, &plan); textErr != nil {
			return nil, nil, fmt.Errorf("chain planner produced no valid plan.json: %w", err)
		}
	}
	plan = a.normalizePlan(plan, traceFiles)
	if err := writeJSONFile(filepath.Join(root, "plan.json"), plan); err != nil {
		return nil, nil, err
	}
	totalUsage := planRes.Usage
	if emit != nil {
		names := make([]string, 0, len(plan.Workers))
		for _, w := range plan.Workers {
			names = append(names, w.ID+":"+firstNonEmpty(w.Name, w.Focus))
		}
		emit(store.OrchestratorRunEvent{
			RunID: runID, Session: "chains", Worker: "planner", Kind: "result", Label: "Chain plan ready",
			Message: fmt.Sprintf("Dispatched %d worker(s): %s", len(plan.Workers), strings.Join(names, ", ")),
			Data:    map[string]any{"workers": len(plan.Workers), "plan_file": "plan.json"},
		})
	}
	type workerResult struct {
		index  int
		plan   chainAgentWorkerPlan
		chains []map[string]any
		usage  piUsage
		err    error
	}
	results := make(chan workerResult, len(plan.Workers))
	var wg sync.WaitGroup
	for i, assignment := range plan.Workers {
		wg.Go(func() {
			workerID := assignment.ID
			if emit != nil {
				emit(store.OrchestratorRunEvent{
					RunID: runID, Session: "chains", Worker: "worker-" + workerID, Kind: "tool_use",
					Label:   "Chain worker · " + firstNonEmpty(assignment.Name, workerID),
					Message: firstNonEmpty(assignment.Focus, assignment.Prompt),
				})
			}
			res, runErr := a.runPi(ctx, root, "worker-"+workerID, workerPrompt(assignment, workerID), filepath.Join(root, "workers", "worker-"+workerID+".json"), "chains", false, "read,write,grep,find,ls")
			out := workerResult{index: i, plan: assignment, usage: res.Usage, err: runErr}
			if runErr == nil || true {
				out.chains = parseWorkerChains(filepath.Join(root, "workers", "worker-"+workerID+".json"), res.Text)
			}
			if runErr == nil && len(out.chains) == 0 {
				// Missing output is a worker failure unless the worker intentionally returned empty JSON.
				raw, readErr := os.ReadFile(filepath.Join(root, "workers", "worker-"+workerID+".json"))
				if readErr != nil {
					out.err = errors.New("worker did not write workers/worker-" + workerID + ".json")
				} else if len(strings.TrimSpace(string(raw))) == 0 {
					out.err = errors.New("worker output file is empty")
				}
			}
			if emit != nil {
				if out.err != nil {
					emit(store.OrchestratorRunEvent{RunID: runID, Session: "chains", Worker: "worker-" + workerID, Kind: "error", Label: "Chain worker failed", IsError: true, Message: out.err.Error()})
				} else {
					emit(store.OrchestratorRunEvent{RunID: runID, Session: "chains", Worker: "worker-" + workerID, Kind: "result", Label: "Chain worker done",
						Message: fmt.Sprintf("%s produced %d candidate chain(s)", firstNonEmpty(assignment.Name, workerID), len(out.chains)),
						Data:    map[string]any{"worker": workerID, "chains": len(out.chains)},
					})
				}
			}
			results <- out
		})
	}
	wg.Wait()
	close(results)
	ordered := make([]workerResult, 0, len(plan.Workers))
	for res := range results {
		ordered = append(ordered, res)
	}
	slices.SortStableFunc(ordered, func(a, b workerResult) int { return cmp.Compare(a.index, b.index) })
	workerErrors := 0
	workerChainCount := 0
	for _, res := range ordered {
		totalUsage.add(res.usage)
		if res.err != nil {
			workerErrors++
			continue
		}
		workerChainCount += len(res.chains)
	}
	if workerErrors == len(plan.Workers) && workerErrors > 0 {
		return nil, nil, errors.New("all chain workers failed")
	}
	if emit != nil {
		emit(store.OrchestratorRunEvent{
			RunID: runID, Session: "chains", Worker: "evaluator", Kind: "tool_use", Label: "Chain evaluator",
			Message: fmt.Sprintf("Reviewing %d candidate chain(s) from %d workers", workerChainCount, len(plan.Workers)-workerErrors),
		})
	}
	reviewPrompt := `You are the Chain Evaluator for Orbitscale.
Workspace root is the current directory. Read brief.md, manifest.json, findings.json, graph.json, plan.json, and all workers/worker-*.json files. Workers already inspected the traces; trust their evidence references and use findings.json validation verdict/reasoning. Do NOT run broad new trace analysis: spot-check at most 1-2 trace excerpts only if a worker claim is suspicious.
Merge duplicate candidate chains, falsify weak links against findings.json validation verdict/reasoning, and discard chains that are unsupported, contradicted, or merely duplicate findings/corroboration without directional enablement. Keep only grounded multi-step exploit chains. Each chain must cite real finding/observation/trace IDs and short evidence excerpts. Evaluate status per the rules in brief.md. Return at most 30 chains.
Work fast: keep yourself to roughly 8 tool calls. Use the write tool directly (do not generate the final file with a script) and put every surviving chain in the top-level ` + "`chains`" + ` array. Write the final JSON object exactly matching the schema in brief.md to ` + "`chains.json`" + ` as soon as you have merged and evaluated the worker outputs. Write {"chains":[]} only if you intentionally reject every candidate.`
	reviewRes, reviewErr := a.runPi(ctx, root, "evaluator", reviewPrompt, filepath.Join(root, "chains.json"), "chains", true, "read,write,grep,find,ls")
	if reviewErr != nil {
		if emit != nil {
			emit(store.OrchestratorRunEvent{RunID: runID, Session: "chains", Worker: "evaluator", Kind: "error", Label: "Chain evaluator failed", IsError: true, Message: reviewErr.Error()})
		}
		return nil, nil, reviewErr
	}
	totalUsage.add(reviewRes.Usage)
	var finalDoc struct {
		Chains []map[string]any `json:"chains"`
	}
	if err := extractJSONFile(filepath.Join(root, "chains.json"), &finalDoc); err != nil {
		if textErr := extractJSONText(reviewRes.Text, &finalDoc); textErr != nil {
			return nil, nil, fmt.Errorf("chain evaluator produced no valid chains.json: %w", err)
		}
	}
	fallbackMerged := false
	if len(finalDoc.Chains) == 0 && workerChainCount > 0 {
		for _, res := range ordered {
			if res.err == nil {
				finalDoc.Chains = append(finalDoc.Chains, res.chains...)
			}
		}
		fallbackMerged = len(finalDoc.Chains) > 0
	}
	if err := writeJSONFile(filepath.Join(root, "chains.json"), finalDoc); err != nil {
		return nil, nil, err
	}
	inputDigest := chainInputDigest(traces, findings)
	chains := normalizeAgentChains(finalDoc.Chains, orgID, runID, scopeID, findings, inputDigest, map[string]any{
		"agent": "pi", "model": a.cfg.Model, "workers": len(plan.Workers),
		"worker_candidates": workerChainCount, "worker_errors": workerErrors,
		"workspace": filepath.Join(orgID, runID), "evaluator_empty_fallback": fallbackMerged,
	})
	meta := map[string]any{
		"workspace":          filepath.Join(a.cfg.WorkspaceRoot, orgID, runID),
		"model":              a.cfg.Model,
		"workers":            len(plan.Workers),
		"worker_candidates":  workerChainCount,
		"worker_errors":      workerErrors,
		"input_tokens":       totalUsage.InputTokens,
		"output_tokens":      totalUsage.OutputTokens,
		"cache_read_tokens":  totalUsage.CacheRead,
		"cache_write_tokens": totalUsage.CacheWrite,
		"cost_usd":           totalUsage.CostUSD,
		"requests":           totalUsage.Requests,
		"plan_file":          filepath.Join(root, "plan.json"),
		"chains_file":        filepath.Join(root, "chains.json"), "evaluator_empty_fallback": fallbackMerged,
	}
	return chains, meta, nil
}

func chainStringList(values any) []string {
	out := []string{}
	switch v := values.(type) {
	case []string:
		out = append(out, v...)
	case []any:
		for _, item := range v {
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" && s != "<nil>" {
				out = append(out, s)
			}
		}
	case string:
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func chainMapList(values any) []map[string]any {
	out := []map[string]any{}
	for _, raw := range chainAnySlice(values) {
		if m := anyMap(raw); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func normalizeAgentChains(raw []map[string]any, orgID, runID, scopeID string, findings []store.OrchestratorFinding, inputDigest string, evalMeta map[string]any) []store.OrchestratorChain {
	knownFindings := map[string]bool{}
	for i := range findings {
		knownFindings[findings[i].ID] = true
	}
	byFingerprint := map[string]store.OrchestratorChain{}
	for i, item := range raw {
		if item == nil {
			continue
		}
		title := truncateRunes(lookupString(item, "title"), 300)
		if title == "" {
			title = "Exploit chain #" + fmt.Sprint(i+1)
		}
		thesis := truncateRunes(lookupString(item, "thesis", "rationale"), 1200)
		summary := truncateRunes(lookupString(item, "summary", "description"), 2400)
		severity := store.NormalizeOrchestratorSeverity(lookupString(item, "severity"))
		status := strings.ToLower(strings.TrimSpace(lookupString(item, "status")))
		switch status {
		case "validated", "partially_validated", "candidate", "rejected", "inconclusive":
		default:
			status = "candidate"
		}
		impact := chainClampInt(int(lookupFloat(item, "impact_score", "impact")), 0, 100)
		if impact == 0 {
			impact = chainSeverityScore(severity)
		}
		confidence := chainClampInt(int(lookupFloat(item, "confidence")), 0, 100)
		if confidence == 0 {
			confidence = 60
		}
		stepsOut := []store.OrchestratorChainStep{}
		for si, rawStep := range chainAnySlice(item["steps"]) {
			step := anyMap(rawStep)
			if step == nil {
				continue
			}
			fids := chainStringList(step["finding_ids"])
			validFIDs := make([]string, 0, len(fids))
			for _, fid := range fids {
				if knownFindings[fid] {
					validFIDs = append(validFIDs, fid)
				}
			}
			state := strings.ToLower(strings.TrimSpace(lookupString(step, "state", "status", "validation_state")))
			switch state {
			case "confirmed", "corroborated", "observed", "rejected", "unknown":
			default:
				state = "observed"
			}
			stepConf := chainClampInt(int(lookupFloat(step, "confidence")), 0, 100)
			if stepConf == 0 {
				stepConf = 60
			}
			refs := chainMapList(step["evidence_refs"])
			// Redact long excerpts before storing/displaying.
			for _, ref := range refs {
				if excerpt, ok := ref["excerpt"].(string); ok {
					ref["excerpt"] = truncateRunes(redactChainText(excerpt), 300)
				}
			}
			order := int(lookupFloat(step, "order"))
			if order <= 0 {
				order = si + 1
			}
			stepsOut = append(stepsOut, store.OrchestratorChainStep{
				Order: order, Kind: firstNonEmpty(lookupString(step, "kind"), "finding"),
				Title:      truncateRunes(lookupString(step, "title"), 300),
				Summary:    truncateRunes(lookupString(step, "summary", "description"), 1200),
				FromNodeID: lookupString(step, "from_node_id"), ToNodeID: lookupString(step, "to_node_id"),
				Relation: lookupString(step, "relation"), FindingIDs: validFIDs,
				ObservationIDs: chainStringList(step["observation_ids"]), TraceID: lookupString(step, "trace_id"),
				EvidenceRefs: refs, State: state, Confidence: stepConf,
				MissingProof: truncateRunes(lookupString(step, "missing_proof"), 500),
			})
		}
		if len(stepsOut) < 2 {
			continue
		}
		slices.SortStableFunc(stepsOut, func(a, b store.OrchestratorChainStep) int { return cmp.Compare(a.Order, b.Order) })
		for si := range stepsOut {
			stepsOut[si].Order = si + 1
		}
		evidence := chainMapList(item["evidence_refs"])
		if len(evidence) == 0 {
			evidence = mergeChainStepRefs(stepsOut)
		}
		parts := []string{strings.ToLower(title)}
		for _, step := range stepsOut {
			parts = append(parts, strings.Join([]string{step.Kind, step.Relation, strings.Join(step.FindingIDs, "+"), step.TraceID, step.Title}, "|"))
		}
		fp := aliasHash("chain|agent|" + strings.Join(parts, "||"))
		if _, dup := byFingerprint[fp]; dup {
			continue
		}
		prereqs := chainMapList(item["prerequisites"])
		if len(prereqs) == 0 {
			prereqs = []map[string]any{{"kind": "scope", "description": "All steps are grounded in authorized-scope traces and findings."}}
		}
		missing := chainMapList(item["missing_links"])
		evaluation := map[string]any{}
		if em, ok := item["evaluation"].(map[string]any); ok {
			for k, v := range em {
				evaluation[k] = v
			}
		}
		for k, v := range evalMeta {
			evaluation[k] = v
		}
		byFingerprint[fp] = store.OrchestratorChain{
			OrgID: orgID, ScopeID: scopeID, RunID: runID,
			Fingerprint: fp, Title: title, Thesis: thesis, Summary: summary,
			Severity: severity, ImpactScore: impact, Confidence: confidence,
			Status: status, Steps: stepsOut, Prerequisites: prereqs,
			MissingLinks: missing, Evaluation: evaluation, InputDigest: inputDigest,
			EvidenceRefs: evidence,
		}
	}
	out := make([]store.OrchestratorChain, 0, len(byFingerprint))
	for _, c := range byFingerprint {
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b store.OrchestratorChain) int {
		if c := cmp.Compare(b.ImpactScore, a.ImpactScore); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
			return c
		}
		return cmp.Compare(a.Title, b.Title)
	})
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}
