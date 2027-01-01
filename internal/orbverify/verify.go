package orbverify

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
)

const (
	triageChunkSize  = 20
	maxWorkerRetries = 2
)

func (c *Client) emit(cb Callbacks, event Event) {
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	if event.Kind == "" {
		event.Kind = "event"
	}
	if event.Session == "" {
		event.Session = "verify"
	}
	if cb.OnEvent != nil {
		cb.OnEvent(event)
	}
}

func (c *Client) status(cb Callbacks, status, phase, lastError string, summary map[string]any) {
	if cb.OnStatus != nil {
		cb.OnStatus(RunUpdate{Status: status, Phase: phase, LastError: lastError, Summary: summary})
	}
}

func verifyBrief(req RunRequest, traceCount int, candidates []Candidate, model string, noiseFilter bool) string {
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = "Independently verify every framework finding for reachability, exploitability, falsification, and targeted remediation."
	}
	var b strings.Builder
	b.WriteString("# Orbitscale Verify workspace\n\n")
	fmt.Fprintf(&b, "- Org: `%s`\n- Scope: `%s`\n- Task: `%s`\n- Source framework traces: %d\n- Candidate findings: %d\n- Model: `%s`\n",
		req.OrgID, req.ScopeID, req.TaskID, traceCount, len(candidates), model)
	b.WriteString("- Goal: " + goal + "\n\n")
	b.WriteString("## Files\n")
	b.WriteString("- `manifest.json`: task metadata and source trace count.\n")
	b.WriteString("- `candidates.json`: deduplicated candidate findings with source framework/task/finding IDs, `repo_snapshot`, `trace_events_file`, and `active_check_file` paths.\n")
	b.WriteString("- `repos/<name>/...`: read-only local repository snapshots when mounted. Never modify files inside `repos/`.\n")
	b.WriteString("- `evidence/<candidate-id>/trace_events.jsonl`: hydrated runtime events (HTTP requests/responses, tool outputs) extracted from stored agent traces.\n")
	b.WriteString("- `evidence/<candidate-id>/active_check.json`: deterministic read-only HTTP/TLS/DNS check output when available.\n")
	b.WriteString("- `triage.json`, `workers/<candidate-id>.json`, `results.json`: stage outputs.\n\n")
	b.WriteString("## Verification methodology\n\n")
	b.WriteString("1. **Inspect primary evidence first.** Read the cited repository lines (`repos/`), hydrated trace events (`trace_events.jsonl`), and any `active_check.json` before forming a verdict.\n")
	b.WriteString("2. **Trace attacker-controlled input forward.** Establish the concrete entry point, production path, authorization/validation controls, and security-sensitive sink.\n")
	if noiseFilter {
		b.WriteString("3. **Actively attempt falsification.** Look for auth/authz guards, sanitization, encoding, unreachable/dead code, safe defaults, or contradicted claims. Mark contradicted, non-security, or excluded out-of-scope claims `false_positive` unless chained into demonstrated security or financial impact.\n")
	} else {
		b.WriteString("3. **Actively attempt falsification.** Look for auth/authz guards, sanitization, encoding, unreachable/dead code, safe defaults, or contradicted claims. Mark contradicted or non-security claims `false_positive`.\n")
	}
	b.WriteString("4. **Hard evidence gate (enforced in code).** Every `evidence_ref` is checked against `repos/`, `trace_events.jsonl`, or `active_check.json`. Any `confirmed` verdict without a verified source/trace/live citation is automatically downgraded to `likely`.\n")
	b.WriteString("5. **Quote exact excerpts.** Copy exact short lines from files you actually read in `evidence_refs`.\n\n")
	if noiseFilter {
		b.WriteString("## Excluded non-security and out-of-scope classes\n\n")
		b.WriteString(scanpolicy.Directive() + "\n\n")
	}
	b.WriteString("## Verdict & rubric schemas\n\n")
	b.WriteString("- `confirmed`: concrete verified evidence in `repos/`, `trace_events.jsonl`, or `active_check.json` with a realistic attacker path and no observed blocker.\n")
	b.WriteString("- `likely`: strong support, but a runtime/environment proof is missing.\n")
	if noiseFilter {
		b.WriteString("- `false_positive`: contradicted by code/trace evidence, unreachable, mitigated, or matches an excluded out-of-scope/non-security class without a demonstrated impact chain.\n")
	} else {
		b.WriteString("- `false_positive`: contradicted by code/trace evidence, unreachable, or mitigated.\n")
	}
	b.WriteString("- `inconclusive`: insufficient evidence to confirm or reject.\n\n")
	b.WriteString("Worker (`workers/<candidate-id>.json`):\n```json\n{\"candidate_id\":\"candidate-0001\",\"verdict\":\"confirmed|likely|false_positive|inconclusive\",\"confidence\":0,\"exploitability\":\"proven|high|conditional|theoretical|none\",\"summary\":\"concise explanation\",\"attacker_path\":\"entry -> path -> sink\",\"falsification\":\"blockers checked\",\"missing_evidence\":\"\",\"remediation\":\"targeted fix\",\"report\":\"markdown report\",\"poc\":\"safe reproduction steps\",\"rubric\":[{\"id\":\"entry\",\"check\":\"Untrusted attacker entry point established\",\"status\":\"pass|fail|not_applicable|unverifiable\",\"evidence_ref\":\"path:line\",\"notes\":\"...\"}],\"evidence_refs\":[{\"source\":\"candidate-0001\",\"file_path\":\"repos/.../file.go\",\"line\":42,\"excerpt\":\"exact short quote from file\"}],\"data\":{}}\n```\n")
	b.WriteString("Evaluator (`results.json`):\n```json\n{\"findings\":[{\"candidate_ids\":[\"candidate-0001\"],\"title\":\"...\",\"severity\":\"critical|high|medium|low|info\",\"vuln_class\":\"...\",\"cwe\":\"CWE-...\",\"repository\":\"...\",\"file_path\":\"...\",\"verdict\":\"confirmed|likely|false_positive|inconclusive\",\"confidence\":0,\"exploitability\":\"...\",\"summary\":\"...\",\"attacker_path\":\"...\",\"falsification\":\"...\",\"missing_evidence\":\"...\",\"remediation\":\"...\",\"report\":\"markdown\",\"poc\":\"markdown\",\"rubric\":[],\"evidence_refs\":[]}]}\n```\n")
	return b.String()
}

func triageChunkPrompt(chunkFile, outFile string, count int) string {
	return fmt.Sprintf(`You are the Triage Planner for Orbitscale Verify.
Read brief.md and %s (%d candidate findings).
Produce a triage plan for EVERY candidate ID in %s without dropping any.
For each candidate, specify:
- priority (critical|high|medium|low|info)
- attacker_entry (concrete external input or actor-controlled state)
- verification_focus (exact source/trace/active-check verification and falsification checks)
- threat_model (required attacker capability and assumptions)

Write %s using the write tool with shape:
{"items":[{"candidate_id":"candidate-0001","priority":"...","attacker_entry":"...","verification_focus":"...","threat_model":"..."}]}
Stop immediately after writing %s.`, chunkFile, count, chunkFile, outFile, outFile)
}

func workerPrompt(cand Candidate, triage TriageItem, repairNote string) string {
	candJSON, _ := json.MarshalIndent(cand, "", "  ")
	triageJSON, _ := json.MarshalIndent(triage, "", "  ")
	var b strings.Builder
	b.WriteString("You are a Vuln Verifier worker for Orbitscale Verify.\n")
	b.WriteString("Verify exactly one candidate finding: `" + cand.ID + "`.\n\n")
	if repairNote != "" {
		b.WriteString("IMPORTANT — Previous attempt failed validation: " + repairNote + "\nEnsure you write strictly valid JSON matching the schema.\n\n")
	}
	b.WriteString("## Candidate\n```json\n" + string(candJSON) + "\n```\n\n")
	b.WriteString("## Triage Plan\n```json\n" + string(triageJSON) + "\n```\n\n")
	b.WriteString("## Available Evidence Files\n")
	if cand.RepoSnapshot != "" {
		b.WriteString("- Read-only repository snapshot: `" + cand.RepoSnapshot + "`")
		if cand.FilePath != "" {
			b.WriteString(" (start with `" + cand.RepoSnapshot + "/" + cand.FilePath + "`)")
		}
		b.WriteString("\n")
	}
	if cand.TraceEventsFile != "" {
		fmt.Fprintf(&b, "- Hydrated runtime trace transcript (%d events): `%s`\n", cand.TraceEventCount, cand.TraceEventsFile)
	}
	if cand.ActiveCheckFile != "" {
		fmt.Fprintf(&b, "- Deterministic read-only active check (%s): `%s`\n", cand.ActiveVerdict, cand.ActiveCheckFile)
	}
	if cand.RepoSnapshot == "" && cand.TraceEventsFile == "" && cand.ActiveCheckFile == "" {
		b.WriteString("- No repo snapshot, trace transcript, or active check is attached. Judge only from the candidate summary and mark `likely`, `false_positive`, or `inconclusive` (never `confirmed`).\n")
	}
	b.WriteString("\n## Required Steps\n")
	b.WriteString("1. Read the primary evidence files above using read/grep/find/ls. Never modify files outside `workers/`.\n")
	b.WriteString("2. Complete the 4-check `rubric`: `entry` (untrusted entry point), `flow` (code/request path to sink), `controls` (auth/validation/mitigation check), `proof` (concrete source, trace, or active check evidence).\n")
	b.WriteString("3. Include exact short quotes in `evidence_refs` (`file_path`, `line`, `excerpt`) copied verbatim from files you read. Note: unverified `confirmed` verdicts are automatically downgraded to `likely`.\n")
	b.WriteString("4. Write a single valid JSON object to `workers/" + cand.ID + ".json` with `candidate_id` set to `" + cand.ID + "` and `confidence` as an integer 0-100.\n")
	b.WriteString("5. Stop immediately after writing `workers/" + cand.ID + ".json`.\n")
	return b.String()
}

func evaluatorPrompt(summaryFile string, count int) string {
	return fmt.Sprintf(`You are the Verification Evaluator for Orbitscale Verify.
Read brief.md and %s (compact summaries of %d worker verification results). You may inspect specific files under workers/ only if needed to resolve a merge conflict.
Your job:
1. Merge duplicates that share the exact same root cause and location, preserving all candidate IDs in candidate_ids.
2. Falsify weak claims: downgrade or reject any verdict contradicted by evidence or lacking a supported attacker path.
3. Cover EVERY candidate ID from %s in at least one final finding. Never invent candidate IDs or citations.
4. Preserve verified evidence_refs, rubric checks, remediation, report, and PoC from the winning worker(s).
5. Write results.json using the write tool with top-level key "findings" matching the evaluator schema in brief.md, then stop immediately.`, summaryFile, count, summaryFile)
}

func normalizeVerdict(value string) string {
	switch strings.ToLower(strings.TrimSpace(strings.ReplaceAll(value, "-", "_"))) {
	case "confirmed", "confirm", "true_positive", "validated", "verified":
		return "confirmed"
	case "likely", "probable", "needs_review", "needs_review_or_runtime_proof":
		return "likely"
	case "false_positive", "falsepositive", "rejected", "invalid", "not_vulnerable":
		return "false_positive"
	default:
		return "inconclusive"
	}
}

func clampConfidence(value int) int {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}

func cleanRubric(items []RubricCheck) []RubricCheck {
	if len(items) == 0 {
		return nil
	}
	out := make([]RubricCheck, 0, len(items))
	for _, it := range items {
		it.ID = cleanText(strings.TrimSpace(it.ID))
		it.Check = cleanText(strings.TrimSpace(it.Check))
		it.EvidenceRef = cleanText(strings.TrimSpace(it.EvidenceRef))
		it.Notes = cleanText(strings.TrimSpace(it.Notes))
		switch strings.ToLower(strings.TrimSpace(it.Status)) {
		case "pass", "passed", "yes", "true":
			it.Status = "pass"
		case "fail", "failed", "no", "false":
			it.Status = "fail"
		case "not_applicable", "n/a", "na":
			it.Status = "not_applicable"
		default:
			it.Status = "unverifiable"
		}
		if it.ID != "" || it.Check != "" {
			out = append(out, it)
		}
	}
	return out
}

func cleanWorkerResult(r WorkerResult) WorkerResult {
	r.CandidateID = cleanText(r.CandidateID)
	r.Verdict = normalizeVerdict(r.Verdict)
	r.Confidence = clampConfidence(r.Confidence)
	r.Exploitability = cleanText(strings.ToLower(strings.TrimSpace(r.Exploitability)))
	r.Summary = cleanText(r.Summary)
	r.AttackerPath = cleanText(r.AttackerPath)
	r.Falsification = cleanText(r.Falsification)
	r.MissingEvidence = cleanText(r.MissingEvidence)
	r.Remediation = cleanText(r.Remediation)
	r.Report = cleanText(r.Report)
	r.PoC = cleanText(r.PoC)
	r.Rubric = cleanRubric(r.Rubric)
	return r
}

func fallbackReport(c Candidate, r WorkerResult) string {
	if strings.TrimSpace(r.Report) != "" {
		return r.Report
	}
	var b strings.Builder
	b.WriteString("## " + firstNonEmpty(c.Title, "Verification report") + "\n\n")
	fmt.Fprintf(&b, "**Verdict:** `%s` (confidence %d%%)\n\n", r.Verdict, r.Confidence)
	if r.Summary != "" {
		b.WriteString("### Summary\n\n" + r.Summary + "\n\n")
	}
	if r.AttackerPath != "" {
		b.WriteString("### Attacker path\n\n" + r.AttackerPath + "\n\n")
	}
	if r.Falsification != "" {
		b.WriteString("### Falsification checks\n\n" + r.Falsification + "\n\n")
	}
	if r.MissingEvidence != "" {
		b.WriteString("### Missing evidence\n\n" + r.MissingEvidence + "\n\n")
	}
	if r.Remediation != "" {
		b.WriteString("### Remediation\n\n" + r.Remediation + "\n\n")
	}
	if loc := firstNonEmpty(strings.Trim(c.Repository+"/"+c.FilePath, "/"), c.URL, c.Asset); loc != "" {
		b.WriteString("### Location\n\n`" + loc + "`\n")
	}
	return b.String()
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func normalizeFinal(raw []FinalFinding, candidates []Candidate, workers map[string]WorkerResult) []FinalFinding {
	return normalizeFinalWithRoot("", raw, candidates, workers)
}

func normalizeFinalWithRoot(root string, raw []FinalFinding, candidates []Candidate, workers map[string]WorkerResult) []FinalFinding {
	byID := map[string]Candidate{}
	for _, c := range candidates {
		byID[c.ID] = c
	}
	out := make([]FinalFinding, 0, len(raw))
	covered := map[string]bool{}
	add := func(item FinalFinding) {
		ids := []string{}
		seen := map[string]bool{}
		for _, id := range append(append([]string{}, item.CandidateIDs...), item.CandidateID) {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			if _, ok := byID[id]; !ok {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			return
		}
		fresh := []string{}
		for _, id := range ids {
			if !covered[id] {
				fresh = append(fresh, id)
			}
		}
		if len(fresh) == 0 {
			return
		}
		item.CandidateIDs = fresh
		item.CandidateID = fresh[0]
		first := byID[fresh[0]]
		w, hasWorker := workers[fresh[0]]

		item.Fingerprint = firstNonEmpty(item.Fingerprint, first.Fingerprint)
		item.Title = firstNonEmpty(item.Title, first.Title)
		item.Severity = firstNonEmpty(item.Severity, first.Severity)
		item.VulnClass = firstNonEmpty(item.VulnClass, first.VulnClass)
		item.CWE = firstNonEmpty(item.CWE, first.CWE)
		item.CVE = firstNonEmpty(item.CVE, first.CVE)
		item.Repository = firstNonEmpty(item.Repository, first.Repository)
		item.FilePath = firstNonEmpty(item.FilePath, first.FilePath)
		item.Symbol = firstNonEmpty(item.Symbol, first.Symbol)
		item.Asset = firstNonEmpty(item.Asset, first.Asset)
		item.URL = firstNonEmpty(item.URL, first.URL)
		item.Target = firstNonEmpty(item.Target, first.Target)
		item.Route = firstNonEmpty(item.Route, first.Route)
		item.ExternalID = firstNonEmpty(item.ExternalID, first.ID)

		if hasWorker {
			item.Summary = firstNonEmpty(item.Summary, w.Summary)
			item.AttackerPath = firstNonEmpty(item.AttackerPath, w.AttackerPath)
			item.Falsification = firstNonEmpty(item.Falsification, w.Falsification)
			item.MissingEvidence = firstNonEmpty(item.MissingEvidence, w.MissingEvidence)
			item.Remediation = firstNonEmpty(item.Remediation, w.Remediation)
			item.Report = firstNonEmpty(item.Report, w.Report)
			item.PoC = firstNonEmpty(item.PoC, w.PoC)
			item.Exploitability = firstNonEmpty(item.Exploitability, w.Exploitability)
			if len(item.Rubric) == 0 {
				item.Rubric = w.Rubric
			}
			if len(item.EvidenceRefs) == 0 {
				item.EvidenceRefs = w.EvidenceRefs
			}
			if item.EvidenceTier == "" {
				item.EvidenceTier = w.EvidenceTier
				item.CitationsVerified = w.CitationsVerified
				item.CitationsTotal = w.CitationsTotal
				item.DowngradedReason = w.DowngradedReason
			}
		}
		if len(item.Sources) == 0 {
			for _, id := range fresh {
				item.Sources = append(item.Sources, byID[id].Sources...)
			}
		}
		if root != "" {
			item.WorkerResult = enforceEvidenceGate(root, first, item.WorkerResult)
		} else {
			item.WorkerResult = cleanWorkerResult(item.WorkerResult)
		}
		item.Title = cleanText(item.Title)
		item.VulnClass = cleanText(item.VulnClass)
		if strings.TrimSpace(item.Report) == "" {
			item.Report = fallbackReport(first, item.WorkerResult)
		}
		for _, id := range fresh {
			covered[id] = true
		}
		out = append(out, item)
	}

	for _, item := range raw {
		add(item)
	}
	// Preserve any candidate the evaluator omitted, using its worker result.
	for _, cand := range candidates {
		if covered[cand.ID] {
			continue
		}
		worker, ok := workers[cand.ID]
		if !ok {
			worker = WorkerResult{
				CandidateID:     cand.ID,
				Verdict:         "inconclusive",
				Summary:         "No verifier result was produced for this candidate.",
				MissingEvidence: "verification worker output missing",
			}
		}
		add(FinalFinding{
			WorkerResult: worker,
			CandidateIDs: []string{cand.ID},
			Fingerprint:  cand.Fingerprint,
			Title:        cand.Title,
			Severity:     cand.Severity,
			VulnClass:    cand.VulnClass,
			CWE:          cand.CWE,
			CVE:          cand.CVE,
			Repository:   cand.Repository,
			FilePath:     cand.FilePath,
			Symbol:       cand.Symbol,
			Asset:        cand.Asset,
			URL:          cand.URL,
			Target:       cand.Target,
			Route:        cand.Route,
			ExternalID:   cand.ID,
			Sources:      cand.Sources,
		})
	}
	slices.SortStableFunc(out, func(a, b FinalFinding) int {
		if c := cmp.Compare(severityRank(b.Severity), severityRank(a.Severity)); c != 0 {
			return c
		}
		return cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title))
	})
	return out
}

func (c *Client) loadCachedWorker(path, expectedHash string) (WorkerResult, bool) {
	var res WorkerResult
	if err := extractJSONFile(path, &res); err != nil {
		return WorkerResult{}, false
	}
	if expectedHash == "" || res.EvidenceHash != expectedHash {
		return WorkerResult{}, false
	}
	if strings.HasPrefix(res.Summary, "Verification worker failed:") || strings.HasPrefix(res.Summary, "Skipped due to budget cap") {
		return WorkerResult{}, false
	}
	return res, true
}

func (c *Client) acquireGlobalSlot(ctx context.Context) error {
	if c.globalSem == nil {
		return nil
	}
	select {
	case c.globalSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) releaseGlobalSlot() {
	if c.globalSem != nil {
		<-c.globalSem
	}
}

func (c *Client) run(ctx context.Context, req RunRequest, cb Callbacks) error {
	root := filepath.Clean(req.Workspace)
	base := filepath.Clean(c.cfg.WorkspaceRoot)
	if rel, err := filepath.Rel(base, root); err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return errors.New("workspace path escapes the verification workspace root")
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return err
	}
	// Fresh start / Retry wipes derived outputs; Resume preserves valid cached workers.
	if !req.Resume {
		for _, child := range []string{"workers", "repos", "logs", "prompts", "evidence"} {
			_ = os.RemoveAll(filepath.Join(root, child))
		}
		for _, file := range []string{"triage.json", "results.json"} {
			_ = os.Remove(filepath.Join(root, file))
		}
	} else {
		_ = os.RemoveAll(filepath.Join(root, "repos"))
		_ = os.RemoveAll(filepath.Join(root, "prompts"))
		_ = os.Remove(filepath.Join(root, "results.json"))
	}
	for _, dir := range []string{"workers", "repos", "logs", "prompts", "evidence"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			return err
		}
	}

	workerTimeout := c.cfg.WorkerTimeout
	if req.Timeout > 0 && req.Timeout < workerTimeout {
		workerTimeout = req.Timeout
	}
	maxCost := req.MaxCostUSD
	if maxCost <= 0 {
		maxCost = c.cfg.MaxCostUSD
	}

	summary := map[string]any{
		"model":        c.cfg.Model,
		"resumed":      req.Resume,
		"active_check": req.ActiveChecks,
		"write_back":   req.WriteBack,
	}
	c.status(cb, "running", "collecting", "", summary)
	c.emit(cb, Event{Session: "verify", Worker: "collector", Kind: "tool_use", Label: "Collecting findings & traces", Tool: "traces", Message: fmt.Sprintf("Reading stored framework traces for scope %s", req.ScopeID)})

	candidates, tracesByKey, traceCount, err := c.collectCandidates(ctx, req)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	summary["source_traces"] = traceCount
	summary["candidates"] = len(candidates)
	c.emit(cb, Event{Session: "verify", Worker: "collector", Kind: "result", Label: "Candidates collected", Message: fmt.Sprintf("%d unique candidate finding(s) from %d trace(s)", len(candidates), traceCount), Data: map[string]any{"candidates": len(candidates), "traces": traceCount}})

	if len(candidates) == 0 {
		_ = writeJSONFile(filepath.Join(root, "candidates.json"), candidates)
		_ = writeJSONFile(filepath.Join(root, "manifest.json"), map[string]any{
			"org_id": req.OrgID, "scope_id": req.ScopeID, "task_id": req.TaskID,
			"model": c.cfg.Model, "source_traces": traceCount, "candidates": 0,
		})
		_ = os.WriteFile(filepath.Join(root, "brief.md"), []byte(verifyBrief(req, traceCount, candidates, c.cfg.Model, !c.cfg.DisableNoiseFilter)), 0o600)
		summary["findings"] = 0
		summary["verdicts"] = map[string]int{}
		summary["note"] = "No framework findings matched the selected scope and filters."
		if cb.OnFindings != nil {
			cb.OnFindings([]FinalFinding{}, Usage{})
		}
		c.emit(cb, Event{Session: "verify", Worker: "collector", Kind: "result", Label: "Nothing to verify", Message: "No framework findings matched the selected scope and filters."})
		c.status(cb, "completed", "completed", "", summary)
		return nil
	}

	// Prepare workspace: models.json, repo snapshots, hydrated trace transcripts, active checks.
	c.status(cb, "running", "preparing", "", summary)
	provider, modelID := providerModel(c.cfg.Model)
	modelsRaw, err := modelsJSON(c.cfg.BaseURL, provider, modelID)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "models.json"), modelsRaw, 0o600); err != nil {
		return err
	}

	repoLinks := map[string]string{}
	hydratedTraces := 0
	activeChecksRun := 0
	for i := range candidates {
		if strings.TrimSpace(candidates[i].Repository) != "" {
			if repoDir := c.resolveRepoSnapshot(req.OrgID, candidates[i]); repoDir != "" {
				name, exists := repoLinks[repoDir]
				if !exists {
					name = sanitizeName(candidates[i].Repository) + "-" + shortHash(repoDir)
					linkPath := filepath.Join(root, "repos", name)
					_ = os.RemoveAll(linkPath)
					if symErr := os.Symlink(repoDir, linkPath); symErr == nil {
						repoLinks[repoDir] = name
					} else {
						c.log.Warn("Orbitscale Verify repository symlink failed", "repo", candidates[i].Repository, "error", symErr)
						continue
					}
				}
				candidates[i].RepoSnapshot = "repos/" + name
			}
		}
		if relTrace, evCount := hydrateTraceEvidence(root, candidates[i], tracesByKey); relTrace != "" {
			candidates[i].TraceEventsFile = relTrace
			candidates[i].TraceEventCount = evCount
			hydratedTraces++
		}
		if req.ActiveChecks && ctx.Err() == nil {
			if relActive, activeVerdict := c.runActiveCheck(ctx, req.OrgID, root, candidates[i]); relActive != "" {
				candidates[i].ActiveCheckFile = relActive
				candidates[i].ActiveVerdict = activeVerdict
				activeChecksRun++
			}
		}
		candidates[i].EvidenceHash = computeEvidenceHash(candidates[i], c.cfg.Model)
	}
	summary["repos_mounted"] = len(repoLinks)
	summary["traces_hydrated"] = hydratedTraces
	summary["active_checks_run"] = activeChecksRun
	c.emit(cb, Event{
		Session: "verify", Worker: "collector", Kind: "result", Label: "Evidence hydrated",
		Message: fmt.Sprintf("Mounted %d repo(s), hydrated %d trace transcript(s), ran %d read-only active check(s)", len(repoLinks), hydratedTraces, activeChecksRun),
	})

	if err := writeJSONFile(filepath.Join(root, "candidates.json"), candidates); err != nil {
		return err
	}
	manifest := map[string]any{
		"org_id": req.OrgID, "scope_id": req.ScopeID, "task_id": req.TaskID,
		"name": req.Name, "goal": req.Goal, "frameworks": req.Frameworks,
		"model": c.cfg.Model, "provider": provider, "model_id": modelID,
		"source_traces": traceCount, "candidates": len(candidates),
		"repos_mounted": len(repoLinks), "traces_hydrated": hydratedTraces,
		"active_checks_run": activeChecksRun,
		"generated_at":      time.Now().UTC().Format(time.RFC3339),
	}
	if err := writeJSONFile(filepath.Join(root, "manifest.json"), manifest); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "brief.md"), []byte(verifyBrief(req, traceCount, candidates, c.cfg.Model, !c.cfg.DisableNoiseFilter)), 0o600); err != nil {
		return err
	}

	usageTotal := Usage{}

	// Stage 1: chunked triage/planner (avoids 128k context overflow on large scopes).
	c.status(cb, "running", "triage", "", summary)
	triageMap := map[string]TriageItem{}
	if req.Resume {
		var cachedTriage struct {
			Items []TriageItem `json:"items"`
		}
		if extractJSONFile(filepath.Join(root, "triage.json"), &cachedTriage) == nil {
			for _, item := range cachedTriage.Items {
				triageMap[item.CandidateID] = item
			}
		}
	}
	missingTriage := make([]Candidate, 0, len(candidates))
	for _, cand := range candidates {
		if _, ok := triageMap[cand.ID]; !ok {
			missingTriage = append(missingTriage, cand)
		}
	}
	if len(missingTriage) > 0 {
		c.emit(cb, Event{Session: "verify", Worker: "triage", Kind: "tool_use", Label: "Verification triage", Tool: c.cfg.Model, Message: fmt.Sprintf("Planning verification for %d candidate finding(s)", len(missingTriage))})
		for start := 0; start < len(missingTriage); start += triageChunkSize {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			end := min(start+triageChunkSize, len(missingTriage))
			chunk := missingTriage[start:end]
			chunkIdx := (start / triageChunkSize) + 1
			chunkIn := filepath.ToSlash(filepath.Join("evidence", fmt.Sprintf("triage-input-%d.json", chunkIdx)))
			chunkOut := filepath.ToSlash(filepath.Join("evidence", fmt.Sprintf("triage-output-%d.json", chunkIdx)))
			// Write slim candidate summaries for triage to keep token footprint small.
			slim := make([]map[string]any, 0, len(chunk))
			for _, cand := range chunk {
				slim = append(slim, map[string]any{
					"id": cand.ID, "title": cand.Title, "severity": cand.Severity,
					"vuln_class": cand.VulnClass, "cwe": cand.CWE, "cve": cand.CVE,
					"repository": cand.Repository, "file_path": cand.FilePath,
					"url": cand.URL, "asset": cand.Asset, "route": cand.Route,
					"summary":  truncateRunes(cand.Summary, 600),
					"has_repo": cand.RepoSnapshot != "", "has_trace": cand.TraceEventsFile != "",
					"active_verdict": cand.ActiveVerdict,
				})
			}
			_ = writeJSONFile(filepath.Join(root, filepath.FromSlash(chunkIn)), slim)
			if err := c.acquireGlobalSlot(ctx); err != nil {
				return err
			}
			triageText, triageUsage, triageErr := c.runPi(ctx, root, fmt.Sprintf("triage-%d", chunkIdx), "triage",
				triageChunkPrompt(chunkIn, chunkOut, len(chunk)),
				filepath.Join(root, filepath.FromSlash(chunkOut)), "items", true, "read,write,grep,find,ls", workerTimeout, cb)
			c.releaseGlobalSlot()
			usageTotal.add(triageUsage)
			var triageDoc struct {
				Items []TriageItem `json:"items"`
			}
			if triageErr == nil {
				triageErr = extractJSONFile(filepath.Join(root, filepath.FromSlash(chunkOut)), &triageDoc)
			}
			if triageErr != nil && ctx.Err() == nil && triageText != "" {
				if extractJSONText(triageText, &triageDoc) == nil {
					triageErr = nil
				}
			}
			if triageErr != nil {
				c.emit(cb, Event{Session: "verify", Worker: "triage", Kind: "error", Label: "Triage planner fallback", IsError: true, Message: triageErr.Error()})
			} else {
				for _, item := range triageDoc.Items {
					triageMap[item.CandidateID] = item
				}
			}
		}
		c.emit(cb, Event{Session: "verify", Worker: "triage", Kind: "result", Label: "Verification plan ready", Message: fmt.Sprintf("Planned verification for %d candidate finding(s)", len(candidates))})
	}
	triageItems := make([]TriageItem, 0, len(candidates))
	for _, cand := range candidates {
		item, ok := triageMap[cand.ID]
		if !ok || strings.TrimSpace(item.VerificationFocus) == "" {
			item = TriageItem{
				CandidateID:       cand.ID,
				Priority:          cand.Severity,
				AttackerEntry:     firstNonEmpty(cand.URL, cand.Asset, cand.Target, cand.Repository, "not stated"),
				VerificationFocus: "Verify the claimed issue against source/trace/active evidence, trace attacker input to sink, and attempt falsification.",
				ThreatModel:       "Claimed by " + cand.Title,
			}
		}
		item.CandidateID = cand.ID
		triageItems = append(triageItems, item)
	}
	if err := writeJSONFile(filepath.Join(root, "triage.json"), map[string]any{"items": triageItems}); err != nil {
		return err
	}

	// Stage 2: focused per-candidate verification workers with checkpoint reuse,
	// bounded global concurrency, transient retry, budget cap, and hard evidence gate.
	c.status(cb, "running", "verify", "", summary)
	c.emit(cb, Event{Session: "verify", Worker: "verifier", Kind: "tool_use", Label: "Verification workers", Tool: c.cfg.Model, Message: fmt.Sprintf("Dispatching %d focused verifier(s)", len(candidates))})
	conc := req.Concurrency
	if conc <= 0 {
		conc = c.cfg.Concurrency
	}
	if conc <= 0 {
		conc = 4
	}
	sem := make(chan struct{}, conc)

	var mu sync.Mutex
	workerMap := map[string]WorkerResult{}
	runs := make([]workerRun, len(candidates))
	spentCost := usageTotal.CostUSD
	reusedCount := 0
	var wg sync.WaitGroup

	for i, cand := range candidates {
		triage := triageItems[i]
		wg.Go(func() {
			path := filepath.Join(root, "workers", cand.ID+".json")
			if req.Resume {
				if cached, ok := c.loadCachedWorker(path, cand.EvidenceHash); ok {
					cached = enforceEvidenceGate(root, cand, cached)
					cached.CandidateID = cand.ID
					cached.EvidenceHash = cand.EvidenceHash
					mu.Lock()
					workerMap[cand.ID] = cached
					reusedCount++
					mu.Unlock()
					runs[i] = workerRun{index: i, cand: cand, triage: triage, result: cached, reused: true}
					c.emit(cb, Event{Session: "verify", Worker: cand.ID, Kind: "result", Label: "Reused · " + cached.Verdict, Tool: cached.Verdict, Message: fmt.Sprintf("%s (cached checkpoint, confidence %d%%)", cand.Title, cached.Confidence)})
					return
				}
			}

			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				runs[i] = workerRun{index: i, cand: cand, triage: triage, err: ctx.Err()}
				return
			}
			if ctx.Err() != nil {
				runs[i] = workerRun{index: i, cand: cand, triage: triage, err: ctx.Err()}
				return
			}

			mu.Lock()
			overBudget := maxCost > 0 && spentCost >= maxCost
			mu.Unlock()
			if overBudget {
				res := WorkerResult{
					CandidateID:     cand.ID,
					EvidenceHash:    cand.EvidenceHash,
					Verdict:         "inconclusive",
					EvidenceTier:    "summary_only",
					Summary:         fmt.Sprintf("Skipped due to budget cap ($%.2f USD reached).", maxCost),
					MissingEvidence: "budget cap reached before verification",
				}
				mu.Lock()
				workerMap[cand.ID] = res
				mu.Unlock()
				runs[i] = workerRun{index: i, cand: cand, triage: triage, result: res}
				c.emit(cb, Event{Session: "verify", Worker: cand.ID, Kind: "result", Label: "Skipped (budget cap)", Message: res.Summary})
				return
			}

			if err := c.acquireGlobalSlot(ctx); err != nil {
				runs[i] = workerRun{index: i, cand: cand, triage: triage, err: err}
				return
			}
			defer c.releaseGlobalSlot()

			c.emit(cb, Event{Session: "verify", Worker: cand.ID, Kind: "tool_use", Label: "Verifier · " + cand.Title, Tool: cand.ID, Message: triage.VerificationFocus})

			var (
				res        WorkerResult
				workerUse  Usage
				lastErr    error
				repairNote string
			)
		retryLoop:
			for attempt := 1; attempt <= maxWorkerRetries; attempt++ {
				if ctx.Err() != nil {
					lastErr = ctx.Err()
					break
				}
				if attempt > 1 {
					backoff := time.Duration(attempt) * 2 * time.Second
					select {
					case <-time.After(backoff):
					case <-ctx.Done():
						lastErr = ctx.Err()
						break retryLoop
					}
					_ = os.Remove(path)
				}
				text, use, runErr := c.runPi(ctx, root, fmt.Sprintf("worker-%s-a%d", cand.ID, attempt), cand.ID,
					workerPrompt(cand, triage, repairNote), path, "verdict", true, "read,write,grep,find,ls", workerTimeout, cb)
				workerUse.add(use)
				mu.Lock()
				spentCost += use.CostUSD
				mu.Unlock()

				var wire workerResultWire
				parseErr := runErr
				if parseErr == nil {
					parseErr = extractJSONFile(path, &wire)
				}
				if parseErr != nil && ctx.Err() == nil && text != "" {
					if extractJSONText(text, &wire) == nil {
						parseErr = nil
					}
				}
				if parseErr == nil {
					res = wire.toResult()
					lastErr = nil
					break
				}
				lastErr = parseErr
				repairNote = truncateRunes(parseErr.Error(), 200)
			}

			if lastErr != nil {
				res = WorkerResult{
					CandidateID:     cand.ID,
					EvidenceHash:    cand.EvidenceHash,
					Verdict:         "inconclusive",
					EvidenceTier:    "summary_only",
					Confidence:      0,
					Summary:         "Verification worker failed: " + lastErr.Error(),
					MissingEvidence: "worker did not produce a valid verification result",
				}
				c.emit(cb, Event{Session: "verify", Worker: cand.ID, Kind: "error", Label: "Verifier failed", IsError: true, Message: lastErr.Error(), Data: map[string]any{"candidate_id": cand.ID}})
			} else {
				res.CandidateID = cand.ID
				res.EvidenceHash = cand.EvidenceHash
				res = enforceEvidenceGate(root, cand, res)
				_ = writeJSONFile(path, res)
				msg := fmt.Sprintf("%s\nconfidence %d%% · %s (%d/%d verified refs)\n%s",
					cand.Title, res.Confidence, res.EvidenceTier, res.CitationsVerified, res.CitationsTotal, res.Summary)
				if res.DowngradedReason != "" {
					msg += "\n" + res.DowngradedReason
				}
				c.emit(cb, Event{
					Session: "verify", Worker: cand.ID, Kind: "result", Label: "Verdict · " + res.Verdict,
					Tool: res.Verdict, Message: msg,
					Data: map[string]any{
						"candidate_id": cand.ID, "verdict": res.Verdict,
						"confidence": res.Confidence, "evidence_tier": res.EvidenceTier,
					},
				})
			}
			runs[i] = workerRun{index: i, cand: cand, triage: triage, result: res, usage: workerUse, err: lastErr}
			mu.Lock()
			workerMap[cand.ID] = res
			mu.Unlock()
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	workerErrors := 0
	for _, run := range runs {
		usageTotal.add(run.usage)
		if run.err != nil {
			workerErrors++
		}
	}
	if workerErrors == len(candidates) && len(candidates) > 0 {
		return errors.New("all verification workers failed")
	}

	// Stage 3: compact evaluator pass (avoids blowing 128k context with full markdown bodies).
	c.status(cb, "running", "evaluate", "", summary)
	c.emit(cb, Event{Session: "verify", Worker: "evaluator", Kind: "tool_use", Label: "Verification evaluator", Tool: c.cfg.Model, Message: fmt.Sprintf("Reviewing %d verifier result(s)", len(workerMap))})

	compactSummaryRel := "evidence/workers-summary.json"
	compactRows := make([]map[string]any, 0, len(candidates))
	for _, cand := range candidates {
		w := workerMap[cand.ID]
		compactRows = append(compactRows, map[string]any{
			"candidate_id": cand.ID, "fingerprint": cand.Fingerprint,
			"title": cand.Title, "severity": cand.Severity, "vuln_class": cand.VulnClass,
			"cwe": cand.CWE, "cve": cand.CVE, "repository": cand.Repository,
			"file_path": cand.FilePath, "url": cand.URL, "asset": cand.Asset, "route": cand.Route,
			"verdict": w.Verdict, "confidence": w.Confidence, "evidence_tier": w.EvidenceTier,
			"citations_verified": w.CitationsVerified, "citations_total": w.CitationsTotal,
			"summary": truncateRunes(w.Summary, 600), "attacker_path": truncateRunes(w.AttackerPath, 400),
			"falsification": truncateRunes(w.Falsification, 400), "missing_evidence": truncateRunes(w.MissingEvidence, 300),
		})
	}
	_ = writeJSONFile(filepath.Join(root, filepath.FromSlash(compactSummaryRel)), compactRows)

	var evalDoc struct {
		Findings []finalFindingWire `json:"findings"`
	}
	var evalErr error
	overBudgetEval := maxCost > 0 && usageTotal.CostUSD >= maxCost
	if !overBudgetEval {
		if err := c.acquireGlobalSlot(ctx); err != nil {
			return err
		}
		evalText, evalUsage, runEvalErr := c.runPi(ctx, root, "evaluator", "evaluator",
			evaluatorPrompt(compactSummaryRel, len(compactRows)),
			filepath.Join(root, "results.json"), "findings", true, "read,write,grep,find,ls", workerTimeout, cb)
		c.releaseGlobalSlot()
		usageTotal.add(evalUsage)
		evalErr = runEvalErr
		if evalErr == nil {
			evalErr = extractJSONFile(filepath.Join(root, "results.json"), &evalDoc)
		}
		if evalErr != nil && ctx.Err() == nil && evalText != "" {
			if extractJSONText(evalText, &evalDoc) == nil {
				evalErr = nil
			}
		}
		if evalErr != nil {
			c.emit(cb, Event{Session: "verify", Worker: "evaluator", Kind: "error", Label: "Evaluator fallback", IsError: true, Message: evalErr.Error()})
			evalDoc.Findings = nil
		}
	}

	rawFinals := make([]FinalFinding, 0, len(evalDoc.Findings))
	for _, w := range evalDoc.Findings {
		rawFinals = append(rawFinals, w.toFinal())
	}
	final := normalizeFinalWithRoot(root, rawFinals, candidates, workerMap)
	if err := writeJSONFile(filepath.Join(root, "results.json"), map[string]any{"findings": final}); err != nil {
		return err
	}

	verdicts := map[string]int{}
	severityCounts := map[string]int{}
	tierCounts := map[string]int{}
	downgraded := 0
	for _, f := range final {
		verdicts[f.Verdict]++
		severityCounts[f.Severity]++
		tierCounts[f.EvidenceTier]++
		if f.DowngradedReason != "" {
			downgraded++
		}
	}
	summary["workers"] = len(candidates)
	summary["workers_reused"] = reusedCount
	summary["worker_errors"] = workerErrors
	summary["findings"] = len(final)
	summary["verdicts"] = verdicts
	summary["severity"] = severityCounts
	summary["evidence_tiers"] = tierCounts
	summary["downgraded"] = downgraded
	totalTokens := usageTotal.TotalTokens
	if totalTokens == 0 {
		totalTokens = usageTotal.InputTokens + usageTotal.OutputTokens
	}
	summary["usage"] = map[string]any{
		"requests": usageTotal.Requests, "turns": usageTotal.Turns,
		"input_tokens": usageTotal.InputTokens, "output_tokens": usageTotal.OutputTokens,
		"cache_read_tokens": usageTotal.CacheReadTokens, "cache_write_tokens": usageTotal.CacheWriteTokens,
		"total_tokens": totalTokens, "cost_usd": usageTotal.CostUSD,
	}

	if cb.OnFindings != nil {
		cb.OnFindings(final, usageTotal)
	}
	c.emit(cb, Event{
		Session: "verify", Worker: "evaluator", Kind: "result", Label: "Verification complete",
		Message: fmt.Sprintf("Verified %d candidate(s) into %d result(s) · %d confirmed, %d likely, %d false_positive, %d inconclusive",
			len(candidates), len(final), verdicts["confirmed"], verdicts["likely"], verdicts["false_positive"], verdicts["inconclusive"]),
		Data: map[string]any{"findings": len(final), "verdicts": verdicts, "evidence_tiers": tierCounts, "downgraded": downgraded},
	})
	c.status(cb, "completed", "completed", "", summary)
	return nil
}
