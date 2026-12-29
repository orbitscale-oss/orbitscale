package orbverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/orchestrator"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

const (
	maxTraceEventsPerCandidate = 60
	maxTraceBytesPerCandidate  = 64 * 1024
	maxEventTextRunes          = 1200
)

// computeEvidenceHash builds a stable digest over the candidate's identity,
// source evidence, repo snapshot/commit, and hydrated artifacts so Resume can
// safely reuse completed worker verdicts without re-paying LLM costs.
func computeEvidenceHash(cand Candidate, model string) string {
	h := sha256.New()
	for _, s := range []string{
		model, cand.Fingerprint, cand.Title, cand.Severity, cand.VulnClass,
		cand.Repository, cand.CommitRef, cand.FilePath, cand.Symbol,
		cand.Asset, cand.URL, cand.Route, cand.EvidenceText, cand.PoC,
		cand.RepoSnapshot, cand.TraceEventsFile, cand.ActiveCheckFile, cand.ActiveVerdict,
	} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	for _, n := range cand.LineNumbers {
		fmt.Fprintf(h, "%d,", n)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// hydrateTraceEvidence extracts relevant raw events from stored agent_traces
// (HTTP requests/responses, tool calls, scanner outputs) and writes a bounded
// JSONL file under evidence/<candidate-id>/trace_events.jsonl so workers inspect
// real runtime evidence instead of only truncated finding summaries.
func hydrateTraceEvidence(root string, cand Candidate, tracesByKey map[string]store.OrchestratorTraceBundle) (string, int) {
	if len(tracesByKey) == 0 {
		return "", 0
	}
	traceKeys := candidateTraceKeys(cand)
	if len(traceKeys) == 0 {
		return "", 0
	}
	tokens := candidateMatchTokens(cand)
	type scoredEvent struct {
		score int
		idx   int
		entry map[string]any
	}
	var scored []scoredEvent
	for _, key := range traceKeys {
		trace, ok := tracesByKey[key]
		if !ok {
			continue
		}
		var events []map[string]any
		if len(trace.Events) > 2 {
			_ = json.Unmarshal(trace.Events, &events)
		}
		if len(events) == 0 && len(trace.Trace) > 2 {
			var doc struct {
				Events []map[string]any `json:"events"`
			}
			_ = json.Unmarshal(trace.Trace, &doc)
			events = doc.Events
		}
		if len(events) == 0 {
			continue
		}
		for idx, ev := range events {
			text := compactEventText(ev)
			if text == "" {
				continue
			}
			score := scoreTraceEvent(ev, text, tokens)
			if score <= 0 && len(events) > maxTraceEventsPerCandidate {
				continue
			}
			entry := map[string]any{
				"framework": trace.Framework,
				"task_id":   trace.TaskID,
				"seq":       lookupFloat(ev, "seq"),
				"at":        lookupString(ev, "timestamp", "at"),
				"kind":      lookupString(ev, "kind", "type"),
				"tool":      lookupString(ev, "tool"),
				"summary":   truncateRunes(lookupString(ev, "summary", "label"), 300),
				"text":      truncateRunes(text, maxEventTextRunes),
			}
			scored = append(scored, scoredEvent{score: score, idx: idx, entry: entry})
		}
	}
	if len(scored) == 0 {
		return "", 0
	}
	// Prefer highest-relevance events, keeping chronological order among selected.
	slices.SortStableFunc(scored, func(a, b scoredEvent) int {
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		return a.idx - b.idx
	})
	if len(scored) > maxTraceEventsPerCandidate {
		scored = scored[:maxTraceEventsPerCandidate]
	}
	slices.SortStableFunc(scored, func(a, b scoredEvent) int {
		return a.idx - b.idx
	})

	dir := filepath.Join(root, "evidence", sanitizeName(cand.ID))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", 0
	}
	relPath := filepath.ToSlash(filepath.Join("evidence", sanitizeName(cand.ID), "trace_events.jsonl"))
	fullPath := filepath.Join(root, filepath.FromSlash(relPath))
	var buf strings.Builder
	written := 0
	for _, s := range scored {
		line, err := json.Marshal(s.entry)
		if err != nil {
			continue
		}
		if buf.Len()+len(line)+1 > maxTraceBytesPerCandidate {
			break
		}
		buf.Write(line)
		buf.WriteByte('\n')
		written++
	}
	if written == 0 {
		return "", 0
	}
	if err := os.WriteFile(fullPath, []byte(buf.String()), 0o600); err != nil {
		return "", 0
	}
	return relPath, written
}

func candidateTraceKeys(cand Candidate) []string {
	seen := map[string]bool{}
	var keys []string
	for _, raw := range cand.Sources {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		fw := strings.ToLower(strings.TrimSpace(lookupString(m, "framework")))
		tid := strings.TrimSpace(lookupString(m, "task_id"))
		if fw == "" || tid == "" {
			continue
		}
		k := fw + ":" + tid
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	return keys
}

func candidateMatchTokens(cand Candidate) []string {
	raw := []string{
		cand.URL, cand.Route, cand.FilePath, cand.Symbol, cand.Parameter,
		cand.CVE, cand.CWE, cand.Asset, cand.VulnClass,
	}
	if u, err := url.Parse(cand.URL); err == nil && u.Path != "" && u.Path != "/" {
		raw = append(raw, u.Path, u.Host)
	}
	if cand.FilePath != "" {
		raw = append(raw, filepath.Base(cand.FilePath))
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range raw {
		s = strings.ToLower(strings.TrimSpace(s))
		if len(s) < 3 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func compactEventText(ev map[string]any) string {
	parts := []string{}
	for _, k := range []string{"summary", "text", "message", "output", "command"} {
		if s := strings.TrimSpace(lookupString(ev, k)); s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		if raw, ok := ev["raw"]; ok && raw != nil {
			if b, err := json.Marshal(raw); err == nil && len(b) > 2 {
				parts = append(parts, string(b))
			}
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func scoreTraceEvent(ev map[string]any, text string, tokens []string) int {
	lower := strings.ToLower(text)
	score := 0
	for _, tok := range tokens {
		if strings.Contains(lower, tok) {
			score += 4
		}
	}
	kind := strings.ToLower(lookupString(ev, "kind", "type"))
	tool := strings.ToLower(lookupString(ev, "tool"))
	if strings.Contains(kind, "tool") || strings.Contains(kind, "result") || strings.Contains(kind, "http") || strings.Contains(kind, "finding") {
		score += 2
	}
	if tool != "" && (strings.Contains(tool, "http") || strings.Contains(tool, "curl") || strings.Contains(tool, "browser") || strings.Contains(tool, "sql") || strings.Contains(tool, "nuclei") || strings.Contains(tool, "bash") || strings.Contains(tool, "exec")) {
		score += 2
	}
	if strings.Contains(lower, "http/1.") || strings.Contains(lower, "http/2") || strings.Contains(lower, "status:") || strings.Contains(lower, "set-cookie") || strings.Contains(lower, "access-control-allow") {
		score += 2
	}
	return score
}

func truncateRunes(s string, max int) string {
	s = cleanText(strings.TrimSpace(s))
	if max <= 0 || len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// runActiveCheck invokes Orbitscale's existing read-only safehttp ActiveValidator
// for web/network candidates on authorized scopes and writes active_check.json.
func (c *Client) runActiveCheck(ctx context.Context, orgID, root string, cand Candidate) (string, string) {
	if cand.URL == "" && cand.Asset == "" && cand.Target == "" {
		return "", ""
	}
	if cand.RepoSnapshot != "" && cand.URL == "" {
		return "", ""
	}
	validator := &orchestrator.ActiveValidator{
		RepoRoots: c.cfg.RepoRoots,
		Timeout:   15 * time.Second,
	}
	checkCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	f := &store.OrchestratorFinding{
		Title:      cand.Title,
		Summary:    cand.Summary,
		Severity:   cand.Severity,
		VulnClass:  cand.VulnClass,
		CWE:        cand.CWE,
		CVEID:      cand.CVE,
		Asset:      cand.Asset,
		URL:        cand.URL,
		Target:     cand.Target,
		Repository: cand.Repository,
		FilePath:   cand.FilePath,
	}
	res := validator.Validate(checkCtx, orgID, f, []store.OrchestratorObservation{{
		Title:    cand.Title,
		Summary:  cand.Summary,
		Severity: cand.Severity,
		Evidence: map[string]any{
			"evidence_text": cand.EvidenceText,
			"poc":           cand.PoC,
		},
	}})
	if res == nil {
		return "", ""
	}
	dir := filepath.Join(root, "evidence", sanitizeName(cand.ID))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", ""
	}
	relPath := filepath.ToSlash(filepath.Join("evidence", sanitizeName(cand.ID), "active_check.json"))
	if err := writeJSONFile(filepath.Join(root, filepath.FromSlash(relPath)), res); err != nil {
		return "", ""
	}
	return relPath, normalizeVerdict(res.Verdict)
}

// enforceEvidenceGate deterministically verifies every cited evidence_ref
// against mounted repo files, hydrated trace transcripts, and active checks,
// computes the finding's EvidenceTier, and downgrades ungrounded "confirmed"
// verdicts to "likely" so the verifier never ships hallucinated confirmations.
func enforceEvidenceGate(root string, cand Candidate, res WorkerResult) WorkerResult {
	res = cleanWorkerResult(res)
	refs := normalizeEvidenceRefs(res.EvidenceRefs)
	verifiedRepo := 0
	verifiedTrace := 0
	verifiedActive := 0
	verifiedTotal := 0

	for i := range refs {
		ok, kind, reason := verifyEvidenceRef(root, cand, refs[i])
		refs[i].Verified = ok
		refs[i].Kind = kind
		if !ok && reason != "" {
			refs[i].Reason = reason
		}
		if ok {
			verifiedTotal++
			switch kind {
			case "repo":
				verifiedRepo++
			case "trace":
				verifiedTrace++
			case "active":
				verifiedActive++
			}
		}
	}

	// Write back normalized refs so UI renders verified/unverified status cleanly.
	outRefs := make([]any, 0, len(refs))
	for _, r := range refs {
		m := map[string]any{
			"source":    r.Source,
			"file_path": r.FilePath,
			"line":      r.Line,
			"excerpt":   r.Excerpt,
			"verified":  r.Verified,
			"kind":      r.Kind,
		}
		if r.Reason != "" {
			m["reason"] = r.Reason
		}
		outRefs = append(outRefs, m)
	}
	res.EvidenceRefs = outRefs
	res.CitationsVerified = verifiedTotal
	res.CitationsTotal = len(refs)

	switch {
	case cand.ActiveVerdict == "confirmed" || verifiedActive > 0:
		res.EvidenceTier = "live_repro"
	case verifiedRepo > 0:
		res.EvidenceTier = "source_verified"
	case verifiedTrace > 0:
		res.EvidenceTier = "trace_verified"
	default:
		res.EvidenceTier = "summary_only"
	}

	// Hard evidence gate: "confirmed" requires at least one deterministically
	// verified source citation, trace event citation, or active live repro.
	if res.Verdict == "confirmed" && res.EvidenceTier == "summary_only" {
		res.Verdict = "likely"
		if res.Confidence > 75 {
			res.Confidence = 75
		}
		res.DowngradedReason = "Auto-downgraded from confirmed to likely: no verified source file citation, trace transcript proof, or live reproduction artifact."
		if res.MissingEvidence == "" {
			res.MissingEvidence = res.DowngradedReason
		} else if !strings.Contains(res.MissingEvidence, "Auto-downgraded") {
			res.MissingEvidence = strings.TrimSpace(res.MissingEvidence) + "\n" + res.DowngradedReason
		}
	}
	return res
}

func normalizeEvidenceRefs(raw []any) []EvidenceRef {
	out := make([]EvidenceRef, 0, len(raw))
	for _, item := range raw {
		switch v := item.(type) {
		case map[string]any:
			ref := EvidenceRef{
				Source:   cleanText(lookupString(v, "source")),
				FilePath: cleanText(lookupString(v, "file_path", "path", "file")),
				Line:     int(lookupFloat(v, "line", "line_number")),
				Excerpt:  cleanText(lookupString(v, "excerpt", "quote", "snippet")),
			}
			if ref.Source != "" || ref.FilePath != "" || ref.Excerpt != "" {
				out = append(out, ref)
			}
		case string:
			if s := cleanText(strings.TrimSpace(v)); s != "" {
				out = append(out, EvidenceRef{Source: s})
			}
		}
	}
	return out
}

func verifyEvidenceRef(root string, cand Candidate, ref EvidenceRef) (bool, string, string) {
	if root == "" {
		return false, "candidate", "workspace unavailable"
	}
	// 1. Check active check artifact reference.
	if cand.ActiveCheckFile != "" && (strings.Contains(strings.ToLower(ref.FilePath), "active_check") || strings.Contains(strings.ToLower(ref.Source), "active_check")) {
		if fileContainsExcerpt(filepath.Join(root, filepath.FromSlash(cand.ActiveCheckFile)), ref.Excerpt) {
			return true, "active", ""
		}
	}
	// 2. Check hydrated trace transcript citation.
	if cand.TraceEventsFile != "" && (strings.Contains(strings.ToLower(ref.FilePath), "trace_events") || strings.Contains(strings.ToLower(ref.Source), "trace_events") || (cand.RepoSnapshot == "" && ref.FilePath == "" && ref.Excerpt != "")) {
		if fileContainsExcerpt(filepath.Join(root, filepath.FromSlash(cand.TraceEventsFile)), ref.Excerpt) {
			return true, "trace", ""
		}
	}
	// 3. Check repository snapshot file citation.
	if cand.RepoSnapshot != "" && strings.TrimSpace(ref.FilePath) != "" {
		repoRoot := filepath.Join(root, filepath.FromSlash(cand.RepoSnapshot))
		relFile := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(ref.FilePath)), cand.RepoSnapshot+"/")
		relFile = strings.TrimPrefix(relFile, "/")
		if relFile != "" && !strings.Contains(relFile, "..") {
			target := filepath.Join(repoRoot, filepath.FromSlash(relFile))
			if withinDir(repoRoot, target) {
				raw, err := os.ReadFile(target)
				if err == nil {
					if ref.Line > 0 {
						lines := strings.Split(string(raw), "\n")
						if ref.Line > len(lines) {
							return false, "repo", fmt.Sprintf("cited line %d exceeds file length (%d)", ref.Line, len(lines))
						}
					}
					if ref.Excerpt == "" || normalizedContains(string(raw), ref.Excerpt) {
						return true, "repo", ""
					}
					return false, "repo", "excerpt not found in cited repository file"
				}
				return false, "repo", "cited repository file not found"
			}
		}
	}
	// 4. Fallback: check if excerpt appears in trace_events even if cited by source name.
	if cand.TraceEventsFile != "" && len(strings.TrimSpace(ref.Excerpt)) >= 12 {
		if fileContainsExcerpt(filepath.Join(root, filepath.FromSlash(cand.TraceEventsFile)), ref.Excerpt) {
			return true, "trace", ""
		}
	}
	return false, "candidate", "unverified citation"
}

func withinDir(base, target string) bool {
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return false
	}
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(realBase, realTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func fileContainsExcerpt(path, excerpt string) bool {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return false
	}
	if strings.TrimSpace(excerpt) == "" {
		return true
	}
	return normalizedContains(string(raw), excerpt)
}

func normalizedContains(haystack, needle string) bool {
	h := collapseWS(strings.ToLower(haystack))
	n := collapseWS(strings.ToLower(needle))
	if n == "" {
		return true
	}
	if strings.Contains(h, n) {
		return true
	}
	// Allow trimmed prefix/snippet match when quotes add "..." ellipsis.
	n = strings.Trim(n, ".…`\"' ")
	if len(n) >= 12 && strings.Contains(h, n) {
		return true
	}
	return false
}

func collapseWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
