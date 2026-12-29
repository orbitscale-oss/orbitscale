package orchestrator

import (
	"fmt"
	"slices"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// ValidationReasoning carries the attacker-first analysis, falsification pass,
// and evidence-backed remediation for one live validation.
type ValidationReasoning struct {
	AttackerFirst map[string]any
	Falsification map[string]any
	Remediation   map[string]any
}

type reasoningCheck struct {
	URL            string
	Method         string
	Status         int
	Error          string
	Note           string
	Repository     string
	FilePath       string
	Matched        *bool
	Reason         string
	LineSnippets   []map[string]any
	MatchedMarkers []string
}

func parseReasoningChecks(checks []map[string]any) []reasoningCheck {
	out := make([]reasoningCheck, 0, len(checks))
	for _, raw := range checks {
		if raw == nil {
			continue
		}
		c := reasoningCheck{
			URL: strings.TrimSpace(fmt.Sprint(raw["url"])), Method: strings.TrimSpace(fmt.Sprint(raw["method"])),
			Note: strings.TrimSpace(fmt.Sprint(raw["note"])), Repository: strings.TrimSpace(fmt.Sprint(raw["repository"])),
			FilePath: strings.TrimSpace(fmt.Sprint(raw["file_path"])), Reason: strings.TrimSpace(fmt.Sprint(raw["reason"])),
		}
		if strings.EqualFold(c.URL, "<nil>") {
			c.URL = ""
		}
		if strings.EqualFold(c.Method, "<nil>") {
			c.Method = ""
		}
		if strings.EqualFold(c.Note, "<nil>") {
			c.Note = ""
		}
		if strings.EqualFold(c.Repository, "<nil>") {
			c.Repository = ""
		}
		if strings.EqualFold(c.FilePath, "<nil>") {
			c.FilePath = ""
		}
		if strings.EqualFold(c.Reason, "<nil>") {
			c.Reason = ""
		}
		if status, ok := raw["status"].(int); ok {
			c.Status = status
		} else if status, ok := raw["status"].(float64); ok {
			c.Status = int(status)
		}
		if errText, ok := raw["error"].(string); ok {
			c.Error = strings.TrimSpace(errText)
		}
		if matched, ok := raw["matched"].(bool); ok {
			c.Matched = new(matched)
		}
		if rows, ok := raw["line_snippets"].([]map[string]any); ok {
			c.LineSnippets = rows
		} else if rows, ok := raw["line_snippets"].([]any); ok {
			for _, row := range rows {
				if m, ok := row.(map[string]any); ok {
					c.LineSnippets = append(c.LineSnippets, m)
				}
			}
		}
		if markers, ok := raw["matched_markers"].([]string); ok {
			c.MatchedMarkers = markers
		} else if markers, ok := raw["matched_markers"].([]any); ok {
			for _, m := range markers {
				c.MatchedMarkers = append(c.MatchedMarkers, fmt.Sprint(m))
			}
		}
		out = append(out, c)
	}
	return out
}

func reasoningEntryPoint(finding *store.OrchestratorFinding, text string, checks []reasoningCheck) map[string]any {
	entry := map[string]any{}
	isCode := strings.TrimSpace(finding.Repository) != "" && strings.TrimSpace(finding.FilePath) != ""
	if isCode {
		entry["surface"] = "source_code"
		entry["repository"] = finding.Repository
		entry["file_path"] = finding.FilePath
		if finding.Symbol != "" {
			entry["symbol"] = finding.Symbol
		}
		entry["method"] = "source_review"
		entry["status"] = "unknown"
		for _, c := range checks {
			if c.FilePath == "" {
				continue
			}
			if c.Matched != nil {
				if *c.Matched {
					entry["status"] = "reachable"
				} else {
					entry["status"] = "blocked"
				}
				entry["evidence"] = firstNonEmpty(c.Reason, c.FilePath)
				break
			}
		}
		if entry["status"] == "unknown" && strings.Contains(strings.ToLower(fmt.Sprint(entry["evidence"])), "not mounted") {
			entry["status"] = "untested"
		}
		return entry
	}
	target := strings.TrimSpace(finding.URL)
	if target == "" {
		target = strings.TrimSpace(finding.Asset)
		if target == "" {
			target = strings.TrimSpace(finding.Target)
		}
	}
	method := ""
	if match := activeMethodPath.FindStringSubmatch(text); len(match) > 1 {
		method = strings.ToUpper(match[1])
	}
	if strings.Contains(strings.ToLower(text), "websocket") || strings.Contains(strings.ToLower(finding.Title), "websocket") {
		entry["surface"] = "websocket"
		entry["protocol"] = "ws"
		method = "GET"
	} else if strings.Contains(strings.ToLower(finding.Title+" "+finding.Summary), "dns") || strings.Contains(strings.ToLower(target), "dns://") {
		entry["surface"] = "network/dns"
		entry["protocol"] = "dns"
		method = "DNS query"
	} else if strings.Contains(strings.ToLower(finding.Title+" "+finding.Summary), "tcp") || strings.Contains(strings.ToLower(finding.Title+" "+finding.Summary), "ssh") {
		entry["surface"] = "network/tcp"
		entry["protocol"] = "tcp"
		if method == "" {
			method = "TCP connect"
		}
	} else {
		entry["surface"] = "network/http"
		entry["protocol"] = "https"
		if strings.HasPrefix(strings.ToLower(finding.URL), "http://") {
			entry["protocol"] = "http"
		}
		if method == "" {
			method = "GET"
		}
	}
	entry["target"] = target
	if target == "" {
		entry["target"] = finding.Asset
	}
	if route := strings.TrimSpace(finding.Route); route != "" {
		entry["route"] = route
	}
	if param := strings.TrimSpace(finding.Parameter); param != "" {
		entry["parameter"] = param
	}
	entry["method"] = method
	entry["status"] = "unknown"
	reachable := false
	hasResponse := false
	hasError := false
	for _, c := range checks {
		if c.URL == "" && c.Status == 0 && c.Error == "" {
			continue
		}
		if c.Status > 0 {
			hasResponse = true
			reachable = true
			entry["observed_status"] = c.Status
			entry["evidence"] = fmt.Sprintf("%s %s -> HTTP %d", firstNonEmpty(c.Method, method), c.URL, c.Status)
			break
		}
		if c.Error != "" {
			hasError = true
		}
	}
	if hasResponse {
		entry["status"] = "reachable"
	} else if hasError {
		entry["status"] = "unreachable"
		entry["evidence"] = "probe error/timeout"
	}
	_ = reachable
	if entry["status"] == "unknown" && strings.TrimSpace(finding.Asset) == "" && strings.TrimSpace(finding.URL) == "" {
		entry["status"] = "untested"
	}
	return entry
}

func reasoningControls(summary, verdict string, checks []reasoningCheck, plan map[string]any) []string {
	controls := []string{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		for _, existing := range controls {
			if strings.EqualFold(existing, s) {
				return
			}
		}
		if len(controls) < 8 {
			controls = append(controls, s)
		}
	}
	for _, c := range checks {
		if c.Status == 401 || c.Status == 403 {
			add(fmt.Sprintf("HTTP %d authentication/authorization control rejected the request", c.Status))
		}
		if c.Status == 404 {
			add("HTTP 404: the claimed endpoint/resource was not present")
		}
		if strings.Contains(strings.ToLower(c.Note), "control") && c.Status > 0 {
			add(fmt.Sprintf("Negative control %s returned HTTP %d", c.Note, c.Status))
		}
		if c.Matched != nil && !*c.Matched {
			add(firstNonEmpty(c.Reason, "Source check did not reproduce the claimed vulnerable pattern"))
		}
	}
	if conditions := lookupMap(plan, "conditions"); conditions != nil {
		keys := make([]string, 0, len(conditions))
		for key := range conditions {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			if m, ok := conditions[key].(map[string]any); ok {
				if satisfied, _ := m["satisfied"].(bool); !satisfied {
					if ev := fmt.Sprint(m["evidence"]); ev != "" && ev != "<nil>" {
						add(ev)
					} else {
						add("Control satisfied for " + key)
					}
				}
			}
		}
	}
	lowerSummary := strings.ToLower(summary)
	for _, needle := range []string{
		"redirected to login", "rejected", "did not reproduce", "not reflected", "present",
		"pinned", "no unpinned", "no longer present", "missing from file", "not found",
		"redirected to https", "succeeded with http", "target resolves to", "all from references are digest-pinned",
	} {
		if strings.Contains(lowerSummary, needle) {
			add(summary)
			break
		}
	}
	if verdict == "confirmed" && len(controls) == 0 {
		add("No blocking control observed during live checks")
	}
	return controls
}

func reasoningAssumptions(entry map[string]any, verdict, summary string, checks []reasoningCheck, controls []string, hasEvidence bool) []map[string]any {
	out := []map[string]any{}
	add := func(name, status, evidence string) {
		out = append(out, map[string]any{"assumption": name, "status": status, "evidence": evidence})
	}
	entryStatus := fmt.Sprint(entry["status"])
	switch entryStatus {
	case "reachable":
		add("Attacker can reach the entry point", "supported", fmt.Sprint(entry["evidence"]))
	case "blocked", "unreachable":
		add("Attacker can reach the entry point", "contradicted", fmt.Sprint(entry["evidence"]))
	default:
		add("Attacker can reach the entry point", "unknown", firstNonEmpty(fmt.Sprint(entry["evidence"]), "No confirmed reachability observation."))
	}
	inputStatus := "unknown"
	if verdict == "confirmed" {
		inputStatus = "supported"
	} else if verdict == "false_positive" {
		inputStatus = "contradicted"
	}
	add("Claimed input or request reaches the vulnerable path", inputStatus, firstNonEmpty(summary, "Live validation did not establish the effect."))
	controlStatus := "unknown"
	if verdict == "confirmed" {
		controlStatus = "supported"
	} else if verdict == "false_positive" || len(controls) > 0 {
		controlStatus = "contradicted"
	}
	add("No security control blocks the claimed step", controlStatus, firstNonEmpty(strings.Join(controls, "; "), summary))
	evStatus := "unknown"
	if hasEvidence {
		evStatus = "supported"
	} else if verdict == "false_positive" || verdict == "inconclusive" {
		evStatus = "contradicted"
	}
	add("Finding is backed by substantive evidence", evStatus, firstNonEmpty(summary, "No substantive evidence captured."))
	if len(checks) > 0 {
		anyProbeResponse := false
		for _, c := range checks {
			if c.Status > 0 || c.Matched != nil {
				anyProbeResponse = true
				break
			}
		}
		if anyProbeResponse {
			add("Validation observation is a real target response, not a network artifact", "supported", "Live check returned a target response.")
		} else {
			add("Validation observation is a real target response, not a network artifact", "unknown", "Checks failed or produced no target response.")
		}
	}
	return out
}

func reasoningCounterEvidence(checks []reasoningCheck, summary string) []string {
	out := []string{}
	for _, c := range checks {
		switch {
		case c.URL != "":
			line := fmt.Sprintf("%s %s", firstNonEmpty(c.Method, "GET"), c.URL)
			if c.Status > 0 {
				line += fmt.Sprintf(" -> HTTP %d", c.Status)
			}
			if c.Error != "" {
				line += " -> error: " + truncateRunes(c.Error, 120)
			}
			if len(c.MatchedMarkers) > 0 {
				line += " · markers: " + strings.Join(c.MatchedMarkers, ", ")
			}
			out = append(out, line)
		case c.FilePath != "":
			line := fmt.Sprintf("source %s/%s", c.Repository, c.FilePath)
			if c.Matched != nil {
				line += fmt.Sprintf(" matched=%v", *c.Matched)
			}
			if c.Reason != "" {
				line += " · " + c.Reason
			}
			out = append(out, line)
		default:
			if c.Note != "" || c.Reason != "" || c.Error != "" {
				out = append(out, truncateRunes(firstNonEmpty(c.Note, c.Reason, c.Error), 160))
			}
		}
		if len(out) >= 8 {
			break
		}
	}
	if len(out) == 0 && strings.TrimSpace(summary) != "" {
		out = append(out, truncateRunes(summary, 220))
	}
	return out
}

func reasoningSeverityImpact(severity string) int {
	switch store.NormalizeOrchestratorSeverity(severity) {
	case "critical":
		return 95
	case "high":
		return 80
	case "medium":
		return 60
	case "low":
		return 35
	default:
		return 25
	}
}

func reasoningCapabilities(finding *store.OrchestratorFinding) []string {
	text := strings.ToLower(finding.Title + " " + finding.Summary + " " + finding.VulnClass + " " + finding.CWE)
	out := []string{}
	add := func(s string) {
		for _, existing := range out {
			if strings.EqualFold(existing, s) {
				return
			}
		}
		out = append(out, s)
	}
	switch {
	case containsAny(text, "remote code execution", "rce", "command injection", "code execution", "deserialization", "file upload"):
		add("Execute code or commands in the target context")
	case containsAny(text, "sql injection", "sqli"):
		add("Read or modify database contents")
	case containsAny(text, "account takeover", "session hijack", "token", "signature", "replay", "cookie"):
		add("Hijack or replay an authenticated session/identity")
	case containsAny(text, "takeover", "dangling", "cname", "unclaimed"):
		add("Claim or control a subdomain/hostname")
	case containsAny(text, "open recursive", "recursive resolver", "dns resolver"):
		add("Use the service as an open DNS resolver for arbitrary queries or amplification")
	}
	if containsAny(text, "admin", "member", "user", "database", "data", "disclosure", "leak", "exposure", "read", "rsc payload") {
		add("Read restricted application or user data")
	}
	if containsAny(text, "write", "delete", "update", "state-mutating", "modify", "create", "upvote", "upload") {
		add("Modify application state or protected resources")
	}
	if containsAny(text, "authentication bypass", "access control", "missing authorization", "unauthenticated", "idor", "privilege") {
		add("Access protected functionality without the required authorization")
	}
	if len(out) == 0 {
		if reasoningSeverityImpact(finding.Severity) >= 80 {
			add("Compromise target confidentiality, integrity, or availability in the validated scope")
		} else {
			add("Obtain information or capability beyond the intended boundary")
		}
	}
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}

func extractExistingRemediation(observations []store.OrchestratorObservation) string {
	keys := map[string]bool{"remediation": true, "recommendation": true, "fix": true, "solution": true, "mitigation": true, "advice": true}
	var walk func(any, int) string
	walk = func(value any, depth int) string {
		if depth > 4 {
			return ""
		}
		switch v := value.(type) {
		case map[string]any:
			for key, val := range v {
				if keys[strings.ToLower(key)] {
					if s, ok := val.(string); ok && len(strings.TrimSpace(s)) >= 12 {
						return strings.TrimSpace(s)
					}
				}
			}
			// deterministic-ish search order
			for _, val := range v {
				if found := walk(val, depth+1); found != "" {
					return found
				}
			}
		case []any:
			for _, item := range v {
				if found := walk(item, depth+1); found != "" {
					return found
				}
			}
		}
		return ""
	}
	for _, obs := range observations {
		if found := walk(obs.Raw, 0); found != "" {
			return truncateRunes(found, 1200)
		}
		if found := walk(obs.Evidence, 0); found != "" {
			return truncateRunes(found, 1200)
		}
	}
	return ""
}

func reasoningFixText(finding *store.OrchestratorFinding, method, checkReason string) string {
	text := strings.ToLower(finding.Title + " " + finding.Summary + " " + finding.VulnClass + " " + finding.CWE)
	switch {
	case method == "headers":
		return "Enforce the missing browser security headers at the edge/application layer (HSTS with includeSubDomains, CSP with frame-ancestors, X-Frame-Options, X-Content-Type-Options: nosniff, and HTTP→HTTPS redirect)."
	case method == "cors":
		return "Validate Origin against an explicit allowlist server-side; never reflect arbitrary Origins or combine permissive CORS with credentials."
	case method == "clickjacking":
		return "Set X-Frame-Options to DENY/SAMEORIGIN and add CSP frame-ancestors for the affected routes."
	case method == "cookie":
		return "Set Secure, HttpOnly, and appropriate SameSite attributes on session cookies."
	case method == "tls" || method == "redirect":
		return "Fix the TLS certificate/chain and enforce a 301/308 redirect from HTTP to HTTPS."
	case method == "takeover":
		return "Remove the dangling CNAME or reclaim/repoint the target; add DNS change validation to prevent unclaimed external targets."
	case method == "dns_resolver":
		return "Restrict recursive DNS to trusted client ranges or disable open recursion, and add rate limiting."
	case method == "dns":
		return "Correct the missing/mismatched DNS records (SPF/DMARC/delegation) and validate with a DNS test."
	case strings.Contains(text, "sensitive") && strings.Contains(text, "credential"):
		return "Mark credential-bearing schema fields Sensitive, avoid returning secret values in API/state output, and redact logs."
	case containsAny(text, "workflow", "supply-chain", "mutable", "pull_request_target"):
		return "Pin every third-party action/reusable workflow to a full 40-character commit SHA, remove mutable branch/tag references, and minimize workflow permissions."
	case containsAny(text, "dockerfile", "base image", "sha256"):
		return "Pin every FROM image reference to an immutable @sha256 digest and add a build policy check."
	case containsAny(text, "type assertion", "nil pointer", "panic"):
		return "Use checked type assertions and explicit error/nil handling on the flagged code path; add a unit test for the failure case."
	case containsAny(text, "discarded error", "error handling", "goversion"):
		return "Check and propagate the returned error instead of discarding it with `_`."
	case containsAny(text, "tls", "certificate", "san", "cabundle"):
		return "Build TLS/CA configuration from a single validated source, normalize SAN hostnames, and enforce a modern TLS minimum."
	case method == "code":
		return "Apply the minimal validation/authorization/error-handling fix at the flagged source location and add a regression test."
	case method == "http":
		return "Enforce authorization and authentication server-side for the affected route, deny unauthenticated access, and add a regression test replaying the request while asserting a 401/403 response."
	default:
		return "Address the structural flaw in the affected path and add an automated regression check for the claimed behavior."
	}
}

func reasoningTargetedChanges(finding *store.OrchestratorFinding, method, checkReason string, checks []reasoningCheck) []map[string]any {
	changes := []map[string]any{}
	fix := reasoningFixText(finding, method, checkReason)
	if strings.TrimSpace(finding.Repository) != "" && strings.TrimSpace(finding.FilePath) != "" {
		change := map[string]any{
			"file":   strings.TrimSpace(finding.Repository + "/" + finding.FilePath),
			"action": fix,
		}
		if reason := strings.TrimSpace(checkReason); reason != "" {
			change["reason"] = truncateRunes(reason, 220)
		}
		for _, c := range checks {
			if c.FilePath != "" && len(c.LineSnippets) > 0 {
				snippets := make([]map[string]any, 0, 4)
				for _, s := range c.LineSnippets {
					if len(snippets) >= 4 {
						break
					}
					snippets = append(snippets, map[string]any{"line": s["line"], "text": truncateRunes(fmt.Sprint(s["text"]), 160)})
				}
				change["line_snippets"] = snippets
				break
			}
		}
		changes = append(changes, change)
		return changes
	}
	target := firstNonEmpty(finding.URL, finding.Route, finding.Asset, finding.Target, finding.Title)
	changes = append(changes, map[string]any{
		"target": strings.TrimSpace(target),
		"action": fix,
	})
	return changes
}

func reasoningVerification(finding *store.OrchestratorFinding, method, verdict string) string {
	if strings.TrimSpace(finding.Repository) != "" && strings.TrimSpace(finding.FilePath) != "" {
		return fmt.Sprintf("Run the repository tests/regression check covering %s:%s; confirm the unsafe pattern is removed and the new guard has a failing-before/passing-after test.", finding.Repository, finding.FilePath)
	}
	target := firstNonEmpty(finding.URL, finding.Route, finding.Asset, finding.Target)
	if verdict == "confirmed" && strings.TrimSpace(target) != "" {
		return fmt.Sprintf("Replay the same unauthenticated request to %s after the fix; expect HTTP 401/403 (or a login redirect) and no proof markers.", target)
	}
	if verdict == "needs_environment" || verdict == "inconclusive" {
		return fmt.Sprintf("Once the missing environment/access is available, rerun validation against %s and add a regression test for the blocking control.", firstNonEmpty(target, "the affected target"))
	}
	return "Add an automated negative test that exercises the entry point and asserts the claimed behavior is blocked."
}

func observationHasSubstantiveEvidence(observations []store.OrchestratorObservation) bool {
	for _, obs := range observations {
		if hasSubstantiveEvidence(obs) {
			return true
		}
	}
	return false
}

// buildValidationReasoning augments one validation result with attacker-first
// forward analysis, a falsification pass, and evidence-backed remediation.
func buildValidationReasoning(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, verdict, method, summary string, checks []map[string]any, plan, evidenceCheck map[string]any) ValidationReasoning {
	parsed := parseReasoningChecks(checks)
	text := activeFindingText(finding, observations)
	entry := reasoningEntryPoint(finding, text, parsed)
	hasEvidence := observationHasSubstantiveEvidence(observations)
	controls := reasoningControls(summary, verdict, parsed, plan)
	assumptions := reasoningAssumptions(entry, verdict, summary, parsed, controls, hasEvidence)
	capabilities := reasoningCapabilities(finding)
	severityImpact := reasoningSeverityImpact(finding.Severity)
	// Attack path (entry -> trigger -> effect -> impact).
	attackPath := []map[string]any{}
	entryTitle := "Reach " + firstNonEmpty(fmt.Sprint(entry["target"]), fmt.Sprint(entry["file_path"]), finding.Asset, finding.Title)
	if entry["surface"] == "source_code" {
		entryTitle = "Reach source path " + firstNonEmpty(finding.FilePath, finding.Title)
	}
	entryState := "unknown"
	switch fmt.Sprint(entry["status"]) {
	case "reachable":
		entryState = "supported"
	case "blocked", "unreachable":
		entryState = "contradicted"
	case "untested":
		entryState = "untested"
	}
	effectState := "unknown"
	switch verdict {
	case "confirmed":
		effectState = "supported"
	case "false_positive":
		effectState = "contradicted"
	case "needs_environment":
		effectState = "untested"
	}
	attackPath = append(attackPath, map[string]any{
		"order": 1, "phase": "entry", "title": entryTitle, "status": entryState,
		"detail": firstNonEmpty(fmt.Sprint(entry["evidence"]), fmt.Sprintf("Surface: %s", fmt.Sprint(entry["surface"]))),
	})
	triggerTitle := "Trigger claimed behavior"
	if entry["surface"] == "source_code" {
		triggerTitle = "Follow the flagged code path in " + firstNonEmpty(finding.FilePath, "repository")
	} else {
		triggerTitle = fmt.Sprintf("%s %s", firstNonEmpty(fmt.Sprint(entry["method"]), "GET"), firstNonEmpty(fmt.Sprint(entry["target"]), finding.URL, finding.Asset))
	}
	attackPath = append(attackPath, map[string]any{
		"order": 2, "phase": "trigger", "title": triggerTitle, "status": effectState,
		"detail": truncateRunes(firstNonEmpty(finding.Summary, finding.Title), 260),
	})
	attackPath = append(attackPath, map[string]any{
		"order": 3, "phase": "effect", "title": "Observe claimed effect: " + finding.Title, "status": effectState,
		"detail": truncateRunes(firstNonEmpty(summary, "Live validation did not produce an effect."), 320),
	})
	attackPath = append(attackPath, map[string]any{
		"order": 4, "phase": "impact", "title": "Attacker capability: " + strings.Join(capabilities, "; "),
		"status": effectState, "detail": fmt.Sprintf("Severity %s (impact score %d)", strings.ToUpper(finding.Severity), severityImpact),
	})

	attackerFirst := map[string]any{
		"entry_point":   entry,
		"preconditions": assumptions,
		"attack_path":   attackPath,
		"outcome": func() string {
			switch verdict {
			case "confirmed":
				return "reachable"
			case "false_positive":
				return "blocked"
			case "needs_environment":
				return "untested"
			default:
				return "inconclusive"
			}
		}(),
		"controls":  controls,
		"reasoning": fmt.Sprintf("Forward analysis started at the attacker-accessible %s entry point and followed the claimed path to impact. Outcome: %s.", fmt.Sprint(entry["surface"]), verdict),
	}

	// Falsification pass.
	flawed := []string{}
	unsupported := []string{}
	status := "inconclusive"
	survived := false
	switch verdict {
	case "confirmed":
		status = "survived"
		survived = true
	case "false_positive":
		status = "discarded"
		if len(controls) > 0 {
			flawed = append(flawed, controls...)
		}
		if strings.TrimSpace(summary) != "" {
			flawed = append(flawed, summary)
		}
	case "needs_environment":
		status = "unverified"
		unsupported = append(unsupported, truncateRunes(firstNonEmpty("Untested precondition: "+summary, summary), 300))
	default:
		status = "inconclusive"
	}
	if !hasEvidence && verdict != "confirmed" {
		unsupported = append(unsupported, "No substantive PoC/evidence was supplied for the claim.")
	}
	if entryState == "contradicted" && verdict != "confirmed" {
		flawed = append(flawed, "The entry point was not reachable: "+fmt.Sprint(entry["evidence"]))
	}
	if entryState == "unknown" || entryState == "untested" {
		unsupported = append(unsupported, "Attacker reachability of the entry point was not confirmed.")
	}
	for _, a := range assumptions {
		if fmt.Sprint(a["status"]) == "contradicted" {
			if txt := strings.TrimSpace(fmt.Sprint(a["evidence"])); txt != "" && txt != "<nil>" {
				flawed = append(flawed, txt)
			}
		}
	}
	// Keep concise, deduplicated lists.
	flawed = uniqueStrings(flawed)
	unsupported = uniqueStrings(unsupported)
	if len(flawed) > 5 {
		flawed = flawed[:5]
	}
	if len(unsupported) > 5 {
		unsupported = unsupported[:5]
	}
	conclusion := ""
	switch status {
	case "survived":
		conclusion = "Falsification pass found no blocking control or flawed assumption: finding survives live validation."
	case "discarded":
		conclusion = "Falsification pass disproved the claim: " + truncateRunes(firstNonEmpty(summary, "the claimed behavior did not reproduce"), 300)
	case "unverified":
		conclusion = "Falsification pass could not be completed: finding relies on an untested environment/state-changing assumption."
	default:
		conclusion = "Falsification pass was inconclusive: the claim could not be confirmed or disproved by the live checks."
	}
	falsification := map[string]any{
		"attempted":               true,
		"survived":                survived,
		"status":                  status,
		"assumptions":             assumptions,
		"flawed_assumptions":      flawed,
		"unsupported_assumptions": unsupported,
		"blocking_controls":       controls,
		"counter_evidence":        reasoningCounterEvidence(parsed, summary),
		"conclusion":              conclusion,
	}

	// Evidence-backed remediation.
	remediation := map[string]any{}
	if verdict == "false_positive" {
		remediation["applicable"] = false
		remediation["note"] = "Finding discarded by the falsification pass; no remediation is required."
		remediation["exploit_path"] = []string{}
		remediation["structural_flaw"] = ""
		remediation["capabilities_gained"] = []string{}
		remediation["fix"] = ""
		remediation["targeted_changes"] = []map[string]any{}
		remediation["verification"] = "No remediation needed. Keep the regression check that disproved this claim if the source class may recur."
	} else {
		exploitPath := []string{}
		for _, step := range attackPath {
			if title, _ := step["title"].(string); title != "" {
				exploitPath = append(exploitPath, title)
			}
		}
		checkReason := ""
		for _, c := range parsed {
			if c.Reason != "" {
				checkReason = c.Reason
				break
			}
		}
		structuralFlaw := ""
		if strings.TrimSpace(finding.Repository) != "" && strings.TrimSpace(finding.FilePath) != "" {
			structuralFlaw = fmt.Sprintf("%s contains the claimed unsafe pattern in %s", finding.Repository, finding.FilePath)
			if checkReason != "" {
				structuralFlaw += ": " + truncateRunes(checkReason, 200)
			}
		} else if strings.TrimSpace(finding.Summary) != "" {
			structuralFlaw = truncateRunes(finding.Summary, 300)
		} else {
			structuralFlaw = truncateRunes(finding.Title, 300)
		}
		fix := extractExistingRemediation(observations)
		if fix == "" {
			fix = reasoningFixText(finding, method, checkReason)
		}
		remediation["applicable"] = true
		remediation["exploit_path"] = exploitPath
		remediation["structural_flaw"] = structuralFlaw
		remediation["capabilities_gained"] = capabilities
		remediation["fix"] = fix
		remediation["targeted_changes"] = reasoningTargetedChanges(finding, method, checkReason, parsed)
		remediation["verification"] = reasoningVerification(finding, method, verdict)
		remediation["severity"] = store.NormalizeOrchestratorSeverity(finding.Severity)
		remediation["impact_score"] = severityImpact
	}
	_ = evidenceCheck
	return ValidationReasoning{
		AttackerFirst: attackerFirst,
		Falsification: falsification,
		Remediation:   remediation,
	}
}

// attachValidationReasoning adds the three methodology blocks to a validation result map.
func attachValidationReasoning(resultMap map[string]any, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, verdict, method, summary string, checks []map[string]any, plan, evidenceCheck map[string]any) {
	if resultMap == nil {
		return
	}
	reasoning := buildValidationReasoning(finding, observations, verdict, method, summary, checks, plan, evidenceCheck)
	resultMap["attacker_first"] = reasoning.AttackerFirst
	resultMap["falsification"] = reasoning.Falsification
	resultMap["remediation"] = reasoning.Remediation
}
