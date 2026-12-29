package orchestrator

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

const ValidatorVersion = "active-validation-v5"

// EvidenceValidation is the deterministic evidence-check verdict and plan.
type EvidenceValidation struct {
	EvidenceHash  string
	Verdict       string
	Summary       string
	EvidenceCheck map[string]any
	Plan          map[string]any
	Result        map[string]any
}

func stableEvidenceInput(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		finding.Fingerprint, finding.Title, finding.Summary, finding.Severity,
		finding.Asset, finding.URL, finding.Repository, finding.FilePath)
	sources := append([]store.OrchestratorFindingSource(nil), finding.Sources...)
	slices.SortStableFunc(sources, func(a, b store.OrchestratorFindingSource) int {
		sa := a.Framework + "|" + a.TaskID + "|" + a.SourceFindingID
		sb := b.Framework + "|" + b.TaskID + "|" + b.SourceFindingID
		return cmp.Compare(sa, sb)
	})
	seenSource := map[string]bool{}
	for _, source := range sources {
		key := strings.Join([]string{source.Framework, source.TaskID, source.SourceFindingID, source.SourceKind, source.TraceID, source.Title}, "|")
		if seenSource[key] {
			continue
		}
		seenSource[key] = true
		fmt.Fprintf(&b, "\x00%s", key)
	}
	// Include stable trace/evidence hashes, never per-run observation row IDs.
	type obsKey struct {
		key   string
		hash  string
		state string
	}
	keys := make([]obsKey, 0, len(observations))
	for _, obs := range observations {
		ev, _ := json.Marshal(obs.Evidence)
		rawRefKeys := map[string]any{
			"trace_id": obs.RawRef["trace_id"], "trace_sha256": obs.RawRef["trace_sha256"],
			"exposure_finding_id": obs.RawRef["exposure_finding_id"],
			"source_finding_id":   obs.RawRef["source_finding_id"],
			"framework":           obs.Framework, "task_id": obs.TaskID,
		}
		ref, _ := json.Marshal(rawRefKeys)
		sum := sha256.Sum256(append(ev, ref...))
		keys = append(keys, obsKey{key: obs.SourceKey, hash: hex.EncodeToString(sum[:8]), state: obs.ValidationState})
	}
	slices.SortStableFunc(keys, func(a, b obsKey) int { return cmp.Compare(a.key, b.key) })
	seenKey := map[string]bool{}
	for _, key := range keys {
		line := key.key + "|" + key.hash + "|" + key.state
		if seenKey[line] {
			continue
		}
		seenKey[line] = true
		fmt.Fprintf(&b, "\x00%s", line)
	}
	return b.String()
}

// EvidenceHash returns the stable cache key for one finding's current evidence.
func EvidenceHash(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) string {
	sum := sha256.Sum256([]byte(stableEvidenceInput(finding, observations)))
	return hex.EncodeToString(sum[:16])
}

func hasSubstantiveEvidence(obs store.OrchestratorObservation) bool {
	// Any non-trivial evidence text, PoC, or structured detail counts. Raw trace
	// findings still need at least one proof-bearing string, not just IDs.
	for _, m := range []map[string]any{obs.Evidence, obs.RawRef, obs.Raw} {
		for key, value := range m {
			lowerKey := strings.ToLower(key)
			switch v := value.(type) {
			case string:
				if len(strings.TrimSpace(v)) >= 20 && (strings.Contains(lowerKey, "evidence") || strings.Contains(lowerKey, "summary") || strings.Contains(lowerKey, "poc") || strings.Contains(lowerKey, "body") || strings.Contains(lowerKey, "description") || strings.Contains(lowerKey, "detail") || strings.Contains(lowerKey, "raw")) {
					return true
				}
			case map[string]any:
				for k2, v2 := range v {
					if s, ok := v2.(string); ok && len(strings.TrimSpace(s)) >= 20 {
						lk2 := strings.ToLower(k2)
						if strings.Contains(lk2, "evidence") || strings.Contains(lk2, "poc") || strings.Contains(lk2, "summary") || strings.Contains(lk2, "description") || strings.Contains(lk2, "body") || strings.Contains(lk2, "excerpt") || strings.Contains(lk2, "impact") {
							return true
						}
					}
				}
				if strings.Contains(lowerKey, "finding") || strings.Contains(lowerKey, "native") || strings.Contains(lowerKey, "raw") {
					if nested := lookupMap(v, "finding"); nested != nil {
						for _, k2 := range []string{"evidence", "description", "summary", "impact", "poc_description", "poc_script_code"} {
							if s := lookupString(nested, k2); len(strings.TrimSpace(s)) >= 20 {
								return true
							}
						}
					}
				}
			}
		}
	}
	return false
}

func observationAssetMatches(finding *store.OrchestratorFinding, obs store.OrchestratorObservation) bool {
	fAsset := normalizeHost(finding.Asset)
	oAsset := normalizeHost(obs.Asset)
	if fAsset == "" && oAsset == "" {
		// Code findings can match on repository/file.
		if finding.Repository != "" && obs.Repository != "" {
			return strings.EqualFold(finding.Repository, obs.Repository)
		}
		return false
	}
	if fAsset != "" && oAsset == fAsset {
		return true
	}
	if finding.Repository != "" && obs.Repository != "" && strings.EqualFold(finding.Repository, obs.Repository) {
		return true
	}
	if fHost, _, _ := normalizeURL(finding.URL); fHost != "" && oAsset == fHost {
		return true
	}
	if f, _, _ := normalizeURL(finding.URL); f != "" && obs.URL != "" {
		if oHost, _, _ := normalizeURL(obs.URL); oHost == f {
			return true
		}
	}
	if finding.FilePath != "" && obs.FilePath != "" && strings.EqualFold(finding.FilePath, obs.FilePath) {
		return true
	}
	return false
}

// ValidateEvidence evaluates the evidence-completeness portion of the ladder.
// It never executes against a target. Active retests/exploits stay approval-gated.
func ValidateEvidence(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) EvidenceValidation {
	hash := EvidenceHash(finding, observations)
	checkDetails := make([]map[string]any, 0, len(observations))
	failures := make([]string, 0)
	frameworks := map[string]bool{}
	seenObs := map[string]bool{}
	seenSource := map[string]bool{}
	evidencePresent := 0
	substantive := 0
	linkedCount := 0
	confirmedSources := 0
	falsePositiveObs := 0
	assetsConsistent := 0
	codePathFound := finding.FilePath == ""
	obsList := make([]store.OrchestratorObservation, 0, len(observations))
	for _, obs := range observations {
		dedupeKey := obs.ID
		if strings.TrimSpace(obs.SourceKey) != "" {
			dedupeKey = "source:" + obs.SourceKey
		}
		if dedupeKey != "" && (seenObs[dedupeKey] || seenSource[dedupeKey]) {
			continue
		}
		if dedupeKey != "" {
			seenObs[dedupeKey] = true
			seenSource[dedupeKey] = true
		}
		obsList = append(obsList, obs)
		fw := strings.ToLower(strings.TrimSpace(obs.Framework))
		if fw != "" {
			frameworks[fw] = true
		}
		linked := strings.TrimSpace(obs.SourceKey) != "" && strings.TrimSpace(obs.Framework) != ""
		ep := len(obs.Evidence) > 0 || len(obs.RawRef) > 0 || len(obs.Raw) > 0
		sub := hasSubstantiveEvidence(obs)
		assetOK := observationAssetMatches(finding, obs)
		codeOK := true
		if finding.FilePath != "" {
			codeOK = obs.FilePath == "" || strings.EqualFold(strings.TrimSpace(obs.FilePath), strings.TrimSpace(finding.FilePath))
		}
		checkDetails = append(checkDetails, map[string]any{
			"observation_id": obs.ID, "framework": obs.Framework, "task_id": obs.TaskID,
			"source_key": obs.SourceKey, "source_finding_id": obs.SourceFindingID,
			"trace_id": obs.TraceID, "validation_state": obs.ValidationState,
			"linked": linked, "evidence_present": ep, "substantive_evidence": sub,
			"asset_consistent": assetOK, "code_path_combined": codeOK,
		})
		if linked {
			linkedCount++
		} else {
			failures = append(failures, fmt.Sprintf("observation %s is missing source/task linkage", firstNonEmpty(obs.ID, obs.SourceKey)))
		}
		if ep {
			evidencePresent++
		} else {
			failures = append(failures, fmt.Sprintf("observation %s has no evidence/raw reference", firstNonEmpty(obs.SourceKey, obs.ID)))
		}
		if sub {
			substantive++
		} else {
			failures = append(failures, fmt.Sprintf("observation %s has no substantive evidence text/PoC", firstNonEmpty(obs.SourceKey, obs.ID)))
		}
		if assetOK {
			assetsConsistent++
		} else {
			failures = append(failures, fmt.Sprintf("observation %s asset/repository does not match canonical asset", firstNonEmpty(obs.SourceKey, obs.ID)))
		}
		if strings.EqualFold(obs.ValidationState, "confirmed") {
			confirmedSources++
		}
		if strings.EqualFold(obs.ValidationState, "false_positive") {
			falsePositiveObs++
		}
		if finding.FilePath != "" && obs.FilePath != "" && strings.EqualFold(strings.TrimSpace(obs.FilePath), strings.TrimSpace(finding.FilePath)) {
			codePathFound = true
		}
	}
	if len(obsList) == 0 {
		failures = append(failures, "no source observations are attached to the canonical finding")
	}
	if finding.FilePath != "" && !codePathFound {
		failures = append(failures, "code finding is missing its referenced file path in observations")
	}
	// Validate code-path consistency across heterogeneous sources: one matching
	// observation is required, but a missing file on a secondary source is allowed.
	if finding.FilePath != "" {
		filteredFailures := failures[:0]
		for _, failure := range failures {
			if strings.Contains(failure, "asset/repository does not match") && len(obsList) > 1 {
				// Cross-source observations may carry the repo as asset; require at least one explicit match.
				if assetsConsistent > 0 {
					continue
				}
			}
			filteredFailures = append(filteredFailures, failure)
		}
		// Rebuild if filtered; preserve original if none matched.
		if assetsConsistent > 0 {
			tmp := failures[:0]
			seenFail := map[string]bool{}
			for _, failure := range filteredFailures {
				if !seenFail[failure] {
					seenFail[failure] = true
					tmp = append(tmp, failure)
				}
			}
			failures = tmp
		}
	}
	passed := len(obsList) > 0 && linkedCount == len(obsList) && evidencePresent > 0 && substantive > 0 && assetsConsistent > 0 && len(failures) == 0
	if !passed && len(failures) == 0 {
		failures = append(failures, "evidence completeness check did not pass")
	}
	fwList := make([]string, 0, len(frameworks))
	for fw := range frameworks {
		fwList = append(fwList, fw)
	}
	slices.Sort(fwList)
	verdict := "inconclusive"
	summary := ""
	if passed {
		if falsePositiveObs == len(obsList) || strings.EqualFold(finding.ValidationState, "false_positive") || strings.EqualFold(finding.Status, "false_positive") {
			verdict = "false_positive"
			summary = "All attached source observations are marked false positive; close the canonical finding."
		} else if confirmedSources > 0 {
			verdict = "confirmed"
			summary = fmt.Sprintf("Evidence check passed across %d observation(s) (%s); source verification confirms the finding.", len(obsList), strings.Join(fwList, ", "))
		} else if len(frameworks) >= 2 && substantive >= 2 {
			verdict = "confirmed"
			summary = fmt.Sprintf("Evidence check passed with cross-framework corroboration across %s; independent traces agree on the asset and claim.", strings.Join(fwList, ", "))
		} else {
			verdict = "needs_review"
			summary = fmt.Sprintf("Evidence check passed for %d observation(s) from %s, but single-source candidate still needs active read-only verification or a targeted retest.", len(obsList), strings.Join(fwList, ", "))
		}
	} else {
		// A finding whose sources are all false-positive is safe to close even if
		// evidence completeness is weak.
		if len(obsList) > 0 && falsePositiveObs == len(obsList) {
			verdict = "false_positive"
			summary = "All attached observations are marked false positive."
		} else {
			verdict = "inconclusive"
			summary = "Evidence check failed: " + strings.Join(uniqueStrings(failures), "; ")
		}
	}
	suggested := "strix"
	if finding.Repository != "" || finding.FilePath != "" {
		suggested = "deepsec"
	}
	plan := map[string]any{
		"next_action":       "none",
		"ladder_step":       "evidence_complete",
		"requires_approval": false,
	}
	switch verdict {
	case "confirmed":
		plan["next_action"] = "none"
		plan["ladder_step"] = "confirmed_evidence"
		plan["note"] = "Evidence is complete and confirmed; no further active validation is required."
	case "needs_review":
		plan["next_action"] = "active_validation"
		plan["ladder_step"] = "2-3_read_only_or_retest"
		plan["suggested_framework"] = suggested
		plan["exploit_requires_approval"] = true
		plan["note"] = "Run safe read-only verification / targeted framework retest; any state-changing exploit step requires explicit human approval bound to the request digest."
	case "inconclusive":
		plan["next_action"] = "collect_evidence"
		plan["ladder_step"] = "1_evidence_check"
		plan["failures"] = uniqueStrings(failures)
		plan["note"] = "Attach missing trace/finding evidence or fix the asset/file mismatch before validation."
	case "false_positive":
		plan["next_action"] = "close_finding"
		plan["ladder_step"] = "verdict_false_positive"
		plan["note"] = "Mark the canonical finding false_positive and preserve the source provenance."
	}
	evidenceCheck := map[string]any{
		"passed": passed, "observations": len(obsList), "linked": linkedCount,
		"evidence_present": evidencePresent, "substantive_evidence": substantive,
		"asset_consistent": assetsConsistent, "confirmed_sources": confirmedSources,
		"frameworks": fwList, "failures": uniqueStrings(failures),
		"checks": checkDetails, "validator_version": ValidatorVersion,
	}
	result := map[string]any{
		"verdict": verdict, "summary": summary, "evidence_hash": hash,
		"validator_version": ValidatorVersion, "evidence_check": evidenceCheck,
		"next_plan": plan, "finding_id": finding.ID,
		"finding_fingerprint": finding.Fingerprint,
	}
	return EvidenceValidation{
		EvidenceHash: hash, Verdict: verdict, Summary: summary,
		EvidenceCheck: evidenceCheck, Plan: plan, Result: result,
	}
}

// SignValidation returns an HMAC-SHA256 signature over the canonical result JSON.
func SignValidation(secret []byte, payload any) string {
	if len(secret) == 0 {
		return ""
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(raw)
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}
