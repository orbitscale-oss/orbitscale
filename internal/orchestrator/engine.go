package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

var errRunCancelled = errors.New("orchestrator run cancelled")

// ObservationRecord links a persisted observation to its canonical finding.
type ObservationRecord struct {
	Observation store.OrchestratorObservation
	Aliases     []string
	FindingID   string
}

// Engine executes resumable orchestrator runs and evidence validations.
type Engine struct {
	Store  *store.Store
	Log    *slog.Logger
	Now    func() time.Time
	Active *ActiveValidator
	Chain  *ChainAgent
}

// New builds an orchestrator engine.
func New(st *store.Store, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	return &Engine{Store: st, Log: log, Now: func() time.Time { return time.Now().UTC() }}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) logInfo(msg string, args ...any) {
	if e.Log != nil {
		e.Log.Info(msg, args...)
	}
}

func (e *Engine) logError(msg string, args ...any) {
	if e.Log != nil {
		e.Log.Error(msg, args...)
	}
}

func boolOrchestratorOption(options map[string]any, key string) bool {
	if options == nil {
		return false
	}
	switch v := options[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true") || strings.TrimSpace(v) == "1"
	}
	return false
}

func orchestratorStageLabel(stage string) string {
	switch strings.ToLower(strings.TrimSpace(stage)) {
	case "validate":
		return "Live validation"
	case "chains":
		return "Chain evaluation"
	default:
		return stage
	}
}

func (e *Engine) emitEvent(ctx context.Context, orgID, runID string, ev store.OrchestratorRunEvent) {
	if e == nil || e.Store == nil {
		return
	}
	if strings.TrimSpace(ev.Session) == "" {
		ev.Session = "run"
	}
	if strings.TrimSpace(ev.Kind) == "" {
		ev.Kind = "text"
	}
	if _, err := e.Store.AppendOrchestratorEvent(ctx, orgID, runID, ev); err != nil {
		e.logError("orchestrator event append failed", "run_id", runID, "error", err)
	}
}

func (e *Engine) emitStageEvent(ctx context.Context, orgID, runID, stage, kind, tool, message string, isError bool, data map[string]any) {
	e.emitEvent(ctx, orgID, runID, store.OrchestratorRunEvent{
		RunID: runID, Session: stage, Worker: stage, Kind: kind,
		Label: orchestratorStageLabel(stage), Tool: tool, Message: message,
		IsError: isError, Data: data,
	})
}

func traceTokenUsage(b store.OrchestratorTraceBundle) (input, output, total int64, cost float64) {
	if len(b.Trace) == 0 {
		return
	}
	var doc map[string]any
	if json.Unmarshal(b.Trace, &doc) == nil {
		return parseTraceTokens(doc)
	}
	return
}

func (e *Engine) checkActive(ctx context.Context, orgID, runID string) (*store.OrchestratorRun, error) {
	run, err := e.Store.GetOrchestratorRun(ctx, orgID, runID)
	if err != nil {
		return nil, err
	}
	switch run.Status {
	case "cancelled", "stopped":
		return run, errRunCancelled
	case "completed", "failed":
		return run, errRunCancelled
	}
	return run, nil
}

func (e *Engine) beginStage(ctx context.Context, orgID, runID, stage, detail string) error {
	if _, err := e.checkActive(ctx, orgID, runID); err != nil {
		return err
	}
	_, err := e.Store.UpdateOrchestratorStep(ctx, orgID, runID, stage, "running", detail, "", nil)
	if err == nil {
		e.emitStageEvent(ctx, orgID, runID, stage, "text", "running", detail, false, nil)
	}
	return err
}

func (e *Engine) finishStage(ctx context.Context, orgID, runID, stage, detail string, stats map[string]any) error {
	_, err := e.Store.UpdateOrchestratorStep(ctx, orgID, runID, stage, "completed", detail, "", stats)
	if err == nil {
		e.emitStageEvent(ctx, orgID, runID, stage, "result", "completed", detail, false, stats)
	}
	return err
}

func (e *Engine) failStage(ctx context.Context, orgID, runID, stage string, err error) {
	recordCtx := context.WithoutCancel(ctx)
	_, _ = e.Store.UpdateOrchestratorStep(recordCtx, orgID, runID, stage, "failed", "stage failed", err.Error(), nil)
	e.emitStageEvent(recordCtx, orgID, runID, stage, "error", "failed", err.Error(), true, nil)
	_, _ = e.Store.CompleteOrchestratorRun(recordCtx, orgID, runID, "failed", "stage_failed", err.Error(), nil)
}

func (e *Engine) finalizeCancelled(ctx context.Context, orgID, runID string, run *store.OrchestratorRun) {
	status := "cancelled"
	reason := "cancelled"
	if run != nil && run.Status == "stopped" {
		status = "stopped"
		reason = "stopped"
	}
	steps, err := e.Store.ListOrchestratorSteps(ctx, orgID, runID)
	if err == nil {
		for _, step := range steps {
			if step.Status == "pending" || step.Status == "running" {
				_, _ = e.Store.UpdateOrchestratorStep(ctx, orgID, runID, step.Stage, "cancelled", "run "+reason+" by operator", "", nil)
			}
		}
	}
	_, _ = e.Store.CompleteOrchestratorRun(context.WithoutCancel(ctx), orgID, runID, status, reason, "", map[string]any{"cancelled": true})
}

// Run executes the validation-only orchestrator pipeline for a queued/running run.
// It gathers framework findings, then live-reproduces every finding's supplied
// reproduction and records the observed verdict.
func (e *Engine) Run(ctx context.Context, orgID, runID string) error {
	if e == nil || e.Store == nil {
		return errors.New("orchestrator store is not configured")
	}
	run, err := e.Store.GetOrchestratorRun(ctx, orgID, runID)
	if err != nil {
		return err
	}
	if run.Status == "completed" || run.Status == "failed" || run.Status == "cancelled" || run.Status == "stopped" {
		return nil
	}
	if _, err := e.Store.StartOrchestratorRun(ctx, orgID, runID); err != nil {
		return err
	}
	if boolOrchestratorOption(run.Options, "chains_only") {
		_ = e.Store.EnsureOrchestratorStep(ctx, orgID, runID, "validate", "Reproduce and validate every finding", 1)
		_ = e.Store.EnsureOrchestratorStep(ctx, orgID, runID, "chains", "Evaluate exploit chains across traces", 2)
		_, _ = e.Store.UpdateOrchestratorStep(ctx, orgID, runID, "validate", "skipped", "Chain-only run; live validation skipped", "", nil)
		if err := e.evaluateChainsForRun(ctx, orgID, runID, run); err != nil {
			if errors.Is(err, errRunCancelled) {
				e.finalizeCancelled(ctx, orgID, runID, run)
				return nil
			}
			e.failStage(ctx, orgID, runID, "chains", err)
			return err
		}
		if _, err := e.Store.CompleteOrchestratorRun(ctx, orgID, runID, "completed", "chains_complete", "", map[string]any{}); err != nil {
			return err
		}
		e.recordRunTrace(ctx, orgID, runID)
		return nil
	}
	summary := map[string]any{}
	progress := map[string]any{}
	if err := e.beginStage(ctx, orgID, runID, "validate", "Loading framework traces and findings for live validation"); err != nil {
		if errors.Is(err, errRunCancelled) {
			e.finalizeCancelled(ctx, orgID, runID, run)
			return nil
		}
		e.failStage(ctx, orgID, runID, "validate", err)
		return err
	}

	traces, err := e.Store.ListOrchestratorAgentTraces(ctx, orgID, run.ScopeID)
	if err != nil {
		e.failStage(ctx, orgID, runID, "validate", err)
		return err
	}
	exposures, err := e.Store.ListOrchestratorExposureFindings(ctx, orgID, run.ScopeID)
	if err != nil {
		e.failStage(ctx, orgID, runID, "validate", err)
		return err
	}
	var inputTokens, outputTokens, totalTokens int64
	var totalCost float64
	frameworkCounts := map[string]int{}
	for _, trace := range traces {
		frameworkCounts[strings.ToLower(trace.Framework)]++
		in, out, total, cost := traceTokenUsage(trace)
		inputTokens += in
		outputTokens += out
		totalTokens += total
		totalCost += cost
	}
	sourceCount := len(traces) + len(exposures)
	records := make([]ObservationRecord, 0, sourceCount*2)
	for _, trace := range traces {
		normalized, err := ParseTraceFindings(trace)
		if err != nil {
			e.failStage(ctx, orgID, runID, "validate", err)
			return err
		}
		for _, n := range normalized {
			saved, err := e.Store.SaveOrchestratorObservation(ctx, orgID, runID, n.Input)
			if err != nil {
				e.failStage(ctx, orgID, runID, "validate", err)
				return err
			}
			records = append(records, ObservationRecord{Observation: *saved, Aliases: n.Aliases})
		}
	}
	for _, finding := range exposures {
		n := ParseExposureFinding(finding)
		saved, err := e.Store.SaveOrchestratorObservation(ctx, orgID, runID, n.Input)
		if err != nil {
			e.failStage(ctx, orgID, runID, "validate", err)
			return err
		}
		records = append(records, ObservationRecord{Observation: *saved, Aliases: n.Aliases})
	}
	distinctIDs := map[string]bool{}
	for i := range records {
		rec := &records[i]
		finding, _, err := e.Store.UpsertOrchestratorFindingFromObservation(ctx, orgID, &rec.Observation, rec.Aliases)
		if err != nil {
			e.failStage(ctx, orgID, runID, "validate", err)
			return err
		}
		rec.FindingID = finding.ID
		distinctIDs[finding.ID] = true
	}
	findings := make(map[string]*store.OrchestratorFinding, len(distinctIDs))
	for id := range distinctIDs {
		finding, err := e.Store.GetOrchestratorFinding(ctx, orgID, id)
		if err != nil {
			e.failStage(ctx, orgID, runID, "validate", err)
			return err
		}
		findings[id] = finding
	}
	validationIDs := make([]string, 0, len(findings))
	for id := range findings {
		validationIDs = append(validationIDs, id)
	}
	slices.Sort(validationIDs)
	verdicts := map[string]int{}
	validationNew, validationCached := 0, 0
	type validationJob struct {
		id       string
		title    string
		severity string
		asset    string
	}
	type validationOutcome struct {
		verdict string
		created bool
		err     error
	}
	workers := 8
	if len(validationIDs) < workers {
		workers = len(validationIDs)
	}
	jobs := make(chan validationJob)
	outcomes := make(chan validationOutcome, len(validationIDs))
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for job := range jobs {
				label := strings.TrimSpace(job.title)
				if label == "" {
					label = job.id
				}
				e.emitEvent(ctx, orgID, runID, store.OrchestratorRunEvent{
					RunID: runID, Session: "validate", Worker: "validate", Kind: "tool_use",
					Label: "Validating finding", Tool: job.severity,
					Message: fmt.Sprintf("%s\n%s", label, firstNonEmpty(job.asset, "no asset")),
					Data:    map[string]any{"finding_id": job.id, "stage": "validate"},
				})
				v, created, err := e.validateFinding(ctx, orgID, job.id, firstNonEmpty(run.RequestedBy, "orchestrator"), runID, true)
				outcome := validationOutcome{created: created, err: err}
				if err != nil {
					e.emitEvent(ctx, orgID, runID, store.OrchestratorRunEvent{
						RunID: runID, Session: "validate", Worker: "validate", Kind: "error",
						Label: "Validation failed", Tool: job.severity,
						Message: fmt.Sprintf("%s\n%s", label, err.Error()), IsError: true,
						Data: map[string]any{"finding_id": job.id, "stage": "validate"},
					})
				} else if v != nil {
					outcome.verdict = v.Verdict
					e.emitEvent(ctx, orgID, runID, store.OrchestratorRunEvent{
						RunID: runID, Session: "validate", Worker: "validate", Kind: "result",
						Label: "Validation · " + v.Verdict, Tool: v.Kind,
						Message: fmt.Sprintf("%s\n%s · %s\n%s", label, v.Verdict, firstNonEmpty(v.Kind, "validation"), v.Summary),
						Data: map[string]any{
							"finding_id": job.id, "validation_id": v.ID, "verdict": v.Verdict,
							"method": v.Kind, "stage": "validate",
						},
					})
				}
				outcomes <- outcome
			}
		})
	}
	for _, id := range validationIDs {
		job := validationJob{id: id}
		if f := findings[id]; f != nil {
			job.title = f.Title
			job.severity = f.Severity
			job.asset = firstNonEmpty(f.Asset, f.Repository)
		}
		jobs <- job
	}
	close(jobs)
	wg.Wait()
	close(outcomes)
	var validationErr error
	for outcome := range outcomes {
		if outcome.err != nil {
			validationErr = outcome.err
			continue
		}
		verdicts[outcome.verdict]++
		if outcome.created {
			validationNew++
		} else {
			validationCached++
		}
	}
	if validationErr != nil {
		e.failStage(ctx, orgID, runID, "validate", validationErr)
		return validationErr
	}

	projected := 0
	for _, id := range validationIDs {
		if _, err := e.projectFindingByID(ctx, orgID, id); err != nil {
			e.failStage(ctx, orgID, runID, "validate", err)
			return err
		}
		projected++
	}
	finalFindings, finalTotal, err := e.Store.ListOrchestratorFindings(ctx, store.OrchestratorFindingFilter{OrgID: orgID, RunID: runID, Limit: 500})
	if err != nil {
		e.failStage(ctx, orgID, runID, "validate", err)
		return err
	}
	severityCounts := map[string]int{}
	stateCounts := map[string]int{}
	for _, f := range finalFindings {
		severityCounts[f.Severity]++
		stateCounts[f.ValidationState]++
	}
	progress["ingested"] = sourceCount
	progress["observations"] = len(records)
	progress["canonical_findings"] = len(findings)
	progress["validations"] = len(validationIDs)
	progress["validations_total"] = len(validationIDs)
	summary["sources"] = sourceCount
	summary["traces"] = len(traces)
	summary["exposures"] = len(exposures)
	summary["frameworks"] = frameworkCounts
	summary["observations"] = len(records)
	summary["canonical_findings"] = len(finalFindings)
	summary["canonical_findings_total"] = finalTotal
	summary["projected_findings"] = projected
	summary["validations"] = len(validationIDs)
	summary["validations_total"] = len(validationIDs)
	summary["validation_verdicts"] = verdicts
	summary["severity"] = severityCounts
	summary["validation_states"] = stateCounts
	summary["tokens"] = map[string]any{"input": inputTokens, "output": outputTokens, "total": totalTokens}
	summary["cost_usd"] = totalCost
	if _, err := e.Store.UpdateOrchestratorRunProgress(ctx, orgID, runID, progress, summary); err != nil {
		e.failStage(ctx, orgID, runID, "validate", err)
		return err
	}
	if err := e.Store.SaveOrchestratorUsage(ctx, orgID, runID, store.OrchestratorUsage{
		Model: "", InputTokens: inputTokens, OutputTokens: outputTokens, TotalTokens: totalTokens,
		CostUSD: totalCost, SourceTasks: len(traces), Observations: len(records),
		Findings: len(finalFindings), Validations: len(validationIDs),
		Data: map[string]any{"frameworks": frameworkCounts, "verdicts": verdicts},
	}); err != nil {
		e.failStage(ctx, orgID, runID, "validate", err)
		return err
	}
	if err := e.finishStage(ctx, orgID, runID, "validate",
		fmt.Sprintf("Validated %d finding(s): %d new, %d cached", len(validationIDs), validationNew, validationCached),
		map[string]any{"findings": len(validationIDs), "new": validationNew, "cached": validationCached, "verdicts": verdicts, "projected_findings": projected}); err != nil {
		e.failStage(ctx, orgID, runID, "validate", err)
		return err
	}
	if err := e.runChainStage(ctx, orgID, runID, run, traces, finalFindings); err != nil {
		if errors.Is(err, errRunCancelled) {
			e.finalizeCancelled(ctx, orgID, runID, run)
			return nil
		}
		e.failStage(ctx, orgID, runID, "chains", err)
		return err
	}
	if _, err := e.Store.CompleteOrchestratorRun(ctx, orgID, runID, "completed", "analysis_complete", "", summary); err != nil {
		return err
	}
	e.recordRunTrace(ctx, orgID, runID)
	e.logInfo("orchestrator run completed", "org_id", orgID, "run_id", runID,
		"findings", len(finalFindings), "validations", len(validationIDs), "verdicts", verdicts)
	return nil
}

func orchestratorRunName(run *store.OrchestratorRun) string {
	if run != nil {
		if goal := lookupString(run.Options, "goal"); goal != "" {
			return truncateRunes(goal, 120)
		}
	}
	if run != nil {
		return "Orchestrator run #" + run.ID[:8]
	}
	return "Orchestrator run"
}

func (e *Engine) recordRunTrace(ctx context.Context, orgID, runID string) {
	run, err := e.Store.GetOrchestratorRunDetail(ctx, orgID, runID)
	if err != nil {
		e.logError("orchestrator trace run load failed", "run_id", runID, "error", err)
		return
	}
	events, err := e.Store.ListOrchestratorRunEvents(ctx, orgID, runID, 0, 10000)
	if err != nil {
		e.logError("orchestrator trace events load failed", "run_id", runID, "error", err)
	}
	findings, _, _ := e.Store.ListOrchestratorFindings(ctx, store.OrchestratorFindingFilter{OrgID: orgID, RunID: runID, Limit: 500})
	validations, _, _ := e.Store.ListOrchestratorValidations(ctx, store.OrchestratorValidationFilter{OrgID: orgID, RunID: runID, Limit: 1000})
	chains, _, _ := e.Store.ListOrchestratorChains(ctx, store.OrchestratorChainFilter{OrgID: orgID, RunID: runID, Limit: 200})
	traceEvents := make([]traces.Event, 0, len(events))
	for _, ev := range events {
		traceEvents = append(traceEvents, traces.Event{
			Seq: ev.ID, Timestamp: ev.CreatedAt.UTC().Format(time.RFC3339Nano),
			Session: ev.Session, Worker: ev.Worker, Role: ev.Worker, Kind: ev.Kind,
			Tool: ev.Tool, Summary: ev.Label, Text: ev.Message, IsError: ev.IsError, Raw: ev.Data,
		})
	}
	doc := &traces.Document{
		SchemaVersion: traces.SchemaVersion, Framework: "orchestrator", TaskID: runID,
		TaskName: orchestratorRunName(run), TaskStatus: run.Status, ScopeID: run.ScopeID,
		Events: traceEvents, Findings: map[string]any{"findings": findings, "validations": validations, "chains": chains},
		Raw: map[string]any{
			"run": run, "steps": run.Steps, "events": events,
			"findings": findings, "validations": validations, "chains": chains,
		},
		Metadata: map[string]any{
			"event_count": len(events), "finding_count": len(findings),
			"validation_count": len(validations), "chain_count": len(chains), "mode": run.Mode,
		},
	}
	if _, err := traces.Record(ctx, e.Store, orgID, run.ScopeID, doc, 0, len(findings)); err != nil {
		e.logError("orchestrator trace capture failed", "run_id", runID, "error", err)
	}
}

func (e *Engine) activeValidation(ctx context.Context, orgID string, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) *ActiveResult {
	if e == nil || e.Active == nil {
		return activeSummary("inconclusive", "none", "Active validator is not configured.", nil)
	}
	if finding == nil {
		return activeSummary("inconclusive", "none", "Finding is missing.", nil)
	}
	// Source findings are checked on the local repository snapshot without network traffic.
	isCode := strings.TrimSpace(finding.Repository) != "" && strings.TrimSpace(finding.FilePath) != ""
	if !isCode {
		if blocked, reason, err := e.Store.ExposureBlocked(ctx, orgID); err != nil {
			return activeSummary("inconclusive", "policy", "Could not verify kill switch: "+err.Error(), nil)
		} else if blocked {
			return activeSummary("needs_environment", "policy", "Active validation blocked by kill switch: "+firstNonEmpty(reason, "exposure paused"), nil)
		}
		scopeID := strings.TrimSpace(finding.ScopeID)
		if scopeID == "" {
			return activeSummary("needs_environment", "policy", "Finding has no authorized scope; live validation was not attempted.", nil)
		}
		scope, err := e.Store.GetCheckupScope(ctx, orgID, scopeID)
		if err != nil {
			return activeSummary("needs_environment", "policy", "Authorized scope could not be loaded; live validation was not attempted.", nil)
		}
		if scope == nil || scope.Status == "revoked" || !scope.EnabledOrDefault() {
			return activeSummary("needs_environment", "policy", "Scope is revoked or disabled; live validation was not attempted.", nil)
		}
		if scope.ExpiresAt != nil && scope.ExpiresAt.Before(e.now()) {
			return activeSummary("needs_environment", "policy", "Scope authorization expired; live validation was not attempted.", nil)
		}
		if !strings.EqualFold(scope.Status, "verified") {
			return activeSummary("needs_environment", "policy", "Scope is not verified; live validation was not attempted.", nil)
		}
	}
	return e.Active.validateFor(ctx, orgID, finding, observations)
}

func activeValidationPlan(active *ActiveResult) map[string]any {
	if active == nil {
		return map[string]any{"next_action": "manual_review"}
	}
	plan := map[string]any{
		"next_action":       "manual_review",
		"ladder_step":       "active_reproduction",
		"method":            active.Method,
		"requires_approval": false,
	}
	switch active.Verdict {
	case "confirmed":
		plan["next_action"] = "none"
		plan["ladder_step"] = "reproduced_live"
		plan["note"] = "Finding reproduced by live validation; no further proof required."
	case "false_positive":
		plan["next_action"] = "close_finding"
		plan["ladder_step"] = "rejected_live"
		plan["note"] = "Live validation contradicted the claim; mark as false positive."
	case "needs_environment":
		plan["next_action"] = "manual_approval_or_environment"
		plan["ladder_step"] = "manual_reproduction"
		plan["requires_approval"] = true
		plan["note"] = "Finding requires a state-changing, protocol-level, or environment-specific reproduction; not auto-executed."
	default:
		plan["next_action"] = "manual_review"
		plan["ladder_step"] = "active_reproduction_inconclusive"
		plan["note"] = "Live validation could not confirm or reject the finding; inspect checks or rerun with appropriate access."
	}
	return plan
}

// ValidateFinding runs (or returns cached) evidence validation for one canonical finding.
func (e *Engine) ValidateFinding(ctx context.Context, orgID, findingID, actor, runID string, force bool) (*store.OrchestratorValidation, error) {
	v, _, err := e.validateFinding(ctx, orgID, findingID, actor, runID, force)
	return v, err
}

func (e *Engine) validateFinding(ctx context.Context, orgID, findingID, actor, runID string, force bool) (*store.OrchestratorValidation, bool, error) {
	finding, err := e.Store.GetOrchestratorFinding(ctx, orgID, findingID)
	if err != nil {
		return nil, false, err
	}
	observations, err := e.Store.ListOrchestratorObservationsForFinding(ctx, orgID, findingID)
	if err != nil {
		return nil, false, err
	}
	evidenceHash := EvidenceHash(finding, observations)
	if !force {
		cached, err := e.Store.FindCachedOrchestratorValidation(ctx, orgID, findingID, evidenceHash, ValidatorVersion)
		if err != nil {
			return nil, false, err
		}
		if cached != nil && (cached.Verdict == "confirmed" || cached.Verdict == "false_positive") {
			_ = e.applyFindingValidationState(ctx, orgID, findingID, cached.Verdict, finding.Confidence)
			return cached, false, nil
		}
	}
	result := ValidateEvidence(finding, observations)
	verdict := result.Verdict
	summary := result.Summary
	plan := result.Plan
	resultMap := result.Result
	method := "evidence_check"
	var activeChecks []map[string]any
	if e.Active != nil {
		active := e.activeValidation(ctx, orgID, finding, observations)
		verdict = active.Verdict
		summary = active.Summary
		method = active.Method
		activeChecks = active.Checks
		plan = activeValidationPlan(active)
		resultMap = map[string]any{
			"verdict": verdict, "summary": summary,
			"evidence_hash": result.EvidenceHash, "validator_version": ValidatorVersion,
			"evidence_check": result.EvidenceCheck, "next_plan": plan,
			"active_validation": map[string]any{
				"method": active.Method, "verdict": active.Verdict,
				"summary": active.Summary, "checks": active.Checks,
			},
			"finding_id": finding.ID, "finding_fingerprint": finding.Fingerprint,
		}
	}
	attachValidationReasoning(resultMap, finding, observations, verdict, method, summary, activeChecks, plan, result.EvidenceCheck)
	secret, err := e.Store.ServerSecret(ctx)
	if err != nil {
		return nil, false, err
	}
	now := new(e.now())
	validation := store.OrchestratorValidation{
		FindingID: findingID, RunID: runID, ScopeID: finding.ScopeID,
		EvidenceHash: result.EvidenceHash, ValidatorVersion: ValidatorVersion,
		Kind: method, Status: "completed", Verdict: verdict,
		Summary: summary, EvidenceCheck: result.EvidenceCheck,
		Plan: plan, Result: resultMap,
		Signature:   SignValidation(secret, resultMap),
		RequestedBy: firstNonEmpty(actor, "orchestrator"),
		StartedAt:   now, CompletedAt: now,
	}
	saved, err := e.Store.InsertOrchestratorValidation(ctx, orgID, validation)
	if err != nil {
		return nil, false, err
	}
	if err := e.applyFindingValidationState(ctx, orgID, findingID, verdict, finding.Confidence); err != nil {
		return nil, false, err
	}
	return saved, true, nil
}

func (e *Engine) applyFindingValidationState(ctx context.Context, orgID, findingID, verdict string, confidence int) error {
	nextState := "needs_review"
	switch verdict {
	case "confirmed":
		nextState = "confirmed"
	case "false_positive":
		nextState = "false_positive"
	}
	if verdict == "confirmed" && confidence < 85 {
		confidence = 85
	}
	_, err := e.Store.UpdateOrchestratorFindingValidation(ctx, orgID, findingID, nextState, confidence)
	return err
}

// ProjectFinding updates the public exposure_findings projection for one canonical finding.
func (e *Engine) ProjectFinding(ctx context.Context, orgID, findingID string) (string, error) {
	return e.projectFindingByID(ctx, orgID, findingID)
}

func (e *Engine) projectFindingByID(ctx context.Context, orgID, findingID string) (string, error) {
	finding, err := e.Store.GetOrchestratorFinding(ctx, orgID, findingID)
	if err != nil {
		return "", err
	}
	return e.projectFinding(ctx, orgID, finding)
}

func (e *Engine) projectFinding(ctx context.Context, orgID string, finding *store.OrchestratorFinding) (string, error) {
	exposureID := strings.TrimSpace(finding.ExposureFindingID)
	var existing *store.ExposureFinding
	if exposureID != "" {
		if got, err := e.Store.GetExposureFinding(ctx, orgID, exposureID); err == nil {
			existing = got
		}
	}
	if existing == nil {
		if observations, err := e.Store.ListOrchestratorObservationsForFinding(ctx, orgID, finding.ID); err == nil {
			for _, obs := range observations {
				if id := anyString(obs.RawRef["exposure_finding_id"]); id != "" {
					if got, err := e.Store.GetExposureFinding(ctx, orgID, id); err == nil {
						existing = got
						break
					}
				}
			}
		}
	}
	target := firstNonEmpty(finding.Target, finding.Asset, finding.Repository)
	kind := firstNonEmpty(finding.VulnClass, finding.CWE, "framework_finding")
	fingerprint := ""
	if existing != nil {
		fingerprint = existing.Fingerprint
	} else {
		fingerprint = store.ExposureFindingFingerprint(target, finding.URL, kind, finding.Title, finding.CVEID, "orchestrator", finding.ID)
	}
	status := "open"
	if strings.EqualFold(finding.ValidationState, "false_positive") {
		status = "false_positive"
	}
	validationState := strings.ToLower(strings.TrimSpace(finding.ValidationState))
	if validationState == "" {
		validationState = "candidate"
	}
	if status == "false_positive" {
		validationState = "false_positive"
	}
	sourceSet := map[string]bool{"orchestrator": true}
	for _, source := range finding.Sources {
		if fw := strings.ToLower(strings.TrimSpace(source.Framework)); fw != "" {
			sourceSet[fw] = true
		}
	}
	sources := make([]string, 0, len(sourceSet))
	for source := range sourceSet {
		sources = append(sources, source)
	}
	slices.Sort(sources)
	evidence := map[string]any{
		"orchestrator_finding_id": finding.ID,
		"fingerprint":             finding.Fingerprint,
		"frameworks":              sources,
		"file_path":               finding.FilePath,
		"repository":              finding.Repository,
		"route":                   finding.Route,
	}
	if finding.Summary != "" {
		evidence["summary"] = truncateRunes(finding.Summary, 1200)
	}
	native := map[string]any{
		"source": "orchestrator",
		"orchestrator": map[string]any{
			"finding_id": finding.ID, "fingerprint": finding.Fingerprint,
			"vuln_class": finding.VulnClass, "repository": finding.Repository,
			"file_path": finding.FilePath, "route": finding.Route,
			"source_count": len(finding.Sources), "sources": finding.Sources,
		},
	}
	out, _, err := e.Store.UpsertExposureFinding(ctx, orgID, store.ExposureFinding{
		OrgID: orgID, ScopeID: finding.ScopeID, Fingerprint: fingerprint,
		Title: finding.Title, Summary: finding.Summary, Severity: finding.Severity,
		CVSS: finding.CVSS, CVEID: finding.CVEID, CWE: finding.CWE, Kind: kind,
		Asset: finding.Asset, Target: target, URL: finding.URL, Status: status,
		ValidationState: validationState, Confidence: finding.Confidence,
		Evidence: evidence, Native: native, Sources: sources,
		FirstSeen: finding.FirstSeen, LastSeen: finding.LastSeen,
		Source: "orchestrator", SourceFindingID: finding.ID,
	})
	if err != nil {
		return "", err
	}
	if err := e.Store.SetOrchestratorFindingExposureID(ctx, orgID, finding.ID, out.ID); err != nil {
		return "", err
	}
	return out.ID, nil
}
