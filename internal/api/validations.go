package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/validation"
)

type createValidationRequest struct {
	OrgID             string                       `json:"org_id,omitempty"`
	ScopeID           string                       `json:"scope_id,omitempty"`
	Domain            string                       `json:"domain,omitempty"`
	Framework         string                       `json:"framework,omitempty"`
	Targets           []string                     `json:"targets,omitempty"`
	Objective         validation.Objective         `json:"objective"`
	RulesOfEngagement validation.RulesOfEngagement `json:"rules_of_engagement"`
	TokenBudget       int                          `json:"token_budget,omitempty"`
	TimeBudgetSeconds int                          `json:"time_budget_seconds,omitempty"`
	DryRun            *bool                        `json:"dry_run,omitempty"`
}

func (s *Server) handleCreateValidation(w http.ResponseWriter, r *http.Request) {
	var req createValidationRequest
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if req.OrgID != "" && req.OrgID != orgID {
		p := principalFrom(r.Context())
		if p == nil || p.OrgID != "" || !p.has(store.ScopeAdmin) {
			writeErr(w, r, http.StatusForbidden, "org_forbidden", "API key is not scoped to this org", "")
			return
		}
		orgID = req.OrgID
	}
	if strings.TrimSpace(req.ScopeID) == "" && strings.TrimSpace(req.Domain) == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "scope_id or domain is required",
			"add and verify a domain, then pass its scope_id")
		return
	}
	scope, err := s.resolveScope(r, orgID, req.ScopeID, req.Domain)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !s.requireValidationProof(w, r, scope) {
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", firstText(reason, store.ErrKillSwitch.Error()), "disable the kill switch before creating a validation")
		return
	}
	allowed, err := validationAllowedTargets(scope)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "unsupported_scope", err.Error(), "validation supports verified domain and CIDR scopes")
		return
	}
	targets := make([]validation.Target, 0, len(req.Targets))
	for _, raw := range req.Targets {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		targets = append(targets, validation.Target{Kind: "auto", Value: strings.TrimSpace(raw)})
	}
	if len(targets) == 0 {
		for _, a := range allowed {
			targets = append(targets, validation.Target{Kind: a.Kind, Value: a.Value})
		}
	}
	framework := strings.ToLower(strings.TrimSpace(req.Framework))
	if framework == "" {
		framework = "pentagi"
	}
	objective := req.Objective
	if strings.TrimSpace(objective.Summary) == "" {
		objective.Summary = "Validate external exposure for " + scope.Domain
	}
	if req.TokenBudget > 0 {
		objective.TokenBudget = req.TokenBudget
	}
	if req.TimeBudgetSeconds > 0 {
		objective.TimeBudgetSeconds = req.TimeBudgetSeconds
	}
	roe := req.RulesOfEngagement
	if len(roe.AllowedActions) == 0 {
		roe.AllowedActions = validation.SafeAllowedActions()
	}
	if len(roe.ProhibitedActions) == 0 {
		roe.ProhibitedActions = validation.DefaultDeniedActions()
	}
	// The dry-run flag must reflect the engine that will execute the run. A
	// dry-run-configured deployment can never claim a real execution.
	dryRun := true
	if s.validationSandboxName() == "docker" {
		dryRun = false
		if req.DryRun != nil {
			dryRun = *req.DryRun
		}
	}
	spec := validation.RunSpec{
		Framework: framework,
		Scope: validation.Scope{
			OrgID: orgID, ScopeID: scope.ID, Domain: scope.Domain,
			Targets: targets, AllowedTargets: allowed,
		},
		RoE: roe, Objective: objective,
		ControlPlaneHosts: controlPlaneHosts(s.cfg),
	}
	prepared, err := s.validation.Plan(spec)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	if s.cfg.ValidationMaxQueued > 0 {
		n, err := s.store.ActiveValidationCount(r.Context(), orgID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		if n >= s.cfg.ValidationMaxQueued {
			writeErr(w, r, http.StatusTooManyRequests, "validation_queue_full", "too many active validation runs for this org", "wait for or cancel an active run")
			return
		}
	}
	run, err := s.store.CreateValidationRun(r.Context(), store.ValidationRunInput{
		OrgID: orgID, ScopeID: scope.ID, Domain: scope.Domain,
		Framework: prepared.Framework, FrameworkVersion: prepared.Manifest.Version,
		ObjectiveSummary:  prepared.Objective.Summary,
		Objective:         structMap(prepared.Objective),
		RulesOfEngagement: structMap(prepared.RoE),
		Scope:             structMap(prepared.Scope),
		TokenBudget:       prepared.Objective.TokenBudget,
		TimeBudgetSeconds: prepared.Objective.TimeBudgetSeconds,
		Manifest:          structMap(prepared.Manifest),
		Sandbox:           structMap(prepared.Sandbox),
		RequestDigest:     prepared.Digest,
		DryRun:            dryRun,
		RequestedBy:       actorFrom(r.Context()),
	})
	if err != nil {
		if errors.Is(err, store.ErrValidationActive) {
			writeErr(w, r, http.StatusConflict, "validation_active", err.Error(), "wait for or cancel the active run for this scope")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "validation.create", run.ID, map[string]any{
		"org_id": orgID, "scope_id": scope.ID, "framework": framework,
		"request_digest": run.RequestDigest, "dry_run": run.DryRun,
	})
	writeJSON(w, http.StatusAccepted, map[string]any{"data": run})
}

// requireValidationProof enforces the single proof gate in Orbitscale: checkups are
// safe monitoring and run without proof, while active validation requires an
// enabled, verified, unexpired scope. It writes a stable proof_required error
// and returns false when validation must not proceed.
func (s *Server) requireValidationProof(w http.ResponseWriter, r *http.Request, scope *store.CheckupScope) bool {
	if scope == nil {
		writeErr(w, r, http.StatusForbidden, "proof_required", store.ErrScopeProofRequired.Error(),
			"add a domain scope and verify control before an active validation")
		return false
	}
	if scope.ValidationReady() {
		return true
	}
	reason := scope.ValidationBlockReason()
	if reason == "" {
		reason = store.ErrScopeProofRequired.Error()
	}
	writeErr(w, r, http.StatusForbidden, "proof_required", reason,
		"verify domain control (DNS TXT or HTTP file) or complete manual authorization; checkups still run without proof")
	return false
}

type approveValidationRequest struct {
	Note   string `json:"note,omitempty"`
	Digest string `json:"digest,omitempty"`
}

func (s *Server) handleApproveValidation(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	var req approveValidationRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 1<<20); err != nil {
			writeDecodeErr(w, r, err)
			return
		}
	}
	run, err := s.store.GetValidationRun(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if run.Status != validation.StatusPendingApproval {
		writeErr(w, r, http.StatusConflict, "validation_not_pending", "validation run is not pending approval", "")
		return
	}
	// Proof may have expired, failed, or been revoked between planning and
	// approval. Approval is the execution gate, so re-check the live scope.
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, run.ScopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !s.requireValidationProof(w, r, scope) {
		return
	}
	spec, err := validationRunSpec(run, controlPlaneHosts(s.cfg))
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "invalid_run", err.Error(), "")
		return
	}
	if strings.TrimSpace(req.Digest) != "" && strings.TrimSpace(run.RequestDigest) != "" && req.Digest != run.RequestDigest {
		writeErr(w, r, http.StatusConflict, "approval_digest_mismatch", "approval digest does not match the reviewed request", "reload the validation plan and approve the exact digest")
		return
	}
	if computed := validation.RequestDigest(spec); run.RequestDigest != "" && computed != run.RequestDigest {
		writeErr(w, r, http.StatusConflict, "approval_digest_mismatch", "stored validation request changed after review", "cancel and create a new validation run")
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", firstText(reason, store.ErrKillSwitch.Error()), "disable the kill switch before approving validation")
		return
	}
	actor := actorFrom(r.Context())
	if strings.TrimSpace(actor) == "" {
		writeErr(w, r, http.StatusForbidden, "approver_required", "an authenticated human approver is required", "")
		return
	}
	run, err = s.store.ApproveValidationRun(r.Context(), orgID, run.ID, actor, req.Note, run.RequestDigest)
	if err != nil {
		s.writeValidationStoreError(w, r, err)
		return
	}
	run, err = s.store.StartValidationRun(r.Context(), orgID, run.ID)
	if err != nil {
		s.writeValidationStoreError(w, r, err)
		return
	}
	spec, err = validationRunSpec(run, controlPlaneHosts(s.cfg))
	if err != nil {
		s.failValidation(w, r, run, err)
		return
	}
	spec.RoE.ApprovedBy = run.ApprovedBy
	spec.RoE.ApprovedAt = run.ApprovedAt

	ctx := r.Context()
	if run.TimeBudgetSecs > 0 {
		budget := time.Duration(run.TimeBudgetSecs) * time.Second
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(budget + 30*time.Second))
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	engine := s.validation
	if run.DryRun && s.validationDry != nil {
		engine = s.validationDry
	}
	exec, err := engine.Execute(ctx, spec)
	if err != nil {
		s.failValidation(w, r, run, err)
		return
	}
	summary := map[string]any{}
	for k, v := range exec.Result.Summary {
		summary[k] = v
	}
	summary["warnings"] = exec.Result.Warnings
	summary["framework"] = exec.Framework
	summary["framework_version"] = exec.Manifest.Version
	summary["signature_alg"] = "hmac-sha256"
	exec.Result.Summary = summary
	persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
	defer persistCancel()
	secret, err := s.store.ServerSecret(persistCtx)
	if err != nil {
		s.failValidation(w, r, run, err)
		return
	}
	signed := signatureResult(exec)
	signature, err := validation.Sign(secret, signed)
	if err != nil {
		s.failValidation(w, r, run, err)
		return
	}
	result := store.ValidationResultInput{
		Status: exec.Result.Status, TokensUsed: exec.TokensUsed,
		DurationMS: exec.Duration.Milliseconds(), Summary: summary,
		Evidence: resultEvidence(exec.Result), Findings: resultFindings(exec.Result),
		Paths: resultPaths(exec.Result), Signature: signature,
		DryRun: exec.Result.DryRun,
	}
	if result.Status == "" {
		result.Status = validation.StatusCompleted
	}
	run, err = s.store.CompleteValidationRun(persistCtx, orgID, run.ID, result)
	if err != nil {
		s.writeValidationStoreError(w, r, err)
		return
	}
	s.store.Audit(persistCtx, actor, "validation.approve", run.ID, map[string]any{
		"org_id": orgID, "framework": run.Framework, "status": run.Status,
		"dry_run": run.DryRun, "request_digest": run.RequestDigest,
	})
	writeJSON(w, http.StatusOK, map[string]any{"data": run, "signature_valid": true})
}

func (s *Server) handleCancelValidation(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Note string `json:"note,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 1<<20); err != nil {
			writeDecodeErr(w, r, err)
			return
		}
	}
	run, err := s.store.CancelValidationRun(r.Context(), orgID, r.PathValue("id"), actorFrom(r.Context()), req.Note)
	if err != nil {
		s.writeValidationStoreError(w, r, err)
		return
	}
	if s.validation != nil {
		s.validation.Cancel(r.Context(), run.ID)
	}
	if s.validationDry != nil {
		s.validationDry.Cancel(r.Context(), run.ID)
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "validation.cancel", run.ID, map[string]any{"org_id": orgID})
	writeJSON(w, http.StatusOK, map[string]any{"data": run})
}

func (s *Server) handleListValidations(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, offset := pageParams(r, 50, 200)
	items, total, err := s.store.ListValidationRuns(r.Context(), store.ValidationRunFilter{
		OrgID: orgID, ScopeID: r.URL.Query().Get("scope_id"),
		Domain: r.URL.Query().Get("domain"), Framework: r.URL.Query().Get("framework"),
		Status: r.URL.Query().Get("status"), Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": items,
		"page": map[string]any{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) handleGetValidation(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	run, err := s.store.GetValidationRun(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	events, err := s.store.ValidationEvents(r.Context(), orgID, run.ID, 200)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	valid := false
	if run.Signature != "" {
		if secret, err := s.store.ServerSecret(r.Context()); err == nil {
			valid = validation.Verify(secret, signatureRunResult(run), run.Signature)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": run, "events": events, "signature_valid": valid,
	})
}

func (s *Server) failValidation(w http.ResponseWriter, r *http.Request, run *store.ValidationRun, cause error) {
	reason := cause.Error()
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
	defer cancel()
	if failRun, err := s.store.FailValidationRun(persistCtx, run.OrgID, run.ID, reason); err == nil {
		run = failRun
	} else if errors.Is(err, store.ErrValidationTerminal) {
		if current, getErr := s.store.GetValidationRun(persistCtx, run.OrgID, run.ID); getErr == nil {
			run = current
		}
	}
	s.writeValidationErrorWithRun(w, r, cause, run)
}

func (s *Server) writeValidationError(w http.ResponseWriter, r *http.Request, err error) {
	s.writeValidationErrorWithRun(w, r, err, nil)
}

func (s *Server) writeValidationErrorWithRun(w http.ResponseWriter, r *http.Request, err error, run *store.ValidationRun) {
	status, code, hint := validationErrorResponse(err)
	if status == http.StatusInternalServerError {
		s.log.Error("validation failed", "error", err, "path", r.URL.Path, "request_id", requestID(r.Context()))
		writeErr(w, r, status, code, "internal server error", "")
		return
	}
	body := map[string]any{"error": errorBody{Code: code, Message: err.Error(), Hint: hint, Request: requestID(r.Context())}}
	if run != nil {
		body["data"] = run
	}
	writeJSON(w, status, body)
}

func (s *Server) writeValidationStoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrValidationTerminal):
		writeErr(w, r, http.StatusConflict, "validation_terminal", err.Error(), "the run is already completed, failed, or cancelled")
	case errors.Is(err, store.ErrValidationNotPending):
		writeErr(w, r, http.StatusConflict, "validation_not_pending", err.Error(), "")
	case errors.Is(err, store.ErrValidationDigest):
		writeErr(w, r, http.StatusConflict, "approval_digest_mismatch", err.Error(), "reload the validation plan and approve the exact digest")
	case errors.Is(err, store.ErrValidationActive):
		writeErr(w, r, http.StatusConflict, "validation_active", err.Error(), "wait for or cancel the active run")
	default:
		writeStoreErr(w, r, s.log, err)
	}
}

func validationErrorResponse(err error) (int, string, string) {
	switch {
	case errors.Is(err, validation.ErrKillSwitch):
		return http.StatusLocked, "kill_switch", "disable the kill switch and try again"
	case errors.Is(err, validation.ErrOutOfScope), errors.Is(err, validation.ErrExcludedTarget), errors.Is(err, validation.ErrThirdPartyTarget):
		return http.StatusForbidden, "scope_rejected", "targets must be covered by the verified scope"
	case errors.Is(err, validation.ErrAuthorizationReq):
		return http.StatusBadRequest, "authorization_required", "name the authorizing party and the authorization reference"
	case errors.Is(err, validation.ErrApprovalRequired):
		return http.StatusConflict, "approval_required", "a human must approve this run before execution"
	case errors.Is(err, validation.ErrRoEExpired), errors.Is(err, validation.ErrRoENotActive):
		return http.StatusForbidden, "roe_inactive", "check the rules-of-engagement validity window"
	case errors.Is(err, validation.ErrEgressDenied):
		return http.StatusUnprocessableEntity, "egress_denied", "the framework attempted egress outside the target allowlist"
	case errors.Is(err, validation.ErrControlPlaneAccess):
		return http.StatusUnprocessableEntity, "control_plane_denied", "sandboxes may not reach the Orbitscale control plane or cloud metadata"
	case errors.Is(err, validation.ErrDestructiveAction), errors.Is(err, validation.ErrDeniedAction),
		errors.Is(err, validation.ErrPersistence), errors.Is(err, validation.ErrLateralMovement),
		errors.Is(err, validation.ErrDataExfiltration):
		return http.StatusUnprocessableEntity, "denied_action", "the framework attempted a forbidden action"
	case errors.Is(err, validation.ErrTokenBudget), errors.Is(err, validation.ErrTimeBudget), errors.Is(err, validation.ErrBudgetExceeded):
		return http.StatusUnprocessableEntity, "budget_exceeded", "reduce the objective or raise the reviewed budget"
	case errors.Is(err, validation.ErrCancelled):
		return http.StatusConflict, "cancelled", "the validation was cancelled"
	case errors.Is(err, validation.ErrFrameworkNotFound):
		return http.StatusNotFound, "framework_not_found", "register the framework adapter before creating a run"
	case errors.Is(err, validation.ErrInvalidManifest), errors.Is(err, validation.ErrInvalidOutput),
		errors.Is(err, validation.ErrSandboxPolicy), errors.Is(err, validation.ErrCredentialExposure),
		errors.Is(err, validation.ErrSandboxKilled), errors.Is(err, validation.ErrObjectiveRequired),
		errors.Is(err, validation.ErrScopeRequired):
		return http.StatusUnprocessableEntity, "validation_rejected", "the run failed a safety or output check"
	}
	return http.StatusInternalServerError, "internal_error", ""
}

func validationAllowedTargets(scope *store.CheckupScope) ([]validation.Target, error) {
	kind := strings.ToLower(strings.TrimSpace(scope.Kind))
	if kind == "" {
		kind = "domain"
	}
	value := strings.TrimSpace(scope.Value)
	if value == "" {
		value = strings.TrimSpace(scope.Domain)
	}
	switch kind {
	case "domain":
		if value == "" {
			return nil, errors.New("verified domain is empty")
		}
		return []validation.Target{{Kind: "domain", Value: strings.ToLower(value)}}, nil
	case "cidr":
		if value == "" {
			return nil, errors.New("verified CIDR is empty")
		}
		return []validation.Target{{Kind: "cidr", Value: value}}, nil
	default:
		return nil, errors.New("validation supports verified domain and CIDR scopes, not " + kind)
	}
}

func validationRunSpec(run *store.ValidationRun, hosts []string) (validation.RunSpec, error) {
	var scope validation.Scope
	var roe validation.RulesOfEngagement
	var objective validation.Objective
	if err := decodeMap(run.Scope, &scope); err != nil {
		return validation.RunSpec{}, err
	}
	if err := decodeMap(run.RulesOfEngagement, &roe); err != nil {
		return validation.RunSpec{}, err
	}
	if err := decodeMap(run.Objective, &objective); err != nil {
		return validation.RunSpec{}, err
	}
	if scope.OrgID == "" {
		scope.OrgID = run.OrgID
	}
	if scope.ScopeID == "" {
		scope.ScopeID = run.ScopeID
	}
	if scope.Domain == "" {
		scope.Domain = run.Domain
	}
	return validation.RunSpec{
		RunID: run.ID, Framework: run.Framework, Scope: scope, RoE: roe,
		Objective: objective, ControlPlaneHosts: hosts,
	}, nil
}

func structMap(v any) map[string]any {
	b, _ := json.Marshal(v)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func decodeMap(in map[string]any, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func resultEvidence(r *validation.Result) []store.ValidationEvidence {
	out := make([]store.ValidationEvidence, 0, len(r.Evidence))
	for _, ev := range r.Evidence {
		out = append(out, store.ValidationEvidence{
			Ref: ev.Ref, Kind: ev.Kind, Target: ev.Target, Method: ev.Method, Path: ev.Path,
			StatusCode: ev.StatusCode, BodyHash: ev.BodyHash, BodyExcerpt: ev.BodyExcerpt,
			TLS: ev.TLS, Metadata: ev.Metadata, ObservedAt: ev.ObservedAt,
		})
	}
	return out
}

func resultFindings(r *validation.Result) []store.ValidationFinding {
	out := make([]store.ValidationFinding, 0, len(r.Findings))
	for _, f := range r.Findings {
		out = append(out, store.ValidationFinding{
			Fingerprint: f.Fingerprint, Kind: f.Kind, Title: f.Title, Severity: f.Severity,
			Asset: f.Asset, Path: f.Path, Description: f.Description, Remediation: f.Remediation,
			Confidence: f.Confidence, EvidenceRefs: f.EvidenceRefs, Details: f.Details,
		})
	}
	return out
}

func resultPaths(r *validation.Result) []store.ValidationPath {
	out := make([]store.ValidationPath, 0, len(r.Paths))
	for _, p := range r.Paths {
		out = append(out, store.ValidationPath{
			From: p.From, To: p.To, Via: p.Via, Auth: p.Auth, Verified: p.Verified,
			Risk: p.Risk, EvidenceRefs: p.EvidenceRefs, Details: p.Details,
		})
	}
	return out
}

// signatureResult is the exact payload bound by validation_runs.signature:
// normalized evidence/findings/paths/summary plus usage. Enforcement-only
// action records are not part of a successful signed result.
func signatureResult(exec *validation.Execution) *validation.Result {
	cp := *exec.Result
	cp.Actions = nil
	cp.Usage = validation.Usage{TokensUsed: exec.TokensUsed}
	cp.Warnings = nil
	cp.Signature = ""
	return &cp
}

func signatureRunResult(run *store.ValidationRun) *validation.Result {
	out := &validation.Result{
		Status: run.Status, DryRun: run.DryRun, Summary: run.Summary,
		Usage: validation.Usage{TokensUsed: run.TokensUsed},
	}
	b, _ := json.Marshal(run.Evidence)
	_ = json.Unmarshal(b, &out.Evidence)
	b, _ = json.Marshal(run.Findings)
	_ = json.Unmarshal(b, &out.Findings)
	b, _ = json.Marshal(run.Paths)
	_ = json.Unmarshal(b, &out.Paths)
	if out.Evidence == nil {
		out.Evidence = []validation.Evidence{}
	}
	if out.Findings == nil {
		out.Findings = []validation.Finding{}
	}
	if out.Paths == nil {
		out.Paths = []validation.Path{}
	}
	return out
}
