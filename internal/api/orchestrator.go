package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/orchestrator"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func orchestratorRoutes(s *Server) {
	s.mux.Handle("POST /v1/orchestrator/runs", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateOrchestratorRun)))
	s.mux.Handle("GET /v1/orchestrator/runs", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListOrchestratorRuns)))
	s.mux.Handle("GET /v1/orchestrator/runs/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetOrchestratorRun)))
	s.mux.Handle("GET /v1/orchestrator/runs/{id}/steps", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListOrchestratorSteps)))
	s.mux.Handle("GET /v1/orchestrator/runs/{id}/events", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListOrchestratorRunEvents)))
	s.mux.Handle("GET /v1/orchestrator/runs/{id}/stream", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleOrchestratorRunStream)))
	s.mux.Handle("POST /v1/orchestrator/runs/{id}/stop", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStopOrchestratorRun)))
	s.mux.Handle("GET /v1/orchestrator/overview", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleOrchestratorOverview)))
	s.mux.Handle("GET /v1/orchestrator/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListOrchestratorFindings)))
	s.mux.Handle("GET /v1/orchestrator/findings/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetOrchestratorFinding)))
	s.mux.Handle("POST /v1/orchestrator/findings/{id}/validate", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleValidateOrchestratorFinding)))
	s.mux.Handle("GET /v1/orchestrator/validations", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListOrchestratorValidations)))
	s.mux.Handle("POST /v1/orchestrator/validations", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateOrchestratorValidation)))
	s.mux.Handle("GET /v1/orchestrator/chains", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListOrchestratorChains)))
	s.mux.Handle("GET /v1/orchestrator/chains/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetOrchestratorChain)))
	s.mux.Handle("POST /v1/orchestrator/orchestrations", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateOrchestratorOrchestration)))
	s.mux.Handle("GET /v1/orchestrator/orchestrations", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListOrchestratorOrchestrations)))
	s.mux.Handle("GET /v1/orchestrator/orchestrations/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetOrchestratorOrchestration)))
}

func (s *Server) ensureOrchestrator() error {
	if s.orchestrator == nil {
		return errors.New("orchestrator engine is not configured")
	}
	return nil
}

func (s *Server) handleCreateOrchestratorRun(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureOrchestrator(); err != nil {
		writeErr(w, r, http.StatusServiceUnavailable, "orchestrator_unavailable", err.Error(), "")
		return
	}
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	var req struct {
		ScopeID string         `json:"scope_id,omitempty"`
		Mode    string         `json:"mode,omitempty"`
		Options map[string]any `json:"options,omitempty"`
		Budget  map[string]any `json:"budget,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 1<<20); err != nil {
			writeDecodeErr(w, r, err)
			return
		}
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before starting an orchestrator run")
		return
	}
	if scopeID := strings.TrimSpace(req.ScopeID); scopeID != "" {
		if scope, err := s.store.GetCheckupScope(r.Context(), orgID, scopeID); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		} else if reason := scope.ValidationBlockReason(); reason != "" {
			writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason, "")
			return
		}
	}
	run, err := s.store.CreateOrchestratorRun(r.Context(), store.OrchestratorRunInput{
		OrgID: orgID, ScopeID: strings.TrimSpace(req.ScopeID), Mode: req.Mode,
		RequestedBy: actorFrom(r.Context()), Options: req.Options, Budget: req.Budget,
	})
	if err != nil {
		if errors.Is(err, store.ErrOrchestratorActive) {
			writeErr(w, r, http.StatusConflict, "run_active", err.Error(), "stop the active run or wait for it to complete")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "orchestrator.run.create", run.ID, map[string]any{
		"org_id": orgID, "scope_id": run.ScopeID, "mode": run.Mode,
	})
	runID := run.ID
	baseCtx := s.bgCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	go func() {
		ctx, cancel := context.WithTimeout(baseCtx, 30*time.Minute)
		s.registerRunCancel(runID, cancel)
		defer func() {
			s.unregisterRunCancel(runID)
			cancel()
		}()
		if err := s.orchestrator.Run(ctx, orgID, runID); err != nil {
			s.log.Error("orchestrator run failed", "org_id", orgID, "run_id", runID, "error", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"data": run})
}

func (s *Server) handleListOrchestratorRuns(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, offset := pageParams(r, 50, 200)
	runs, total, err := s.store.ListOrchestratorRuns(r.Context(), orgID, limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": runs,
		"page": map[string]any{"limit": limit, "offset": offset, "total": total, "returned": len(runs)},
	})
}

func (s *Server) handleGetOrchestratorRun(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	run, err := s.store.GetOrchestratorRunDetail(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrOrchestratorNotFound) {
			writeErr(w, r, http.StatusNotFound, "not_found", "orchestrator run not found", "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": run})
}

func (s *Server) handleListOrchestratorSteps(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if _, err := s.store.GetOrchestratorRun(r.Context(), orgID, r.PathValue("id")); err != nil {
		if errors.Is(err, store.ErrOrchestratorNotFound) {
			writeErr(w, r, http.StatusNotFound, "not_found", "orchestrator run not found", "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	steps, err := s.store.ListOrchestratorSteps(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": steps})
}

func (s *Server) handleStopOrchestratorRun(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	current, err := s.store.GetOrchestratorRun(r.Context(), orgID, id)
	if err != nil {
		if errors.Is(err, store.ErrOrchestratorNotFound) {
			writeErr(w, r, http.StatusNotFound, "not_found", "orchestrator run not found", "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	if current.Status != "queued" && current.Status != "running" {
		writeErr(w, r, http.StatusConflict, "run_not_active", "orchestrator run is not active", "")
		return
	}
	run, err := s.store.CancelOrchestratorRun(r.Context(), orgID, id, actorFrom(r.Context()))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.cancelRun(run.ID)
	s.store.Audit(r.Context(), actorFrom(r.Context()), "orchestrator.run.stop", run.ID, map[string]any{
		"org_id": orgID, "status": run.Status,
	})
	writeJSON(w, http.StatusOK, map[string]any{"data": run})
}

func (s *Server) handleListOrchestratorRunEvents(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	runID := r.PathValue("id")
	if _, err := s.store.GetOrchestratorRun(r.Context(), orgID, runID); err != nil {
		if errors.Is(err, store.ErrOrchestratorNotFound) {
			writeErr(w, r, http.StatusNotFound, "not_found", "orchestrator run not found", "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	after, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("after")), 10, 64)
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	events, err := s.store.ListOrchestratorRunEvents(r.Context(), orgID, runID, after, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": events, "page": map[string]any{"after": after, "returned": len(events)}})
}

func (s *Server) handleOrchestratorRunStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	runID := r.PathValue("id")
	if _, err := s.store.GetOrchestratorRun(r.Context(), orgID, runID); err != nil {
		if errors.Is(err, store.ErrOrchestratorNotFound) {
			writeErr(w, r, http.StatusNotFound, "not_found", "orchestrator run not found", "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	terminal := func(status string) bool {
		switch strings.ToLower(strings.TrimSpace(status)) {
		case "completed", "failed", "cancelled", "stopped":
			return true
		}
		return false
	}
	serveFrameworkStream(w, r, frameworkStreamOptions{
		Event: "snapshot",
		Snapshot: func(ctx context.Context) (any, bool, error) {
			run, err := s.store.GetOrchestratorRunDetail(ctx, orgID, runID)
			if err != nil {
				return nil, false, err
			}
			events, err := s.store.ListOrchestratorRunEvents(ctx, orgID, runID, 0, 5000)
			if err != nil {
				return nil, false, err
			}
			return map[string]any{"run": run, "events": events}, terminal(run.Status), nil
		},
		ErrorEvent: func(err error) string { return err.Error() },
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "orchestrator_stream_failed", "Orchestrator run stream could not be loaded", "")
		},
	})
}

func (s *Server) handleOrchestratorOverview(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	overview, err := s.store.GetOrchestratorOverview(r.Context(), orgID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": overview})
}

func (s *Server) handleListOrchestratorFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, offset := pageParams(r, 100, 500)
	items, total, err := s.store.ListOrchestratorFindings(r.Context(), store.OrchestratorFindingFilter{
		OrgID: orgID, RunID: strings.TrimSpace(q.Get("run_id")),
		ScopeID: strings.TrimSpace(q.Get("scope_id")), Severity: strings.TrimSpace(q.Get("severity")),
		ValidationState: strings.TrimSpace(q.Get("validation_state")),
		Status:          strings.TrimSpace(q.Get("status")), Framework: strings.TrimSpace(q.Get("framework")),
		Query: strings.TrimSpace(q.Get("q")), Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": items,
		"page": map[string]any{"limit": limit, "offset": offset, "total": total, "returned": len(items)},
	})
}

func (s *Server) handleGetOrchestratorFinding(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	finding, err := s.store.GetOrchestratorFinding(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	observations, err := s.store.ListOrchestratorObservationsForFinding(r.Context(), orgID, finding.ID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	validations, _, err := s.store.ListOrchestratorValidations(r.Context(), store.OrchestratorValidationFilter{
		OrgID: orgID, FindingID: finding.ID, Limit: 100,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"finding": finding, "observations": observations, "validations": validations,
	}})
}

func (s *Server) handleListOrchestratorValidations(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, offset := pageParams(r, 100, 500)
	items, total, err := s.store.ListOrchestratorValidations(r.Context(), store.OrchestratorValidationFilter{
		OrgID: orgID, RunID: strings.TrimSpace(q.Get("run_id")),
		FindingID: strings.TrimSpace(q.Get("finding_id")), Status: strings.TrimSpace(q.Get("status")),
		Verdict: strings.TrimSpace(q.Get("verdict")), Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": items,
		"page": map[string]any{"limit": limit, "offset": offset, "total": total, "returned": len(items)},
	})
}

func (s *Server) handleValidateOrchestratorFinding(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureOrchestrator(); err != nil {
		writeErr(w, r, http.StatusServiceUnavailable, "orchestrator_unavailable", err.Error(), "")
		return
	}
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	findingID := r.PathValue("id")
	finding, err := s.store.GetOrchestratorFinding(r.Context(), orgID, findingID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before validating a finding")
		return
	}
	if strings.TrimSpace(finding.ScopeID) != "" {
		scope, err := s.store.GetCheckupScope(r.Context(), orgID, finding.ScopeID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		if reason := scope.ValidationBlockReason(); reason != "" {
			writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason, "")
			return
		}
	}
	var req struct {
		Force bool `json:"force,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 1<<20); err != nil {
			writeDecodeErr(w, r, err)
			return
		}
	}
	validation, err := s.orchestrator.ValidateFinding(r.Context(), orgID, findingID, actorFrom(r.Context()), "", req.Force)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	exposureID, err := s.orchestrator.ProjectFinding(r.Context(), orgID, findingID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "orchestrator.finding.validate", findingID, map[string]any{
		"org_id": orgID, "validation_id": validation.ID, "verdict": validation.Verdict,
	})
	writeJSON(w, http.StatusOK, map[string]any{"data": validation, "exposure_finding_id": exposureID})
}

func (s *Server) handleCreateOrchestratorValidation(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureOrchestrator(); err != nil {
		writeErr(w, r, http.StatusServiceUnavailable, "orchestrator_unavailable", err.Error(), "")
		return
	}
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	var req struct {
		FindingID string `json:"finding_id"`
		Force     bool   `json:"force,omitempty"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.FindingID) == "" {
		writeErr(w, r, http.StatusBadRequest, "finding_id_required", "finding_id is required", "")
		return
	}
	finding, err := s.store.GetOrchestratorFinding(r.Context(), orgID, req.FindingID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before validating a finding")
		return
	}
	if strings.TrimSpace(finding.ScopeID) != "" {
		scope, err := s.store.GetCheckupScope(r.Context(), orgID, finding.ScopeID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		if reason := scope.ValidationBlockReason(); reason != "" {
			writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason, "")
			return
		}
	}
	validation, err := s.orchestrator.ValidateFinding(r.Context(), orgID, req.FindingID, actorFrom(r.Context()), "", req.Force)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	exposureID, err := s.orchestrator.ProjectFinding(r.Context(), orgID, req.FindingID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "orchestrator.validation.create", validation.ID, map[string]any{
		"org_id": orgID, "finding_id": req.FindingID, "verdict": validation.Verdict,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"data": validation, "exposure_finding_id": exposureID})
}

func (s *Server) handleListOrchestratorChains(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, offset := pageParams(r, 100, 200)
	items, total, err := s.store.ListOrchestratorChains(r.Context(), store.OrchestratorChainFilter{
		OrgID: orgID, RunID: strings.TrimSpace(q.Get("run_id")),
		ScopeID: strings.TrimSpace(q.Get("scope_id")), Status: strings.TrimSpace(q.Get("status")),
		Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": items,
		"page": map[string]any{"limit": limit, "offset": offset, "total": total, "returned": len(items)},
	})
}

func (s *Server) handleGetOrchestratorChain(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	chain, err := s.store.GetOrchestratorChain(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrOrchestratorNotFound) {
			writeErr(w, r, http.StatusNotFound, "not_found", "orchestrator chain not found", "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": chain})
}

var _ = orchestrator.ValidatorVersion
