package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// exposureFindingsRoutes owns the unified canonical findings API. The routes
// remain available independently of the campaigns feature flag because they
// also expose checkup-only findings.
func exposureFindingsRoutes(s *Server) {
	s.mux.Handle("GET /v1/exposure-findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListExposureFindings)))
	s.mux.Handle("GET /v1/exposure-findings/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetExposureFinding)))
	s.mux.Handle("PATCH /v1/exposure-findings/{id}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleUpdateExposureFinding)))
	s.mux.Handle("GET /v1/exposure-findings/{id}/events", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleExposureFindingEvents)))
}

func (s *Server) handleListExposureFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	query := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(query.Get("status")))
	if status != "" && !store.IsExposureFindingStatus(status) {
		writeErr(w, r, http.StatusBadRequest, "invalid_status", "unknown finding status",
			"valid: open, acknowledged, resolved, accepted_risk, false_positive")
		return
	}
	severity := strings.ToLower(strings.TrimSpace(query.Get("severity")))
	if severity != "" && !store.IsCampaignFindingSeverity(severity) {
		writeErr(w, r, http.StatusBadRequest, "invalid_severity", "unknown severity",
			"valid: critical, high, medium, low, info")
		return
	}
	validationState := strings.ToLower(strings.TrimSpace(query.Get("validation_state")))
	if validationState != "" && !store.IsExposureFindingValidationState(validationState) {
		writeErr(w, r, http.StatusBadRequest, "invalid_validation_state", "unknown validation state",
			"valid: candidate, confirmed, unconfirmed, needs_review, false_positive")
		return
	}
	limit, offset := pageParams(r, 100, 500)
	items, total, err := s.store.ListExposureFindings(r.Context(), store.ExposureFindingFilter{
		OrgID:           orgID,
		Source:          query.Get("source"),
		CampaignID:      query.Get("campaign_id"),
		CheckupID:       query.Get("checkup_id"),
		ScopeID:         query.Get("scope_id"),
		Status:          status,
		Severity:        severity,
		ValidationState: validationState,
		Query:           query.Get("q"),
		Limit:           limit,
		Offset:          offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": items,
		"page": map[string]any{
			"limit": limit, "offset": offset, "total": total, "returned": len(items),
		},
	})
}

func (s *Server) handleGetExposureFinding(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	finding, err := s.store.GetExposureFinding(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": finding})
}

func (s *Server) handleUpdateExposureFinding(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Status          string `json:"status"`
		ValidationState string `json:"validation_state"`
		Confidence      *int   `json:"confidence"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.Status) == "" &&
		strings.TrimSpace(req.ValidationState) == "" && req.Confidence == nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_request",
			"status, validation_state, or confidence is required", "")
		return
	}
	if req.Status != "" && !store.IsExposureFindingStatus(req.Status) {
		writeErr(w, r, http.StatusBadRequest, "invalid_status", "unknown finding status",
			"valid: open, acknowledged, resolved, accepted_risk, false_positive")
		return
	}
	if req.ValidationState != "" && !store.IsExposureFindingValidationState(req.ValidationState) {
		writeErr(w, r, http.StatusBadRequest, "invalid_validation_state", "unknown validation state",
			"valid: candidate, confirmed, unconfirmed, needs_review, false_positive")
		return
	}
	if req.Confidence != nil && (*req.Confidence < 0 || *req.Confidence > 100) {
		writeErr(w, r, http.StatusBadRequest, "invalid_confidence",
			"confidence must be between 0 and 100", "")
		return
	}
	updated, err := s.store.UpdateExposureFinding(r.Context(), orgID, r.PathValue("id"),
		store.ExposureFindingUpdate{
			Status: req.Status, ValidationState: req.ValidationState,
			Confidence: req.Confidence, Actor: actorFrom(r.Context()),
		})
	if err != nil {
		if errors.Is(err, store.ErrExposureFindingInvalidTransition) {
			writeErr(w, r, http.StatusConflict, "invalid_transition", err.Error(), "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "exposure.finding.update", updated.ID,
		map[string]any{
			"status": updated.Status, "validation_state": updated.ValidationState,
			"confidence": updated.Confidence,
		})
	writeJSON(w, http.StatusOK, map[string]any{"data": updated})
}

func (s *Server) handleExposureFindingEvents(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	finding, err := s.store.GetExposureFinding(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	events, err := s.store.ListExposureFindingEvents(r.Context(), orgID, finding.ID, 200)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": events})
}
