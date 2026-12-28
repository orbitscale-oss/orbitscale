package api

import (
	"net/http"
	"strings"
)

func (s *Server) handleAdminOrgs(w http.ResponseWriter, r *http.Request) {
	if p := principalFrom(r.Context()); p != nil && p.OrgID != "" {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "org-bound keys cannot enumerate all orgs", "use an operator key without an org binding")
		return
	}
	orgs, err := s.store.AdminListOrgs(r.Context())
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	global, _ := s.store.ExposureKillSwitch(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"data":        orgs,
		"kill_switch": global,
	})
}

func (s *Server) handleAdminCreateOrg(w http.ResponseWriter, r *http.Request) {
	if p := principalFrom(r.Context()); p != nil && p.OrgID != "" {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "org-bound keys cannot create new orgs", "use an operator key without an org binding")
		return
	}
	var req struct {
		Name string `json:"name"`
		Slug string `json:"slug,omitempty"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	org, err := s.store.CreateExposureOrg(r.Context(), req.Name, req.Slug)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_org", err.Error(), "name is required")
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "admin.org.create", org.ID, map[string]any{
		"name": org.Name, "slug": org.Slug,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"data": org})
}

func (s *Server) handleGetKillSwitch(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, true)
	if !ok {
		return
	}
	global, err := s.store.ExposureKillSwitch(r.Context())
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	resp := map[string]any{"global": global, "effective": global.Enabled}
	if orgID != "" {
		org, err := s.store.GetExposureOrg(r.Context(), orgID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		resp["org"] = map[string]any{
			"org_id": org.ID, "enabled": org.KillSwitch, "reason": org.KillReason,
		}
		resp["effective"] = global.Enabled || org.KillSwitch
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetKillSwitch(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Enabled bool   `json:"enabled"`
		Reason  string `json:"reason,omitempty"`
		OrgID   string `json:"org_id,omitempty"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if p := principalFrom(r.Context()); p != nil && p.OrgID != "" && req.OrgID != "" && req.OrgID != p.OrgID {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "API key is not scoped to this org", "")
		return
	}
	targetOrg := strings.TrimSpace(req.OrgID)
	if targetOrg == "" {
		targetOrg = orgID
	}
	if targetOrg != "" {
		if err := s.store.SetOrgKillSwitch(r.Context(), targetOrg, req.Enabled, req.Reason); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		s.store.Audit(r.Context(), actorFrom(r.Context()), "admin.kill_switch.org", targetOrg, map[string]any{
			"enabled": req.Enabled, "reason": req.Reason,
		})
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"scope": "org", "org_id": targetOrg, "enabled": req.Enabled, "reason": req.Reason,
		}})
		return
	}
	state, err := s.store.SetExposureKillSwitch(r.Context(), req.Enabled, req.Reason)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "admin.kill_switch.global", "global", map[string]any{
		"enabled": req.Enabled, "reason": req.Reason,
	})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"scope": "global", "enabled": state.Enabled, "reason": state.Reason,
		"updated_at": state.UpdatedAt,
	}})
}

func (s *Server) handleAdminFailedProofs(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, true)
	if !ok {
		return
	}
	limit, _ := pageParams(r, 100, 500)
	items, err := s.store.AdminFailedProofs(r.Context(), orgID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items})
}

// handleAdminStats is the operator overview used by the admin dashboard.
func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	if p := principalFrom(r.Context()); p != nil && p.OrgID != "" {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "org-bound keys cannot read global stats", "use an operator key without an org binding")
		return
	}
	stats, err := s.store.AdminStats(r.Context())
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": stats})
}

// handleAdminScopes lists domain scopes for the operator console.
func (s *Server) handleAdminScopes(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, true)
	if !ok {
		return
	}
	limit, _ := pageParams(r, 200, 500)
	scopes, err := s.store.AdminListScopes(r.Context(), orgID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": scopes})
}

// handleAdminStopScope pauses a scope without deleting it.
func (s *Server) handleAdminStopScope(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, true)
	if !ok {
		return
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if p := principalFrom(r.Context()); p != nil && p.OrgID != "" && scope.OrgID != p.OrgID {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "API key is not scoped to this org", "")
		return
	}
	if err := s.store.SetCheckupScopeEnabled(r.Context(), scope.ID, false); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "admin.scope.stop", scope.ID, map[string]any{
		"org_id": scope.OrgID, "domain": scope.Domain,
	})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"scope_id": scope.ID, "enabled": false,
	}})
}

// handleAdminSuspendOrg suspends an org and engages its kill switch.
func (s *Server) handleAdminSuspendOrg(w http.ResponseWriter, r *http.Request) {
	if p := principalFrom(r.Context()); p != nil && p.OrgID != "" {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "org-bound keys cannot suspend orgs", "use an operator key without an org binding")
		return
	}
	var req struct {
		Suspended *bool  `json:"suspended,omitempty"`
		Reason    string `json:"reason,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 1<<20); err != nil {
			writeDecodeErr(w, r, err)
			return
		}
	}
	suspended := true
	if req.Suspended != nil {
		suspended = *req.Suspended
	}
	id := r.PathValue("id")
	if err := s.store.SuspendExposureOrg(r.Context(), id, suspended, req.Reason); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "admin.org.suspend", id, map[string]any{
		"suspended": suspended, "reason": req.Reason,
	})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"org_id": id, "suspended": suspended,
	}})
}
