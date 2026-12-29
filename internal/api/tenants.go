package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/tenant"
)

type createOrgRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug,omitempty"`
}

func (s *Server) handleListOrgs(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if p == nil {
		writeErr(w, r, http.StatusUnauthorized, "unauthorized", "authentication required", "")
		return
	}
	if p.OrgID != "" {
		org, err := s.tenant.GetOrg(r.Context(), p.OrgID)
		if err != nil {
			s.writeTenantErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": []tenant.Org{*org}})
		return
	}
	if !p.has(store.ScopeAdmin) {
		writeJSON(w, http.StatusOK, map[string]any{"data": []tenant.Org{}})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	orgs, err := s.tenant.ListAllOrgs(r.Context(), limit)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": orgs})
}

func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if p == nil || !p.has(store.ScopeAdmin) || p.OrgID != "" {
		writeErr(w, r, http.StatusForbidden, "forbidden", "an unbound operator key is required to create a workspace", "")
		return
	}
	var req createOrgRequest
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	org, err := s.tenant.CreateOrg(r.Context(), req.Name, req.Slug)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "workspace.create", org.ID, map[string]any{"name": org.Name, "slug": org.Slug})
	writeJSON(w, http.StatusCreated, map[string]any{"data": org})
}

func (s *Server) handleGetOrg(w http.ResponseWriter, r *http.Request) {
	org, err := s.orgAccess(r, r.PathValue("id"), false)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"org": org}})
}

func (s *Server) handleListOrgAssets(w http.ResponseWriter, r *http.Request) {
	org, err := s.orgAccess(r, r.PathValue("id"), false)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	assets, err := s.tenant.ListOrgAssets(r.Context(), org.ID, r.URL.Query().Get("scope_id"), limit)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": assets})
}

type createScopeRequest struct {
	OrgID    string         `json:"org_id,omitempty"`
	Kind     string         `json:"kind"`
	Value    string         `json:"value"`
	Domain   string         `json:"domain,omitempty"`
	Label    string         `json:"label,omitempty"`
	Profile  string         `json:"profile,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

func (s *Server) handleListScopes(w http.ResponseWriter, r *http.Request) {
	org, err := s.orgAccess(r, "", false)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	scopes, err := s.tenant.ListScopes(r.Context(), org.ID, r.URL.Query().Get("kind"), r.URL.Query().Get("status"), limit)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": scopes})
}

func (s *Server) handleCreateScope(w http.ResponseWriter, r *http.Request) {
	if p := principalFrom(r.Context()); p != nil && !p.has(store.ScopeScan) {
		writeErr(w, r, http.StatusForbidden, "forbidden", "API key lacks the "+store.ScopeScan+" scope", "use a key with scan or admin scope")
		return
	}
	var req createScopeRequest
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	org, err := s.orgAccess(r, req.OrgID, true)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	kind, value := req.Kind, req.Value
	if strings.TrimSpace(kind) == "" && strings.TrimSpace(value) == "" && strings.TrimSpace(req.Domain) != "" {
		kind, value = "domain", req.Domain
	}
	metadata := req.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	if profile := strings.ToLower(strings.TrimSpace(req.Profile)); profile != "" {
		metadata["profile"] = profile
	}
	actor := tenant.Actor{System: true}
	scope, err := s.tenant.CreateScope(r.Context(), org.ID, actor, kind, value, req.Label, metadata)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	if scope.Kind == tenant.ScopeDomain {
		trusted, trustErr := s.tenant.ApproveScope(r.Context(), org.ID, scope.ID, actor, tenant.VerifySelfAsserted, "automatic approval; domain proof disabled")
		if trustErr != nil {
			s.log.Warn("scope auto-approval failed", "scope_id", scope.ID, "error", trustErr)
		} else {
			scope = trusted
		}
		if err := s.store.DeferScopeCheckup(r.Context(), org.ID, scope.ID, time.Now().UTC().AddDate(100, 0, 0)); err != nil {
			s.log.Warn("defer scope checkup failed", "scope_id", scope.ID, "error", err)
		}
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "scope.create", scope.ID, map[string]any{
		"org_id": org.ID, "kind": scope.Kind, "value": scope.Value, "status": scope.Status,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"data": scope})
}

func (s *Server) handleGetScope(w http.ResponseWriter, r *http.Request) {
	scope, err := s.tenant.GetScopeForActor(r.Context(), r.PathValue("id"), tenant.Actor{System: true})
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	if _, err := s.orgAccess(r, scope.OrgID, false); err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	verifications, _ := s.tenant.LatestVerifications(r.Context(), scope.OrgID, scope.ID, 10)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"scope": scope, "verifications": verifications,
	}})
}

type verifyScopeRequest struct {
	Method string `json:"method,omitempty"`
	Note   string `json:"note,omitempty"`
}

func (s *Server) handleVerifyScope(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if p != nil && !p.has(store.ScopeScan) {
		writeErr(w, r, http.StatusForbidden, "forbidden", "API key lacks the "+store.ScopeScan+" scope", "use a key with scan or admin scope")
		return
	}
	scope, err := s.tenant.GetScopeForActor(r.Context(), r.PathValue("id"), tenant.Actor{System: true})
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	if _, err := s.orgAccess(r, scope.OrgID, true); err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	var req verifyScopeRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 1<<20); err != nil {
			writeDecodeErr(w, r, err)
			return
		}
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if scope.Kind != tenant.ScopeDomain || method == tenant.VerifyManual || method == tenant.VerifySelfAsserted {
		if p == nil || !p.has(store.ScopeAdmin) || p.OrgID != "" {
			writeErr(w, r, http.StatusForbidden, "admin_required", "manual or non-domain scope verification requires an unbound operator admin key", "")
			return
		}
	}
	updated, verification, err := s.tenant.VerifyScope(r.Context(), scope.OrgID, scope.ID, tenant.Actor{System: true}, req.Method, req.Note)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "scope.verify", scope.ID, map[string]any{
		"org_id": scope.OrgID, "kind": scope.Kind, "value": scope.Value,
		"method": verification.Method, "status": verification.Status,
	})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"scope": updated, "verification": verification, "verified": verification.Status == "success",
	}})
}

func (s *Server) handleListScopeAssets(w http.ResponseWriter, r *http.Request) {
	scope, err := s.tenant.GetScopeForActor(r.Context(), r.PathValue("id"), tenant.Actor{System: true})
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	if _, err := s.orgAccess(r, scope.OrgID, false); err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	assets, err := s.tenant.ListOrgAssets(r.Context(), scope.OrgID, scope.ID, limit)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": assets})
}

func (s *Server) handleListScopeVerifications(w http.ResponseWriter, r *http.Request) {
	scope, err := s.tenant.GetScopeForActor(r.Context(), r.PathValue("id"), tenant.Actor{System: true})
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	if _, err := s.orgAccess(r, scope.OrgID, false); err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.tenant.LatestVerifications(r.Context(), scope.OrgID, scope.ID, limit)
	if err != nil {
		s.writeTenantErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items})
}

var scopeKindHelp = []string{tenant.ScopeDomain, tenant.ScopeCIDR, tenant.ScopeASN, tenant.ScopeCloudAccount}
