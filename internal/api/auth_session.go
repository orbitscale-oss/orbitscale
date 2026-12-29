package api

import (
	"net/http"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/tenant"
)

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if bearerToken(r) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"authenticated": false, "orgs": []any{},
		}})
		return
	}
	rec, p, err := s.authenticateAPIKey(r, "")
	if err != nil {
		s.writeIdentityError(w, r, err)
		return
	}
	orgs := []tenant.Org{}
	if rec.OrgID != "" {
		if org, err := s.tenant.GetOrg(r.Context(), rec.OrgID); err == nil {
			orgs = append(orgs, *org)
		}
	} else if p.has(store.ScopeAdmin) {
		if list, err := s.tenant.ListAllOrgs(r.Context(), 500); err == nil {
			orgs = list
		}
	}
	data := map[string]any{
		"authenticated": true,
		"auth_method":   "api_key",
		"api_key": map[string]any{
			"id": rec.ID, "name": rec.Name, "scopes": rec.Scopes, "org_id": rec.OrgID,
		},
		"orgs": orgs,
	}
	if active := pickActiveOrg(r, orgs); active != nil {
		data["org"] = active
		data["active_org"] = active
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func pickActiveOrg(r *http.Request, orgs []tenant.Org) *tenant.Org {
	if len(orgs) == 0 {
		return nil
	}
	raw := orgReference(r)
	if raw != "" {
		for i := range orgs {
			if orgs[i].ID == raw || orgs[i].Slug == raw {
				return &orgs[i]
			}
		}
	}
	return &orgs[0]
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	if h != "" && !strings.Contains(h, " ") {
		return strings.TrimSpace(h)
	}
	return strings.TrimSpace(r.Header.Get("X-API-Key"))
}
