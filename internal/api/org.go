package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

var errNoOrg = errors.New("no org context")

func (s *Server) requestOrg(w http.ResponseWriter, r *http.Request, allowAll bool) (string, bool) {
	orgID, err := s.resolveRequestOrg(r, allowAll)
	if err != nil {
		s.writeOrgResolveErr(w, r, err)
		return "", false
	}
	return orgID, true
}

// optionalRequestOrg returns the caller's bound org (rejecting mismatched org
// headers), an admin-selected org header if provided, or "" for unbound keys
// querying global inventory.
func (s *Server) optionalRequestOrg(w http.ResponseWriter, r *http.Request) (string, bool) {
	p := principalFrom(r.Context())
	if p == nil {
		writeErr(w, r, http.StatusUnauthorized, "unauthorized", "authentication is required", "")
		return "", false
	}
	raw := orgReference(r)
	if p.OrgID != "" {
		if raw != "" && raw != p.OrgID {
			writeErr(w, r, http.StatusForbidden, "org_forbidden", "API key is not scoped to this workspace", "")
			return "", false
		}
		return p.OrgID, true
	}
	if raw == "" {
		return "", true
	}
	if !p.has(store.ScopeAdmin) {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "API key is not scoped to this workspace", "")
		return "", false
	}
	parsed, err := uuid.Parse(raw)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_org", "org_id must be a UUID", "")
		return "", false
	}
	return parsed.String(), true
}

func (s *Server) resolveRequestOrg(r *http.Request, allowAll bool) (string, error) {
	return s.resolveOrgRef(r, "", allowAll)
}

func (s *Server) resolveOrgRef(r *http.Request, ref string, allowAll bool) (string, error) {
	p := principalFrom(r.Context())
	if p == nil {
		return "", &authError{status: http.StatusUnauthorized, code: "unauthorized", message: "authentication is required"}
	}
	raw := strings.TrimSpace(ref)
	if raw == "" {
		raw = orgReference(r)
	}
	if p.OrgID != "" {
		if raw != "" && raw != p.OrgID {
			return "", &authError{status: http.StatusForbidden, code: "org_forbidden", message: "API key is not scoped to this workspace"}
		}
		return p.OrgID, nil
	}
	if raw != "" {
		if !p.has(store.ScopeAdmin) {
			return "", &authError{status: http.StatusForbidden, code: "org_forbidden", message: "API key is not scoped to this workspace"}
		}
		parsed, err := uuid.Parse(raw)
		if err != nil {
			return "", &authError{status: http.StatusBadRequest, code: "invalid_org", message: "org_id must be a UUID"}
		}
		return parsed.String(), nil
	}
	if allowAll && p.has(store.ScopeAdmin) {
		return "", nil
	}
	return "", errNoOrg
}

func orgReference(r *http.Request) string {
	for _, key := range []string{"X-Orbitscale-Org", "X-Org-ID"} {
		if raw := strings.TrimSpace(r.Header.Get(key)); raw != "" {
			return raw
		}
	}
	return strings.TrimSpace(r.URL.Query().Get("org_id"))
}

func (s *Server) writeOrgResolveErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errNoOrg) {
		writeErr(w, r, http.StatusForbidden, "org_required", "this endpoint requires a workspace",
			"bind the API key to a workspace or send X-Orbitscale-Org with an operator key")
		return
	}
	if ae, ok := errors.AsType[*authError](err); ok {
		writeErr(w, r, ae.status, ae.code, ae.message, ae.hint)
		return
	}
	s.writeTenantErr(w, r, err)
}
