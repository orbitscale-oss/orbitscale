package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/tenant"
)

type identityCtxKey struct{}

type identity struct {
	method    string
	key       *store.KeyRecord
	principal *principal
}

func (i *identity) label() string {
	if i == nil {
		return ""
	}
	if i.principal != nil {
		if i.principal.Name != "" {
			return "api-key:" + i.principal.Name
		}
		return "api-key:" + i.principal.KeyID
	}
	return ""
}

func withIdentity(ctx context.Context, id *identity) context.Context {
	return context.WithValue(ctx, identityCtxKey{}, id)
}

func identityFrom(ctx context.Context) *identity {
	id, _ := ctx.Value(identityCtxKey{}).(*identity)
	return id
}

func (s *Server) requireIdentity(next http.Handler) http.Handler {
	return s.auth("", next)
}

func (s *Server) writeIdentityError(w http.ResponseWriter, r *http.Request, err error) {
	if s.stats != nil {
		s.stats.authFailure()
	}
	if ae, ok := errors.AsType[*authError](err); ok {
		if ae.status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer realm="orbitscale"`)
		}
		if ae.status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
		}
		writeErr(w, r, ae.status, ae.code, ae.message, ae.hint)
		return
	}
	s.log.Error("authentication failed", "error", err, "path", r.URL.Path)
	writeErr(w, r, http.StatusInternalServerError, "internal_error", "internal server error", "")
}

func (s *Server) orgAccess(r *http.Request, ref string, write bool) (*tenant.Org, error) {
	_ = write
	orgID, err := s.resolveOrgRef(r, ref, false)
	if err != nil {
		return nil, err
	}
	return s.tenant.GetOrg(r.Context(), orgID)
}

// writeTenantErr maps tenant sentinel errors to stable HTTP responses.
func (s *Server) writeTenantErr(w http.ResponseWriter, r *http.Request, err error) {
	if ve, ok := errors.AsType[*tenant.VerificationError](err); ok {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": errorBody{Code: "verification_failed", Message: ve.Error(), Request: requestID(r.Context())},
			"data":  map[string]any{"scope": ve.Scope, "verification": ve.Verification, "verified": false},
		})
		return
	}
	switch {
	case errors.Is(err, tenant.ErrNotFound):
		writeErr(w, r, http.StatusNotFound, "not_found", "resource not found", "")
	case errors.Is(err, tenant.ErrForbidden):
		writeErr(w, r, http.StatusForbidden, "forbidden", "you do not have access to this workspace", "")
	case errors.Is(err, tenant.ErrConflict):
		writeErr(w, r, http.StatusConflict, "conflict", "resource already exists", "")
	case errors.Is(err, tenant.ErrDuplicateScope):
		writeErr(w, r, http.StatusConflict, "duplicate_scope", "this scope is already registered for the workspace", "")
	case errors.Is(err, tenant.ErrInvalid):
		writeErr(w, r, http.StatusBadRequest, "invalid_request", err.Error(), "see /v1/schema and the API documentation")
	default:
		writeStoreErr(w, r, s.log, err)
	}
}
