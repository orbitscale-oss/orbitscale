package api

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type createKeyRequest struct {
	Name         string   `json:"name"`
	Scopes       []string `json:"scopes"`
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	RateLimit    int      `json:"rate_limit,omitempty"`
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.ListKeys(r.Context())
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": keys})
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	var req createKeyRequest
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "key"
	}
	if len(req.Scopes) == 0 {
		req.Scopes = []string{store.ScopeSearch}
	}
	valid := map[string]bool{}
	for _, sc := range store.AllScopes {
		valid[sc] = true
	}
	for _, sc := range req.Scopes {
		if !valid[sc] {
			writeErr(w, r, http.StatusBadRequest, "invalid_scope", "unknown scope "+sc, "valid: search, ingest, scan, agent, admin")
			return
		}
	}
	for _, c := range req.AllowedCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(c)); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_cidr", "invalid allowed CIDR "+c, "use CIDR notation, for example 10.0.0.0/8")
			return
		}
	}
	if req.RateLimit <= 0 {
		req.RateLimit = s.cfg.DefaultRateLimit
	}
	plain, key, err := s.store.CreateKey(r.Context(), req.Name, req.Scopes, req.AllowedCIDRs, req.RateLimit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "key.create", key.ID, map[string]any{"name": key.Name, "scopes": key.Scopes})
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"key": plain, "id": key.ID, "name": key.Name, "prefix": key.Prefix,
		"scopes": key.Scopes, "allowed_cidrs": key.AllowedCIDRs, "rate_limit": key.RateLimit,
		"notice": "store this key now; it will not be shown again",
	}})
}

func (s *Server) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.RevokeKey(r.Context(), id); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "key.revoke", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": id, "revoked": true}})
}
