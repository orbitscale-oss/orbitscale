package api

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/targets"
)

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListTargetSources(r.Context())
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items})
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		Value   string `json:"value"`
		Refresh bool   `json:"refresh"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "cidr", "asn", "country":
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_kind", "kind must be cidr, asn, or country", "")
		return
	}
	src, err := s.store.CreateTargetSource(r.Context(), req.Name, kind, strings.TrimSpace(req.Value))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if req.Refresh {
		if err := refreshTargetSource(r.Context(), s.store, src); err != nil {
			_ = s.store.ReplaceTargetPrefixes(r.Context(), src.ID, nil, err)
			writeErr(w, r, http.StatusBadGateway, "refresh_failed", err.Error(), "source created but prefix refresh failed; retry /v1/targets/{id}/refresh")
			return
		}
		src, _ = s.store.GetTargetSource(r.Context(), src.ID)
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "target.create", src.ID, map[string]any{"kind": kind, "value": req.Value})
	writeJSON(w, http.StatusCreated, map[string]any{"data": src})
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteTargetSource(r.Context(), r.PathValue("id")); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleted": true}})
}

func (s *Server) handleRefreshTarget(w http.ResponseWriter, r *http.Request) {
	src, err := s.store.GetTargetSource(r.Context(), r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if err := refreshTargetSource(r.Context(), s.store, src); err != nil {
		writeErr(w, r, http.StatusBadGateway, "refresh_failed", err.Error(), "")
		return
	}
	src, _ = s.store.GetTargetSource(r.Context(), src.ID)
	writeJSON(w, http.StatusOK, map[string]any{"data": src})
}

func refreshTargetSource(ctx context.Context, st *store.Store, src *store.TargetSource) error {
	prefixes, err := targets.Resolve(ctx, src.Kind, src.Value, src.Name)
	return st.ReplaceTargetPrefixes(ctx, src.ID, prefixes, err)
}

func (s *Server) handleListExclusions(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListExclusions(r.Context())
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items})
}

func (s *Server) handleCreateExclusion(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR   string `json:"cidr"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if _, err := netip.ParsePrefix(req.CIDR); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_cidr", "invalid CIDR", "")
		return
	}
	if err := s.store.CreateExclusion(r.Context(), req.CIDR, req.Reason); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"cidr": req.CIDR, "reason": req.Reason}})
}

func (s *Server) handleDeleteExclusion(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteExclusion(r.Context(), r.PathValue("id")); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleted": true}})
}
