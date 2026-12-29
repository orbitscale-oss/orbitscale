package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func (s *Server) handleListAgentTraces(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListAgentTraces(r.Context(), store.AgentTraceFilter{
		OrgID:     orgID,
		Framework: strings.TrimSpace(r.URL.Query().Get("framework")),
		TaskID:    strings.TrimSpace(r.URL.Query().Get("task_id")),
		ScopeID:   strings.TrimSpace(r.URL.Query().Get("scope_id")),
		Limit:     limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": items,
		"page": map[string]any{"limit": limit, "offset": offset, "total": total, "returned": len(items)},
	})
}

func (s *Server) loadAgentTrace(w http.ResponseWriter, r *http.Request) (*store.AgentTrace, bool) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return nil, false
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, r, http.StatusNotFound, "not_found", "trace not found", "")
		return nil, false
	}
	trace, err := s.store.GetAgentTrace(r.Context(), orgID, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeErr(w, r, http.StatusNotFound, "not_found", "trace not found", "")
			return nil, false
		}
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return trace, true
}

func (s *Server) handleGetAgentTrace(w http.ResponseWriter, r *http.Request) {
	trace, ok := s.loadAgentTrace(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": trace})
}

func (s *Server) handleDownloadAgentTrace(w http.ResponseWriter, r *http.Request) {
	trace, ok := s.loadAgentTrace(w, r)
	if !ok {
		return
	}
	filename := fmt.Sprintf("orbitscale-trace-%s-%s-r%d.json", trace.Framework, sanitizeFilenamePart(trace.TaskID), trace.Revision)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(trace.Trace)
}

func sanitizeFilenamePart(value string) string {
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "task"
	}
	return b.String()
}
