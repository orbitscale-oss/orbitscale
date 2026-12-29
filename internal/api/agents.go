package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/buildinfo"
	"github.com/orbitscale-oss/orbitscale/internal/model"
)

func (s *Server) handleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	var a model.Agent
	if err := decodeJSON(w, r, &a, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(a.ID) == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "agent id is required", "")
		return
	}
	if a.Version == "" {
		a.Version = buildinfo.Version
	}
	if a.EgressID == "" {
		a.EgressID = "direct"
	}
	if err := s.store.RegisterAgent(r.Context(), a); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": a.ID, "egress_id": a.EgressID, "registered": true}})
}

func (s *Server) handleHeartbeatAgent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentID      string `json:"agent_id"`
		EgressID     string `json:"egress_id"`
		TasksDone    int64  `json:"tasks_done"`
		ServicesSeen int64  `json:"services_seen"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if req.AgentID == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "agent_id is required", "")
		return
	}
	if err := s.store.HeartbeatAgent(r.Context(), req.AgentID, req.EgressID, req.TasksDone, req.ServicesSeen); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"ok": true}})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	agents, err := s.store.ListAgents(r.Context(), limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": agents})
}
