package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// handlePentagiTaskLogs returns the redacted flow-scoped terminal, chat,
// assistant, agent, search, and tool-call streams without exposing raw
// connector credentials or backend paths.
func (s *Server) handlePentagiTaskLogs(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	bundle := s.pentagiTaskBundle(r.Context(), orgID, job)
	channels := pentagiLogChannels(bundle)
	channel := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("channel")))
	if alias := map[string]string{
		"assistant": "assistant", "chat": "chat", "message": "message", "messages": "message",
		"terminal": "terminal", "term": "terminal", "agent": "agent", "agents": "agent",
		"search": "search", "toolcall": "toolcall", "toolcalls": "toolcall", "tools": "toolcall",
	}[channel]; alias != "" {
		channel = alias
	}
	out := map[string]any{"channels": channels, "counts": map[string]int{}}
	for name, rows := range channels {
		out["counts"].(map[string]int)[name] = len(rows)
	}
	if channel != "" {
		rows, exists := channels[channel]
		if !exists {
			writeErr(w, r, http.StatusBadRequest, "invalid_channel",
				"channel must be terminal, chat, message, assistant, agent, search, or toolcall", "")
			return
		}
		out["channel"] = channel
		out["rows"] = rows
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func pentagiLogChannels(bundle map[string]any) map[string][]map[string]any {
	channels := map[string][]map[string]any{
		"terminal": {}, "chat": {}, "message": {}, "assistant": {},
		"agent": {}, "search": {}, "toolcall": {},
	}
	for _, raw := range pentagiAnySlice(bundle["activity"]) {
		row, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(pentagiAnyText(row["kind"])))
		cloned := clonePentagiOptions(row)
		switch kind {
		case "terminal", "agent", "assistant", "message", "search", "toolcall":
			channels[kind] = append(channels[kind], cloned)
			if kind == "message" || kind == "assistant" {
				channels["chat"] = append(channels["chat"], cloned)
			}
		}
	}
	return channels
}

func (s *Server) handlePentagiTaskStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	serveFrameworkStream(w, r, frameworkStreamOptions{
		Event: "snapshot",
		Snapshot: func(ctx context.Context) (any, bool, error) {
			current, err := s.store.GetPentagiJob(ctx, orgID, job.TaskID)
			if err != nil {
				return nil, false, err
			}
			bundle := s.pentagiTaskBundleView(ctx, orgID, current, true)
			out := map[string]any{"task": bundle}
			return out, pentagiBundleTerminal(current, bundle), nil
		},
		ErrorEvent: func(err error) string {
			return pentagi.PublicError(err)
		},
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "pentagi_stream_failed",
				"PentAGI task stream could not be loaded", "")
		},
	})
}

func pentagiBundleTerminal(job *store.PentagiJob, bundle map[string]any) bool {
	if job != nil && pentagiTerminalStatus(job.Status) {
		return true
	}
	if task, ok := bundle["task"].(map[string]any); ok {
		return pentagiTerminalStatus(pentagiAnyText(task["status"]))
	}
	return false
}
