package pentagisync

import (
	"context"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

func recordPentagiTrace(ctx context.Context, s *Syncer, job store.PentagiJob, detail *pentagi.Detail, status string, assets []pentagi.Asset, findings []pentagi.Finding) {
	if s == nil || s.Store == nil || detail == nil {
		return
	}
	due, err := s.Store.ShouldCollectAgentTrace(ctx, job.OrgID, "pentagi", job.TaskID, status)
	if err != nil || !due {
		return
	}
	raw := map[string]any{
		"flow":          detail.Flow,
		"usage":         detail.Usage,
		"errors":        detail.Errors,
		"tasks":         len(detail.Tasks),
		"subtasks":      len(detail.Subtasks),
		"termlogs":      len(detail.TermLogs),
		"agentlogs":     len(detail.AgentLogs),
		"assistantlogs": len(detail.AssistantLogs),
		"msglogs":       len(detail.MsgLogs),
		"toolcalls":     len(detail.Toolcalls),
	}
	events := make([]traces.Event, 0)
	appendRows := func(rows []map[string]any, role, kind string) {
		if len(rows) == 0 {
			return
		}
		events = append(events, traces.EventsFromMaps(rows, role, kind)...)
	}
	appendRows(detail.AssistantLogs, "assistant", "log")
	appendRows(detail.AgentLogs, "agent", "log")
	appendRows(detail.TermLogs, "terminal", "terminal")
	appendRows(detail.MsgLogs, "message", "message")
	appendRows(detail.Toolcalls, "tool", "tool_call")
	appendRows(detail.SearchLogs, "search", "search")
	appendRows(detail.VecstoreLogs, "vecstore", "vecstore")
	const maxTraceEvents = 600
	if len(events) > maxTraceEvents {
		events = events[len(events)-maxTraceEvents:]
	}
	doc := &traces.Document{
		Framework: "pentagi", TaskID: job.TaskID, TaskName: strings.TrimSpace(detail.Flow.Title),
		TaskStatus: status, ScopeID: job.ScopeID, Tokens: traces.ToMap(detail.Usage),
		Events: events, Assets: assets, Findings: findings, Raw: raw,
	}
	if _, err := traces.Record(ctx, s.Store, job.OrgID, job.ScopeID, doc, len(assets), len(findings)); err != nil && s.Log != nil {
		s.Log.Warn("pentagi trace capture failed", "task_id", job.TaskID, "error", err)
	}
}
