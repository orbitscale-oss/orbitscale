package strixsync

import (
	"context"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

func recordStrixTrace(ctx context.Context, s *Syncer, job store.StrixJob, detail *strix.TaskDetail, status string) {
	if s == nil || s.Store == nil || detail == nil {
		return
	}
	due, err := s.Store.ShouldCollectAgentTrace(ctx, job.OrgID, "strix", job.TaskID, status)
	if err != nil || !due {
		return
	}
	const (
		maxTraceEvents = 600
		maxTraceLogs   = 128 << 10
	)
	rawEvents := detail.Events
	eventsTotal := len(rawEvents)
	if len(rawEvents) > maxTraceEvents {
		rawEvents = rawEvents[len(rawEvents)-maxTraceEvents:]
	}
	events := traces.EventsFromMaps(traces.MapSlice(rawEvents), "strix", "event")
	logs := detail.Logs
	if len(logs) > maxTraceLogs {
		logs = logs[len(logs)-maxTraceLogs:]
	}
	if len(events) == 0 && strings.TrimSpace(logs) != "" {
		events = append(events, traces.Event{
			Kind: "logs", Role: "strix", Text: logs, Summary: logs,
			Raw: map[string]any{"logs": logs, "traceback": detail.Traceback},
		})
	}
	raw := map[string]any{
		"task": map[string]any{
			"id": detail.Task.ID, "name": detail.Task.Name, "status": detail.Task.Status,
			"run_name": detail.Task.RunName, "targets": detail.Task.Targets,
		},
		"usage":        traces.ToMap(detail.Usage),
		"events_total": eventsTotal,
		"events_kept":  len(events),
	}
	doc := &traces.Document{
		Framework: "strix", TaskID: job.TaskID, TaskName: strings.TrimSpace(detail.Task.Name),
		TaskStatus: status, ScopeID: job.ScopeID, Tokens: traces.ToMap(detail.Usage),
		Events: events, Assets: detail.Assets, Findings: detail.Findings, Raw: raw,
	}
	if _, err := traces.Record(ctx, s.Store, job.OrgID, job.ScopeID, doc, len(detail.Assets), len(detail.Findings)); err != nil && s.Log != nil {
		s.Log.Warn("strix trace capture failed", "task_id", job.TaskID, "error", err)
	}
}
