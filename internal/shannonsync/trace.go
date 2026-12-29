package shannonsync

import (
	"context"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/shannon"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

func recordShannonTrace(ctx context.Context, s *Syncer, job store.ShannonJob, task shannon.Task, status shannon.Status, bundle shannon.ArtifactBundle) {
	if s == nil || s.Store == nil {
		return
	}
	due, err := s.Store.ShouldCollectAgentTrace(ctx, job.OrgID, "shannon", job.TaskID, status.Status)
	if err != nil || !due {
		return
	}
	raw := map[string]any{
		"task":      traces.ToMap(task),
		"status":    traces.ToMap(status),
		"artifacts": traces.ToMap(bundle),
	}
	events := make([]traces.Event, 0)
	for _, run := range status.Runs {
		row := traces.ToMap(run)
		if len(row) > 0 {
			events = append(events, traces.EventsFromMaps([]map[string]any{row}, "shannon", "run")...)
		}
	}
	if strings.TrimSpace(bundle.ReportError) != "" {
		events = append(events, traces.Event{Kind: "error", Role: "shannon", IsError: true, Text: bundle.ReportError, Summary: bundle.ReportError})
	}
	doc := &traces.Document{
		Framework: "shannon", TaskID: job.TaskID, TaskName: strings.TrimSpace(job.Name),
		TaskStatus: status.Status, ScopeID: job.ScopeID, Tokens: traces.ToMap(status.Usage),
		Events: events, Assets: bundle.Assets, Findings: bundle.Findings, Raw: raw,
	}
	if _, err := traces.Record(ctx, s.Store, job.OrgID, job.ScopeID, doc, len(bundle.Assets), len(bundle.Findings)); err != nil && s.Log != nil {
		s.Log.Warn("shannon trace capture failed", "task_id", job.TaskID, "error", err)
	}
}
