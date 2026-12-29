package cairnsync

import (
	"context"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/cairn"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

func recordCairnTrace(ctx context.Context, s *Syncer, job store.CairnJob, detail *cairn.ProjectDetail, assets []cairn.Asset, findings []cairn.Finding, status string) {
	if s == nil || s.Store == nil || detail == nil {
		return
	}
	due, err := s.Store.ShouldCollectAgentTrace(ctx, job.OrgID, "cairn", job.TaskID, status)
	if err != nil || !due {
		return
	}
	public := cairn.PublicProjectDetail(detail)
	raw := traces.ToMap(public)
	events := make([]traces.Event, 0, len(public.Facts)+len(public.Intents)+len(public.Hints))
	for _, fact := range public.Facts {
		row := traces.ToMap(fact)
		row["kind"] = "fact"
		events = append(events, traces.Event{
			Seq: fact.ID, Kind: "fact", Role: "cairn", Text: fact.Description, Summary: fact.Description,
			Raw: row,
		})
	}
	for _, intent := range public.Intents {
		row := traces.ToMap(intent)
		row["kind"] = "intent"
		events = append(events, traces.EventsFromMaps([]map[string]any{row}, "cairn", "intent")...)
	}
	for _, hint := range public.Hints {
		row := traces.ToMap(hint)
		row["kind"] = "hint"
		events = append(events, traces.EventsFromMaps([]map[string]any{row}, "cairn", "hint")...)
	}
	doc := &traces.Document{
		Framework: "cairn", TaskID: job.TaskID, TaskName: strings.TrimSpace(public.Title),
		TaskStatus: status, ScopeID: job.ScopeID, Events: events,
		Assets: assets, Findings: findings, Raw: raw,
	}
	if _, err := traces.Record(ctx, s.Store, job.OrgID, job.ScopeID, doc, len(assets), len(findings)); err != nil && s.Log != nil {
		s.Log.Warn("cairn trace capture failed", "task_id", job.TaskID, "error", err)
	}
}
