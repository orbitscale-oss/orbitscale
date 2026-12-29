package artexsync

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/orbitscale-oss/orbitscale/internal/artex"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

const (
	maxArtexTraceEvents      = 600
	maxArtexTraceDetailBytes = 64 << 10
)

func cleanTraceText(value any) string {
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "<nil>" {
		return ""
	}
	text = strings.ReplaceAll(text, "<<<", "")
	text = strings.ReplaceAll(text, ">>>>", "")
	return strings.TrimSpace(text)
}

func intFromAny(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	default:
		return 0
	}
}

func mapFromAny(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func sliceMaps(v any) []map[string]any {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if m := mapFromAny(item); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// recordArtexTrace captures the complete native task transcript, full tool
// details, intents, assets, findings, and token usage as a downloadable trace.
func recordArtexTrace(ctx context.Context, s *Syncer, job store.ArtexJob, task *artex.Task, status string, assets []artex.Asset, findings []artex.Finding) {
	if s == nil || s.Store == nil || s.Client == nil || task == nil {
		return
	}
	due, err := s.Store.ShouldCollectAgentTrace(ctx, job.OrgID, "artex", job.TaskID, status)
	if err != nil || !due {
		return
	}
	taskID := job.TaskID
	escapedTaskID := url.QueryEscape(taskID)
	raw := map[string]any{}
	if m := traces.ToMap(task); m != nil {
		raw["task"] = m
	}
	if res, err := s.Client.Raw(ctx, "GET", "/api/exploration/tokens?task="+escapedTaskID, nil); err == nil {
		raw["tokens"] = res
	}
	if res, err := s.Client.Raw(ctx, "GET", "/api/exploration/intents?task="+escapedTaskID+"&limit=500&before=0&page=1", nil); err == nil {
		raw["intents"] = res
	}
	if res, err := s.Client.Raw(ctx, "GET", "/api/exploration/main-sessions?task="+escapedTaskID, nil); err == nil {
		raw["main_sessions"] = res
	}
	var activity []map[string]any
	since := 0
	for range 40 {
		res, err := s.Client.Raw(ctx, "GET", fmt.Sprintf("/api/exploration/activity?task=%s&since=%d&limit=500", escapedTaskID, since), nil)
		if err != nil {
			break
		}
		m := mapFromAny(res)
		items := sliceMaps(m["items"])
		if len(items) == 0 {
			break
		}
		for _, item := range items {
			if strings.EqualFold(cleanTraceText(item["kind"]), "usage") {
				continue
			}
			activity = append(activity, item)
		}
		if len(activity) > maxArtexTraceEvents {
			activity = append([]map[string]any(nil), activity[len(activity)-maxArtexTraceEvents:]...)
		}
		cursor := intFromAny(m["cursor"])
		if len(items) < 500 || cursor <= since {
			break
		}
		since = cursor
	}
	// Resolve bounded detail text for the retained non-usage events.
	if len(activity) > 0 {
		work := make(chan int, len(activity))
		for i := range activity {
			work <- i
		}
		close(work)
		workers := min(8, len(activity))
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for idx := range work {
					row := activity[idx]
					seq := intFromAny(row["seq"])
					if seq <= 0 {
						continue
					}
					res, err := s.Client.Raw(ctx, "GET", fmt.Sprintf("/api/exploration/activity/%d?task=%s", seq, escapedTaskID), nil)
					if err != nil {
						continue
					}
					if detail, ok := mapFromAny(res)["detail"].(string); ok && strings.TrimSpace(detail) != "" {
						if len(detail) > maxArtexTraceDetailBytes {
							cut := maxArtexTraceDetailBytes
							for cut > 0 && !utf8.RuneStart(detail[cut]) {
								cut--
							}
							detail = strings.Clone(detail[:cut])
						}
						row["detail"] = detail
					}
				}
			})
		}
		wg.Wait()
	}
	events := make([]traces.Event, 0, len(activity))
	for _, row := range activity {
		kind := cleanTraceText(row["kind"])
		if strings.EqualFold(kind, "usage") {
			continue
		}
		summary := cleanTraceText(row["summary"])
		detail := cleanTraceText(row["detail"])
		text := detail
		if text == "" {
			text = summary
		}
		rawRow := make(map[string]any, len(row))
		for k, v := range row {
			if k == "detail" {
				continue
			}
			rawRow[k] = v
		}
		worker := cleanTraceText(row["worker"])
		session := "plan"
		if intent := cleanTraceText(row["intent_id"]); intent != "" {
			session = "intent:" + intent
		} else if worker == "mainagent" {
			seg := intFromAny(row["main_seg"])
			session = fmt.Sprintf("main:%d", seg)
		}
		event := traces.Event{
			Seq:       row["seq"],
			Timestamp: cleanTraceText(row["ts"]),
			Session:   session,
			Worker:    worker,
			Role:      worker,
			Kind:      kind,
			Tool:      cleanTraceText(row["tool"]),
			ToolUseID: cleanTraceText(row["tool_use_id"]),
			IntentID:  cleanTraceText(row["intent_id"]),
			Summary:   summary,
			Detail:    detail,
			Text:      text,
			Raw:       rawRow,
		}
		if errFlag, ok := row["is_error"].(bool); ok {
			event.IsError = errFlag
		}
		events = append(events, event)
	}
	tokens := mapFromAny(raw["tokens"])
	doc := &traces.Document{
		Framework: "artex", TaskID: taskID, TaskName: task.Name, TaskStatus: status,
		ScopeID: job.ScopeID, Tokens: tokens, Events: events,
		Assets: assets, Findings: findings, Raw: raw,
	}
	if _, err := traces.Record(ctx, s.Store, job.OrgID, job.ScopeID, doc, len(assets), len(findings)); err != nil && s.Log != nil {
		s.Log.Warn("artex trace capture failed", "task_id", taskID, "error", err)
	}
}
