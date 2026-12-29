// Package traces builds and stores downloadable agent trace documents.
package traces

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

const SchemaVersion = 1

// Event is one normalized agent/tool event used by the later orchestrator.
type Event struct {
	Seq       any            `json:"seq,omitempty"`
	Timestamp string         `json:"ts,omitempty"`
	Session   string         `json:"session,omitempty"`
	Worker    string         `json:"worker,omitempty"`
	Role      string         `json:"role,omitempty"`
	Kind      string         `json:"kind"`
	Tool      string         `json:"tool,omitempty"`
	ToolUseID string         `json:"tool_use_id,omitempty"`
	IntentID  string         `json:"intent_id,omitempty"`
	Text      string         `json:"text,omitempty"`
	Summary   string         `json:"summary,omitempty"`
	Detail    string         `json:"detail,omitempty"`
	IsError   bool           `json:"is_error,omitempty"`
	Tokens    map[string]any `json:"tokens,omitempty"`
	Raw       map[string]any `json:"raw,omitempty"`
}

// Document is the full downloadable trace for one framework task.
type Document struct {
	SchemaVersion int            `json:"schema_version"`
	Framework     string         `json:"framework"`
	TaskID        string         `json:"task_id"`
	TaskName      string         `json:"task_name,omitempty"`
	TaskStatus    string         `json:"task_status,omitempty"`
	ScopeID       string         `json:"scope_id,omitempty"`
	CollectedAt   time.Time      `json:"collected_at"`
	Tokens        map[string]any `json:"tokens,omitempty"`
	Events        []Event        `json:"events"`
	Assets        any            `json:"assets,omitempty"`
	Findings      any            `json:"findings,omitempty"`
	Raw           map[string]any `json:"raw,omitempty"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

// ToMap converts a struct or map into a JSON object map.
func ToMap(v any) map[string]any {
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func stringValue(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				if strings.TrimSpace(t) != "" {
					return t
				}
			case json.Number:
				return t.String()
			case float64:
				return fmt.Sprintf("%v", t)
			}
		}
	}
	return ""
}

// EventsFromMaps normalizes heterogeneous framework log arrays into events.
// The raw map is always retained for lossless downstream processing.
func EventsFromMaps(rows []map[string]any, defaultRole, defaultKind string) []Event {
	out := make([]Event, 0, len(rows))
	for i, row := range rows {
		if row == nil {
			continue
		}
		kind := stringValue(row, "kind", "type", "event", "event_type")
		if kind == "" {
			kind = defaultKind
		}
		role := stringValue(row, "role", "worker", "agent", "source")
		if role == "" {
			role = defaultRole
		}
		summary := stringValue(row, "summary", "message", "content", "text", "output", "result", "description")
		detail := stringValue(row, "detail", "stdout", "body", "data")
		event := Event{
			Seq:       row["seq"],
			Timestamp: stringValue(row, "ts", "time", "timestamp", "created_at", "at"),
			Session:   stringValue(row, "session", "session_key", "channel"),
			Worker:    stringValue(row, "worker", "agent", "worker_id"),
			Role:      role,
			Kind:      kind,
			Tool:      stringValue(row, "tool", "tool_name", "function", "command"),
			ToolUseID: stringValue(row, "tool_use_id", "tool_call_id", "call_id"),
			IntentID:  stringValue(row, "intent_id", "intent"),
			Summary:   summary,
			Detail:    detail,
			Text:      detail,
			Raw:       row,
		}
		if event.Text == "" {
			event.Text = summary
		}
		if b, ok := row["is_error"].(bool); ok {
			event.IsError = b
		}
		if b, ok := row["success"].(bool); ok && !b {
			event.IsError = true
		}
		if event.Seq == nil {
			event.Seq = i + 1
		}
		out = append(out, event)
	}
	return out
}

// stripJSONNUL removes escaped or raw NUL characters from JSON bytes before
// storage. PostgreSQL jsonb rejects \u0000 inside string values.
func stripJSONNUL(raw []byte) []byte {
	if !bytes.Contains(raw, []byte{0}) && !bytes.Contains(raw, []byte(`\u0000`)) {
		return raw
	}
	out := make([]byte, 0, len(raw))
	inString := false
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if !inString {
			if b == '"' {
				inString = true
			}
			out = append(out, b)
			continue
		}
		if b == '"' {
			inString = false
			out = append(out, b)
			continue
		}
		if b == '\\' && i+1 < len(raw) {
			if i+5 < len(raw) && raw[i+1] == 'u' && raw[i+2] == '0' && raw[i+3] == '0' && raw[i+4] == '0' && raw[i+5] == '0' {
				i += 5
				continue
			}
			out = append(out, b, raw[i+1])
			i++
			continue
		}
		if b == 0 {
			continue
		}
		out = append(out, b)
	}
	return out
}

// Record stores a trace if due. scopeID and orgID are explicit because they are
// persistence metadata, not part of the downloadable document body.
func Record(ctx context.Context, st *store.Store, orgID, scopeID string, doc *Document, assetCount, findingCount int) (*store.AgentTraceMeta, error) {
	return recordTrace(ctx, st, orgID, scopeID, doc, assetCount, findingCount, false)
}

// RecordForce stores a trace unconditionally, bypassing ShouldCollectAgentTrace
// throttling (used on explicit user Sync, Retry, or adjudication updates).
func RecordForce(ctx context.Context, st *store.Store, orgID, scopeID string, doc *Document, assetCount, findingCount int) (*store.AgentTraceMeta, error) {
	return recordTrace(ctx, st, orgID, scopeID, doc, assetCount, findingCount, true)
}

func recordTrace(ctx context.Context, st *store.Store, orgID, scopeID string, doc *Document, assetCount, findingCount int, force bool) (*store.AgentTraceMeta, error) {
	if st == nil || doc == nil {
		return nil, fmt.Errorf("trace recording is not configured")
	}
	framework := strings.ToLower(strings.TrimSpace(doc.Framework))
	taskID := strings.TrimSpace(doc.TaskID)
	if !force {
		due, err := st.ShouldCollectAgentTrace(ctx, orgID, framework, taskID, doc.TaskStatus)
		if err != nil {
			return nil, err
		}
		if !due {
			return nil, nil
		}
	}
	if doc.CollectedAt.IsZero() {
		doc.CollectedAt = time.Now().UTC()
	}
	if doc.SchemaVersion == 0 {
		doc.SchemaVersion = SchemaVersion
	}
	if doc.ScopeID == "" {
		doc.ScopeID = scopeID
	}
	if doc.Events == nil {
		doc.Events = []Event{}
	}
	if doc.Metadata == nil {
		doc.Metadata = map[string]any{}
	}
	doc.Metadata["event_count"] = len(doc.Events)
	doc.Metadata["asset_count"] = assetCount
	doc.Metadata["finding_count"] = findingCount
	doc.Metadata["framework"] = framework
	doc.Metadata["task_id"] = taskID
	doc.Metadata["task_status"] = doc.TaskStatus
	doc.Metadata["scope_id"] = scopeID

	traceBytes, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	traceBytes = stripJSONNUL(traceBytes)
	eventsBytes, err := json.Marshal(doc.Events)
	if err != nil {
		return nil, err
	}
	eventsBytes = stripJSONNUL(eventsBytes)
	// Hash canonical content without CollectedAt so periodic captures of an
	// unchanged run reuse the existing SHA-256 and avoid Postgres TOAST churn.
	hashDoc := *doc
	hashDoc.CollectedAt = time.Time{}
	hashBytes, err := json.Marshal(&hashDoc)
	if err != nil {
		hashBytes = traceBytes
	}
	sum := sha256.Sum256(stripJSONNUL(hashBytes))
	return st.SaveAgentTrace(ctx, store.AgentTraceInput{
		OrgID: orgID, Framework: framework, TaskID: taskID,
		TaskName: doc.TaskName, TaskStatus: doc.TaskStatus, ScopeID: scopeID,
		SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(traceBytes)),
		EventCount: len(doc.Events), AssetCount: assetCount, FindingCount: findingCount,
		Metadata: doc.Metadata, Trace: traceBytes, Events: eventsBytes,
	})
}

// MapSlice converts a slice of JSON objects into a slice of maps.
func MapSlice(value any) []map[string]any {
	rows, ok := value.([]any)
	if !ok {
		if maps, ok := value.([]map[string]any); ok {
			return maps
		}
		return nil
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if m, ok := row.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
