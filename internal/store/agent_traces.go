package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// AgentTraceMeta is the metadata shown in trace lists and downloads.
type AgentTraceMeta struct {
	ID           string         `json:"id"`
	OrgID        string         `json:"org_id"`
	Framework    string         `json:"framework"`
	TaskID       string         `json:"task_id"`
	TaskName     string         `json:"task_name"`
	TaskStatus   string         `json:"task_status"`
	ScopeID      string         `json:"scope_id,omitempty"`
	CollectedAt  time.Time      `json:"collected_at"`
	Revision     int            `json:"revision"`
	SHA256       string         `json:"sha256"`
	SizeBytes    int64          `json:"size_bytes"`
	EventCount   int            `json:"event_count"`
	AssetCount   int            `json:"asset_count"`
	FindingCount int            `json:"finding_count"`
	Metadata     map[string]any `json:"metadata,omitempty"`
}

// AgentTrace is the full stored trace document plus normalized events.
type AgentTrace struct {
	AgentTraceMeta
	Trace  json.RawMessage `json:"trace"`
	Events json.RawMessage `json:"events"`
}

// AgentTraceInput is one trace upsert request.
type AgentTraceInput struct {
	OrgID        string
	Framework    string
	TaskID       string
	TaskName     string
	TaskStatus   string
	ScopeID      string
	SHA256       string
	SizeBytes    int64
	EventCount   int
	AssetCount   int
	FindingCount int
	Metadata     map[string]any
	Trace        []byte
	Events       []byte
}

// AgentTraceFilter narrows trace listings.
type AgentTraceFilter struct {
	OrgID     string
	Framework string
	TaskID    string
	ScopeID   string
	Limit     int
	Offset    int
}

const agentTraceMetaColumns = `
	id::text, org_id::text, framework, task_id, task_name, task_status,
	COALESCE(scope_id::text,''), collected_at, revision, sha256, size_bytes,
	event_count, asset_count, finding_count, metadata`

func scanAgentTraceMeta(row interface{ Scan(...any) error }) (*AgentTraceMeta, error) {
	var m AgentTraceMeta
	var meta []byte
	if err := row.Scan(&m.ID, &m.OrgID, &m.Framework, &m.TaskID, &m.TaskName, &m.TaskStatus,
		&m.ScopeID, &m.CollectedAt, &m.Revision, &m.SHA256, &m.SizeBytes,
		&m.EventCount, &m.AssetCount, &m.FindingCount, &meta); err != nil {
		return nil, err
	}
	m.Metadata = map[string]any{}
	if len(meta) > 0 {
		_ = json.Unmarshal(meta, &m.Metadata)
	}
	return &m, nil
}

func terminalTraceStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done", "completed", "succeeded", "finished", "failed", "timeout", "timed_out",
		"cancelled", "canceled", "stopped", "interrupted", "budget_exceeded",
		"token_budget_exceeded", "error", "success":
		return true
	}
	return false
}

// ShouldCollectAgentTrace throttles trace collection while a task is running
// and captures immediately on first sight, status changes, and terminal states.
func (s *Store) ShouldCollectAgentTrace(ctx context.Context, orgID, framework, taskID, status string) (bool, error) {
	var existingStatus string
	var collectedAt time.Time
	err := s.Pool.QueryRow(ctx, `
		SELECT task_status, collected_at FROM agent_traces
		WHERE org_id=$1::uuid AND framework=$2 AND task_id=$3`,
		orgID, strings.ToLower(strings.TrimSpace(framework)), strings.TrimSpace(taskID),
	).Scan(&existingStatus, &collectedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if terminalTraceStatus(status) {
		return !terminalTraceStatus(existingStatus) || !strings.EqualFold(existingStatus, status), nil
	}
	if !strings.EqualFold(existingStatus, status) {
		return true, nil
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "paused", "waiting", "waiting_approval":
		return time.Since(collectedAt) >= 15*time.Minute, nil
	}
	return time.Since(collectedAt) >= 2*time.Minute, nil
}

// SaveAgentTrace upserts one task's recorded trace and increments revision when
// the content actually changed.
func (s *Store) SaveAgentTrace(ctx context.Context, in AgentTraceInput) (*AgentTraceMeta, error) {
	if strings.TrimSpace(in.OrgID) == "" || strings.TrimSpace(in.Framework) == "" || strings.TrimSpace(in.TaskID) == "" {
		return nil, errors.New("org_id, framework, and task_id are required")
	}
	framework := strings.ToLower(strings.TrimSpace(in.Framework))
	metadata, _ := json.Marshal(in.Metadata)
	if len(metadata) == 0 || string(metadata) == "null" {
		metadata = []byte("{}")
	}
	scopeID := strings.TrimSpace(in.ScopeID)
	var scopePtr *string
	if scopeID != "" {
		scopePtr = &scopeID
	}
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO agent_traces (
			org_id, framework, task_id, task_name, task_status, scope_id,
			sha256, size_bytes, event_count, asset_count, finding_count, metadata, trace, events
		) VALUES ($1::uuid,$2,$3,$4,$5,$6::uuid,$7,$8,$9,$10,$11,$12::jsonb,$13::jsonb,$14::jsonb)
		ON CONFLICT (org_id, framework, task_id) DO UPDATE SET
			task_name=EXCLUDED.task_name,
			task_status=EXCLUDED.task_status,
			scope_id=EXCLUDED.scope_id,
			collected_at=now(),
			revision=agent_traces.revision + CASE WHEN agent_traces.sha256 = EXCLUDED.sha256 THEN 0 ELSE 1 END,
			sha256=EXCLUDED.sha256,
			size_bytes=CASE WHEN agent_traces.sha256 = EXCLUDED.sha256 THEN agent_traces.size_bytes ELSE EXCLUDED.size_bytes END,
			event_count=CASE WHEN agent_traces.sha256 = EXCLUDED.sha256 THEN agent_traces.event_count ELSE EXCLUDED.event_count END,
			asset_count=EXCLUDED.asset_count,
			finding_count=EXCLUDED.finding_count,
			metadata=CASE WHEN agent_traces.sha256 = EXCLUDED.sha256 THEN agent_traces.metadata ELSE EXCLUDED.metadata END,
			trace=CASE WHEN agent_traces.sha256 = EXCLUDED.sha256 THEN agent_traces.trace ELSE EXCLUDED.trace END,
			events=CASE WHEN agent_traces.sha256 = EXCLUDED.sha256 THEN agent_traces.events ELSE EXCLUDED.events END
		RETURNING `+agentTraceMetaColumns,
		in.OrgID, framework, strings.TrimSpace(in.TaskID), strings.TrimSpace(in.TaskName), strings.TrimSpace(in.TaskStatus),
		scopePtr, in.SHA256, in.SizeBytes, in.EventCount, in.AssetCount, in.FindingCount, metadata, in.Trace, in.Events,
	)
	return scanAgentTraceMeta(row)
}

// ListAgentTraces returns trace metadata for one tenant.
func (s *Store) ListAgentTraces(ctx context.Context, filter AgentTraceFilter) ([]AgentTraceMeta, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	where := []string{"org_id=$1::uuid"}
	args := []any{filter.OrgID}
	add := func(cond string, value any) {
		args = append(args, value)
		where = append(where, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args))))
	}
	if f := strings.ToLower(strings.TrimSpace(filter.Framework)); f != "" {
		add("framework=?", f)
	}
	if t := strings.TrimSpace(filter.TaskID); t != "" {
		add("task_id=?", t)
	}
	if sc := strings.TrimSpace(filter.ScopeID); sc != "" {
		add("scope_id=?::uuid", sc)
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM agent_traces WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := s.Pool.Query(ctx, `SELECT `+agentTraceMetaColumns+` FROM agent_traces WHERE `+whereSQL+
		` ORDER BY collected_at DESC LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]AgentTraceMeta, 0)
	for rows.Next() {
		m, err := scanAgentTraceMeta(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *m)
	}
	return out, total, rows.Err()
}

// GetAgentTrace loads one full trace (document + normalized events).
func (s *Store) GetAgentTrace(ctx context.Context, orgID, id string) (*AgentTrace, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+agentTraceMetaColumns+`, trace, events FROM agent_traces WHERE org_id=$1::uuid AND id=$2::uuid`, orgID, id)
	var trace, events []byte
	m, err := scanAgentTraceMeta(&agentTraceRawScanner{row: row, trace: &trace, events: &events})
	if err != nil {
		return nil, err
	}
	return &AgentTrace{AgentTraceMeta: *m, Trace: trace, Events: events}, nil
}

type agentTraceRawScanner struct {
	row           pgx.Row
	trace, events *[]byte
}

func (a *agentTraceRawScanner) Scan(dest ...any) error {
	all := append(append([]any{}, dest...), a.trace, a.events)
	return a.row.Scan(all...)
}
