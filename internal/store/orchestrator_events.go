package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// OrchestratorRunEvent is one live console/trace event for a run.
type OrchestratorRunEvent struct {
	ID        int64          `json:"id"`
	OrgID     string         `json:"org_id,omitempty"`
	RunID     string         `json:"run_id"`
	Session   string         `json:"session"`
	Worker    string         `json:"worker,omitempty"`
	Kind      string         `json:"kind"`
	Label     string         `json:"label,omitempty"`
	Tool      string         `json:"tool,omitempty"`
	Message   string         `json:"message"`
	IsError   bool           `json:"is_error,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

const orchestratorRunEventColumns = `
	id, org_id::text, run_id::text, session, worker, kind, label, tool, message,
	is_error, data, created_at`

func scanOrchestratorRunEvent(row rowScanner) (*OrchestratorRunEvent, error) {
	var ev OrchestratorRunEvent
	var data []byte
	if err := row.Scan(&ev.ID, &ev.OrgID, &ev.RunID, &ev.Session, &ev.Worker,
		&ev.Kind, &ev.Label, &ev.Tool, &ev.Message, &ev.IsError, &data, &ev.CreatedAt); err != nil {
		return nil, err
	}
	ev.Data = map[string]any{}
	if len(data) > 0 {
		_ = json.Unmarshal(data, &ev.Data)
	}
	return &ev, nil
}

// AppendOrchestratorEvent adds one console/trace event to a run.
func (s *Store) AppendOrchestratorEvent(ctx context.Context, orgID, runID string, ev OrchestratorRunEvent) (*OrchestratorRunEvent, error) {
	if strings.TrimSpace(orgID) == "" || strings.TrimSpace(runID) == "" {
		return nil, errors.New("org_id and run_id are required")
	}
	if strings.TrimSpace(ev.Session) == "" {
		ev.Session = "run"
	}
	if strings.TrimSpace(ev.Kind) == "" {
		ev.Kind = "text"
	}
	data := marshalJSON(ev.Data, "{}")
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO orchestrator_run_events
			(org_id, run_id, session, worker, kind, label, tool, message, is_error, data)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
		RETURNING `+orchestratorRunEventColumns,
		orgID, runID, strings.TrimSpace(ev.Session), strings.TrimSpace(ev.Worker),
		strings.TrimSpace(ev.Kind), ev.Label, ev.Tool, ev.Message, ev.IsError, data)
	return scanOrchestratorRunEvent(row)
}

// ListOrchestratorRunEvents returns events in insertion order, optionally after an id.
func (s *Store) ListOrchestratorRunEvents(ctx context.Context, orgID, runID string, after int64, limit int) ([]OrchestratorRunEvent, error) {
	if limit <= 0 || limit > 10000 {
		limit = 2000
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT `+orchestratorRunEventColumns+`
		FROM orchestrator_run_events
		WHERE org_id=$1::uuid AND run_id=$2::uuid AND id > $3
		ORDER BY id
		LIMIT $4`, orgID, runID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OrchestratorRunEvent, 0)
	for rows.Next() {
		ev, err := scanOrchestratorRunEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ev)
	}
	return out, rows.Err()
}
