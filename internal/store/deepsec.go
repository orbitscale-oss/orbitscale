package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// DeepsecJob links one Orbitscale scope to one DeepSec workspace.
type DeepsecJob struct {
	ID            string         `json:"id"`
	OrgID         string         `json:"org_id"`
	ScopeID       string         `json:"scope_id,omitempty"`
	TaskID        string         `json:"task_id"`
	Workspace     string         `json:"-"`
	Name          string         `json:"name"`
	Repository    string         `json:"repository"`
	Goal          string         `json:"goal"`
	Status        string         `json:"status"`
	Phase         string         `json:"phase"`
	LastError     string         `json:"last_error,omitempty"`
	ResultSummary map[string]any `json:"result_summary,omitempty"`
	LastSyncedAt  *time.Time     `json:"last_synced_at,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

const deepsecJobColumns = `id, org_id, coalesce(scope_id::text,''), task_id, workspace, name,
	repository, goal, status, phase, last_error, result_summary, last_synced_at, created_at, updated_at`

func scanDeepsecJob(row interface{ Scan(...any) error }) (*DeepsecJob, error) {
	var job DeepsecJob
	var summary []byte
	err := row.Scan(&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Workspace, &job.Name,
		&job.Repository, &job.Goal, &job.Status, &job.Phase, &job.LastError, &summary,
		&job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt)
	if err != nil {
		return nil, err
	}
	job.ResultSummary = decodeJSONMap(summary)
	if job.ResultSummary == nil {
		job.ResultSummary = map[string]any{}
	}
	return &job, nil
}

func (s *Store) CreateDeepsecJob(ctx context.Context, orgID, scopeID, taskID, workspace, name, repository, goal string) (*DeepsecJob, error) {
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO deepsec_jobs (org_id, scope_id, task_id, workspace, name, repository, goal, status, phase)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, 'queued', 'queued')
		RETURNING `+deepsecJobColumns,
		orgID, scopeID, taskID, workspace, name, repository, goal)
	return scanDeepsecJob(row)
}

func (s *Store) GetDeepsecJob(ctx context.Context, orgID, taskID string) (*DeepsecJob, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+deepsecJobColumns+` FROM deepsec_jobs
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID)
	return scanDeepsecJob(row)
}

func (s *Store) ListDeepsecJobs(ctx context.Context, orgID string, limit int) ([]DeepsecJob, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+deepsecJobColumns+` FROM deepsec_jobs
		WHERE org_id=$1::uuid ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DeepsecJob, 0)
	for rows.Next() {
		job, err := scanDeepsecJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

func (s *Store) UpdateDeepsecJobStatus(ctx context.Context, orgID, taskID, status, phase, lastError string, summary map[string]any) error {
	if summary == nil {
		summary = map[string]any{}
	}
	raw, _ := json.Marshal(summary)
	_, err := s.Pool.Exec(ctx, `
		UPDATE deepsec_jobs SET status=$3, phase=$4, last_error=$5,
			result_summary=$6::jsonb, last_synced_at=now(), updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, strings.ToLower(strings.TrimSpace(status)), strings.TrimSpace(phase), lastError, raw)
	return err
}
