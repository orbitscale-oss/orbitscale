package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ShannonUsage is cumulative model usage for one framework task.
type ShannonUsage struct {
	ID               string    `json:"id"`
	Framework        string    `json:"framework"`
	OrgID            string    `json:"org_id"`
	ScopeID          string    `json:"scope_id,omitempty"`
	TaskID           string    `json:"task_id"`
	ExternalTaskID   string    `json:"external_task_id,omitempty"`
	Model            string    `json:"model"`
	InputTokens      int64     `json:"input_tokens"`
	OutputTokens     int64     `json:"output_tokens"`
	CacheReadTokens  int64     `json:"cache_read_tokens"`
	CacheWriteTokens int64     `json:"cache_write_tokens"`
	TotalTokens      int64     `json:"total_tokens"`
	Turns            int       `json:"turns"`
	CostUSD          float64   `json:"cost_usd"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type ShannonUsageTotals struct {
	Framework        string  `json:"framework"`
	OrgID            string  `json:"org_id"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	Turns            int     `json:"turns"`
	CostUSD          float64 `json:"cost_usd"`
}

// UpsertShannonUsage records cumulative provider usage. Re-syncing the same
// workspace updates the task row rather than double-counting a resume history.
func (s *Store) UpsertShannonUsage(ctx context.Context, usage ShannonUsage) (*ShannonUsage, error) {
	if usage.TotalTokens == 0 {
		usage.TotalTokens = usage.InputTokens + usage.OutputTokens + usage.CacheReadTokens + usage.CacheWriteTokens
	}
	var out ShannonUsage
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO shannon_framework_usage
		  (framework, org_id, scope_id, task_id, external_task_id, model,
		   input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
		   total_tokens, turns, cost_usd)
		VALUES ($1, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6,
		        $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (framework, org_id, task_id) DO UPDATE SET
		  scope_id=EXCLUDED.scope_id, external_task_id=EXCLUDED.external_task_id,
		  model=CASE WHEN EXCLUDED.model <> '' THEN EXCLUDED.model ELSE shannon_framework_usage.model END,
		  input_tokens=GREATEST(shannon_framework_usage.input_tokens, EXCLUDED.input_tokens),
		  output_tokens=GREATEST(shannon_framework_usage.output_tokens, EXCLUDED.output_tokens),
		  cache_read_tokens=GREATEST(shannon_framework_usage.cache_read_tokens, EXCLUDED.cache_read_tokens),
		  cache_write_tokens=GREATEST(shannon_framework_usage.cache_write_tokens, EXCLUDED.cache_write_tokens),
		  total_tokens=GREATEST(shannon_framework_usage.total_tokens, EXCLUDED.total_tokens),
		  turns=GREATEST(shannon_framework_usage.turns, EXCLUDED.turns),
		  cost_usd=GREATEST(shannon_framework_usage.cost_usd, EXCLUDED.cost_usd), updated_at=now()
		RETURNING id, framework, org_id, coalesce(scope_id::text,''), task_id,
		          external_task_id, model, input_tokens, output_tokens,
		          cache_read_tokens, cache_write_tokens, total_tokens, turns,
		          cost_usd::double precision, created_at, updated_at`,
		usage.Framework, usage.OrgID, usage.ScopeID, usage.TaskID, usage.ExternalTaskID,
		usage.Model, usage.InputTokens, usage.OutputTokens, usage.CacheReadTokens,
		usage.CacheWriteTokens, usage.TotalTokens, usage.Turns, usage.CostUSD).Scan(
		&out.ID, &out.Framework, &out.OrgID, &out.ScopeID, &out.TaskID,
		&out.ExternalTaskID, &out.Model, &out.InputTokens, &out.OutputTokens,
		&out.CacheReadTokens, &out.CacheWriteTokens, &out.TotalTokens, &out.Turns,
		&out.CostUSD, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetShannonUsage(ctx context.Context, framework, orgID, taskID string) (*ShannonUsage, error) {
	var out ShannonUsage
	err := s.Pool.QueryRow(ctx, `
		SELECT id, framework, org_id, coalesce(scope_id::text,''), task_id,
		       external_task_id, model, input_tokens, output_tokens,
		       cache_read_tokens, cache_write_tokens, total_tokens, turns,
		       cost_usd::double precision, created_at, updated_at
		FROM shannon_framework_usage
		WHERE framework=$1 AND org_id=$2::uuid AND task_id=$3`,
		framework, orgID, taskID).Scan(
		&out.ID, &out.Framework, &out.OrgID, &out.ScopeID, &out.TaskID,
		&out.ExternalTaskID, &out.Model, &out.InputTokens, &out.OutputTokens,
		&out.CacheReadTokens, &out.CacheWriteTokens, &out.TotalTokens, &out.Turns,
		&out.CostUSD, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListShannonUsage(ctx context.Context, framework, orgID string, limit int) ([]ShannonUsage, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, framework, org_id, coalesce(scope_id::text,''), task_id,
		       external_task_id, model, input_tokens, output_tokens,
		       cache_read_tokens, cache_write_tokens, total_tokens, turns,
		       cost_usd::double precision, created_at, updated_at
		FROM shannon_framework_usage
		WHERE framework=$1 AND org_id=$2::uuid
		ORDER BY updated_at DESC LIMIT $3`, framework, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShannonUsage, 0)
	for rows.Next() {
		var usage ShannonUsage
		if err := rows.Scan(
			&usage.ID, &usage.Framework, &usage.OrgID, &usage.ScopeID, &usage.TaskID,
			&usage.ExternalTaskID, &usage.Model, &usage.InputTokens, &usage.OutputTokens,
			&usage.CacheReadTokens, &usage.CacheWriteTokens, &usage.TotalTokens, &usage.Turns,
			&usage.CostUSD, &usage.CreatedAt, &usage.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, usage)
	}
	return out, rows.Err()
}

func (s *Store) ShannonUsageTotals(ctx context.Context, framework, orgID string) (*ShannonUsageTotals, error) {
	var out ShannonUsageTotals
	err := s.Pool.QueryRow(ctx, `
		SELECT $1, $2::uuid,
		       coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0),
		       coalesce(sum(cache_read_tokens),0), coalesce(sum(cache_write_tokens),0),
		       coalesce(sum(total_tokens),0), coalesce(sum(turns),0),
		       coalesce(sum(cost_usd),0)::double precision
		FROM shannon_framework_usage WHERE framework=$1 AND org_id=$2::uuid`,
		framework, orgID).Scan(
		&out.Framework, &out.OrgID, &out.InputTokens, &out.OutputTokens,
		&out.CacheReadTokens, &out.CacheWriteTokens, &out.TotalTokens,
		&out.Turns, &out.CostUSD)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
