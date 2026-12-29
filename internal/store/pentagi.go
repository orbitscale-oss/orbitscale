package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
)

// PentagiJob links one Orbitscale scope to one PentAGI flow.
type PentagiJob struct {
	ID             string         `json:"id"`
	OrgID          string         `json:"org_id"`
	ScopeID        string         `json:"scope_id,omitempty"`
	TaskID         string         `json:"task_id"`
	Name           string         `json:"name"`
	Instruction    string         `json:"instruction"`
	FrameworkInput string         `json:"-"`
	Provider       string         `json:"provider"`
	Status         string         `json:"status"`
	LastError      string         `json:"last_error,omitempty"`
	Options        map[string]any `json:"options,omitempty"`
	DeadlineAt     *time.Time     `json:"deadline_at,omitempty"`
	StartedAt      *time.Time     `json:"started_at,omitempty"`
	MaxToolCalls   int            `json:"max_tool_calls,omitempty"`
	LastSyncedAt   *time.Time     `json:"last_synced_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// PentagiAsset is one imported framework observation.
type PentagiAsset struct {
	ID         string         `json:"id"`
	OrgID      string         `json:"org_id"`
	ScopeID    string         `json:"scope_id,omitempty"`
	TaskID     string         `json:"task_id"`
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	IP         string         `json:"ip,omitempty"`
	Domain     string         `json:"domain,omitempty"`
	Port       *int           `json:"port,omitempty"`
	Data       map[string]any `json:"data"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
}

// PentagiFinding is one imported framework finding.
type PentagiFinding struct {
	ID         string         `json:"id"`
	OrgID      string         `json:"org_id"`
	ScopeID    string         `json:"scope_id,omitempty"`
	TaskID     string         `json:"task_id"`
	ExternalID string         `json:"external_id"`
	Name       string         `json:"name"`
	Severity   string         `json:"severity"`
	Status     string         `json:"status"`
	Summary    string         `json:"summary"`
	Evidence   string         `json:"evidence"`
	Data       map[string]any `json:"data"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
}

// FrameworkUsage is the provider-neutral token ledger shared by framework
// integrations. Costs are decimal in Postgres and float64 on the JSON wire.
type FrameworkUsage struct {
	ID               string         `json:"id"`
	OrgID            string         `json:"org_id"`
	ScopeID          string         `json:"scope_id,omitempty"`
	Framework        string         `json:"framework"`
	TaskID           string         `json:"task_id"`
	InputTokens      int64          `json:"input_tokens"`
	OutputTokens     int64          `json:"output_tokens"`
	CacheReadTokens  int64          `json:"cache_read_tokens"`
	CacheWriteTokens int64          `json:"cache_write_tokens"`
	TotalTokens      int64          `json:"total_tokens"`
	InputCost        float64        `json:"input_cost"`
	OutputCost       float64        `json:"output_cost"`
	Data             map[string]any `json:"data,omitempty"`
	RecordedAt       time.Time      `json:"recorded_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

// FrameworkUsageAggregate is the tenant-wide total for one framework.
type FrameworkUsageAggregate struct {
	Framework        string  `json:"framework"`
	Tasks            int     `json:"tasks"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	InputCost        float64 `json:"input_cost"`
	OutputCost       float64 `json:"output_cost"`
}

func (s *Store) CreatePentagiJob(ctx context.Context, job PentagiJob) (*PentagiJob, error) {
	options, _ := json.Marshal(job.Options)
	if len(options) == 0 || string(options) == "null" {
		options = []byte("{}")
	}
	var out PentagiJob
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO pentagi_jobs (org_id, scope_id, task_id, name, instruction, framework_input, provider,
		                          status, options, deadline_at, started_at, max_tool_calls)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING id, org_id, coalesce(scope_id::text,''), task_id, name, instruction, framework_input, provider,
		          status, last_error, options, deadline_at, started_at, max_tool_calls,
		          last_synced_at, created_at, updated_at`,
		job.OrgID, job.ScopeID, job.TaskID, job.Name, job.Instruction, job.FrameworkInput, job.Provider,
		job.Status, options, job.DeadlineAt, job.StartedAt, job.MaxToolCalls).Scan(
		&out.ID, &out.OrgID, &out.ScopeID, &out.TaskID, &out.Name, &out.Instruction, &out.FrameworkInput,
		&out.Provider, &out.Status, &out.LastError, &out.Options, &out.DeadlineAt, &out.StartedAt,
		&out.MaxToolCalls, &out.LastSyncedAt, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetPentagiJob(ctx context.Context, orgID, taskID string) (*PentagiJob, error) {
	var job PentagiJob
	err := s.Pool.QueryRow(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, name, instruction, framework_input, provider,
		       status, last_error, options, deadline_at, started_at, max_tool_calls,
		       last_synced_at, created_at, updated_at
		FROM pentagi_jobs WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID).Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Name, &job.Instruction, &job.FrameworkInput,
		&job.Provider, &job.Status, &job.LastError, &job.Options, &job.DeadlineAt, &job.StartedAt,
		&job.MaxToolCalls, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &job, nil
}

func scanPentagiJob(row pgx.Row) (*PentagiJob, error) {
	var job PentagiJob
	if err := row.Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Name, &job.Instruction, &job.FrameworkInput,
		&job.Provider, &job.Status, &job.LastError, &job.Options, &job.DeadlineAt, &job.StartedAt,
		&job.MaxToolCalls, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return &job, nil
}

// ClaimPentagiJobForApproval atomically moves one pending approval into the
// short-lived approving state. Concurrent approval requests can therefore
// create at most one upstream flow.
func (s *Store) ClaimPentagiJobForApproval(ctx context.Context, orgID, taskID string) (*PentagiJob, bool, error) {
	job, err := scanPentagiJob(s.Pool.QueryRow(ctx, `
		UPDATE pentagi_jobs
		SET status='approving', last_error='', updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2
		  AND task_id LIKE 'pending-%'
		  AND (status='pending_approval'
		       OR (status='approving' AND updated_at < now()-interval '2 minutes'))
		RETURNING id, org_id, coalesce(scope_id::text,''), task_id, name, instruction, framework_input, provider,
		          status, last_error, options, deadline_at, started_at, max_tool_calls,
		          last_synced_at, created_at, updated_at`,
		orgID, taskID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return job, true, nil
}

// DenyPentagiJob atomically closes a pending approval. A deny racing an
// approval can never overwrite an already-created upstream flow.
func (s *Store) DenyPentagiJob(ctx context.Context, orgID, taskID, reason string) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `
		UPDATE pentagi_jobs
		SET status='cancelled', last_error=$3, updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2
		  AND task_id LIKE 'pending-%'
		  AND (status='pending_approval'
		       OR (status='approving' AND updated_at < now()-interval '2 minutes'))`,
		orgID, taskID, reason)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) ListPentagiJobs(ctx context.Context, orgID string, limit, offset int) ([]PentagiJob, int, error) {
	if limit <= 0 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM pentagi_jobs WHERE org_id=$1::uuid`, orgID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, name, instruction, framework_input, provider,
		       status, last_error, options, deadline_at, started_at, max_tool_calls,
		       last_synced_at, created_at, updated_at
		FROM pentagi_jobs WHERE org_id=$1::uuid ORDER BY created_at DESC LIMIT $2 OFFSET $3`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]PentagiJob, 0)
	for rows.Next() {
		var job PentagiJob
		if err := rows.Scan(&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Name,
			&job.Instruction, &job.FrameworkInput, &job.Provider, &job.Status, &job.LastError, &job.Options,
			&job.DeadlineAt, &job.StartedAt, &job.MaxToolCalls, &job.LastSyncedAt,
			&job.CreatedAt, &job.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, job)
	}
	return out, total, rows.Err()
}

// ListSyncablePentagiJobs returns active flows plus terminal flows not yet
// imported. Pending-approval jobs never reach the backend.
func (s *Store) ListSyncablePentagiJobs(ctx context.Context, limit int) ([]PentagiJob, error) {
	return s.listSyncablePentagiJobs(ctx, "", limit)
}

// ListSyncablePentagiJobsForOrg returns syncable PentAGI flows for one tenant.
func (s *Store) ListSyncablePentagiJobsForOrg(ctx context.Context, orgID string, limit int) ([]PentagiJob, error) {
	if strings.TrimSpace(orgID) == "" {
		return nil, errors.New("organization is required")
	}
	return s.listSyncablePentagiJobs(ctx, strings.TrimSpace(orgID), limit)
}

func (s *Store) listSyncablePentagiJobs(ctx context.Context, orgID string, limit int) ([]PentagiJob, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, name, instruction, framework_input, provider,
		       status, last_error, options, deadline_at, started_at, max_tool_calls,
		       last_synced_at, created_at, updated_at
		FROM pentagi_jobs
		WHERE task_id NOT LIKE 'pending-%'
		  AND (NULLIF($2,'')::uuid IS NULL OR org_id=NULLIF($2,'')::uuid)
		  AND (lower(status) NOT IN ('finished','completed','done','failed','cancelled','canceled','stopped','timeout','timed_out','budget_exceeded') OR last_synced_at IS NULL)
		ORDER BY updated_at ASC LIMIT $1`, limit, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PentagiJob, 0)
	for rows.Next() {
		var job PentagiJob
		if err := rows.Scan(&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Name,
			&job.Instruction, &job.FrameworkInput, &job.Provider, &job.Status, &job.LastError, &job.Options,
			&job.DeadlineAt, &job.StartedAt, &job.MaxToolCalls, &job.LastSyncedAt,
			&job.CreatedAt, &job.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

// UpdatePentagiJob records status and error detail. A successful/complete sync
// advances last_synced_at; an incomplete sync clears it so terminal jobs with a
// failed section remain eligible for another import attempt.
func (s *Store) UpdatePentagiJob(ctx context.Context, orgID, taskID, status, lastError string, synced bool) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE pentagi_jobs SET status=$3, last_error=$4,
		       last_synced_at=CASE WHEN $5 THEN now() ELSE NULL END,
		       updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID, status, lastError, synced)
	return err
}

// ActivatePentagiJob replaces the local approval placeholder with the upstream
// flow id and starts the Orbitscale-enforced execution deadline.
func (s *Store) ActivatePentagiJob(
	ctx context.Context,
	orgID, oldTaskID, newTaskID, status string,
	deadline *time.Time,
) (*PentagiJob, error) {
	return scanPentagiJob(s.Pool.QueryRow(ctx, `
		UPDATE pentagi_jobs
		SET task_id=$3, status=$4, deadline_at=$5,
		    started_at=coalesce(started_at, now()), last_error='', updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2 AND status='approving'
		RETURNING id, org_id, coalesce(scope_id::text,''), task_id, name, instruction, framework_input, provider,
		          status, last_error, options, deadline_at, started_at, max_tool_calls,
		          last_synced_at, created_at, updated_at`,
		orgID, oldTaskID, newTaskID, status, deadline))
}

func (s *Store) RenamePentagiJob(ctx context.Context, orgID, taskID, name string) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE pentagi_jobs SET name=$3, updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID, name)
	return err
}

func (s *Store) ExtendPentagiJob(ctx context.Context, orgID, taskID string, seconds int) (*time.Time, error) {
	if seconds <= 0 {
		seconds = 900
	}
	var deadline time.Time
	err := s.Pool.QueryRow(ctx, `
		UPDATE pentagi_jobs
		SET deadline_at=coalesce(deadline_at, now()) + make_interval(secs => $3), updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2
		RETURNING deadline_at`, orgID, taskID, seconds).Scan(&deadline)
	if err != nil {
		return nil, err
	}
	return &deadline, nil
}

func (s *Store) UpsertPentagiAssets(ctx context.Context, orgID, scopeID, taskID string, assets []pentagi.Asset, replace bool) (int, error) {
	if len(assets) == 0 {
		if replace {
			_, err := s.Pool.Exec(ctx, `DELETE FROM pentagi_assets WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID)
			return 0, err
		}
		return 0, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	count := 0
	ids := make([]string, 0, len(assets))
	for _, asset := range assets {
		if asset.ExternalID == "" {
			continue
		}
		data, _ := json.Marshal(asset.Data)
		_, err := tx.Exec(ctx, `
			INSERT INTO pentagi_assets (org_id, scope_id, task_id, external_id, type, value, ip, domain, port, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE
			SET type=EXCLUDED.type, value=EXCLUDED.value, ip=EXCLUDED.ip, domain=EXCLUDED.domain,
			    port=EXCLUDED.port, data=EXCLUDED.data, last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, asset.ExternalID, asset.Type, asset.Value, asset.IP,
			asset.Domain, asset.Port, data)
		if err != nil {
			return count, err
		}
		count++
		ids = append(ids, asset.ExternalID)
	}
	if replace {
		if _, err := tx.Exec(ctx, `
			DELETE FROM pentagi_assets
			WHERE org_id=$1::uuid AND task_id=$2 AND NOT (external_id = ANY($3::text[]))`,
			orgID, taskID, ids); err != nil {
			return count, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return count, err
	}
	return count, nil
}

func (s *Store) UpsertPentagiFindings(ctx context.Context, orgID, scopeID, taskID string, findings []pentagi.Finding, replace bool) (int, error) {
	if len(findings) == 0 {
		if replace {
			_, err := s.Pool.Exec(ctx, `DELETE FROM pentagi_findings WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID)
			return 0, err
		}
		return 0, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	count := 0
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		if finding.ExternalID == "" {
			continue
		}
		data, _ := json.Marshal(finding.Data)
		_, err := tx.Exec(ctx, `
			INSERT INTO pentagi_findings (org_id, scope_id, task_id, external_id, name, severity,
			                              status, summary, evidence, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE
			SET name=EXCLUDED.name, severity=EXCLUDED.severity, status=EXCLUDED.status,
			    summary=EXCLUDED.summary, evidence=EXCLUDED.evidence, data=EXCLUDED.data,
			    last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, finding.ExternalID, finding.Name, finding.Severity,
			finding.Status, finding.Summary, finding.Evidence, data)
		if err != nil {
			return count, err
		}
		count++
		ids = append(ids, finding.ExternalID)
	}
	if replace {
		if _, err := tx.Exec(ctx, `
			DELETE FROM pentagi_findings
			WHERE org_id=$1::uuid AND task_id=$2 AND NOT (external_id = ANY($3::text[]))`,
			orgID, taskID, ids); err != nil {
			return count, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return count, err
	}
	return count, nil
}

func (s *Store) ListPentagiAssets(ctx context.Context, orgID, taskID, typ string, limit, offset int) ([]PentagiAsset, int, error) {
	if limit <= 0 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM pentagi_assets
		WHERE org_id=$1::uuid AND ($2='' OR task_id=$2) AND ($3='' OR type=$3)`,
		orgID, taskID, strings.TrimSpace(typ)).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id, type, value,
		       ip, domain, port, data, first_seen, last_seen
		FROM pentagi_assets
		WHERE org_id=$1::uuid AND ($2='' OR task_id=$2) AND ($3='' OR type=$3)
		ORDER BY last_seen DESC LIMIT $4 OFFSET $5`,
		orgID, taskID, strings.TrimSpace(typ), limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]PentagiAsset, 0)
	for rows.Next() {
		var asset PentagiAsset
		if err := rows.Scan(&asset.ID, &asset.OrgID, &asset.ScopeID, &asset.TaskID,
			&asset.ExternalID, &asset.Type, &asset.Value, &asset.IP, &asset.Domain,
			&asset.Port, &asset.Data, &asset.FirstSeen, &asset.LastSeen); err != nil {
			return nil, 0, err
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

func (s *Store) ListPentagiFindings(ctx context.Context, orgID, taskID, severity string, limit, offset int) ([]PentagiFinding, int, error) {
	if limit <= 0 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM pentagi_findings
		WHERE org_id=$1::uuid AND ($2='' OR task_id=$2) AND ($3='' OR lower(severity)=lower($3))`,
		orgID, taskID, strings.TrimSpace(severity)).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id, name, severity,
		       status, summary, evidence, data, first_seen, last_seen
		FROM pentagi_findings
		WHERE org_id=$1::uuid AND ($2='' OR task_id=$2) AND ($3='' OR lower(severity)=lower($3))
		ORDER BY last_seen DESC LIMIT $4 OFFSET $5`,
		orgID, taskID, strings.TrimSpace(severity), limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]PentagiFinding, 0)
	for rows.Next() {
		var finding PentagiFinding
		if err := rows.Scan(&finding.ID, &finding.OrgID, &finding.ScopeID, &finding.TaskID,
			&finding.ExternalID, &finding.Name, &finding.Severity, &finding.Status,
			&finding.Summary, &finding.Evidence, &finding.Data, &finding.FirstSeen,
			&finding.LastSeen); err != nil {
			return nil, 0, err
		}
		out = append(out, finding)
	}
	return out, total, rows.Err()
}

// PentagiJobInputs loads the server-side instruction for the requested tasks so
// API responses can redact target credentials echoed by the framework.
func (s *Store) PentagiJobInputs(ctx context.Context, orgID string, taskIDs []string) (map[string]string, error) {
	out := make(map[string]string, len(taskIDs))
	if len(taskIDs) == 0 {
		return out, nil
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT task_id, framework_input
		FROM pentagi_jobs
		WHERE org_id=$1::uuid AND task_id=ANY($2::text[])`, orgID, taskIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var taskID, input string
		if err := rows.Scan(&taskID, &input); err != nil {
			return nil, err
		}
		out[taskID] = input
	}
	return out, rows.Err()
}

func (s *Store) UpsertFrameworkUsage(ctx context.Context, usage FrameworkUsage) (*FrameworkUsage, error) {
	if strings.TrimSpace(usage.Framework) == "" || strings.TrimSpace(usage.TaskID) == "" {
		return nil, nil
	}
	data, _ := json.Marshal(usage.Data)
	if len(data) == 0 || string(data) == "null" {
		data = []byte("{}")
	}
	var out FrameworkUsage
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO framework_usage (org_id, scope_id, framework, task_id, input_tokens,
		                             output_tokens, cache_read_tokens, cache_write_tokens,
		                             total_tokens, input_cost, output_cost, data)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (org_id, framework, task_id) DO UPDATE
		SET scope_id=EXCLUDED.scope_id, input_tokens=EXCLUDED.input_tokens,
		    output_tokens=EXCLUDED.output_tokens, cache_read_tokens=EXCLUDED.cache_read_tokens,
		    cache_write_tokens=EXCLUDED.cache_write_tokens, total_tokens=EXCLUDED.total_tokens,
		    input_cost=EXCLUDED.input_cost, output_cost=EXCLUDED.output_cost,
		    data=EXCLUDED.data, updated_at=now()
		RETURNING id, org_id, coalesce(scope_id::text,''), framework, task_id, input_tokens,
		          output_tokens, cache_read_tokens, cache_write_tokens, total_tokens,
		          input_cost::float8, output_cost::float8, data, recorded_at, updated_at`,
		usage.OrgID, usage.ScopeID, usage.Framework, usage.TaskID, usage.InputTokens,
		usage.OutputTokens, usage.CacheReadTokens, usage.CacheWriteTokens,
		usage.TotalTokens, usage.InputCost, usage.OutputCost, data).Scan(
		&out.ID, &out.OrgID, &out.ScopeID, &out.Framework, &out.TaskID,
		&out.InputTokens, &out.OutputTokens, &out.CacheReadTokens, &out.CacheWriteTokens,
		&out.TotalTokens, &out.InputCost, &out.OutputCost, &out.Data,
		&out.RecordedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListFrameworkUsage(ctx context.Context, orgID, framework, taskID string, limit int) ([]FrameworkUsage, FrameworkUsageAggregate, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), framework, task_id, input_tokens,
		       output_tokens, cache_read_tokens, cache_write_tokens, total_tokens,
		       input_cost::float8, output_cost::float8, data, recorded_at, updated_at
		FROM framework_usage
		WHERE org_id=$1::uuid AND ($2='' OR framework=$2) AND ($3='' OR task_id=$3)
		ORDER BY updated_at DESC LIMIT $4`, orgID, framework, taskID, limit)
	if err != nil {
		return nil, FrameworkUsageAggregate{}, err
	}
	defer rows.Close()
	out := make([]FrameworkUsage, 0)
	for rows.Next() {
		var usage FrameworkUsage
		if err := rows.Scan(&usage.ID, &usage.OrgID, &usage.ScopeID, &usage.Framework,
			&usage.TaskID, &usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens,
			&usage.CacheWriteTokens, &usage.TotalTokens, &usage.InputCost, &usage.OutputCost,
			&usage.Data, &usage.RecordedAt, &usage.UpdatedAt); err != nil {
			return nil, FrameworkUsageAggregate{}, err
		}
		out = append(out, usage)
	}
	if err := rows.Err(); err != nil {
		return nil, FrameworkUsageAggregate{}, err
	}
	var aggregate FrameworkUsageAggregate
	err = s.Pool.QueryRow(ctx, `
		SELECT coalesce($2, ''), count(*), coalesce(sum(input_tokens),0),
		       coalesce(sum(output_tokens),0), coalesce(sum(cache_read_tokens),0),
		       coalesce(sum(cache_write_tokens),0), coalesce(sum(total_tokens),0),
		       coalesce(sum(input_cost),0)::float8, coalesce(sum(output_cost),0)::float8
		FROM framework_usage
		WHERE org_id=$1::uuid AND ($2='' OR framework=$2) AND ($3='' OR task_id=$3)`,
		orgID, framework, taskID).Scan(
		&aggregate.Framework, &aggregate.Tasks, &aggregate.InputTokens,
		&aggregate.OutputTokens, &aggregate.CacheReadTokens, &aggregate.CacheWriteTokens,
		&aggregate.TotalTokens, &aggregate.InputCost, &aggregate.OutputCost)
	if err != nil {
		return nil, FrameworkUsageAggregate{}, err
	}
	return out, aggregate, nil
}

// ProjectPentagiAssets writes public IP/service observations into Orbitscale's
// shared inventory and links those hosts to the tenant.
func (s *Store) ProjectPentagiAssets(ctx context.Context, orgID, scopeID string, assets []pentagi.Asset) (int, error) {
	byIP := map[string]*model.Host{}
	for _, asset := range assets {
		rawIP := strings.TrimSpace(asset.IP)
		if rawIP == "" && asset.Type == "ip" {
			rawIP = strings.TrimSpace(asset.Value)
		}
		if rawIP == "" && asset.URL != "" {
			if u, err := url.Parse(asset.URL); err == nil {
				rawIP = u.Hostname()
			}
		}
		addr, err := netip.ParseAddr(rawIP)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !isProjectableAddr(addr) {
			continue
		}
		ip := addr.String()
		host := byIP[ip]
		if host == nil {
			host = &model.Host{IP: ip}
			byIP[ip] = host
		}
		if asset.Domain != "" {
			host.Hostnames = append(host.Hostnames, asset.Domain)
		}
		if asset.Port == nil || *asset.Port <= 0 || *asset.Port > 65535 {
			continue
		}
		svc := model.Service{
			Port: *asset.Port, Transport: "tcp", State: "open",
			Product: asset.Service, Source: "pentagi",
		}
		if asset.URL != "" {
			svc.HTTP = &model.HTTP{URL: asset.URL}
		}
		host.Services = append(host.Services, svc)
	}
	if len(byIP) == 0 {
		return 0, nil
	}
	hosts := make([]model.Host, 0, len(byIP))
	ips := make([]string, 0, len(byIP))
	for ip, host := range byIP {
		hosts = append(hosts, *host)
		ips = append(ips, ip)
	}
	_, services, err := s.UpsertResults(ctx, "", hosts, "pentagi")
	if err != nil {
		return services, err
	}
	if strings.TrimSpace(orgID) != "" && len(ips) > 0 {
		_, err = s.Pool.Exec(ctx, `
			INSERT INTO org_assets (org_id, host_id, scope_id, first_seen, last_seen)
			SELECT $1::uuid, h.id, NULLIF($2,'')::uuid, now(), now()
			FROM hosts h WHERE host(h.ip) = ANY($3::text[])
			ON CONFLICT (org_id, host_id) DO UPDATE
			SET last_seen=now(), scope_id=coalesce(org_assets.scope_id, EXCLUDED.scope_id)`,
			orgID, scopeID, ips)
	}
	return services, err
}

func isProjectableAddr(addr netip.Addr) bool {
	return addr.IsValid() && addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast()
}
