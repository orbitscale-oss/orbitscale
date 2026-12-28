package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Orchestrator error sentinels.
var (
	ErrOrchestratorActive   = errors.New("an orchestrator run is already active for this organization")
	ErrOrchestratorNotFound = errors.New("orchestrator run not found")
)

// OrchestratorRun is one resumable orchestration of framework outputs.
type OrchestratorRun struct {
	ID          string             `json:"id"`
	OrgID       string             `json:"org_id,omitempty"`
	ScopeID     string             `json:"scope_id,omitempty"`
	Mode        string             `json:"mode"`
	Status      string             `json:"status"`
	StopReason  string             `json:"stop_reason,omitempty"`
	RequestedBy string             `json:"requested_by,omitempty"`
	Options     map[string]any     `json:"options,omitempty"`
	Budget      map[string]any     `json:"budget,omitempty"`
	Progress    map[string]any     `json:"progress,omitempty"`
	Summary     map[string]any     `json:"summary,omitempty"`
	Error       string             `json:"error,omitempty"`
	StartedAt   *time.Time         `json:"started_at,omitempty"`
	CompletedAt *time.Time         `json:"completed_at,omitempty"`
	CancelledAt *time.Time         `json:"cancelled_at,omitempty"`
	CreatedAt   time.Time          `json:"created_at"`
	UpdatedAt   time.Time          `json:"updated_at"`
	Steps       []OrchestratorStep `json:"steps,omitempty"`
}

// OrchestratorRunInput creates a run.
type OrchestratorRunInput struct {
	OrgID       string
	ScopeID     string
	Mode        string
	RequestedBy string
	Options     map[string]any
	Budget      map[string]any
}

// OrchestratorStep is one stage in an orchestrator run.
type OrchestratorStep struct {
	ID          string         `json:"id"`
	OrgID       string         `json:"org_id,omitempty"`
	RunID       string         `json:"run_id"`
	Seq         int            `json:"seq"`
	Stage       string         `json:"stage"`
	Title       string         `json:"title"`
	Status      string         `json:"status"`
	Detail      string         `json:"detail,omitempty"`
	Stats       map[string]any `json:"stats,omitempty"`
	Error       string         `json:"error,omitempty"`
	StartedAt   *time.Time     `json:"started_at,omitempty"`
	CompletedAt *time.Time     `json:"completed_at,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// OrchestratorTraceBundle is a stored framework trace joined with scope data.
type OrchestratorTraceBundle struct {
	ID          string          `json:"id"`
	Framework   string          `json:"framework"`
	TaskID      string          `json:"task_id"`
	TaskName    string          `json:"task_name,omitempty"`
	TaskStatus  string          `json:"task_status,omitempty"`
	ScopeID     string          `json:"scope_id,omitempty"`
	ScopeDomain string          `json:"scope_domain,omitempty"`
	CollectedAt time.Time       `json:"collected_at"`
	SHA256      string          `json:"sha256"`
	Trace       json.RawMessage `json:"trace"`
	Events      json.RawMessage `json:"events,omitempty"`
}

// OrchestratorUsage is per-run aggregate accounting.
type OrchestratorUsage struct {
	ID           string         `json:"id"`
	OrgID        string         `json:"org_id,omitempty"`
	RunID        string         `json:"run_id"`
	Model        string         `json:"model,omitempty"`
	InputTokens  int64          `json:"input_tokens"`
	OutputTokens int64          `json:"output_tokens"`
	TotalTokens  int64          `json:"total_tokens"`
	CostUSD      float64        `json:"cost_usd"`
	SourceTasks  int            `json:"source_tasks"`
	Observations int            `json:"observations"`
	Findings     int            `json:"findings"`
	Validations  int            `json:"validations"`
	Data         map[string]any `json:"data,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

// OrchestratorOverview is the top-level dashboard summary.
type OrchestratorOverview struct {
	Runs                int              `json:"runs"`
	ActiveRuns          int              `json:"active_runs"`
	Findings            int              `json:"findings"`
	MultiSourceFindings int              `json:"multi_source_findings"`
	Validations         int              `json:"validations"`
	Confirmed           int              `json:"confirmed"`
	NeedsReview         int              `json:"needs_review"`
	Chains              int              `json:"chains"`
	ValidatedChains     int              `json:"validated_chains"`
	Severity            map[string]int   `json:"severity"`
	LastRun             *OrchestratorRun `json:"last_run,omitempty"`
}

const orchestratorRunColumns = `
	id::text, org_id::text, coalesce(scope_id::text,''), mode, status, stop_reason,
	requested_by, options, budget, progress, summary, error,
	started_at, completed_at, cancelled_at, created_at, updated_at`

const orchestratorStepColumns = `
	id::text, org_id::text, run_id::text, seq, stage, title, status, detail, stats,
	error, started_at, completed_at, created_at, updated_at`

func defaultOrchestratorSteps() []struct {
	Seq   int
	Stage string
	Title string
} {
	return []struct {
		Seq   int
		Stage string
		Title string
	}{
		{1, "validate", "Reproduce and validate every finding"},
		{2, "chains", "Evaluate exploit chains across traces"},
	}
}

func scanOrchestratorRun(row rowScanner) (*OrchestratorRun, error) {
	var run OrchestratorRun
	var options, budget, progress, summary []byte
	if err := row.Scan(
		&run.ID, &run.OrgID, &run.ScopeID, &run.Mode, &run.Status, &run.StopReason,
		&run.RequestedBy, &options, &budget, &progress, &summary, &run.Error,
		&run.StartedAt, &run.CompletedAt, &run.CancelledAt, &run.CreatedAt, &run.UpdatedAt,
	); err != nil {
		return nil, err
	}
	run.Options = decodeJSONMap(options)
	run.Budget = decodeJSONMap(budget)
	run.Progress = decodeJSONMap(progress)
	run.Summary = decodeJSONMap(summary)
	return &run, nil
}

func scanOrchestratorStep(row rowScanner) (*OrchestratorStep, error) {
	var step OrchestratorStep
	var stats []byte
	if err := row.Scan(
		&step.ID, &step.OrgID, &step.RunID, &step.Seq, &step.Stage, &step.Title,
		&step.Status, &step.Detail, &stats, &step.Error, &step.StartedAt,
		&step.CompletedAt, &step.CreatedAt, &step.UpdatedAt,
	); err != nil {
		return nil, err
	}
	step.Stats = decodeJSONMap(stats)
	return &step, nil
}

// CreateOrchestratorRun queues a run and seeds its fixed pipeline steps.
func (s *Store) CreateOrchestratorRun(ctx context.Context, in OrchestratorRunInput) (*OrchestratorRun, error) {
	in.OrgID = strings.TrimSpace(in.OrgID)
	if in.OrgID == "" {
		return nil, errors.New("org_id is required")
	}
	in.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
	if in.Mode == "" {
		in.Mode = "analyze"
	}
	if in.Mode != "analyze" && in.Mode != "adaptive" {
		return nil, fmt.Errorf("unsupported orchestrator mode %q", in.Mode)
	}
	if in.Options == nil {
		in.Options = map[string]any{}
	}
	if in.Budget == nil {
		in.Budget = map[string]any{}
	}
	options := marshalJSON(in.Options, "{}")
	budget := marshalJSON(in.Budget, "{}")
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var id string
	err = tx.QueryRow(ctx, `
		INSERT INTO orchestrator_runs
			(org_id, scope_id, mode, status, requested_by, options, budget)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, 'queued', $4, $5::jsonb, $6::jsonb)
		RETURNING id::text`,
		in.OrgID, strings.TrimSpace(in.ScopeID), in.Mode, strings.TrimSpace(in.RequestedBy), options, budget,
	).Scan(&id)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return nil, ErrOrchestratorActive
		}
		return nil, err
	}
	for _, step := range defaultOrchestratorSteps() {
		if _, err := tx.Exec(ctx, `
			INSERT INTO orchestrator_steps (org_id, run_id, seq, stage, title, status)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'pending')`,
			in.OrgID, id, step.Seq, step.Stage, step.Title); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetOrchestratorRun(ctx, in.OrgID, id)
}

// GetOrchestratorRun loads one org-scoped run.
func (s *Store) GetOrchestratorRun(ctx context.Context, orgID, id string) (*OrchestratorRun, error) {
	run, err := scanOrchestratorRun(s.Pool.QueryRow(ctx,
		`SELECT `+orchestratorRunColumns+` FROM orchestrator_runs
		 WHERE org_id=$1::uuid AND id::text=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrOrchestratorNotFound
	}
	return run, err
}

// ListOrchestratorRuns lists recent runs newest first.
func (s *Store) ListOrchestratorRuns(ctx context.Context, orgID string, limit, offset int) ([]OrchestratorRun, int64, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM orchestrator_runs WHERE org_id=$1::uuid`, orgID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+orchestratorRunColumns+` FROM orchestrator_runs
		WHERE org_id=$1::uuid ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]OrchestratorRun, 0)
	for rows.Next() {
		run, err := scanOrchestratorRun(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *run)
	}
	return out, total, rows.Err()
}

// ListOrchestratorSteps returns a run's steps in order.
func (s *Store) ListOrchestratorSteps(ctx context.Context, orgID, runID string) ([]OrchestratorStep, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+orchestratorStepColumns+` FROM orchestrator_steps
		WHERE org_id=$1::uuid AND run_id=$2::uuid ORDER BY seq`, orgID, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OrchestratorStep, 0)
	for rows.Next() {
		step, err := scanOrchestratorStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *step)
	}
	return out, rows.Err()
}

// GetOrchestratorRunDetail returns a run with its steps attached.
func (s *Store) GetOrchestratorRunDetail(ctx context.Context, orgID, id string) (*OrchestratorRun, error) {
	run, err := s.GetOrchestratorRun(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	steps, err := s.ListOrchestratorSteps(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	run.Steps = steps
	return run, nil
}

// StartOrchestratorRun moves a queued run to running.
func (s *Store) StartOrchestratorRun(ctx context.Context, orgID, id string) (*OrchestratorRun, error) {
	run, err := scanOrchestratorRun(s.Pool.QueryRow(ctx, `
		UPDATE orchestrator_runs SET status='running', started_at=coalesce(started_at, now()), updated_at=now()
		WHERE org_id=$1::uuid AND id::text=$2 AND status IN ('queued','running')
		RETURNING `+orchestratorRunColumns, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return s.GetOrchestratorRun(ctx, orgID, id)
	}
	return run, err
}

// EnsureOrchestratorStep inserts a missing pipeline step for an existing run.
func (s *Store) EnsureOrchestratorStep(ctx context.Context, orgID, runID, stage, title string, seq int) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO orchestrator_steps (org_id, run_id, seq, stage, title, status)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'pending')
		ON CONFLICT (run_id, stage) DO NOTHING`, orgID, runID, seq, stage, title)
	return err
}

// UpdateOrchestratorStep records stage progress.
func (s *Store) UpdateOrchestratorStep(ctx context.Context, orgID, runID, stage, status, detail, errMsg string, stats map[string]any) (*OrchestratorStep, error) {
	if stats == nil {
		stats = map[string]any{}
	}
	rawStats := marshalJSON(stats, "{}")
	step, err := scanOrchestratorStep(s.Pool.QueryRow(ctx, `
		UPDATE orchestrator_steps SET
			status=$4,
			detail=$5,
			error=$6,
			stats=stats || $7::jsonb,
			started_at=CASE WHEN $4='running' AND started_at IS NULL THEN now() ELSE started_at END,
			completed_at=CASE WHEN $4 IN ('completed','failed','skipped','cancelled') THEN now() ELSE completed_at END,
			updated_at=now()
		WHERE org_id=$1::uuid AND run_id=$2::uuid AND stage=$3
		RETURNING `+orchestratorStepColumns,
		orgID, runID, stage, status, detail, errMsg, rawStats))
	return step, err
}

// UpdateOrchestratorRunProgress merges progress and summary maps.
func (s *Store) UpdateOrchestratorRunProgress(ctx context.Context, orgID, id string, progress, summary map[string]any) (*OrchestratorRun, error) {
	if progress == nil {
		progress = map[string]any{}
	}
	if summary == nil {
		summary = map[string]any{}
	}
	return scanOrchestratorRun(s.Pool.QueryRow(ctx, `
		UPDATE orchestrator_runs SET progress=progress || $3::jsonb, summary=summary || $4::jsonb, updated_at=now()
		WHERE org_id=$1::uuid AND id::text=$2
		RETURNING `+orchestratorRunColumns,
		orgID, id, marshalJSON(progress, "{}"), marshalJSON(summary, "{}")))
}

// CompleteOrchestratorRun finishes a run with a terminal status.
func (s *Store) CompleteOrchestratorRun(ctx context.Context, orgID, id, status, stopReason, errMsg string, summary map[string]any) (*OrchestratorRun, error) {
	if summary == nil {
		summary = map[string]any{}
	}
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "completed", "failed", "cancelled", "stopped":
	default:
		return nil, fmt.Errorf("invalid terminal orchestrator status %q", status)
	}
	run, err := scanOrchestratorRun(s.Pool.QueryRow(ctx, `
		UPDATE orchestrator_runs SET
			status=$3, stop_reason=$4, error=$5,
			summary=summary || $6::jsonb,
			completed_at=now(),
			cancelled_at=CASE WHEN $3 IN ('cancelled','stopped') THEN now() ELSE cancelled_at END,
			updated_at=now()
		WHERE org_id=$1::uuid AND id::text=$2 AND status IN ('queued','running')
		RETURNING `+orchestratorRunColumns,
		orgID, id, status, stopReason, errMsg, marshalJSON(summary, "{}")))
	if errors.Is(err, pgx.ErrNoRows) {
		return s.GetOrchestratorRun(ctx, orgID, id)
	}
	return run, err
}

// CancelOrchestratorRun stops a queued/running run; terminal runs are returned unchanged.
func (s *Store) CancelOrchestratorRun(ctx context.Context, orgID, id, actor string) (*OrchestratorRun, error) {
	run, err := scanOrchestratorRun(s.Pool.QueryRow(ctx, `
		UPDATE orchestrator_runs SET status='cancelled', stop_reason='cancelled', cancelled_at=now(),
			updated_at=now(), summary=summary || jsonb_build_object('cancelled_by', $3)
		WHERE org_id=$1::uuid AND id::text=$2 AND status IN ('queued','running')
		RETURNING `+orchestratorRunColumns, orgID, id, strings.TrimSpace(actor)))
	if errors.Is(err, pgx.ErrNoRows) {
		return s.GetOrchestratorRun(ctx, orgID, id)
	}
	return run, err
}

// FailInterruptedRuns marks any in-process runs/jobs left in queued or running
// state from a prior server process as failed so they do not hang indefinitely.
func (s *Store) FailInterruptedRuns(ctx context.Context) error {
	const msg = "interrupted by server restart"
	queries := []string{
		`UPDATE orchestrator_runs SET status='failed', stop_reason='interrupted', error=$1, completed_at=now(), updated_at=now() WHERE status IN ('queued','running')`,
		`UPDATE deepsec_jobs SET status='failed', last_error=$1, updated_at=now() WHERE status IN ('queued','running')`,
		`UPDATE metis_jobs SET status='failed', last_error=$1, updated_at=now() WHERE status IN ('queued','running')`,
		`UPDATE orbverify_jobs SET status='failed', last_error=$1, updated_at=now() WHERE status IN ('queued','running')`,
	}
	var errs []error
	for _, q := range queries {
		if _, err := s.Pool.Exec(ctx, q, msg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ListOrchestratorAgentTraces returns full traces for ingestion, optionally filtered to a scope.
func (s *Store) ListOrchestratorAgentTraces(ctx context.Context, orgID, scopeID string) ([]OrchestratorTraceBundle, error) {
	scopeID = strings.TrimSpace(scopeID)
	rows, err := s.Pool.Query(ctx, `
		SELECT t.id::text, t.framework, t.task_id, t.task_name, t.task_status,
			coalesce(t.scope_id::text,''), coalesce(sc.domain,''), t.collected_at, t.sha256, t.trace,
			CASE WHEN jsonb_typeof(t.trace->'events')='array' THEN '[]'::jsonb ELSE t.events END
		FROM agent_traces t
		LEFT JOIN scopes sc ON sc.id = t.scope_id
		WHERE t.org_id=$1::uuid AND ($2='' OR t.scope_id=$2::uuid)
		ORDER BY t.collected_at DESC, t.id
		LIMIT 200`, orgID, scopeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OrchestratorTraceBundle, 0)
	for rows.Next() {
		var b OrchestratorTraceBundle
		var trace, events []byte
		if err := rows.Scan(&b.ID, &b.Framework, &b.TaskID, &b.TaskName, &b.TaskStatus,
			&b.ScopeID, &b.ScopeDomain, &b.CollectedAt, &b.SHA256, &trace, &events); err != nil {
			return nil, err
		}
		b.Trace = append(json.RawMessage(nil), trace...)
		b.Events = append(json.RawMessage(nil), events...)
		out = append(out, b)
	}
	return out, rows.Err()
}

// ListOrchestratorExposureFindings returns canonical checkup/campaign exposures for ingestion.
func (s *Store) ListOrchestratorExposureFindings(ctx context.Context, orgID, scopeID string) ([]ExposureFinding, error) {
	scopeID = strings.TrimSpace(scopeID)
	rows, err := s.Pool.Query(ctx, `
		SELECT `+exposureFindingColumns+`
		FROM exposure_findings ef
		WHERE ef.org_id=$1::uuid AND ($2='' OR ef.scope_id=$2::uuid)
		  AND EXISTS (
			SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(ef.sources)='array' THEN ef.sources ELSE '[]'::jsonb END) item
			WHERE lower(CASE WHEN jsonb_typeof(item)='string' THEN item #>> '{}' ELSE coalesce(item->>'source','') END) IN ('checkup','campaign')
		  )
		ORDER BY ef.last_seen DESC, ef.id`, orgID, scopeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ExposureFinding, 0)
	for rows.Next() {
		finding, err := scanExposureFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *finding)
	}
	return out, rows.Err()
}

// SaveOrchestratorUsage upserts per-run aggregate accounting.
func (s *Store) SaveOrchestratorUsage(ctx context.Context, orgID, runID string, u OrchestratorUsage) error {
	data := marshalJSON(u.Data, "{}")
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO orchestrator_usage
			(org_id, run_id, model, input_tokens, output_tokens, total_tokens, cost_usd,
			 source_tasks, observations, findings, validations, data)
		VALUES ($1::uuid,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)
		ON CONFLICT (run_id) DO UPDATE SET
			model=EXCLUDED.model, input_tokens=EXCLUDED.input_tokens, output_tokens=EXCLUDED.output_tokens,
			total_tokens=EXCLUDED.total_tokens, cost_usd=EXCLUDED.cost_usd,
			source_tasks=EXCLUDED.source_tasks, observations=EXCLUDED.observations,
			findings=EXCLUDED.findings, validations=EXCLUDED.validations, data=EXCLUDED.data`,
		orgID, runID, u.Model, u.InputTokens, u.OutputTokens, u.TotalTokens, u.CostUSD,
		u.SourceTasks, u.Observations, u.Findings, u.Validations, data)
	return err
}

// GetOrchestratorOverview aggregates the operator dashboard.
func (s *Store) GetOrchestratorOverview(ctx context.Context, orgID string) (*OrchestratorOverview, error) {
	o := &OrchestratorOverview{Severity: map[string]int{}}
	queries := []struct {
		target *int
		sql    string
		args   []any
	}{
		{&o.Runs, `SELECT count(*) FROM orchestrator_runs WHERE org_id=$1::uuid`, []any{orgID}},
		{&o.ActiveRuns, `SELECT count(*) FROM orchestrator_runs WHERE org_id=$1::uuid AND status IN ('queued','running')`, []any{orgID}},
		{&o.Findings, `SELECT count(*) FROM orchestrator_findings WHERE org_id=$1::uuid`, []any{orgID}},
		{&o.MultiSourceFindings, `SELECT count(*) FROM orchestrator_findings WHERE org_id=$1::uuid AND jsonb_array_length(CASE WHEN jsonb_typeof(sources)='array' THEN sources ELSE '[]'::jsonb END) > 1`, []any{orgID}},
		{&o.Validations, `SELECT count(DISTINCT finding_id) FROM orchestrator_validations WHERE org_id=$1::uuid`, []any{orgID}},
		{&o.Confirmed, `SELECT count(*) FROM orchestrator_findings WHERE org_id=$1::uuid AND validation_state='confirmed'`, []any{orgID}},
		{&o.NeedsReview, `SELECT count(*) FROM orchestrator_findings WHERE org_id=$1::uuid AND validation_state='needs_review'`, []any{orgID}},
		{&o.Chains, `SELECT count(*) FROM orchestrator_chains WHERE org_id=$1::uuid`, []any{orgID}},
		{&o.ValidatedChains, `SELECT count(*) FROM orchestrator_chains WHERE org_id=$1::uuid AND status IN ('validated','partially_validated')`, []any{orgID}},
	}
	for _, q := range queries {
		if err := s.Pool.QueryRow(ctx, q.sql, q.args...).Scan(q.target); err != nil {
			return nil, err
		}
	}
	rows, err := s.Pool.Query(ctx, `SELECT lower(severity), count(*) FROM orchestrator_findings WHERE org_id=$1::uuid GROUP BY 1`, orgID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var sev string
		var count int
		if err := rows.Scan(&sev, &count); err != nil {
			rows.Close()
			return nil, err
		}
		o.Severity[sev] = count
	}
	rows.Close()
	if last, err := scanOrchestratorRun(s.Pool.QueryRow(ctx, `SELECT `+orchestratorRunColumns+`
		FROM orchestrator_runs WHERE org_id=$1::uuid ORDER BY created_at DESC, id DESC LIMIT 1`, orgID)); err == nil {
		o.LastRun = last
		steps, _ := s.ListOrchestratorSteps(ctx, orgID, last.ID)
		o.LastRun.Steps = steps
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	return o, nil
}
