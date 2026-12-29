package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"time"
)

var ErrOrchestratorOrchestrationNotFound = errors.New("orchestrator orchestration not found")

// OrchestratorOrchestrationTask links one framework scan to an orchestration.
type OrchestratorOrchestrationTask struct {
	Framework string `json:"framework"`
	TaskID    string `json:"task_id"`
	Title     string `json:"title,omitempty"`
}

// OrchestratorOrchestration tracks a multi-framework scan launch and optional
// post-scan live validation run.
type OrchestratorOrchestration struct {
	ID                string                          `json:"id"`
	OrgID             string                          `json:"org_id,omitempty"`
	ScopeID           string                          `json:"scope_id,omitempty"`
	Status            string                          `json:"status"`
	ValidateAfterScan bool                            `json:"validate_after_scan"`
	Tasks             []OrchestratorOrchestrationTask `json:"tasks"`
	ValidationRunID   string                          `json:"validation_run_id,omitempty"`
	Error             string                          `json:"error,omitempty"`
	CreatedBy         string                          `json:"created_by,omitempty"`
	CreatedAt         time.Time                       `json:"created_at"`
	UpdatedAt         time.Time                       `json:"updated_at"`
	CompletedAt       *time.Time                      `json:"completed_at,omitempty"`
}

const orchestratorOrchestrationColumns = `
	id::text, org_id::text, coalesce(scope_id::text,''), status, validate_after_scan,
	tasks, coalesce(validation_run_id::text,''), error, created_by, created_at, updated_at, completed_at`

func scanOrchestratorOrchestration(row rowScanner) (*OrchestratorOrchestration, error) {
	var o OrchestratorOrchestration
	var tasks []byte
	if err := row.Scan(
		&o.ID, &o.OrgID, &o.ScopeID, &o.Status, &o.ValidateAfterScan,
		&tasks, &o.ValidationRunID, &o.Error, &o.CreatedBy, &o.CreatedAt, &o.UpdatedAt, &o.CompletedAt,
	); err != nil {
		return nil, err
	}
	o.Tasks = []OrchestratorOrchestrationTask{}
	if len(tasks) > 0 {
		_ = json.Unmarshal(tasks, &o.Tasks)
	}
	return &o, nil
}

// CreateOrchestratorOrchestration stores a new trackable multi-framework launch.
func (s *Store) CreateOrchestratorOrchestration(ctx context.Context, orgID, scopeID string, validateAfter bool, tasks []OrchestratorOrchestrationTask, createdBy string) (*OrchestratorOrchestration, error) {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return nil, errors.New("org_id is required")
	}
	raw, err := json.Marshal(tasks)
	if err != nil {
		return nil, err
	}
	var scopeArg any
	if strings.TrimSpace(scopeID) != "" {
		scopeArg = strings.TrimSpace(scopeID)
	}
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO orchestrator_orchestrations
			(org_id, scope_id, validate_after_scan, tasks, created_by)
		VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, $5)
		RETURNING `+orchestratorOrchestrationColumns,
		orgID, scopeArg, validateAfter, raw, strings.TrimSpace(createdBy))
	return scanOrchestratorOrchestration(row)
}

// GetOrchestratorOrchestration returns one tracked orchestration for an org.
func (s *Store) GetOrchestratorOrchestration(ctx context.Context, orgID, id string) (*OrchestratorOrchestration, error) {
	row := s.Pool.QueryRow(ctx, `
		SELECT `+orchestratorOrchestrationColumns+`
		FROM orchestrator_orchestrations
		WHERE org_id=$1::uuid AND id=$2::uuid`, orgID, id)
	o, err := scanOrchestratorOrchestration(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrOrchestratorOrchestrationNotFound
		}
		return nil, err
	}
	return o, nil
}

// ListOrchestratorOrchestrations returns recent tracked launches for an org.
func (s *Store) ListOrchestratorOrchestrations(ctx context.Context, orgID string, limit int) ([]OrchestratorOrchestration, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT `+orchestratorOrchestrationColumns+`
		FROM orchestrator_orchestrations
		WHERE org_id=$1::uuid
		ORDER BY created_at DESC, id DESC
		LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OrchestratorOrchestration, 0)
	for rows.Next() {
		o, err := scanOrchestratorOrchestration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

// ListActiveOrchestratorOrchestrations returns waiting/validating launches for
// monitor recovery after an API restart.
func (s *Store) ListActiveOrchestratorOrchestrations(ctx context.Context) ([]OrchestratorOrchestration, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT `+orchestratorOrchestrationColumns+`
		FROM orchestrator_orchestrations
		WHERE status IN ('waiting','validating')
		ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OrchestratorOrchestration, 0)
	for rows.Next() {
		o, err := scanOrchestratorOrchestration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

// UpdateOrchestratorOrchestrationStatus advances a tracked orchestration.
// validationRunID is optional; an empty string preserves the existing run id.
func (s *Store) UpdateOrchestratorOrchestrationStatus(ctx context.Context, orgID, id, status, validationRunID, errMsg string, completed bool) error {
	var runArg any
	if strings.TrimSpace(validationRunID) != "" {
		runArg = strings.TrimSpace(validationRunID)
	}
	var completedAtArg any
	if completed {
		completedAtArg = time.Now().UTC()
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE orchestrator_orchestrations
		SET status=$3,
		    validation_run_id=COALESCE($4::uuid, validation_run_id),
		    error=$5,
		    completed_at=COALESCE($6, completed_at),
		    updated_at=now()
		WHERE org_id=$1::uuid AND id=$2::uuid`,
		orgID, id, status, runArg, errMsg, completedAtArg)
	return err
}
