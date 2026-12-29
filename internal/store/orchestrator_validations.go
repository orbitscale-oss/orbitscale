package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OrchestratorValidation is one evidence/validation result for a canonical finding.
type OrchestratorValidation struct {
	ID               string         `json:"id"`
	OrgID            string         `json:"org_id,omitempty"`
	FindingID        string         `json:"finding_id"`
	RunID            string         `json:"run_id,omitempty"`
	ScopeID          string         `json:"scope_id,omitempty"`
	EvidenceHash     string         `json:"evidence_hash"`
	ValidatorVersion string         `json:"validator_version"`
	Kind             string         `json:"kind"`
	Status           string         `json:"status"`
	Verdict          string         `json:"verdict,omitempty"`
	Summary          string         `json:"summary,omitempty"`
	EvidenceCheck    map[string]any `json:"evidence_check,omitempty"`
	Plan             map[string]any `json:"plan,omitempty"`
	Result           map[string]any `json:"result,omitempty"`
	Signature        string         `json:"signature,omitempty"`
	RequestedBy      string         `json:"requested_by,omitempty"`
	StartedAt        *time.Time     `json:"started_at,omitempty"`
	CompletedAt      *time.Time     `json:"completed_at,omitempty"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
	FindingTitle     string         `json:"finding_title,omitempty"`
	FindingSeverity  string         `json:"finding_severity,omitempty"`
	FindingAsset     string         `json:"finding_asset,omitempty"`
	FindingState     string         `json:"finding_validation_state,omitempty"`
}

// OrchestratorValidationFilter narrows validation queries.
type OrchestratorValidationFilter struct {
	OrgID     string
	RunID     string
	FindingID string
	Status    string
	Verdict   string
	Limit     int
	Offset    int
}

const orchestratorValidationSelect = `
	SELECT v.id::text, v.org_id::text, v.finding_id::text, coalesce(v.run_id::text,''),
		coalesce(v.scope_id::text,''), v.evidence_hash, v.validator_version, v.kind,
		v.status, v.verdict, v.summary, v.evidence_check, v.plan, v.result, v.signature,
		v.requested_by, v.started_at, v.completed_at, v.created_at, v.updated_at,
		coalesce(f.title,''), coalesce(f.severity,''), coalesce(f.asset,''),
		coalesce(f.validation_state,'')
	FROM orchestrator_validations v
	LEFT JOIN orchestrator_findings f ON f.id=v.finding_id AND f.org_id=v.org_id`

func scanOrchestratorValidation(row rowScanner) (*OrchestratorValidation, error) {
	var v OrchestratorValidation
	var check, plan, result []byte
	if err := row.Scan(
		&v.ID, &v.OrgID, &v.FindingID, &v.RunID, &v.ScopeID, &v.EvidenceHash,
		&v.ValidatorVersion, &v.Kind, &v.Status, &v.Verdict, &v.Summary,
		&check, &plan, &result, &v.Signature, &v.RequestedBy, &v.StartedAt,
		&v.CompletedAt, &v.CreatedAt, &v.UpdatedAt, &v.FindingTitle,
		&v.FindingSeverity, &v.FindingAsset, &v.FindingState,
	); err != nil {
		return nil, err
	}
	v.EvidenceCheck = decodeJSONMap(check)
	v.Plan = decodeJSONMap(plan)
	v.Result = decodeJSONMap(result)
	return &v, nil
}

// InsertOrchestratorValidation stores a completed validation record.
func (s *Store) InsertOrchestratorValidation(ctx context.Context, orgID string, v OrchestratorValidation) (*OrchestratorValidation, error) {
	if strings.TrimSpace(orgID) == "" || strings.TrimSpace(v.FindingID) == "" {
		return nil, errors.New("org_id and finding_id are required")
	}
	if v.Kind == "" {
		v.Kind = "evidence_check"
	}
	if v.Status == "" {
		v.Status = "completed"
	}
	if v.ValidatorVersion == "" {
		v.ValidatorVersion = "evidence-check-v1"
	}
	if v.EvidenceCheck == nil {
		v.EvidenceCheck = map[string]any{}
	}
	if v.Plan == nil {
		v.Plan = map[string]any{}
	}
	if v.Result == nil {
		v.Result = map[string]any{}
	}
	now := time.Now().UTC()
	started := v.StartedAt
	completed := v.CompletedAt
	if started == nil {
		started = &now
	}
	if completed == nil && v.Status == "completed" {
		completed = &now
	}
	var id string
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO orchestrator_validations (
			org_id, finding_id, run_id, scope_id, evidence_hash, validator_version, kind,
			status, verdict, summary, evidence_check, plan, result, signature, requested_by,
			started_at, completed_at
		) VALUES (
			$1::uuid,$2::uuid,NULLIF($3,'')::uuid,NULLIF($4,'')::uuid,$5,$6,$7,
			$8,$9,$10,$11::jsonb,$12::jsonb,$13::jsonb,$14,$15,$16,$17
		) RETURNING id::text`,
		orgID, v.FindingID, strings.TrimSpace(v.RunID), strings.TrimSpace(v.ScopeID),
		v.EvidenceHash, v.ValidatorVersion, v.Kind, v.Status, v.Verdict, v.Summary,
		marshalJSON(v.EvidenceCheck, "{}"), marshalJSON(v.Plan, "{}"), marshalJSON(v.Result, "{}"),
		v.Signature, v.RequestedBy, started, completed).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetOrchestratorValidation(ctx, orgID, id)
}

// GetOrchestratorValidation loads one validation record.
func (s *Store) GetOrchestratorValidation(ctx context.Context, orgID, id string) (*OrchestratorValidation, error) {
	return scanOrchestratorValidation(s.Pool.QueryRow(ctx,
		orchestratorValidationSelect+` WHERE v.org_id=$1::uuid AND v.id::text=$2`, orgID, id))
}

// FindCachedOrchestratorValidation returns the latest completed validation for an identical evidence hash.
func (s *Store) FindCachedOrchestratorValidation(ctx context.Context, orgID, findingID, evidenceHash, validatorVersion string) (*OrchestratorValidation, error) {
	v, err := scanOrchestratorValidation(s.Pool.QueryRow(ctx,
		orchestratorValidationSelect+`
		WHERE v.org_id=$1::uuid AND v.finding_id=$2::uuid AND v.evidence_hash=$3
		  AND v.validator_version=$4 AND v.status='completed'
		ORDER BY v.created_at DESC, v.id DESC LIMIT 1`,
		orgID, findingID, evidenceHash, validatorVersion))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return v, err
}

// ListOrchestratorValidations lists validation records newest first.
func (s *Store) ListOrchestratorValidations(ctx context.Context, f OrchestratorValidationFilter) ([]OrchestratorValidation, int64, error) {
	if f.OrgID == "" {
		return nil, 0, errors.New("org_id is required")
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	args := []any{f.OrgID}
	where := []string{"v.org_id=$1::uuid"}
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if f.RunID != "" {
		args = append(args, f.RunID)
		where = append(where, fmt.Sprintf(`v.id IN (
			SELECT DISTINCT ON (v2.finding_id) v2.id
			FROM orchestrator_validations v2
			WHERE v2.org_id=$1::uuid
			  AND EXISTS (
				SELECT 1 FROM orchestrator_finding_sources fs
				WHERE fs.org_id=v2.org_id AND fs.finding_id=v2.finding_id AND fs.run_id=$%d::uuid
			  )
			ORDER BY v2.finding_id, v2.created_at DESC, v2.id DESC
		)`, len(args)))
	}
	if f.FindingID != "" {
		add(`v.finding_id=$%d::uuid`, f.FindingID)
	}
	if f.Status != "" {
		add(`v.status=$%d`, strings.ToLower(strings.TrimSpace(f.Status)))
	}
	if f.Verdict != "" {
		add(`v.verdict=$%d`, strings.ToLower(strings.TrimSpace(f.Verdict)))
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM orchestrator_validations v`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.Pool.Query(ctx, orchestratorValidationSelect+whereSQL+
		fmt.Sprintf(` ORDER BY v.created_at DESC, v.id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]OrchestratorValidation, 0)
	for rows.Next() {
		v, err := scanOrchestratorValidation(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *v)
	}
	return out, total, rows.Err()
}
