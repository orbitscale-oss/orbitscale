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

// Validation error sentinels. The API maps these to stable responses.
var (
	ErrValidationTerminal   = errors.New("validation run is already terminal")
	ErrValidationNotPending = errors.New("validation run is not pending approval")
	ErrValidationDigest     = errors.New("approval digest does not match the reviewed request")
	ErrValidationActive     = errors.New("an active validation already exists for this scope")
)

// ValidationApproval is one immutable approval record.
type ValidationApproval struct {
	Actor         string    `json:"actor"`
	At            time.Time `json:"at"`
	Action        string    `json:"action"`
	Note          string    `json:"note,omitempty"`
	RequestDigest string    `json:"request_digest,omitempty"`
}

// ValidationEvidence is a normalized observation from a validation run.
type ValidationEvidence struct {
	ID          string         `json:"id,omitempty"`
	Ref         string         `json:"ref,omitempty"`
	Kind        string         `json:"kind,omitempty"`
	Target      string         `json:"target,omitempty"`
	Method      string         `json:"method,omitempty"`
	Path        string         `json:"path,omitempty"`
	StatusCode  int            `json:"status_code,omitempty"`
	BodyHash    string         `json:"body_hash,omitempty"`
	BodyExcerpt string         `json:"body_excerpt,omitempty"`
	TLS         map[string]any `json:"tls,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	ObservedAt  time.Time      `json:"observed_at"`
}

// ValidationFinding is a normalized finding from a validation run.
type ValidationFinding struct {
	ID           string         `json:"id,omitempty"`
	Domain       string         `json:"domain,omitempty"`
	Fingerprint  string         `json:"fingerprint"`
	Kind         string         `json:"kind,omitempty"`
	Title        string         `json:"title"`
	Severity     string         `json:"severity"`
	Asset        string         `json:"asset,omitempty"`
	Path         string         `json:"path,omitempty"`
	Description  string         `json:"description,omitempty"`
	Remediation  string         `json:"remediation,omitempty"`
	Confidence   int            `json:"confidence"`
	EvidenceRefs []string       `json:"evidence_refs,omitempty"`
	Details      map[string]any `json:"details,omitempty"`
}

// ValidationPath is a normalized reachability path from a validation run.
type ValidationPath struct {
	ID           string         `json:"id,omitempty"`
	From         string         `json:"from"`
	To           string         `json:"to"`
	Via          []string       `json:"via,omitempty"`
	Auth         string         `json:"auth,omitempty"`
	Verified     bool           `json:"verified"`
	Risk         string         `json:"risk,omitempty"`
	EvidenceRefs []string       `json:"evidence_refs,omitempty"`
	Details      map[string]any `json:"details,omitempty"`
}

// ValidationRun is the durable record of one authorized offensive validation.
type ValidationRun struct {
	ID                string               `json:"id"`
	OrgID             string               `json:"org_id,omitempty"`
	ScopeID           string               `json:"scope_id,omitempty"`
	Domain            string               `json:"domain"`
	Framework         string               `json:"framework"`
	FrameworkVersion  string               `json:"framework_version,omitempty"`
	ObjectiveSummary  string               `json:"objective_summary"`
	Objective         map[string]any       `json:"objective,omitempty"`
	RulesOfEngagement map[string]any       `json:"rules_of_engagement,omitempty"`
	Scope             map[string]any       `json:"scope,omitempty"`
	Status            string               `json:"status"`
	Approvals         []ValidationApproval `json:"approvals"`
	TokenBudget       int                  `json:"token_budget"`
	TokensUsed        int                  `json:"tokens_used"`
	TimeBudgetSecs    int                  `json:"time_budget_seconds"`
	DurationMS        int64                `json:"duration_ms"`
	Evidence          []ValidationEvidence `json:"evidence"`
	Findings          []ValidationFinding  `json:"findings"`
	Paths             []ValidationPath     `json:"paths"`
	Summary           map[string]any       `json:"summary,omitempty"`
	Manifest          map[string]any       `json:"manifest,omitempty"`
	Sandbox           map[string]any       `json:"sandbox,omitempty"`
	Signature         string               `json:"signature,omitempty"`
	Error             string               `json:"error,omitempty"`
	RequestDigest     string               `json:"request_digest"`
	DryRun            bool                 `json:"dry_run"`
	RequestedBy       string               `json:"requested_by,omitempty"`
	ApprovedBy        string               `json:"approved_by,omitempty"`
	ApprovedAt        *time.Time           `json:"approved_at,omitempty"`
	StartedAt         *time.Time           `json:"started_at,omitempty"`
	CompletedAt       *time.Time           `json:"completed_at,omitempty"`
	CancelledAt       *time.Time           `json:"cancelled_at,omitempty"`
	CreatedAt         time.Time            `json:"created_at"`
	UpdatedAt         time.Time            `json:"updated_at"`
}

// ValidationRunInput is a new pending run.
type ValidationRunInput struct {
	OrgID             string
	ScopeID           string
	Domain            string
	Framework         string
	FrameworkVersion  string
	ObjectiveSummary  string
	Objective         map[string]any
	RulesOfEngagement map[string]any
	Scope             map[string]any
	TokenBudget       int
	TimeBudgetSeconds int
	Manifest          map[string]any
	Sandbox           map[string]any
	RequestDigest     string
	DryRun            bool
	RequestedBy       string
}

// ValidationRunFilter narrows a list.
type ValidationRunFilter struct {
	OrgID     string
	ScopeID   string
	Domain    string
	Framework string
	Status    string
	Limit     int
	Offset    int
}

// ValidationResultInput is the persisted output of a run.
type ValidationResultInput struct {
	Status     string
	TokensUsed int
	DurationMS int64
	Summary    map[string]any
	Evidence   []ValidationEvidence
	Findings   []ValidationFinding
	Paths      []ValidationPath
	Signature  string
	Error      string
	DryRun     bool
}

const validationRunColumns = `
	id, org_id, coalesce(scope_id::text,''), domain, framework, framework_version,
	objective_summary, objective, rules_of_engagement, scope, status, approvals,
	token_budget, tokens_used, time_budget_seconds, duration_ms, evidence, findings,
	paths, summary, manifest, sandbox, signature, error, request_digest, dry_run,
	requested_by, approved_by, approved_at, started_at, completed_at, cancelled_at,
	created_at, updated_at`

func scanValidationRun(row rowScanner) (*ValidationRun, error) {
	var v ValidationRun
	var objective, roe, scope, approvals, evidence, findings, paths, summary, manifest, sandbox []byte
	err := row.Scan(
		&v.ID, &v.OrgID, &v.ScopeID, &v.Domain, &v.Framework, &v.FrameworkVersion,
		&v.ObjectiveSummary, &objective, &roe, &scope, &v.Status, &approvals,
		&v.TokenBudget, &v.TokensUsed, &v.TimeBudgetSecs, &v.DurationMS, &evidence,
		&findings, &paths, &summary, &manifest, &sandbox, &v.Signature, &v.Error,
		&v.RequestDigest, &v.DryRun, &v.RequestedBy, &v.ApprovedBy, &v.ApprovedAt,
		&v.StartedAt, &v.CompletedAt, &v.CancelledAt, &v.CreatedAt, &v.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(objective, &v.Objective)
	_ = json.Unmarshal(roe, &v.RulesOfEngagement)
	_ = json.Unmarshal(scope, &v.Scope)
	_ = json.Unmarshal(approvals, &v.Approvals)
	_ = json.Unmarshal(evidence, &v.Evidence)
	_ = json.Unmarshal(findings, &v.Findings)
	_ = json.Unmarshal(paths, &v.Paths)
	_ = json.Unmarshal(summary, &v.Summary)
	_ = json.Unmarshal(manifest, &v.Manifest)
	_ = json.Unmarshal(sandbox, &v.Sandbox)
	if v.Approvals == nil {
		v.Approvals = []ValidationApproval{}
	}
	if v.Evidence == nil {
		v.Evidence = []ValidationEvidence{}
	}
	if v.Findings == nil {
		v.Findings = []ValidationFinding{}
	}
	if v.Paths == nil {
		v.Paths = []ValidationPath{}
	}
	return &v, nil
}

// CreateValidationRun creates a pending-approval run.
func (s *Store) CreateValidationRun(ctx context.Context, in ValidationRunInput) (*ValidationRun, error) {
	in.Framework = strings.TrimSpace(in.Framework)
	if strings.TrimSpace(in.OrgID) == "" || in.Framework == "" {
		return nil, errors.New("org_id and framework are required")
	}
	objective := marshalJSON(in.Objective, `{}`)
	roe := marshalJSON(in.RulesOfEngagement, `{}`)
	scope := marshalJSON(in.Scope, `{}`)
	manifest := marshalJSON(in.Manifest, `{}`)
	sandbox := marshalJSON(in.Sandbox, `{}`)
	var id string
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO validation_runs (org_id, scope_id, domain, framework, framework_version,
			objective_summary, objective, rules_of_engagement, scope, status, approvals,
			token_budget, time_budget_seconds, manifest, sandbox, request_digest, dry_run, requested_by)
		VALUES ($1, NULLIF($2,'')::uuid, lower($3), $4, $5, $6, $7, $8, $9, 'pending_approval',
			'[]'::jsonb, $10, $11, $12, $13, $14, $15, $16)
		RETURNING id`,
		in.OrgID, nullUUID(in.ScopeID), in.Domain, in.Framework, in.FrameworkVersion,
		in.ObjectiveSummary, objective, roe, scope, in.TokenBudget, in.TimeBudgetSeconds,
		manifest, sandbox, in.RequestDigest, in.DryRun, in.RequestedBy).Scan(&id)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return nil, ErrValidationActive
		}
		return nil, err
	}
	return s.GetValidationRun(ctx, in.OrgID, id)
}

// GetValidationRun loads one run. Empty orgID is an admin read.
func (s *Store) GetValidationRun(ctx context.Context, orgID, id string) (*ValidationRun, error) {
	q := `SELECT ` + validationRunColumns + ` FROM validation_runs WHERE id=$1`
	args := []any{id}
	if strings.TrimSpace(orgID) != "" {
		q += ` AND org_id=$2`
		args = append(args, orgID)
	}
	return scanValidationRun(s.Pool.QueryRow(ctx, q, args...))
}

// ListValidationRuns returns newest first plus a total count.
func (s *Store) ListValidationRuns(ctx context.Context, f ValidationRunFilter) ([]ValidationRun, int64, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	var where []string
	var args []any
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if strings.TrimSpace(f.OrgID) != "" {
		add("org_id=$%d", f.OrgID)
	}
	if strings.TrimSpace(f.ScopeID) != "" {
		add("scope_id=$%d", f.ScopeID)
	}
	if strings.TrimSpace(f.Domain) != "" {
		add("lower(domain)=lower($%d)", f.Domain)
	}
	if strings.TrimSpace(f.Framework) != "" {
		add("framework=$%d", f.Framework)
	}
	if strings.TrimSpace(f.Status) != "" {
		add("status=$%d", f.Status)
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = ` WHERE ` + strings.Join(where, ` AND `)
	}
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM validation_runs`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	q := `SELECT ` + validationRunColumns + ` FROM validation_runs` + whereSQL +
		fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args))
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ValidationRun, 0)
	for rows.Next() {
		v, err := scanValidationRun(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *v)
	}
	return out, total, rows.Err()
}

// ApproveValidationRun records a human approval tied to the request digest.
func (s *Store) ApproveValidationRun(ctx context.Context, orgID, id, actor, note, digest string) (*ValidationRun, error) {
	if strings.TrimSpace(actor) == "" {
		return nil, errors.New("approver is required")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var status, currentDigest, org string
	err = tx.QueryRow(ctx, `SELECT status, request_digest, org_id FROM validation_runs WHERE id=$1 AND ($2='' OR org_id::text=$2) FOR UPDATE`,
		id, strings.TrimSpace(orgID)).Scan(&status, &currentDigest, &org)
	if err != nil {
		return nil, err
	}
	if status != "pending_approval" {
		return nil, ErrValidationNotPending
	}
	if strings.TrimSpace(digest) != "" && currentDigest != "" && digest != currentDigest {
		return nil, ErrValidationDigest
	}
	now := time.Now().UTC()
	approval, _ := json.Marshal([]ValidationApproval{{
		Actor: actor, At: now, Action: "approved", Note: note, RequestDigest: currentDigest,
	}})
	if _, err := tx.Exec(ctx, `
		UPDATE validation_runs
		SET status='approved', approvals=coalesce(approvals,'[]'::jsonb) || $1::jsonb,
		    approved_by=$2, approved_at=$3, updated_at=$3
		WHERE id=$4`, approval, actor, now, id); err != nil {
		return nil, err
	}
	if err := s.insertValidationEventTx(ctx, tx, org, id, actor, "approved", status, "approved", note, map[string]any{"request_digest": currentDigest}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetValidationRun(ctx, orgID, id)
}

// StartValidationRun moves an approved run to running.
func (s *Store) StartValidationRun(ctx context.Context, orgID, id string) (*ValidationRun, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var status, org string
	if err := tx.QueryRow(ctx, `SELECT status, org_id FROM validation_runs WHERE id=$1 AND ($2='' OR org_id::text=$2) FOR UPDATE`, id, strings.TrimSpace(orgID)).Scan(&status, &org); err != nil {
		return nil, err
	}
	if status == "running" {
		return s.GetValidationRun(ctx, orgID, id)
	}
	if status != "approved" {
		if isValidationTerminal(status) {
			return nil, ErrValidationTerminal
		}
		return nil, ErrValidationNotPending
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE validation_runs SET status='running', started_at=$2, updated_at=$2 WHERE id=$1`, id, now); err != nil {
		return nil, err
	}
	if err := s.insertValidationEventTx(ctx, tx, org, id, "system", "started", status, "running", "", nil); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetValidationRun(ctx, orgID, id)
}

// CompleteValidationRun persists a normalized, signed result atomically.
func (s *Store) CompleteValidationRun(ctx context.Context, orgID, id string, in ValidationResultInput) (*ValidationRun, error) {
	if strings.TrimSpace(id) == "" {
		return nil, errors.New("validation run id is required")
	}
	if in.Status == "" {
		in.Status = "completed"
	}
	switch in.Status {
	case "completed", "failed", "rejected":
	default:
		return nil, errors.New("invalid validation result status")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var status, org, domain, scopeID string
	err = tx.QueryRow(ctx, `SELECT status, org_id, domain, coalesce(scope_id::text,'') FROM validation_runs WHERE id=$1 AND ($2='' OR org_id::text=$2) FOR UPDATE`,
		id, strings.TrimSpace(orgID)).Scan(&status, &org, &domain, &scopeID)
	if err != nil {
		return nil, err
	}
	if status == "completed" {
		return s.GetValidationRun(ctx, org, id)
	}
	if status == "cancelled" || status == "failed" || status == "rejected" {
		return nil, ErrValidationTerminal
	}
	evidence := make([]ValidationEvidence, 0, len(in.Evidence))
	seenRef := map[string]bool{}
	for i, ev := range in.Evidence {
		ev.Ref = strings.TrimSpace(ev.Ref)
		if ev.Ref == "" || seenRef[ev.Ref] {
			next := i + 1
			for {
				candidate := fmt.Sprintf("ev-%d", next)
				if !seenRef[candidate] {
					ev.Ref = candidate
					break
				}
				next++
			}
		}
		seenRef[ev.Ref] = true
		if ev.ObservedAt.IsZero() {
			ev.ObservedAt = time.Now().UTC()
		}
		if ev.TLS == nil {
			ev.TLS = map[string]any{}
		}
		if ev.Metadata == nil {
			ev.Metadata = map[string]any{}
		}
		evidence = append(evidence, ev)
	}
	findings := make([]ValidationFinding, 0, len(in.Findings))
	seenFP := map[string]bool{}
	for _, f := range in.Findings {
		if strings.TrimSpace(f.Fingerprint) == "" {
			f.Fingerprint = FindingFingerprint(f.Kind, f.Asset, f.Path)
		}
		if seenFP[f.Fingerprint] {
			continue
		}
		seenFP[f.Fingerprint] = true
		f.Domain = domain
		f.Severity = normalizeSeverity(f.Severity)
		if f.EvidenceRefs == nil {
			f.EvidenceRefs = []string{}
		}
		if f.Details == nil {
			f.Details = map[string]any{}
		}
		findings = append(findings, f)
	}
	paths := make([]ValidationPath, 0, len(in.Paths))
	for _, p := range in.Paths {
		if p.Via == nil {
			p.Via = []string{}
		}
		if p.EvidenceRefs == nil {
			p.EvidenceRefs = []string{}
		}
		if p.Details == nil {
			p.Details = map[string]any{}
		}
		paths = append(paths, p)
	}
	if in.Summary == nil {
		in.Summary = map[string]any{}
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `
		UPDATE validation_runs SET status=$2, tokens_used=$3, duration_ms=$4, summary=$5,
			evidence=$6, findings=$7, paths=$8, signature=$9, error=$10, dry_run=$11,
			completed_at=$12, updated_at=$12
		WHERE id=$1`,
		id, in.Status, in.TokensUsed, in.DurationMS, marshalJSON(in.Summary, `{}`),
		marshalJSON(evidence, `[]`), marshalJSON(findings, `[]`), marshalJSON(paths, `[]`),
		in.Signature, in.Error, in.DryRun, now); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM validation_evidence WHERE run_id=$1`, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM validation_findings WHERE run_id=$1`, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM validation_paths WHERE run_id=$1`, id); err != nil {
		return nil, err
	}
	for _, ev := range evidence {
		if _, err := tx.Exec(ctx, `
			INSERT INTO validation_evidence (run_id, org_id, ref, kind, target, method, path,
				status_code, body_hash, body_excerpt, tls, metadata, observed_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
			id, org, ev.Ref, ev.Kind, ev.Target, ev.Method, ev.Path, ev.StatusCode,
			ev.BodyHash, ev.BodyExcerpt, ev.TLS, ev.Metadata, ev.ObservedAt); err != nil {
			return nil, err
		}
	}
	for _, f := range findings {
		if _, err := tx.Exec(ctx, `
			INSERT INTO validation_findings (run_id, org_id, domain, fingerprint, kind, title,
				severity, asset, path, description, remediation, confidence, evidence_refs, details)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			id, org, domain, f.Fingerprint, f.Kind, f.Title, f.Severity, f.Asset, f.Path,
			f.Description, f.Remediation, f.Confidence, f.EvidenceRefs, f.Details); err != nil {
			return nil, err
		}
	}
	for _, p := range paths {
		if _, err := tx.Exec(ctx, `
			INSERT INTO validation_paths (run_id, org_id, from_node, to_node, via, auth,
				verified, risk, evidence_refs, details)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			id, org, p.From, p.To, p.Via, p.Auth, p.Verified, p.Risk, p.EvidenceRefs, p.Details); err != nil {
			return nil, err
		}
	}
	if err := s.insertValidationEventTx(ctx, tx, org, id, "system", in.Status, status, in.Status, in.Error, map[string]any{
		"tokens_used": in.TokensUsed, "duration_ms": in.DurationMS, "dry_run": in.DryRun,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetValidationRun(ctx, org, id)
}

// FailValidationRun records a failure without writing partial output.
func (s *Store) FailValidationRun(ctx context.Context, orgID, id, reason string) (*ValidationRun, error) {
	return s.CompleteValidationRun(ctx, orgID, id, ValidationResultInput{
		Status: "failed", Error: reason, Evidence: []ValidationEvidence{},
		Findings: []ValidationFinding{}, Paths: []ValidationPath{},
	})
}

// CancelValidationRun stops a pending or running run.
func (s *Store) CancelValidationRun(ctx context.Context, orgID, id, actor, note string) (*ValidationRun, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var status, org string
	if err := tx.QueryRow(ctx, `SELECT status, org_id FROM validation_runs WHERE id=$1 AND ($2='' OR org_id::text=$2) FOR UPDATE`,
		id, strings.TrimSpace(orgID)).Scan(&status, &org); err != nil {
		return nil, err
	}
	if isValidationTerminal(status) {
		return nil, ErrValidationTerminal
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE validation_runs SET status='cancelled', cancelled_at=$2, updated_at=$2 WHERE id=$1`, id, now); err != nil {
		return nil, err
	}
	if err := s.insertValidationEventTx(ctx, tx, org, id, actor, "cancelled", status, "cancelled", note, nil); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetValidationRun(ctx, org, id)
}

// ActiveValidationCount counts pending/approved/running runs for an org.
func (s *Store) ActiveValidationCount(ctx context.Context, orgID string) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM validation_runs
		WHERE org_id=$1 AND status IN ('pending_approval','approved','running')`, orgID).Scan(&n)
	return n, err
}

// ValidationEvents returns the approval/execution timeline.
func (s *Store) ValidationEvents(ctx context.Context, orgID, runID string, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, at, actor, action, from_status, to_status, note, data
		FROM validation_events WHERE run_id=$1 AND ($2='' OR org_id::text=$2)
		ORDER BY id DESC LIMIT $3`, runID, strings.TrimSpace(orgID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var at time.Time
		var actor, action, from, to, note string
		var data []byte
		if err := rows.Scan(&id, &at, &actor, &action, &from, &to, &note, &data); err != nil {
			return nil, err
		}
		var d map[string]any
		_ = json.Unmarshal(data, &d)
		out = append(out, map[string]any{
			"id": id, "at": at, "actor": actor, "action": action,
			"from_status": from, "to_status": to, "note": note, "data": d,
		})
	}
	return out, rows.Err()
}

func (s *Store) insertValidationEventTx(ctx context.Context, tx pgx.Tx, orgID, runID, actor, action, from, to, note string, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO validation_events (run_id, org_id, actor, action, from_status, to_status, note, data)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		runID, orgID, actor, action, from, to, note, data)
	return err
}

func isValidationTerminal(status string) bool {
	switch status {
	case "completed", "failed", "cancelled", "rejected":
		return true
	}
	return false
}

func marshalJSON(v any, empty string) []byte {
	if v == nil {
		return []byte(empty)
	}
	b, err := json.Marshal(v)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return []byte(empty)
	}
	return b
}
