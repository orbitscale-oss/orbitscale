package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

// OrbverifyJob is one agentic verification task owned by an organization.
type OrbverifyJob struct {
	ID           string         `json:"id"`
	OrgID        string         `json:"org_id"`
	ScopeID      string         `json:"scope_id,omitempty"`
	TaskID       string         `json:"task_id"`
	Workspace    string         `json:"-"`
	Name         string         `json:"name"`
	Goal         string         `json:"goal,omitempty"`
	Frameworks   []string       `json:"frameworks"`
	Options      map[string]any `json:"options"`
	Status       string         `json:"status"`
	Phase        string         `json:"phase"`
	LastError    string         `json:"last_error,omitempty"`
	Summary      map[string]any `json:"summary"`
	LastSyncedAt *time.Time     `json:"last_synced_at,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

// OrbverifyFinding is one verified/validated finding produced by Orbitscale Verify.
type OrbverifyFinding struct {
	ID                string         `json:"id"`
	OrgID             string         `json:"org_id"`
	ScopeID           string         `json:"scope_id,omitempty"`
	TaskID            string         `json:"task_id"`
	ExternalID        string         `json:"external_id"`
	CandidateIDs      []string       `json:"candidate_ids"`
	Fingerprint       string         `json:"fingerprint,omitempty"`
	Title             string         `json:"title"`
	Severity          string         `json:"severity"`
	VulnClass         string         `json:"vuln_class"`
	CWE               string         `json:"cwe,omitempty"`
	CVE               string         `json:"cve,omitempty"`
	Repository        string         `json:"repository,omitempty"`
	FilePath          string         `json:"file_path,omitempty"`
	Symbol            string         `json:"symbol,omitempty"`
	Asset             string         `json:"asset,omitempty"`
	URL               string         `json:"url,omitempty"`
	Target            string         `json:"target,omitempty"`
	Route             string         `json:"route,omitempty"`
	Verdict           string         `json:"verdict"`
	Confidence        int            `json:"confidence"`
	EvidenceTier      string         `json:"evidence_tier"`
	CitationsVerified int            `json:"citations_verified"`
	CitationsTotal    int            `json:"citations_total"`
	DowngradedReason  string         `json:"downgraded_reason,omitempty"`
	Rubric            []any          `json:"rubric"`
	ExposureFindingID string         `json:"exposure_finding_id,omitempty"`
	HumanVerdict      string         `json:"human_verdict,omitempty"`
	HumanNote         string         `json:"human_note,omitempty"`
	Summary           string         `json:"summary"`
	AttackerPath      string         `json:"attacker_path"`
	Falsification     string         `json:"falsification"`
	MissingEvidence   string         `json:"missing_evidence"`
	Remediation       string         `json:"remediation"`
	ReportMarkdown    string         `json:"report_markdown"`
	PocMarkdown       string         `json:"poc_markdown"`
	Sources           []any          `json:"sources"`
	Evidence          map[string]any `json:"evidence"`
	Data              map[string]any `json:"data"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

// OrbverifyEvent is one normalized verification activity event.
type OrbverifyEvent struct {
	ID        string         `json:"id"`
	OrgID     string         `json:"org_id"`
	ScopeID   string         `json:"scope_id,omitempty"`
	TaskID    string         `json:"task_id"`
	EventID   string         `json:"event_id"`
	Seq       int64          `json:"seq"`
	At        time.Time      `json:"at"`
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

// OrbverifyUsage is token/cost accounting for one verification task.
type OrbverifyUsage struct {
	ID               string         `json:"id"`
	Framework        string         `json:"framework"`
	OrgID            string         `json:"org_id"`
	ScopeID          string         `json:"scope_id,omitempty"`
	TaskID           string         `json:"task_id"`
	Model            string         `json:"model,omitempty"`
	Requests         int64          `json:"requests"`
	InputTokens      int64          `json:"input_tokens"`
	OutputTokens     int64          `json:"output_tokens"`
	CacheReadTokens  int64          `json:"cache_read_tokens"`
	CacheWriteTokens int64          `json:"cache_write_tokens"`
	TotalTokens      int64          `json:"total_tokens"`
	Turns            int64          `json:"turns"`
	CostUSD          float64        `json:"cost_usd"`
	Data             map[string]any `json:"data"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

const orbverifyJobColumns = `id, org_id, coalesce(scope_id::text,''), task_id, workspace,
	name, goal, frameworks, options, status, phase, last_error, summary,
	last_synced_at, created_at, updated_at`

func orbCleanText(value string) string { return strings.ReplaceAll(value, "\x00", "") }

func orbEncodeJSON(value any, fallback string) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		return []byte(fallback)
	}
	return sanitizeMetisJSON(raw)
}

func scanOrbverifyJob(row interface{ Scan(...any) error }) (*OrbverifyJob, error) {
	var job OrbverifyJob
	var frameworksRaw, optionsRaw, summaryRaw []byte
	if err := row.Scan(&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Workspace,
		&job.Name, &job.Goal, &frameworksRaw, &optionsRaw, &job.Status, &job.Phase,
		&job.LastError, &summaryRaw, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(frameworksRaw, &job.Frameworks)
	job.Options = decodeJSONMap(optionsRaw)
	job.Summary = decodeJSONMap(summaryRaw)
	if job.Frameworks == nil {
		job.Frameworks = []string{}
	}
	return &job, nil
}

func (s *Store) CreateOrbverifyJob(ctx context.Context, orgID, scopeID, taskID, workspace, name, goal string, frameworks []string, options map[string]any) (*OrbverifyJob, error) {
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO orbverify_jobs
			(org_id, scope_id, task_id, workspace, name, goal, frameworks, options, status, phase)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7::jsonb, $8::jsonb, 'queued', 'queued')
		RETURNING `+orbverifyJobColumns,
		orgID, scopeID, orbCleanText(taskID), orbCleanText(workspace), orbCleanText(name), orbCleanText(goal),
		orbEncodeJSON(frameworks, "[]"), orbEncodeJSON(options, "{}"))
	return scanOrbverifyJob(row)
}

func (s *Store) GetOrbverifyJob(ctx context.Context, orgID, taskID string) (*OrbverifyJob, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+orbverifyJobColumns+` FROM orbverify_jobs
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID)
	return scanOrbverifyJob(row)
}

func (s *Store) ListOrbverifyJobs(ctx context.Context, orgID, status string, limit, offset int) ([]OrbverifyJob, int, error) {
	if offset < 0 {
		offset = 0
	}
	status = strings.ToLower(strings.TrimSpace(status))
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM orbverify_jobs WHERE org_id=$1::uuid AND ($2='' OR lower(status)=$2)`, orgID, status).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + orbverifyJobColumns + ` FROM orbverify_jobs
		WHERE org_id=$1::uuid AND ($2='' OR lower(status)=$2)
		ORDER BY created_at DESC, id DESC`
	args := []any{orgID, status}
	if limit > 0 {
		args = append(args, limit)
		query += ` LIMIT $` + intArg(len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		query += ` OFFSET $` + intArg(len(args))
	}
	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]OrbverifyJob, 0)
	for rows.Next() {
		job, scanErr := scanOrbverifyJob(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		out = append(out, *job)
	}
	return out, total, rows.Err()
}

func (s *Store) UpdateOrbverifyJobStatus(ctx context.Context, orgID, taskID, status, phase, lastError string, summary map[string]any) error {
	summaryRaw := orbEncodeJSON(summary, "{}")
	_, err := s.Pool.Exec(ctx, `
		UPDATE orbverify_jobs SET status=$3, phase=$4, last_error=$5,
			summary=CASE WHEN $6::jsonb='{}'::jsonb THEN summary ELSE $6::jsonb END,
			last_synced_at=now(), updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, orbCleanText(status), orbCleanText(phase), orbCleanText(lastError), summaryRaw)
	return err
}

func (s *Store) DeleteOrbverifyJob(ctx context.Context, orgID, taskID string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, table := range []string{"orbverify_events", "orbverify_findings", "orbverify_usage", "orbverify_jobs"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

const orbverifyFindingColumns = `id, org_id, coalesce(scope_id::text,''), task_id, external_id,
	candidate_ids, fingerprint, title, severity, vuln_class, cwe, cve, repository, file_path,
	symbol, asset, url, target, route, verdict, confidence, evidence_tier, citations_verified,
	citations_total, downgraded_reason, rubric, coalesce(exposure_finding_id::text,''),
	human_verdict, human_note, summary, attacker_path, falsification, missing_evidence,
	remediation, report_markdown, poc_markdown, sources, evidence, data, created_at, updated_at`

func scanOrbverifyFinding(row interface{ Scan(...any) error }) (*OrbverifyFinding, error) {
	var f OrbverifyFinding
	var candidateRaw, rubricRaw, sourcesRaw, evidenceRaw, dataRaw []byte
	if err := row.Scan(&f.ID, &f.OrgID, &f.ScopeID, &f.TaskID, &f.ExternalID,
		&candidateRaw, &f.Fingerprint, &f.Title, &f.Severity, &f.VulnClass, &f.CWE, &f.CVE,
		&f.Repository, &f.FilePath, &f.Symbol, &f.Asset, &f.URL, &f.Target, &f.Route,
		&f.Verdict, &f.Confidence, &f.EvidenceTier, &f.CitationsVerified, &f.CitationsTotal,
		&f.DowngradedReason, &rubricRaw, &f.ExposureFindingID, &f.HumanVerdict, &f.HumanNote,
		&f.Summary, &f.AttackerPath, &f.Falsification, &f.MissingEvidence, &f.Remediation,
		&f.ReportMarkdown, &f.PocMarkdown, &sourcesRaw, &evidenceRaw, &dataRaw,
		&f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(candidateRaw, &f.CandidateIDs)
	_ = json.Unmarshal(rubricRaw, &f.Rubric)
	_ = json.Unmarshal(sourcesRaw, &f.Sources)
	f.Evidence = decodeJSONMap(evidenceRaw)
	f.Data = decodeJSONMap(dataRaw)
	if f.CandidateIDs == nil {
		f.CandidateIDs = []string{}
	}
	if f.Rubric == nil {
		f.Rubric = []any{}
	}
	if f.Sources == nil {
		f.Sources = []any{}
	}
	if f.EvidenceTier == "" {
		f.EvidenceTier = "summary_only"
	}
	return &f, nil
}

// UpsertOrbverifyFindings transactionally replaces the task's verified findings,
// pruning stale external_ids from earlier retries while preserving human_verdict,
// human_note, and exposure_finding_id for matching external_ids.
func (s *Store) UpsertOrbverifyFindings(ctx context.Context, orgID, scopeID, taskID string, findings []OrbverifyFinding) (int, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	keepIDs := make([]string, 0, len(findings))
	count := 0
	for _, f := range findings {
		externalID := strings.TrimSpace(f.ExternalID)
		if externalID == "" {
			continue
		}
		keepIDs = append(keepIDs, externalID)
		tier := strings.TrimSpace(f.EvidenceTier)
		if tier == "" {
			tier = "summary_only"
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO orbverify_findings
				(org_id, scope_id, task_id, external_id, candidate_ids, fingerprint, title, severity,
				 vuln_class, cwe, cve, repository, file_path, symbol, asset, url, target, route,
				 verdict, confidence, evidence_tier, citations_verified, citations_total,
				 downgraded_reason, rubric, summary, attacker_path, falsification,
				 missing_evidence, remediation, report_markdown, poc_markdown, sources, evidence, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5::jsonb, $6, $7, $8,
				$9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
				$19, $20, $21, $22, $23, $24, $25::jsonb, $26, $27, $28,
				$29, $30, $31, $32, $33::jsonb, $34::jsonb, $35::jsonb)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
				scope_id=COALESCE(EXCLUDED.scope_id, orbverify_findings.scope_id),
				candidate_ids=EXCLUDED.candidate_ids, fingerprint=EXCLUDED.fingerprint,
				title=EXCLUDED.title, severity=EXCLUDED.severity, vuln_class=EXCLUDED.vuln_class,
				cwe=EXCLUDED.cwe, cve=EXCLUDED.cve, repository=EXCLUDED.repository,
				file_path=EXCLUDED.file_path, symbol=EXCLUDED.symbol, asset=EXCLUDED.asset,
				url=EXCLUDED.url, target=EXCLUDED.target, route=EXCLUDED.route,
				verdict=EXCLUDED.verdict, confidence=EXCLUDED.confidence,
				evidence_tier=EXCLUDED.evidence_tier,
				citations_verified=EXCLUDED.citations_verified,
				citations_total=EXCLUDED.citations_total,
				downgraded_reason=EXCLUDED.downgraded_reason, rubric=EXCLUDED.rubric,
				summary=EXCLUDED.summary, attacker_path=EXCLUDED.attacker_path,
				falsification=EXCLUDED.falsification, missing_evidence=EXCLUDED.missing_evidence,
				remediation=EXCLUDED.remediation, report_markdown=EXCLUDED.report_markdown,
				poc_markdown=EXCLUDED.poc_markdown, sources=EXCLUDED.sources, evidence=EXCLUDED.evidence,
				data=EXCLUDED.data, updated_at=now()`,
			orgID, scopeID, orbCleanText(taskID), orbCleanText(externalID),
			orbEncodeJSON(f.CandidateIDs, "[]"), orbCleanText(f.Fingerprint), orbCleanText(f.Title),
			orbCleanText(f.Severity), orbCleanText(f.VulnClass), orbCleanText(f.CWE), orbCleanText(f.CVE),
			orbCleanText(f.Repository), orbCleanText(f.FilePath), orbCleanText(f.Symbol),
			orbCleanText(f.Asset), orbCleanText(f.URL), orbCleanText(f.Target), orbCleanText(f.Route),
			orbCleanText(f.Verdict), f.Confidence, orbCleanText(tier),
			f.CitationsVerified, f.CitationsTotal, orbCleanText(f.DowngradedReason),
			orbEncodeJSON(f.Rubric, "[]"), orbCleanText(f.Summary), orbCleanText(f.AttackerPath),
			orbCleanText(f.Falsification), orbCleanText(f.MissingEvidence), orbCleanText(f.Remediation),
			orbCleanText(f.ReportMarkdown), orbCleanText(f.PocMarkdown),
			orbEncodeJSON(f.Sources, "[]"), orbEncodeJSON(f.Evidence, "{}"), orbEncodeJSON(f.Data, "{}"))
		if err != nil {
			return count, err
		}
		count++
	}
	if len(keepIDs) == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM orbverify_findings WHERE org_id=$1::uuid AND task_id=$2`, orgID, orbCleanText(taskID)); err != nil {
			return count, err
		}
	} else {
		if _, err := tx.Exec(ctx, `DELETE FROM orbverify_findings WHERE org_id=$1::uuid AND task_id=$2 AND NOT (external_id = ANY($3::text[]))`,
			orgID, orbCleanText(taskID), keepIDs); err != nil {
			return count, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return count, err
	}
	return count, nil
}

// SetOrbverifyFindingExposureID links a verified finding to its canonical exposure_findings row.
func (s *Store) SetOrbverifyFindingExposureID(ctx context.Context, orgID, findingID, exposureID string) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE orbverify_findings SET exposure_finding_id=NULLIF($3,'')::uuid, updated_at=now()
		WHERE org_id=$1::uuid AND id=$2::uuid`, orgID, findingID, strings.TrimSpace(exposureID))
	return err
}

// AdjudicateOrbverifyFinding records a human operator's agreement or verdict override.
func (s *Store) AdjudicateOrbverifyFinding(ctx context.Context, orgID, taskID, id, humanVerdict, humanNote string) (*OrbverifyFinding, error) {
	row := s.Pool.QueryRow(ctx, `
		UPDATE orbverify_findings
		SET human_verdict=$4, human_note=$5, updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2 AND (external_id=$3 OR id::text=$3)
		RETURNING `+orbverifyFindingColumns,
		orgID, taskID, id, orbCleanText(strings.TrimSpace(humanVerdict)), orbCleanText(strings.TrimSpace(humanNote)))
	return scanOrbverifyFinding(row)
}

func (s *Store) ListOrbverifyFindings(ctx context.Context, orgID, taskID string, limit, offset int) ([]OrbverifyFinding, int, error) {
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM orbverify_findings WHERE org_id=$1::uuid AND ($2='' OR task_id=$2)`, orgID, strings.TrimSpace(taskID)).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + orbverifyFindingColumns + ` FROM orbverify_findings
		WHERE org_id=$1::uuid AND ($2='' OR task_id=$2)
		ORDER BY CASE lower(severity) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
			updated_at DESC, id DESC`
	args := []any{orgID, strings.TrimSpace(taskID)}
	if limit > 0 {
		args = append(args, limit)
		query += ` LIMIT $` + intArg(len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		query += ` OFFSET $` + intArg(len(args))
	}
	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]OrbverifyFinding, 0)
	for rows.Next() {
		f, scanErr := scanOrbverifyFinding(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		out = append(out, *f)
	}
	return out, total, rows.Err()
}

func (s *Store) GetOrbverifyFinding(ctx context.Context, orgID, taskID, id string) (*OrbverifyFinding, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+orbverifyFindingColumns+` FROM orbverify_findings
		WHERE org_id=$1::uuid AND task_id=$2 AND (external_id=$3 OR id::text=$3) LIMIT 1`, orgID, taskID, id)
	return scanOrbverifyFinding(row)
}

func (s *Store) AppendOrbverifyEvent(ctx context.Context, event OrbverifyEvent) error {
	if strings.TrimSpace(event.EventID) == "" {
		event.EventID = "evt-" + uuid.NewString()
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize per-task seq assignment on the parent job row so concurrent
	// event callbacks never collide on sequence numbers.
	_, _ = tx.Exec(ctx, `SELECT 1 FROM orbverify_jobs WHERE org_id=$1::uuid AND task_id=$2 FOR NO KEY UPDATE`, event.OrgID, event.TaskID)
	seq := event.Seq
	if seq <= 0 {
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(seq),0)+1 FROM orbverify_events WHERE org_id=$1::uuid AND task_id=$2`, event.OrgID, event.TaskID).Scan(&seq); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO orbverify_events
			(org_id, scope_id, task_id, event_id, seq, at, session, worker, kind, label, tool, message, is_error, data)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::jsonb)
		ON CONFLICT (org_id, task_id, event_id) DO NOTHING`,
		event.OrgID, event.ScopeID, orbCleanText(event.TaskID), orbCleanText(event.EventID), seq, event.At,
		orbCleanText(event.Session), orbCleanText(event.Worker), orbCleanText(event.Kind),
		orbCleanText(event.Label), orbCleanText(event.Tool), orbCleanText(event.Message), event.IsError,
		orbEncodeJSON(event.Data, "{}")); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ListOrbverifyEvents(ctx context.Context, orgID, taskID string, limit, offset int) ([]OrbverifyEvent, int, error) {
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM orbverify_events WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT id, org_id, coalesce(scope_id::text,''), task_id, event_id, seq, at,
		session, worker, kind, label, tool, message, is_error, data, imported_at
		FROM orbverify_events WHERE org_id=$1::uuid AND task_id=$2 ORDER BY seq, at, imported_at`
	args := []any{orgID, taskID}
	if limit > 0 {
		args = append(args, limit)
		query += ` LIMIT $` + intArg(len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		query += ` OFFSET $` + intArg(len(args))
	}
	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]OrbverifyEvent, 0)
	for rows.Next() {
		var e OrbverifyEvent
		var dataRaw []byte
		if scanErr := rows.Scan(&e.ID, &e.OrgID, &e.ScopeID, &e.TaskID, &e.EventID, &e.Seq, &e.At,
			&e.Session, &e.Worker, &e.Kind, &e.Label, &e.Tool, &e.Message, &e.IsError, &dataRaw, &e.CreatedAt); scanErr != nil {
			return nil, 0, scanErr
		}
		e.Data = decodeJSONMap(dataRaw)
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (s *Store) UpsertOrbverifyUsage(ctx context.Context, usage OrbverifyUsage) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO orbverify_usage
			(org_id, scope_id, task_id, model, requests, input_tokens, output_tokens,
			 cache_read_tokens, cache_write_tokens, total_tokens, turns, cost_usd, data)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)
		ON CONFLICT (org_id, task_id) DO UPDATE SET
			model=EXCLUDED.model, requests=EXCLUDED.requests, input_tokens=EXCLUDED.input_tokens,
			output_tokens=EXCLUDED.output_tokens, cache_read_tokens=EXCLUDED.cache_read_tokens,
			cache_write_tokens=EXCLUDED.cache_write_tokens, total_tokens=EXCLUDED.total_tokens,
			turns=EXCLUDED.turns, cost_usd=EXCLUDED.cost_usd, data=EXCLUDED.data, updated_at=now()`,
		usage.OrgID, usage.ScopeID, orbCleanText(usage.TaskID), orbCleanText(usage.Model),
		usage.Requests, usage.InputTokens, usage.OutputTokens, usage.CacheReadTokens,
		usage.CacheWriteTokens, usage.TotalTokens, usage.Turns, usage.CostUSD,
		orbEncodeJSON(usage.Data, "{}"))
	return err
}

func (s *Store) GetOrbverifyUsage(ctx context.Context, orgID, taskID string) (*OrbverifyUsage, error) {
	var u OrbverifyUsage
	var dataRaw []byte
	err := s.Pool.QueryRow(ctx, `SELECT id, framework, org_id, coalesce(scope_id::text,''), task_id,
		model, requests, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
		total_tokens, turns, cost_usd, data, created_at, updated_at
		FROM orbverify_usage WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID).
		Scan(&u.ID, &u.Framework, &u.OrgID, &u.ScopeID, &u.TaskID, &u.Model, &u.Requests,
			&u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens,
			&u.TotalTokens, &u.Turns, &u.CostUSD, &dataRaw, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.Data = decodeJSONMap(dataRaw)
	return &u, nil
}
