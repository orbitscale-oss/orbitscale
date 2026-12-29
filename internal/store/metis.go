package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	metisfw "github.com/orbitscale-oss/orbitscale/internal/metis"
)

// MetisJob links one Orbitscale organization/scope to one preserved Metis
// workspace and repository.
type MetisJob struct {
	ID            string         `json:"id"`
	OrgID         string         `json:"org_id"`
	ScopeID       string         `json:"scope_id,omitempty"`
	TaskID        string         `json:"task_id"`
	Workspace     string         `json:"-"`
	Name          string         `json:"name"`
	Repository    string         `json:"repository"`
	Goal          string         `json:"goal"`
	Command       string         `json:"command"`
	Status        string         `json:"status"`
	Phase         string         `json:"phase"`
	LastError     string         `json:"last_error,omitempty"`
	Options       map[string]any `json:"options"`
	ResultSummary map[string]any `json:"result_summary,omitempty"`
	LastSyncedAt  *time.Time     `json:"last_synced_at,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

// MetisFinding is one imported normalized Metis finding.
type MetisFinding struct {
	ID             string         `json:"id"`
	OrgID          string         `json:"org_id"`
	ScopeID        string         `json:"scope_id,omitempty"`
	TaskID         string         `json:"task_id"`
	ExternalID     string         `json:"external_id"`
	Title          string         `json:"title"`
	Name           string         `json:"name"`
	VulnClass      string         `json:"vuln_class"`
	CWE            string         `json:"cwe,omitempty"`
	Severity       string         `json:"severity"`
	Status         string         `json:"status"`
	Confidence     string         `json:"confidence,omitempty"`
	Summary        string         `json:"summary"`
	Evidence       string         `json:"evidence"`
	Recommendation string         `json:"recommendation"`
	FilePath       string         `json:"file_path"`
	LineNumbers    []int          `json:"line_numbers,omitempty"`
	Verification   string         `json:"verification,omitempty"`
	Data           map[string]any `json:"data,omitempty"`
	FirstSeen      time.Time      `json:"first_seen"`
	LastSeen       time.Time      `json:"last_seen"`
}

// MetisAsset is one imported Metis task asset (source file/repository).
type MetisAsset struct {
	ID         string         `json:"id"`
	OrgID      string         `json:"org_id"`
	ScopeID    string         `json:"scope_id,omitempty"`
	TaskID     string         `json:"task_id"`
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Path       string         `json:"path,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
}

// MetisUsage is imported per-task token accounting.
type MetisUsage struct {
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
	FilesAnalyzed    int            `json:"files_analyzed"`
	Candidates       int            `json:"candidates"`
	Data             map[string]any `json:"data"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

// MetisEvent is one imported normalized activity/trace event.
type MetisEvent struct {
	ID         string         `json:"id"`
	OrgID      string         `json:"org_id"`
	ScopeID    string         `json:"scope_id,omitempty"`
	TaskID     string         `json:"task_id"`
	ExternalID string         `json:"external_id"`
	Session    string         `json:"session"`
	Kind       string         `json:"kind"`
	Label      string         `json:"label"`
	Tool       string         `json:"tool,omitempty"`
	Message    string         `json:"message"`
	IsError    bool           `json:"is_error"`
	At         *time.Time     `json:"at,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	ImportedAt time.Time      `json:"imported_at"`
}

// MetisArtifact is one imported workspace output/log/trace artifact.
type MetisArtifact struct {
	ID          string         `json:"id"`
	OrgID       string         `json:"org_id"`
	ScopeID     string         `json:"scope_id,omitempty"`
	TaskID      string         `json:"task_id"`
	Kind        string         `json:"kind"`
	Name        string         `json:"name"`
	Path        string         `json:"path"`
	ContentType string         `json:"content_type"`
	SizeBytes   int64          `json:"size_bytes"`
	ModifiedAt  *time.Time     `json:"modified_at,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
	ImportedAt  time.Time      `json:"imported_at"`
}

// MetisReport is one imported report artifact.
type MetisReport struct {
	ID          string         `json:"id"`
	OrgID       string         `json:"org_id"`
	ScopeID     string         `json:"scope_id,omitempty"`
	TaskID      string         `json:"task_id"`
	Name        string         `json:"name"`
	Path        string         `json:"path"`
	Format      string         `json:"format"`
	ContentType string         `json:"content_type"`
	SizeBytes   int64          `json:"size_bytes"`
	ModifiedAt  *time.Time     `json:"modified_at,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
	ImportedAt  time.Time      `json:"imported_at"`
}

const metisJobColumns = `id, org_id, coalesce(scope_id::text,''), task_id, workspace,
	name, repository, goal, command, status, phase, last_error, options,
	result_summary, last_synced_at, created_at, updated_at`

func scanMetisJob(row interface{ Scan(...any) error }) (*MetisJob, error) {
	var job MetisJob
	var optionsRaw, summaryRaw []byte
	err := row.Scan(&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Workspace,
		&job.Name, &job.Repository, &job.Goal, &job.Command, &job.Status, &job.Phase,
		&job.LastError, &optionsRaw, &summaryRaw, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt)
	if err != nil {
		return nil, err
	}
	job.Options = decodeJSONMap(optionsRaw)
	job.ResultSummary = decodeJSONMap(summaryRaw)
	return &job, nil
}

func sanitizeMetisJSONValue(value any) any {
	switch typed := value.(type) {
	case string:
		return strings.ReplaceAll(typed, "\x00", "")
	case []any:
		for i, item := range typed {
			typed[i] = sanitizeMetisJSONValue(item)
		}
		return typed
	case map[string]any:
		for key, item := range typed {
			if strings.ContainsRune(key, '\x00') {
				delete(typed, key)
				key = strings.ReplaceAll(key, "\x00", "")
			}
			typed[key] = sanitizeMetisJSONValue(item)
		}
		return typed
	default:
		return value
	}
}

func sanitizeMetisJSON(raw []byte) []byte {
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return raw
	}
	cleaned, err := json.Marshal(sanitizeMetisJSONValue(generic))
	if err != nil {
		return raw
	}
	return cleaned
}

func cleanMetisText(value string) string {
	return strings.ReplaceAll(value, "\x00", "")
}

func encodeJSONMap(value map[string]any) []byte {
	if value == nil {
		value = map[string]any{}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return []byte("{}")
	}
	return sanitizeMetisJSON(raw)
}

func (s *Store) CreateMetisJob(ctx context.Context, orgID, scopeID, taskID, workspace, name, repository, goal, command string, options map[string]any) (*MetisJob, error) {
	workspace = cleanMetisText(workspace)
	name = cleanMetisText(name)
	repository = cleanMetisText(repository)
	goal = cleanMetisText(goal)
	command = cleanMetisText(command)
	if strings.TrimSpace(command) == "" {
		command = "review_code"
	}
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO metis_jobs
			(org_id, scope_id, task_id, workspace, name, repository, goal, command, status, phase, options)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, 'queued', 'queued', $9::jsonb)
		RETURNING `+metisJobColumns,
		orgID, scopeID, taskID, workspace, name, repository, goal, command, encodeJSONMap(options))
	return scanMetisJob(row)
}

func (s *Store) GetMetisJob(ctx context.Context, orgID, taskID string) (*MetisJob, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+metisJobColumns+` FROM metis_jobs
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID)
	return scanMetisJob(row)
}

func (s *Store) ListMetisJobs(ctx context.Context, orgID, status string, limit, offset int) ([]MetisJob, int, error) {
	if offset < 0 {
		offset = 0
	}
	status = strings.ToLower(strings.TrimSpace(status))
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM metis_jobs WHERE org_id=$1::uuid
		  AND ($2='' OR lower(status)=$2)`, orgID, status).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + metisJobColumns + ` FROM metis_jobs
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
	out := make([]MetisJob, 0)
	for rows.Next() {
		job, err := scanMetisJob(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *job)
	}
	return out, total, rows.Err()
}

func intArg(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	digits := make([]byte, 0, 4)
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func (s *Store) UpdateMetisJobStatus(ctx context.Context, orgID, taskID, status, phase, lastError string, summary map[string]any) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE metis_jobs
		SET status=$3, phase=$4, last_error=$5, result_summary=$6::jsonb,
		    last_synced_at=now(), updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, strings.ToLower(strings.TrimSpace(status)), strings.TrimSpace(phase),
		lastError, encodeJSONMap(summary))
	return err
}

func (s *Store) UpdateMetisJobLaunch(ctx context.Context, orgID, taskID, workspace, name, repository, goal, command string, options map[string]any) error {
	if strings.TrimSpace(command) == "" {
		command = "review_code"
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE metis_jobs
		SET workspace=$3, name=$4, repository=$5, goal=$6, command=$7,
		    options=$8::jsonb, updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, workspace, name, repository, goal, command, encodeJSONMap(options))
	return err
}

func (s *Store) DeleteMetisJob(ctx context.Context, orgID, taskID string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, table := range []string{
		"metis_findings", "metis_assets", "metis_usage", "metis_events",
		"metis_artifacts", "metis_reports",
	} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM metis_jobs WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func metisFindingClean(finding metisfw.Finding) metisfw.Finding {
	finding.ExternalID = cleanMetisText(finding.ExternalID)
	finding.ID = cleanMetisText(finding.ID)
	finding.Title = cleanMetisText(finding.Title)
	finding.Name = cleanMetisText(finding.Name)
	finding.VulnClass = cleanMetisText(finding.VulnClass)
	finding.CWE = cleanMetisText(finding.CWE)
	finding.Severity = cleanMetisText(finding.Severity)
	finding.Status = cleanMetisText(finding.Status)
	finding.Confidence = cleanMetisText(finding.Confidence)
	finding.Summary = cleanMetisText(finding.Summary)
	finding.Evidence = cleanMetisText(finding.Evidence)
	finding.Recommendation = cleanMetisText(finding.Recommendation)
	finding.FilePath = cleanMetisText(finding.FilePath)
	finding.Verification = cleanMetisText(finding.Verification)
	return finding
}

func (s *Store) UpsertMetisFindings(ctx context.Context, orgID, scopeID, taskID string, findings []metisfw.Finding) (int, error) {
	if len(findings) == 0 {
		return 0, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	count := 0
	for _, finding := range findings {
		finding = metisFindingClean(finding)
		externalID := strings.TrimSpace(firstNonEmptyString(finding.ExternalID, finding.ID))
		if externalID == "" {
			continue
		}
		lines, _ := json.Marshal(finding.LineNumbers)
		if finding.LineNumbers == nil {
			lines = []byte("[]")
		}
		data := encodeJSONMap(finding.Data)
		_, err := tx.Exec(ctx, `
			INSERT INTO metis_findings
				(org_id, scope_id, task_id, external_id, title, vuln_class, cwe, severity,
				 status, confidence, summary, evidence, recommendation, file_path,
				 line_numbers, verification, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10,
			        $11, $12, $13, $14, $15::jsonb, $16, $17::jsonb)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
				title=EXCLUDED.title, vuln_class=EXCLUDED.vuln_class, cwe=EXCLUDED.cwe,
				severity=EXCLUDED.severity, status=EXCLUDED.status,
				confidence=EXCLUDED.confidence, summary=EXCLUDED.summary,
				evidence=EXCLUDED.evidence, recommendation=EXCLUDED.recommendation,
				file_path=EXCLUDED.file_path, line_numbers=EXCLUDED.line_numbers,
				verification=EXCLUDED.verification, data=EXCLUDED.data,
				last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, externalID,
			firstNonEmptyString(finding.Title, finding.Name), finding.VulnClass, finding.CWE,
			finding.Severity, firstNonEmptyString(finding.Status, "reported"),
			finding.Confidence, finding.Summary, finding.Evidence, finding.Recommendation,
			finding.FilePath, string(lines), finding.Verification, string(data))
		if err != nil {
			return count, err
		}
		count++
	}
	if err := tx.Commit(ctx); err != nil {
		return count, err
	}
	return count, nil
}

func (s *Store) ListMetisFindings(ctx context.Context, orgID, taskID, severity string, limit, offset int) ([]MetisFinding, int, error) {
	if offset < 0 {
		offset = 0
	}
	taskID = strings.TrimSpace(taskID)
	severity = strings.ToLower(strings.TrimSpace(severity))
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM metis_findings WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR lower(severity)=$3)`,
		orgID, taskID, severity).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id,
		title, vuln_class, cwe, severity, status, confidence, summary, evidence,
		recommendation, file_path, line_numbers, verification, data, first_seen, last_seen
		FROM metis_findings WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR lower(severity)=$3)
		ORDER BY last_seen DESC, id DESC`
	args := []any{orgID, taskID, severity}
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
	out := make([]MetisFinding, 0)
	for rows.Next() {
		var finding MetisFinding
		var linesRaw, dataRaw []byte
		if err := rows.Scan(&finding.ID, &finding.OrgID, &finding.ScopeID, &finding.TaskID,
			&finding.ExternalID, &finding.Title, &finding.VulnClass, &finding.CWE,
			&finding.Severity, &finding.Status, &finding.Confidence, &finding.Summary,
			&finding.Evidence, &finding.Recommendation, &finding.FilePath, &linesRaw,
			&finding.Verification, &dataRaw, &finding.FirstSeen, &finding.LastSeen); err != nil {
			return nil, 0, err
		}
		finding.Name = finding.Title
		_ = json.Unmarshal(linesRaw, &finding.LineNumbers)
		finding.Data = decodeJSONMap(dataRaw)
		out = append(out, finding)
	}
	return out, total, rows.Err()
}

func (s *Store) UpsertMetisAssets(ctx context.Context, orgID, scopeID, taskID string, assets []metisfw.Asset) (int, error) {
	if len(assets) == 0 {
		return 0, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	count := 0
	for _, asset := range assets {
		asset.ExternalID = cleanMetisText(asset.ExternalID)
		asset.ID = cleanMetisText(asset.ID)
		asset.Type = cleanMetisText(asset.Type)
		asset.Value = cleanMetisText(asset.Value)
		asset.Path = cleanMetisText(asset.Path)
		externalID := strings.TrimSpace(firstNonEmptyString(asset.ExternalID, asset.ID))
		if externalID == "" {
			continue
		}
		data := encodeJSONMap(asset.Data)
		_, err := tx.Exec(ctx, `
			INSERT INTO metis_assets
				(org_id, scope_id, task_id, external_id, type, value, path, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8::jsonb)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
				type=EXCLUDED.type, value=EXCLUDED.value, path=EXCLUDED.path,
				data=EXCLUDED.data, last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, externalID, firstNonEmptyString(asset.Type, "source_file"),
			asset.Value, asset.Path, string(data))
		if err != nil {
			return count, err
		}
		count++
	}
	if err := tx.Commit(ctx); err != nil {
		return count, err
	}
	return count, nil
}

func (s *Store) ListMetisAssets(ctx context.Context, orgID, taskID, typ string, limit, offset int) ([]MetisAsset, int, error) {
	if offset < 0 {
		offset = 0
	}
	taskID = strings.TrimSpace(taskID)
	typ = strings.TrimSpace(typ)
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM metis_assets WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR lower(type)=lower($3))`, orgID, taskID, typ).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id,
		type, value, path, data, first_seen, last_seen
		FROM metis_assets WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR lower(type)=lower($3))
		ORDER BY last_seen DESC, id DESC`
	args := []any{orgID, taskID, typ}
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
	out := make([]MetisAsset, 0)
	for rows.Next() {
		var asset MetisAsset
		var dataRaw []byte
		if err := rows.Scan(&asset.ID, &asset.OrgID, &asset.ScopeID, &asset.TaskID,
			&asset.ExternalID, &asset.Type, &asset.Value, &asset.Path, &dataRaw,
			&asset.FirstSeen, &asset.LastSeen); err != nil {
			return nil, 0, err
		}
		asset.Data = decodeJSONMap(dataRaw)
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

func (s *Store) UpsertMetisUsage(ctx context.Context, orgID, scopeID, taskID, model string, usage metisfw.Usage) error {
	model = cleanMetisText(model)
	data := map[string]any{
		"models": usage.Models,
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO metis_usage
			(framework, org_id, scope_id, task_id, model, requests, input_tokens,
			 output_tokens, cache_read_tokens, cache_write_tokens, total_tokens,
			 turns, cost_usd, files_analyzed, candidates, data)
		VALUES ('metis', $1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8,
		        $9, $10, $11, $12, $13, $14, $15::jsonb)
		ON CONFLICT (org_id, task_id) DO UPDATE SET
			model=EXCLUDED.model, requests=EXCLUDED.requests,
			input_tokens=EXCLUDED.input_tokens, output_tokens=EXCLUDED.output_tokens,
			cache_read_tokens=EXCLUDED.cache_read_tokens,
			cache_write_tokens=EXCLUDED.cache_write_tokens,
			total_tokens=EXCLUDED.total_tokens, turns=EXCLUDED.turns,
			cost_usd=EXCLUDED.cost_usd, files_analyzed=EXCLUDED.files_analyzed,
			candidates=EXCLUDED.candidates, data=EXCLUDED.data, updated_at=now()`,
		orgID, scopeID, taskID, model, usage.Requests, usage.InputTokens,
		usage.OutputTokens, usage.CacheReadTokens, usage.CacheWriteTokens,
		usage.TotalTokens, usage.Turns, usage.CostUSD, usage.FilesAnalyzed,
		usage.Candidates, string(encodeJSONMap(data)))
	return err
}

const metisUsageColumns = `id, framework, org_id, coalesce(scope_id::text,''), task_id,
	model, requests, input_tokens, output_tokens, cache_read_tokens,
	cache_write_tokens, total_tokens, turns, cost_usd, files_analyzed,
	candidates, data, created_at, updated_at`

func scanMetisUsage(row interface{ Scan(...any) error }) (*MetisUsage, error) {
	var usage MetisUsage
	var dataRaw []byte
	err := row.Scan(&usage.ID, &usage.Framework, &usage.OrgID, &usage.ScopeID, &usage.TaskID,
		&usage.Model, &usage.Requests, &usage.InputTokens, &usage.OutputTokens,
		&usage.CacheReadTokens, &usage.CacheWriteTokens, &usage.TotalTokens,
		&usage.Turns, &usage.CostUSD, &usage.FilesAnalyzed, &usage.Candidates,
		&dataRaw, &usage.CreatedAt, &usage.UpdatedAt)
	if err != nil {
		return nil, err
	}
	usage.Data = decodeJSONMap(dataRaw)
	return &usage, nil
}

func (s *Store) GetMetisUsage(ctx context.Context, orgID, taskID string) (*MetisUsage, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+metisUsageColumns+` FROM metis_usage
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID)
	return scanMetisUsage(row)
}

func (s *Store) ListMetisUsage(ctx context.Context, orgID, taskID string, limit, offset int) ([]MetisUsage, int, error) {
	if offset < 0 {
		offset = 0
	}
	taskID = strings.TrimSpace(taskID)
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM metis_usage WHERE org_id=$1::uuid
		AND ($2='' OR task_id=$2)`, orgID, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + metisUsageColumns + ` FROM metis_usage
		WHERE org_id=$1::uuid AND ($2='' OR task_id=$2)
		ORDER BY updated_at DESC, id DESC`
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
	out := make([]MetisUsage, 0)
	for rows.Next() {
		usage, err := scanMetisUsage(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *usage)
	}
	return out, total, rows.Err()
}

func parseMetisTime(value string) *time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05.999999-07", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			t := parsed.UTC()
			return &t
		}
	}
	return nil
}

func (s *Store) UpsertMetisEvents(ctx context.Context, orgID, scopeID, taskID string, events []metisfw.Event) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	count := 0
	for _, event := range events {
		externalID := strings.TrimSpace(event.ID)
		if externalID == "" {
			continue
		}
		var at any
		if parsed := parseMetisTime(event.At); parsed != nil {
			at = *parsed
		}
		data := encodeJSONMap(event.Data)
		_, err := tx.Exec(ctx, `
			INSERT INTO metis_events
				(org_id, scope_id, task_id, external_id, session, kind, label, tool,
				 message, is_error, at, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
				session=EXCLUDED.session, kind=EXCLUDED.kind, label=EXCLUDED.label,
				tool=EXCLUDED.tool, message=EXCLUDED.message, is_error=EXCLUDED.is_error,
				at=EXCLUDED.at, data=EXCLUDED.data, imported_at=now()`,
			orgID, scopeID, taskID, externalID, event.Session,
			firstNonEmptyString(event.Kind, "text"), event.Label, event.Tool,
			event.Message, event.IsError, at, string(data))
		if err != nil {
			return count, err
		}
		count++
	}
	if err := tx.Commit(ctx); err != nil {
		return count, err
	}
	return count, nil
}

func (s *Store) ListMetisEvents(ctx context.Context, orgID, taskID string, limit, offset int) ([]MetisEvent, int, error) {
	if offset < 0 {
		offset = 0
	}
	taskID = strings.TrimSpace(taskID)
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM metis_events WHERE org_id=$1::uuid
		AND ($2='' OR task_id=$2)`, orgID, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id,
		session, kind, label, tool, message, is_error, at, data, imported_at
		FROM metis_events WHERE org_id=$1::uuid AND ($2='' OR task_id=$2)
		ORDER BY imported_at ASC, id ASC`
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
	out := make([]MetisEvent, 0)
	for rows.Next() {
		var event MetisEvent
		var dataRaw []byte
		if err := rows.Scan(&event.ID, &event.OrgID, &event.ScopeID, &event.TaskID,
			&event.ExternalID, &event.Session, &event.Kind, &event.Label, &event.Tool,
			&event.Message, &event.IsError, &event.At, &dataRaw, &event.ImportedAt); err != nil {
			return nil, 0, err
		}
		event.Data = decodeJSONMap(dataRaw)
		out = append(out, event)
	}
	return out, total, rows.Err()
}

func (s *Store) UpsertMetisArtifacts(ctx context.Context, orgID, scopeID, taskID string, artifacts []metisfw.Artifact) (int, error) {
	if len(artifacts) == 0 {
		return 0, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	count := 0
	for _, artifact := range artifacts {
		path := strings.TrimSpace(artifact.Path)
		if path == "" {
			continue
		}
		var modified any
		if parsed := parseMetisTime(artifact.ModifiedAt); parsed != nil {
			modified = *parsed
		}
		data := encodeJSONMap(map[string]any{"name": artifact.Name})
		_, err := tx.Exec(ctx, `
			INSERT INTO metis_artifacts
				(org_id, scope_id, task_id, kind, name, path, content_type,
				 size_bytes, modified_at, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
			ON CONFLICT (org_id, task_id, path) DO UPDATE SET
				kind=EXCLUDED.kind, name=EXCLUDED.name, content_type=EXCLUDED.content_type,
				size_bytes=EXCLUDED.size_bytes, modified_at=EXCLUDED.modified_at,
				data=EXCLUDED.data, imported_at=now()`,
			orgID, scopeID, taskID, firstNonEmptyString(artifact.Kind, "artifact"),
			artifact.Name, path, artifact.ContentType, artifact.Size,
			modified, string(data))
		if err != nil {
			return count, err
		}
		count++
	}
	if err := tx.Commit(ctx); err != nil {
		return count, err
	}
	return count, nil
}

func (s *Store) ListMetisArtifacts(ctx context.Context, orgID, taskID, kind string, limit, offset int) ([]MetisArtifact, int, error) {
	if offset < 0 {
		offset = 0
	}
	taskID = strings.TrimSpace(taskID)
	kind = strings.TrimSpace(kind)
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM metis_artifacts WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR kind=$3)`, orgID, taskID, kind).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT id, org_id, coalesce(scope_id::text,''), task_id, kind, name,
		path, content_type, size_bytes, modified_at, data, imported_at
		FROM metis_artifacts WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR kind=$3)
		ORDER BY imported_at DESC, id DESC`
	args := []any{orgID, taskID, kind}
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
	out := make([]MetisArtifact, 0)
	for rows.Next() {
		var artifact MetisArtifact
		var dataRaw []byte
		if err := rows.Scan(&artifact.ID, &artifact.OrgID, &artifact.ScopeID,
			&artifact.TaskID, &artifact.Kind, &artifact.Name, &artifact.Path,
			&artifact.ContentType, &artifact.SizeBytes, &artifact.ModifiedAt,
			&dataRaw, &artifact.ImportedAt); err != nil {
			return nil, 0, err
		}
		artifact.Data = decodeJSONMap(dataRaw)
		out = append(out, artifact)
	}
	return out, total, rows.Err()
}

func (s *Store) UpsertMetisReports(ctx context.Context, orgID, scopeID, taskID string, reports []metisfw.Artifact) (int, error) {
	if len(reports) == 0 {
		return 0, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	count := 0
	for _, report := range reports {
		path := strings.TrimSpace(report.Path)
		if path == "" {
			continue
		}
		ext := strings.TrimPrefix(strings.ToLower(pathExt(path)), ".")
		var modified any
		if parsed := parseMetisTime(report.ModifiedAt); parsed != nil {
			modified = *parsed
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO metis_reports
				(org_id, scope_id, task_id, name, path, format, content_type,
				 size_bytes, modified_at, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
			ON CONFLICT (org_id, task_id, path) DO UPDATE SET
				name=EXCLUDED.name, format=EXCLUDED.format,
				content_type=EXCLUDED.content_type, size_bytes=EXCLUDED.size_bytes,
				modified_at=EXCLUDED.modified_at, data=EXCLUDED.data, imported_at=now()`,
			orgID, scopeID, taskID, report.Name, path, ext, report.ContentType,
			report.Size, modified, string(encodeJSONMap(map[string]any{"kind": report.Kind})))
		if err != nil {
			return count, err
		}
		count++
	}
	if err := tx.Commit(ctx); err != nil {
		return count, err
	}
	return count, nil
}

func pathExt(path string) string {
	index := strings.LastIndex(path, ".")
	if index <= strings.LastIndex(path, "/") {
		return ""
	}
	return path[index:]
}

func (s *Store) ListMetisReports(ctx context.Context, orgID, taskID string, limit, offset int) ([]MetisReport, int, error) {
	if offset < 0 {
		offset = 0
	}
	taskID = strings.TrimSpace(taskID)
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM metis_reports WHERE org_id=$1::uuid
		AND ($2='' OR task_id=$2)`, orgID, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT id, org_id, coalesce(scope_id::text,''), task_id, name, path,
		format, content_type, size_bytes, modified_at, data, imported_at
		FROM metis_reports WHERE org_id=$1::uuid AND ($2='' OR task_id=$2)
		ORDER BY imported_at DESC, id DESC`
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
	out := make([]MetisReport, 0)
	for rows.Next() {
		var report MetisReport
		var dataRaw []byte
		if err := rows.Scan(&report.ID, &report.OrgID, &report.ScopeID, &report.TaskID,
			&report.Name, &report.Path, &report.Format, &report.ContentType,
			&report.SizeBytes, &report.ModifiedAt, &dataRaw, &report.ImportedAt); err != nil {
			return nil, 0, err
		}
		report.Data = decodeJSONMap(dataRaw)
		out = append(out, report)
	}
	return out, total, rows.Err()
}
