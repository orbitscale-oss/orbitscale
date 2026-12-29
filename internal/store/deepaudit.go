package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// DeepauditRepository links one upstream DeepAudit project to a tenant/scope.
type DeepauditRepository struct {
	ID            string         `json:"id"`
	OrgID         string         `json:"org_id"`
	ScopeID       string         `json:"scope_id,omitempty"`
	ProjectID     string         `json:"project_id"`
	Name          string         `json:"name"`
	RepositoryURL string         `json:"repository_url,omitempty"`
	SourceType    string         `json:"source_type"`
	DefaultBranch string         `json:"default_branch,omitempty"`
	Description   string         `json:"description,omitempty"`
	Data          map[string]any `json:"data"`
	LastSyncedAt  *time.Time     `json:"last_synced_at,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

// DeepauditJob links one Orbitscale scope/repository to one upstream DeepAudit
// agent audit task.
type DeepauditJob struct {
	ID            string         `json:"id"`
	OrgID         string         `json:"org_id"`
	ScopeID       string         `json:"scope_id,omitempty"`
	ProjectID     string         `json:"project_id,omitempty"`
	RepositoryID  string         `json:"repository_id,omitempty"`
	Repository    string         `json:"repository,omitempty"`
	TaskID        string         `json:"task_id"`
	Name          string         `json:"name"`
	Description   string         `json:"description,omitempty"`
	Options       map[string]any `json:"options"`
	Status        string         `json:"status"`
	Error         string         `json:"error,omitempty"`
	Summary       map[string]any `json:"summary"`
	FindingCounts map[string]int `json:"finding_counts,omitempty"`
	LastSyncedAt  *time.Time     `json:"last_synced_at,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

// DeepauditJobInput is the creation payload persisted with a job.
type DeepauditJobInput struct {
	ProjectID    string
	RepositoryID string
	Repository   string
	TaskID       string
	Name         string
	Description  string
	Options      map[string]any
	Status       string
}

// DeepauditJobUpdate is a partial status/summary update.
type DeepauditJobUpdate struct {
	Status      *string
	Error       *string
	Summary     map[string]any
	Options     map[string]any
	Name        *string
	Description *string
	ProjectID   *string
	Repository  *string
	Synced      bool
}

// DeepauditAsset is one imported code asset (repository file or project path).
type DeepauditAsset struct {
	ID         string         `json:"id"`
	OrgID      string         `json:"org_id"`
	ScopeID    string         `json:"scope_id,omitempty"`
	TaskID     string         `json:"task_id"`
	ProjectID  string         `json:"project_id,omitempty"`
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Path       string         `json:"path,omitempty"`
	Data       map[string]any `json:"data"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
}

// DeepauditFinding is one imported upstream agent finding.
type DeepauditFinding struct {
	ID                string         `json:"id"`
	OrgID             string         `json:"org_id"`
	ScopeID           string         `json:"scope_id,omitempty"`
	TaskID            string         `json:"task_id"`
	ProjectID         string         `json:"project_id,omitempty"`
	ExternalID        string         `json:"external_id"`
	VulnerabilityType string         `json:"vulnerability_type"`
	Title             string         `json:"title"`
	Severity          string         `json:"severity"`
	Status            string         `json:"status"`
	FilePath          string         `json:"file_path,omitempty"`
	LineStart         *int           `json:"line_start,omitempty"`
	LineEnd           *int           `json:"line_end,omitempty"`
	Summary           string         `json:"summary,omitempty"`
	Evidence          string         `json:"evidence,omitempty"`
	Suggestion        string         `json:"suggestion,omitempty"`
	CWEID             string         `json:"cwe_id,omitempty"`
	Data              map[string]any `json:"data"`
	FirstSeen         time.Time      `json:"first_seen"`
	LastSeen          time.Time      `json:"last_seen"`
}

// DeepauditUsage is token/request accounting imported from a task snapshot.
type DeepauditUsage struct {
	ID               string         `json:"id"`
	Framework        string         `json:"framework"`
	OrgID            string         `json:"org_id"`
	ScopeID          string         `json:"scope_id,omitempty"`
	TaskID           string         `json:"task_id"`
	ProjectID        string         `json:"project_id,omitempty"`
	Provider         string         `json:"provider,omitempty"`
	Model            string         `json:"model,omitempty"`
	Requests         int64          `json:"requests"`
	InputTokens      int64          `json:"input_tokens"`
	OutputTokens     int64          `json:"output_tokens"`
	CacheReadTokens  int64          `json:"cache_read_tokens"`
	CacheWriteTokens int64          `json:"cache_write_tokens"`
	ReasoningTokens  int64          `json:"reasoning_tokens"`
	TotalTokens      int64          `json:"total_tokens"`
	CostUSD          float64        `json:"cost_usd"`
	Data             map[string]any `json:"data"`
	FirstSeen        time.Time      `json:"first_seen"`
	LastSeen         time.Time      `json:"last_seen"`
}

// DeepauditArtifact is a cached report/export artifact owned by Orbitscale.
type DeepauditJobFilter struct {
	ScopeID   string
	ProjectID string
	Status    string
	Search    string
	Limit     int
	Offset    int
}

type DeepauditAssetFilter struct {
	TaskID    string
	ScopeID   string
	ProjectID string
	Type      string
	Search    string
	Limit     int
	Offset    int
}

type DeepauditFindingFilter struct {
	TaskID    string
	ScopeID   string
	ProjectID string
	Severity  string
	Status    string
	Search    string
	Limit     int
	Offset    int
}

const deepauditRepositoryColumns = `id, org_id, coalesce(scope_id::text,''), project_id, name,
	repository_url, source_type, default_branch, description, data, last_synced_at, created_at, updated_at`

const deepauditJobColumns = `id, org_id, coalesce(scope_id::text,''), project_id, repository_id,
	repository, task_id, name, description, options, status, error, summary, last_synced_at,
	created_at, updated_at`

const deepauditAssetColumns = `id, org_id, coalesce(scope_id::text,''), task_id, project_id,
	external_id, type, value, path, data, first_seen, last_seen`

const deepauditFindingColumns = `id, org_id, coalesce(scope_id::text,''), task_id, project_id,
	external_id, vulnerability_type, title, severity, status, file_path, line_start, line_end,
	summary, evidence, suggestion, cwe_id, data, first_seen, last_seen`

const deepauditUsageColumns = `id, framework, org_id, coalesce(scope_id::text,''), task_id,
	project_id, provider, model, requests, input_tokens, output_tokens, cache_read_tokens,
	cache_write_tokens, reasoning_tokens, total_tokens, cost_usd, data, first_seen, last_seen`

func scanDeepauditRepository(row interface{ Scan(...any) error }) (*DeepauditRepository, error) {
	var repo DeepauditRepository
	var data []byte
	if err := row.Scan(&repo.ID, &repo.OrgID, &repo.ScopeID, &repo.ProjectID, &repo.Name,
		&repo.RepositoryURL, &repo.SourceType, &repo.DefaultBranch, &repo.Description, &data,
		&repo.LastSyncedAt, &repo.CreatedAt, &repo.UpdatedAt); err != nil {
		return nil, err
	}
	repo.Data = decodeJSONMap(data)
	return &repo, nil
}

func scanDeepauditJob(row interface{ Scan(...any) error }) (*DeepauditJob, error) {
	var job DeepauditJob
	var options, summary []byte
	if err := row.Scan(&job.ID, &job.OrgID, &job.ScopeID, &job.ProjectID, &job.RepositoryID,
		&job.Repository, &job.TaskID, &job.Name, &job.Description, &options, &job.Status,
		&job.Error, &summary, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt); err != nil {
		return nil, err
	}
	job.Options = decodeJSONMap(options)
	job.Summary = decodeJSONMap(summary)
	return &job, nil
}

func scanDeepauditAsset(row interface{ Scan(...any) error }) (*DeepauditAsset, error) {
	var asset DeepauditAsset
	var data []byte
	if err := row.Scan(&asset.ID, &asset.OrgID, &asset.ScopeID, &asset.TaskID, &asset.ProjectID,
		&asset.ExternalID, &asset.Type, &asset.Value, &asset.Path, &data, &asset.FirstSeen,
		&asset.LastSeen); err != nil {
		return nil, err
	}
	asset.Data = decodeJSONMap(data)
	return &asset, nil
}

func scanDeepauditFinding(row interface{ Scan(...any) error }) (*DeepauditFinding, error) {
	var f DeepauditFinding
	var data []byte
	if err := row.Scan(&f.ID, &f.OrgID, &f.ScopeID, &f.TaskID, &f.ProjectID, &f.ExternalID,
		&f.VulnerabilityType, &f.Title, &f.Severity, &f.Status, &f.FilePath, &f.LineStart,
		&f.LineEnd, &f.Summary, &f.Evidence, &f.Suggestion, &f.CWEID, &data, &f.FirstSeen,
		&f.LastSeen); err != nil {
		return nil, err
	}
	f.Data = decodeJSONMap(data)
	return &f, nil
}

func scanDeepauditUsage(row interface{ Scan(...any) error }) (*DeepauditUsage, error) {
	var u DeepauditUsage
	var data []byte
	if err := row.Scan(&u.ID, &u.Framework, &u.OrgID, &u.ScopeID, &u.TaskID, &u.ProjectID,
		&u.Provider, &u.Model, &u.Requests, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens,
		&u.CacheWriteTokens, &u.ReasoningTokens, &u.TotalTokens, &u.CostUSD, &data,
		&u.FirstSeen, &u.LastSeen); err != nil {
		return nil, err
	}
	u.Data = decodeJSONMap(data)
	return &u, nil
}

// --- Repository ownership ---

func (s *Store) UpsertDeepauditRepository(ctx context.Context, orgID, scopeID string, repo DeepauditRepository) (*DeepauditRepository, error) {
	if repo.Data == nil {
		repo.Data = map[string]any{}
	}
	data, _ := json.Marshal(repo.Data)
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO deepaudit_repositories
			(org_id, scope_id, project_id, name, repository_url, source_type, default_branch, description, data)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb)
		ON CONFLICT (org_id, project_id) DO UPDATE SET
			scope_id=COALESCE(EXCLUDED.scope_id, deepaudit_repositories.scope_id),
			name=EXCLUDED.name, repository_url=EXCLUDED.repository_url,
			source_type=EXCLUDED.source_type, default_branch=EXCLUDED.default_branch,
			description=EXCLUDED.description, data=EXCLUDED.data,
			last_synced_at=now(), updated_at=now()
		RETURNING `+deepauditRepositoryColumns,
		orgID, scopeID, repo.ProjectID, firstNonEmptyString(repo.Name, repo.ProjectID),
		repo.RepositoryURL, firstNonEmptyString(repo.SourceType, "repository"),
		firstNonEmptyString(repo.DefaultBranch, "main"), repo.Description, data)
	return scanDeepauditRepository(row)
}

func (s *Store) GetDeepauditRepository(ctx context.Context, orgID, idOrProject string) (*DeepauditRepository, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+deepauditRepositoryColumns+`
		FROM deepaudit_repositories
		WHERE org_id=$1::uuid AND (project_id=$2 OR id::text=$2 OR name=$2)
		ORDER BY CASE WHEN project_id=$2 THEN 0 WHEN id::text=$2 THEN 1 ELSE 2 END LIMIT 1`, orgID, idOrProject)
	return scanDeepauditRepository(row)
}

func (s *Store) ListDeepauditRepositories(ctx context.Context, orgID, scopeID string) ([]DeepauditRepository, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+deepauditRepositoryColumns+`
		FROM deepaudit_repositories
		WHERE org_id=$1::uuid AND ($2='' OR scope_id::text=$2)
		ORDER BY created_at DESC, id DESC`, orgID, strings.TrimSpace(scopeID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DeepauditRepository, 0)
	for rows.Next() {
		repo, err := scanDeepauditRepository(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *repo)
	}
	return out, rows.Err()
}

func (s *Store) DeleteDeepauditRepository(ctx context.Context, orgID, projectID string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM deepaudit_repositories WHERE org_id=$1::uuid AND project_id=$2`, orgID, projectID)
	return err
}

func (s *Store) TouchDeepauditRepository(ctx context.Context, orgID, projectID string, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	raw, _ := json.Marshal(data)
	_, err := s.Pool.Exec(ctx, `UPDATE deepaudit_repositories
		SET data=$3::jsonb, last_synced_at=now(), updated_at=now()
		WHERE org_id=$1::uuid AND project_id=$2`, orgID, projectID, raw)
	return err
}

// --- Jobs ---

func (s *Store) CreateDeepauditJob(ctx context.Context, orgID, scopeID string, in DeepauditJobInput) (*DeepauditJob, error) {
	if in.Options == nil {
		in.Options = map[string]any{}
	}
	options, _ := json.Marshal(in.Options)
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO deepaudit_jobs
			(org_id, scope_id, project_id, repository_id, repository, task_id, name, description, options, status)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb, $10)
		ON CONFLICT (org_id, task_id) DO UPDATE SET
			scope_id=COALESCE(EXCLUDED.scope_id, deepaudit_jobs.scope_id),
			project_id=EXCLUDED.project_id, repository_id=EXCLUDED.repository_id,
			repository=EXCLUDED.repository, name=EXCLUDED.name,
			description=EXCLUDED.description, options=EXCLUDED.options,
			status=EXCLUDED.status, updated_at=now()
		RETURNING `+deepauditJobColumns,
		orgID, scopeID, in.ProjectID, in.RepositoryID, in.Repository, in.TaskID,
		in.Name, in.Description, options, firstNonEmptyString(in.Status, "pending"))
	return scanDeepauditJob(row)
}

func (s *Store) GetDeepauditJob(ctx context.Context, orgID, taskID string) (*DeepauditJob, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+deepauditJobColumns+`
		FROM deepaudit_jobs WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID)
	job, err := scanDeepauditJob(row)
	if err != nil {
		return nil, err
	}
	counts, err := s.deepauditFindingCounts(ctx, orgID, []string{taskID})
	if err == nil {
		job.FindingCounts = counts[taskID]
	}
	return job, nil
}

func (s *Store) ListDeepauditJobs(ctx context.Context, orgID string, filter DeepauditJobFilter) ([]DeepauditJob, int, error) {
	if filter.Limit < 0 {
		filter.Limit = 0
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	search := "%" + strings.TrimSpace(filter.Search) + "%"
	where := `org_id=$1::uuid
		AND ($2='' OR scope_id::text=$2)
		AND ($3='' OR project_id=$3)
		AND ($4='' OR status=$4)
		AND ($5='' OR name ILIKE $5 OR description ILIKE $5 OR repository ILIKE $5 OR task_id ILIKE $5)`
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM deepaudit_jobs WHERE `+where,
		orgID, strings.TrimSpace(filter.ScopeID), strings.TrimSpace(filter.ProjectID),
		strings.TrimSpace(filter.Status), search).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+deepauditJobColumns+` FROM deepaudit_jobs
		WHERE `+where+` ORDER BY created_at DESC, id DESC
		LIMIT NULLIF($6,0) OFFSET $7`,
		orgID, strings.TrimSpace(filter.ScopeID), strings.TrimSpace(filter.ProjectID),
		strings.TrimSpace(filter.Status), search, filter.Limit, filter.Offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]DeepauditJob, 0)
	for rows.Next() {
		job, err := scanDeepauditJob(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *job)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	taskIDs := make([]string, 0, len(out))
	for _, job := range out {
		taskIDs = append(taskIDs, job.TaskID)
	}
	counts, err := s.deepauditFindingCounts(ctx, orgID, taskIDs)
	if err != nil {
		return nil, 0, err
	}
	for i := range out {
		out[i].FindingCounts = counts[out[i].TaskID]
	}
	return out, total, nil
}

func (s *Store) deepauditFindingCounts(ctx context.Context, orgID string, taskIDs []string) (map[string]map[string]int, error) {
	out := make(map[string]map[string]int, len(taskIDs))
	if len(taskIDs) == 0 {
		return out, nil
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT task_id, lower(severity), count(*)
		FROM deepaudit_findings
		WHERE org_id=$1::uuid AND task_id = ANY($2)
		GROUP BY task_id, lower(severity)`, orgID, taskIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var taskID, severity string
		var count int
		if err := rows.Scan(&taskID, &severity, &count); err != nil {
			return nil, err
		}
		if out[taskID] == nil {
			out[taskID] = map[string]int{}
		}
		out[taskID][severity] = count
		out[taskID]["total"] += count
	}
	return out, rows.Err()
}

func (s *Store) UpdateDeepauditJob(ctx context.Context, orgID, taskID string, update DeepauditJobUpdate) error {
	var summary any
	if update.Summary != nil {
		raw, _ := json.Marshal(update.Summary)
		summary = string(raw)
	}
	var options any
	if update.Options != nil {
		raw, _ := json.Marshal(update.Options)
		options = string(raw)
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE deepaudit_jobs SET
			status=coalesce($3, status),
			error=coalesce($4, error),
			summary=CASE WHEN $5::text IS NULL THEN summary ELSE $5::jsonb END,
			options=CASE WHEN $6::text IS NULL THEN options ELSE $6::jsonb END,
			name=coalesce($7, name),
			description=coalesce($8, description),
			project_id=coalesce($9, project_id),
			repository=coalesce($10, repository),
			last_synced_at=CASE WHEN $11 THEN now() ELSE last_synced_at END,
			updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, update.Status, update.Error, summary, options,
		update.Name, update.Description, update.ProjectID, update.Repository, update.Synced)
	return err
}

func (s *Store) DeleteDeepauditJob(ctx context.Context, orgID, taskID string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, table := range []string{"deepaudit_assets", "deepaudit_findings", "deepaudit_usage", "deepaudit_artifacts", "deepaudit_jobs"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ListSyncableDeepauditJobs returns jobs that are not terminal or have never
// been synced. orgID may be empty to poll all tenants (the syncer runs
// server-side); limit 0 means unlimited.
func (s *Store) ListSyncableDeepauditJobs(ctx context.Context, orgID string, limit int) ([]DeepauditJob, error) {
	if limit < 0 {
		limit = 0
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+deepauditJobColumns+` FROM deepaudit_jobs
		WHERE ($1='' OR org_id::text=$1)
		  AND (lower(status) NOT IN ('completed','done','failed','cancelled','canceled','stopped','timeout','timed_out','interrupted')
		       OR last_synced_at IS NULL)
		ORDER BY updated_at ASC LIMIT NULLIF($2,0)`, strings.TrimSpace(orgID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DeepauditJob, 0)
	for rows.Next() {
		job, err := scanDeepauditJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

// --- Assets ---

func (s *Store) UpsertDeepauditAssets(ctx context.Context, orgID, scopeID, taskID, projectID string, assets []DeepauditAsset) (int, error) {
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
		if strings.TrimSpace(asset.ExternalID) == "" {
			continue
		}
		data := asset.Data
		if data == nil {
			data = map[string]any{}
		}
		raw, _ := json.Marshal(data)
		_, err := tx.Exec(ctx, `
			INSERT INTO deepaudit_assets
				(org_id, scope_id, task_id, project_id, external_id, type, value, path, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
				scope_id=COALESCE(EXCLUDED.scope_id, deepaudit_assets.scope_id),
				project_id=EXCLUDED.project_id, type=EXCLUDED.type, value=EXCLUDED.value,
				path=EXCLUDED.path, data=EXCLUDED.data, last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, projectID, asset.ExternalID,
			firstNonEmptyString(asset.Type, "file"), asset.Value, firstNonEmptyString(asset.Path, asset.Value), raw)
		if err != nil {
			return 0, err
		}
		count++
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) ListDeepauditAssets(ctx context.Context, orgID string, filter DeepauditAssetFilter) ([]DeepauditAsset, int, error) {
	if filter.Limit < 0 {
		filter.Limit = 0
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	search := "%" + strings.TrimSpace(filter.Search) + "%"
	where := `org_id=$1::uuid
		AND ($2='' OR task_id=$2)
		AND ($3='' OR scope_id::text=$3)
		AND ($4='' OR project_id=$4)
		AND ($5='' OR type=$5)
		AND ($6='' OR value ILIKE $6 OR path ILIKE $6 OR external_id ILIKE $6)`
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM deepaudit_assets WHERE `+where,
		orgID, strings.TrimSpace(filter.TaskID), strings.TrimSpace(filter.ScopeID),
		strings.TrimSpace(filter.ProjectID), strings.TrimSpace(filter.Type), search).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+deepauditAssetColumns+` FROM deepaudit_assets
		WHERE `+where+` ORDER BY path ASC, id DESC LIMIT NULLIF($7,0) OFFSET $8`,
		orgID, strings.TrimSpace(filter.TaskID), strings.TrimSpace(filter.ScopeID),
		strings.TrimSpace(filter.ProjectID), strings.TrimSpace(filter.Type), search,
		filter.Limit, filter.Offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]DeepauditAsset, 0)
	for rows.Next() {
		asset, err := scanDeepauditAsset(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *asset)
	}
	return out, total, rows.Err()
}

// --- Findings ---

func (s *Store) UpsertDeepauditFindings(ctx context.Context, orgID, scopeID, taskID, projectID string, findings []DeepauditFinding) (int, error) {
	if len(findings) == 0 {
		return 0, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	count := 0
	for _, f := range findings {
		if strings.TrimSpace(f.ExternalID) == "" {
			continue
		}
		data := f.Data
		if data == nil {
			data = map[string]any{}
		}
		raw, _ := json.Marshal(data)
		_, err := tx.Exec(ctx, `
			INSERT INTO deepaudit_findings
				(org_id, scope_id, task_id, project_id, external_id, vulnerability_type, title,
				 severity, status, file_path, line_start, line_end, summary, evidence,
				 suggestion, cwe_id, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10,
			        $11, $12, $13, $14, $15, $16, $17::jsonb)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
				scope_id=COALESCE(EXCLUDED.scope_id, deepaudit_findings.scope_id),
				project_id=EXCLUDED.project_id, vulnerability_type=EXCLUDED.vulnerability_type,
				title=EXCLUDED.title, severity=EXCLUDED.severity, status=EXCLUDED.status,
				file_path=EXCLUDED.file_path, line_start=EXCLUDED.line_start,
				line_end=EXCLUDED.line_end, summary=EXCLUDED.summary,
				evidence=EXCLUDED.evidence, suggestion=EXCLUDED.suggestion,
				cwe_id=EXCLUDED.cwe_id, data=EXCLUDED.data, last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, projectID, f.ExternalID, f.VulnerabilityType,
			firstNonEmptyString(f.Title, f.VulnerabilityType), firstNonEmptyString(f.Severity, "info"),
			firstNonEmptyString(f.Status, "new"), f.FilePath, f.LineStart, f.LineEnd,
			f.Summary, f.Evidence, f.Suggestion, f.CWEID, raw)
		if err != nil {
			return 0, err
		}
		count++
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) ListDeepauditFindings(ctx context.Context, orgID string, filter DeepauditFindingFilter) ([]DeepauditFinding, int, error) {
	if filter.Limit < 0 {
		filter.Limit = 0
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	search := "%" + strings.TrimSpace(filter.Search) + "%"
	where := `org_id=$1::uuid
		AND ($2='' OR task_id=$2)
		AND ($3='' OR scope_id::text=$3)
		AND ($4='' OR project_id=$4)
		AND ($5='' OR lower(severity)=lower($5))
		AND ($6='' OR status=$6)
		AND ($7='' OR title ILIKE $7 OR vulnerability_type ILIKE $7 OR file_path ILIKE $7 OR summary ILIKE $7)`
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM deepaudit_findings WHERE `+where,
		orgID, strings.TrimSpace(filter.TaskID), strings.TrimSpace(filter.ScopeID),
		strings.TrimSpace(filter.ProjectID), strings.TrimSpace(filter.Severity),
		strings.TrimSpace(filter.Status), search).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+deepauditFindingColumns+` FROM deepaudit_findings
		WHERE `+where+`
		ORDER BY CASE lower(severity) WHEN 'critical' THEN 1 WHEN 'high' THEN 2
			WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
			last_seen DESC, id DESC
		LIMIT NULLIF($8,0) OFFSET $9`,
		orgID, strings.TrimSpace(filter.TaskID), strings.TrimSpace(filter.ScopeID),
		strings.TrimSpace(filter.ProjectID), strings.TrimSpace(filter.Severity),
		strings.TrimSpace(filter.Status), search, filter.Limit, filter.Offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]DeepauditFinding, 0)
	for rows.Next() {
		finding, err := scanDeepauditFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *finding)
	}
	return out, total, rows.Err()
}

func (s *Store) GetDeepauditFinding(ctx context.Context, orgID, taskID, findingID string) (*DeepauditFinding, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+deepauditFindingColumns+`
		FROM deepaudit_findings
		WHERE org_id=$1::uuid AND task_id=$2 AND (external_id=$3 OR id::text=$3)
		ORDER BY CASE WHEN external_id=$3 THEN 0 ELSE 1 END LIMIT 1`, orgID, taskID, findingID)
	return scanDeepauditFinding(row)
}

func (s *Store) UpdateDeepauditFindingStatus(ctx context.Context, orgID, taskID, findingID, status string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE deepaudit_findings SET status=$4, last_seen=now()
		WHERE org_id=$1::uuid AND task_id=$2 AND (external_id=$3 OR id::text=$3)`,
		orgID, taskID, findingID, status)
	return err
}

// --- Usage ---

func (s *Store) UpsertDeepauditUsage(ctx context.Context, orgID, scopeID, taskID, projectID string, usage DeepauditUsage) error {
	if strings.TrimSpace(usage.Framework) == "" {
		usage.Framework = "deepaudit"
	}
	data := usage.Data
	if data == nil {
		data = map[string]any{}
	}
	raw, _ := json.Marshal(data)
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO deepaudit_usage
			(framework, org_id, scope_id, task_id, project_id, provider, model, requests,
			 input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
			 reasoning_tokens, total_tokens, cost_usd, data)
		VALUES ($1, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::jsonb)
		ON CONFLICT (framework, org_id, task_id) DO UPDATE SET
			scope_id=COALESCE(EXCLUDED.scope_id, deepaudit_usage.scope_id),
			project_id=COALESCE(NULLIF(EXCLUDED.project_id,''), deepaudit_usage.project_id),
			provider=COALESCE(NULLIF(EXCLUDED.provider,''), deepaudit_usage.provider),
			model=COALESCE(NULLIF(EXCLUDED.model,''), deepaudit_usage.model),
			requests=GREATEST(deepaudit_usage.requests, EXCLUDED.requests),
			input_tokens=GREATEST(deepaudit_usage.input_tokens, EXCLUDED.input_tokens),
			output_tokens=GREATEST(deepaudit_usage.output_tokens, EXCLUDED.output_tokens),
			cache_read_tokens=GREATEST(deepaudit_usage.cache_read_tokens, EXCLUDED.cache_read_tokens),
			cache_write_tokens=GREATEST(deepaudit_usage.cache_write_tokens, EXCLUDED.cache_write_tokens),
			reasoning_tokens=GREATEST(deepaudit_usage.reasoning_tokens, EXCLUDED.reasoning_tokens),
			total_tokens=GREATEST(deepaudit_usage.total_tokens, EXCLUDED.total_tokens),
			cost_usd=GREATEST(deepaudit_usage.cost_usd, EXCLUDED.cost_usd),
			data=CASE WHEN EXCLUDED.data='{}'::jsonb THEN deepaudit_usage.data ELSE EXCLUDED.data END,
			last_seen=now()`,
		usage.Framework, orgID, scopeID, taskID, projectID, usage.Provider, usage.Model,
		usage.Requests, usage.InputTokens, usage.OutputTokens, usage.CacheReadTokens,
		usage.CacheWriteTokens, usage.ReasoningTokens, usage.TotalTokens, usage.CostUSD, raw)
	return err
}

func (s *Store) GetDeepauditUsage(ctx context.Context, orgID, taskID string) (*DeepauditUsage, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+deepauditUsageColumns+`
		FROM deepaudit_usage WHERE framework='deepaudit' AND org_id=$1::uuid AND task_id=$2`, orgID, taskID)
	return scanDeepauditUsage(row)
}

func (s *Store) ListDeepauditUsage(ctx context.Context, orgID, scopeID string, limit int) ([]DeepauditUsage, error) {
	if limit < 0 {
		limit = 0
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+deepauditUsageColumns+`
		FROM deepaudit_usage
		WHERE framework='deepaudit' AND org_id=$1::uuid AND ($2='' OR scope_id::text=$2)
		ORDER BY last_seen DESC, id DESC LIMIT NULLIF($3,0)`, orgID, strings.TrimSpace(scopeID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DeepauditUsage, 0)
	for rows.Next() {
		usage, err := scanDeepauditUsage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *usage)
	}
	return out, rows.Err()
}

// --- Artifacts ---
