package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
)

// StrixJob links one Orbitscale scope to one private Strix bridge task.
type StrixJob struct {
	ID             string          `json:"id"`
	OrgID          string          `json:"org_id"`
	ScopeID        string          `json:"scope_id,omitempty"`
	TaskID         string          `json:"task_id"`
	RunName        string          `json:"run_name,omitempty"`
	Name           string          `json:"name"`
	Targets        []string        `json:"targets"`
	Instruction    string          `json:"instruction"`
	Status         string          `json:"status"`
	ScanMode       string          `json:"scan_mode"`
	ScopeMode      string          `json:"scope_mode"`
	MaxBudgetUSD   float64         `json:"max_budget_usd"`
	MaxTurns       int             `json:"max_turns"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	Request        json.RawMessage `json:"-"`
	FindingCounts  map[string]int  `json:"finding_counts,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	LastSyncedAt   *time.Time      `json:"last_synced_at,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// StrixAsset is one imported Strix asset.
type StrixAsset struct {
	ID         string         `json:"id"`
	OrgID      string         `json:"org_id"`
	ScopeID    string         `json:"scope_id,omitempty"`
	TaskID     string         `json:"task_id"`
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Domain     string         `json:"domain,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Port       *int           `json:"port,omitempty"`
	URL        string         `json:"url,omitempty"`
	Service    string         `json:"service,omitempty"`
	Data       map[string]any `json:"data"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
}

// StrixFinding is one imported Strix validated finding.
type StrixFinding struct {
	ID           string         `json:"id"`
	OrgID        string         `json:"org_id"`
	ScopeID      string         `json:"scope_id,omitempty"`
	TaskID       string         `json:"task_id"`
	ExternalID   string         `json:"external_id"`
	VulnClass    string         `json:"vuln_class"`
	Name         string         `json:"name"`
	Severity     string         `json:"severity"`
	Status       string         `json:"status"`
	Summary      string         `json:"summary"`
	Evidence     string         `json:"evidence"`
	Verification string         `json:"verification"`
	Data         map[string]any `json:"data"`
	FirstSeen    time.Time      `json:"first_seen"`
	LastSeen     time.Time      `json:"last_seen"`
}

// StrixUsage is generic token/request accounting shared by offensive
// framework integrations.
type StrixUsage struct {
	ID               string         `json:"id"`
	Framework        string         `json:"framework"`
	OrgID            string         `json:"org_id"`
	ScopeID          string         `json:"scope_id"`
	TaskID           string         `json:"task_id"`
	RunID            string         `json:"run_id,omitempty"`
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

func (s *Store) CreateStrixJob(ctx context.Context, orgID, scopeID string, task *strix.Task, req strix.CreateTaskRequest) (*StrixJob, error) {
	targets, _ := json.Marshal(req.Targets)
	rawReq, _ := json.Marshal(req)
	var job StrixJob
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO strix_jobs
			(org_id, scope_id, task_id, run_name, name, targets, instruction, status,
			 scan_mode, scope_mode, max_budget_usd, max_turns, timeout_seconds, request)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6::jsonb, $7, $8,
		        $9, $10, $11, $12, $13, $14::jsonb)
		ON CONFLICT (org_id, task_id) DO UPDATE SET
			scope_id=EXCLUDED.scope_id, run_name=EXCLUDED.run_name, name=EXCLUDED.name,
			targets=EXCLUDED.targets, instruction=EXCLUDED.instruction, status=EXCLUDED.status,
			scan_mode=EXCLUDED.scan_mode, scope_mode=EXCLUDED.scope_mode,
			max_budget_usd=EXCLUDED.max_budget_usd, max_turns=EXCLUDED.max_turns,
			timeout_seconds=EXCLUDED.timeout_seconds, request=EXCLUDED.request, updated_at=now()
		RETURNING id, org_id, coalesce(scope_id::text,''), task_id, run_name, name,
		          targets, instruction, status, scan_mode, scope_mode, max_budget_usd,
		          max_turns, timeout_seconds, request, last_error, last_synced_at,
		          created_at, updated_at`,
		orgID, scopeID, task.ID, task.RunName, firstNonEmptyString(req.Name, task.Name),
		targets, req.Instruction, firstNonEmptyString(task.Status, "queued"),
		firstNonEmptyString(req.ScanMode, task.ScanMode, "deep"),
		firstNonEmptyString(req.ScopeMode, task.ScopeMode, "auto"),
		req.MaxBudgetUSD, req.MaxTurns, req.TimeoutSeconds, rawReq,
	).Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.RunName, &job.Name,
		&job.Targets, &job.Instruction, &job.Status, &job.ScanMode, &job.ScopeMode,
		&job.MaxBudgetUSD, &job.MaxTurns, &job.TimeoutSeconds, &job.Request,
		&job.LastError, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &job, nil
}

func (s *Store) UpdateStrixJob(ctx context.Context, orgID, taskID string, task *strix.Task, lastError string, synced bool) error {
	status := strings.TrimSpace(task.Status)
	if status == "" {
		status = "unknown"
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE strix_jobs SET status=$3, run_name=$4, last_error=$5,
		       timeout_seconds=CASE WHEN $7 > 0 THEN $7 ELSE timeout_seconds END,
		       last_synced_at=CASE WHEN $6 THEN now() ELSE last_synced_at END,
		       updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, status, task.RunName, lastError, synced, task.TimeoutSeconds)
	return err
}

func (s *Store) GetStrixJob(ctx context.Context, orgID, taskID string) (*StrixJob, error) {
	var job StrixJob
	err := s.Pool.QueryRow(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, run_name, name,
		       targets, instruction, status, scan_mode, scope_mode, max_budget_usd,
		       max_turns, timeout_seconds, request, last_error, last_synced_at,
		       created_at, updated_at
		FROM strix_jobs WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID,
	).Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.RunName, &job.Name,
		&job.Targets, &job.Instruction, &job.Status, &job.ScanMode, &job.ScopeMode,
		&job.MaxBudgetUSD, &job.MaxTurns, &job.TimeoutSeconds, &job.Request,
		&job.LastError, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &job, nil
}

func (s *Store) ListStrixJobs(ctx context.Context, orgID string, limit int) ([]StrixJob, error) {
	if limit < 0 {
		limit = 0
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, run_name, name,
		       targets, instruction, status, scan_mode, scope_mode, max_budget_usd,
		       max_turns, timeout_seconds, request, last_error, last_synced_at,
		       created_at, updated_at
		FROM strix_jobs WHERE org_id=$1::uuid ORDER BY created_at DESC, id DESC LIMIT NULLIF($2,0)`,
		orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]StrixJob, 0)
	for rows.Next() {
		job, err := scanStrixJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	counts, err := s.strixFindingCounts(ctx, orgID, out)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].FindingCounts = counts[out[i].TaskID]
	}
	return out, nil
}

func (s *Store) strixFindingCounts(ctx context.Context, orgID string, jobs []StrixJob) (map[string]map[string]int, error) {
	out := make(map[string]map[string]int, len(jobs))
	if len(jobs) == 0 {
		return out, nil
	}
	taskIDs := make([]string, 0, len(jobs))
	for _, job := range jobs {
		taskIDs = append(taskIDs, job.TaskID)
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT task_id, lower(severity), count(*)
		FROM strix_findings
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

func (s *Store) ListSyncableStrixJobs(ctx context.Context, limit int) ([]StrixJob, error) {
	return s.listSyncableStrixJobs(ctx, "", limit)
}

// ListSyncableStrixJobsForOrg returns syncable Strix jobs scoped to one tenant.
func (s *Store) ListSyncableStrixJobsForOrg(ctx context.Context, orgID string, limit int) ([]StrixJob, error) {
	if strings.TrimSpace(orgID) == "" {
		return nil, errors.New("organization is required")
	}
	return s.listSyncableStrixJobs(ctx, strings.TrimSpace(orgID), limit)
}

func (s *Store) listSyncableStrixJobs(ctx context.Context, orgID string, limit int) ([]StrixJob, error) {
	if limit < 0 {
		limit = 0
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, run_name, name,
		       targets, instruction, status, scan_mode, scope_mode, max_budget_usd,
		       max_turns, timeout_seconds, request, last_error, last_synced_at,
		       created_at, updated_at
		FROM strix_jobs
		WHERE (NULLIF($2,'')::uuid IS NULL OR org_id=NULLIF($2,'')::uuid)
		  AND (lower(status) NOT IN ('completed','done','failed','cancelled','canceled','stopped','interrupted','timeout','timed_out','token_budget_exceeded','budget_exceeded')
		       OR last_synced_at IS NULL)
		ORDER BY updated_at ASC LIMIT NULLIF($1,0)`, limit, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]StrixJob, 0)
	for rows.Next() {
		job, err := scanStrixJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

type strixJobScanner interface {
	Scan(dest ...any) error
}

func scanStrixJob(row strixJobScanner) (*StrixJob, error) {
	var job StrixJob
	err := row.Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.RunName, &job.Name,
		&job.Targets, &job.Instruction, &job.Status, &job.ScanMode, &job.ScopeMode,
		&job.MaxBudgetUSD, &job.MaxTurns, &job.TimeoutSeconds, &job.Request,
		&job.LastError, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt,
	)
	return &job, err
}

func (s *Store) UpsertStrixAssets(ctx context.Context, orgID, scopeID, taskID string, assets []strix.Asset) (int, error) {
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
		if strings.TrimSpace(asset.ExternalID) == "" || strings.TrimSpace(asset.Value) == "" {
			continue
		}
		data, _ := json.Marshal(asset.Data)
		_, err := tx.Exec(ctx, `
			INSERT INTO strix_assets
				(org_id, scope_id, task_id, external_id, type, value, domain, ip,
				 port, url, service, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8,
			        $9, $10, $11, $12::jsonb)
			ON CONFLICT (org_id, scope_id, task_id, external_id) DO UPDATE SET
				type=EXCLUDED.type, value=EXCLUDED.value, domain=EXCLUDED.domain,
				ip=EXCLUDED.ip, port=EXCLUDED.port, url=EXCLUDED.url,
				service=EXCLUDED.service, data=EXCLUDED.data,
				last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, asset.ExternalID, asset.Type, asset.Value,
			asset.Domain, asset.IP, asset.Port, asset.URL, asset.Service, data,
		)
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

func (s *Store) UpsertStrixFindings(ctx context.Context, orgID, scopeID, taskID string, findings []strix.Finding) (int, error) {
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
		if strings.TrimSpace(finding.ExternalID) == "" {
			continue
		}
		data, _ := json.Marshal(finding.Data)
		_, err := tx.Exec(ctx, `
			INSERT INTO strix_findings
				(org_id, scope_id, task_id, external_id, vuln_class, name, severity,
				 status, summary, evidence, verification, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9,
			        $10, $11, $12::jsonb)
			ON CONFLICT (org_id, scope_id, task_id, external_id) DO UPDATE SET
				vuln_class=EXCLUDED.vuln_class, name=EXCLUDED.name,
				severity=EXCLUDED.severity, status=EXCLUDED.status,
				summary=EXCLUDED.summary, evidence=EXCLUDED.evidence,
				verification=EXCLUDED.verification, data=EXCLUDED.data,
				last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, finding.ExternalID, finding.VulnClass,
			finding.Name, finding.Severity, finding.Status, finding.Summary,
			finding.Evidence, finding.Verification, data,
		)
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

type StrixAssetFilter struct {
	TaskID  string
	ScopeID string
	Type    string
	Query   string
	Limit   int
	Offset  int
}

func (s *Store) ListStrixAssets(ctx context.Context, orgID string, filter StrixAssetFilter) ([]StrixAsset, int, error) {
	if filter.Limit < 0 {
		filter.Limit = 0
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	query := strings.TrimSpace(filter.Query)
	q := `FROM strix_assets WHERE org_id=$1::uuid
		AND ($2='' OR task_id=$2)
		AND ($3='' OR scope_id=NULLIF($3,'')::uuid)
		AND ($4='' OR type=$4)
		AND ($5='' OR value ILIKE '%' || $5 || '%' OR domain ILIKE '%' || $5 || '%'
		     OR ip ILIKE '%' || $5 || '%' OR url ILIKE '%' || $5 || '%')`
	args := []any{orgID, filter.TaskID, filter.ScopeID, filter.Type, query}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) `+q, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id, org_id, coalesce(scope_id::text,''), task_id,
		external_id, type, value, domain, ip, port, url, service, data, first_seen, last_seen `+
		q+` ORDER BY last_seen DESC, id DESC LIMIT NULLIF($6,0) OFFSET $7`, append(args, filter.Limit, filter.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]StrixAsset, 0)
	for rows.Next() {
		var asset StrixAsset
		if err := rows.Scan(
			&asset.ID, &asset.OrgID, &asset.ScopeID, &asset.TaskID, &asset.ExternalID,
			&asset.Type, &asset.Value, &asset.Domain, &asset.IP, &asset.Port,
			&asset.URL, &asset.Service, &asset.Data, &asset.FirstSeen, &asset.LastSeen,
		); err != nil {
			return nil, 0, err
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

type StrixFindingFilter struct {
	TaskID   string
	ScopeID  string
	Severity string
	Query    string
	Limit    int
	Offset   int
}

func (s *Store) ListStrixFindings(ctx context.Context, orgID string, filter StrixFindingFilter) ([]StrixFinding, int, error) {
	if filter.Limit < 0 {
		filter.Limit = 0
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	query := strings.TrimSpace(filter.Query)
	q := `FROM strix_findings WHERE org_id=$1::uuid
		AND ($2='' OR task_id=$2)
		AND ($3='' OR scope_id=NULLIF($3,'')::uuid)
		AND ($4='' OR lower(severity)=lower($4))
		AND ($5='' OR name ILIKE '%' || $5 || '%' OR summary ILIKE '%' || $5 || '%'
		     OR vuln_class ILIKE '%' || $5 || '%')`
	args := []any{orgID, filter.TaskID, filter.ScopeID, filter.Severity, query}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) `+q, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id, org_id, coalesce(scope_id::text,''), task_id,
		external_id, vuln_class, name, severity, status, summary, evidence,
		verification, data, first_seen, last_seen `+q+
		` ORDER BY last_seen DESC, id DESC LIMIT NULLIF($6,0) OFFSET $7`, append(args, filter.Limit, filter.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]StrixFinding, 0)
	for rows.Next() {
		var finding StrixFinding
		if err := rows.Scan(
			&finding.ID, &finding.OrgID, &finding.ScopeID, &finding.TaskID,
			&finding.ExternalID, &finding.VulnClass, &finding.Name, &finding.Severity,
			&finding.Status, &finding.Summary, &finding.Evidence, &finding.Verification,
			&finding.Data, &finding.FirstSeen, &finding.LastSeen,
		); err != nil {
			return nil, 0, err
		}
		out = append(out, finding)
	}
	return out, total, rows.Err()
}

// ProjectStrixAssets projects resolved IP/service observations into Orbitscale's
// shared host/service inventory and links them to the tenant scope.
func (s *Store) ProjectStrixAssets(ctx context.Context, orgID, scopeID string, assets []strix.Asset) (int, error) {
	byIP := map[string]*model.Host{}
	for _, asset := range assets {
		rawIP := strings.TrimSpace(asset.IP)
		if rawIP == "" {
			rawIP = strings.TrimSpace(asset.Domain)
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
		if asset.Port == nil || *asset.Port <= 0 {
			continue
		}
		svc := model.Service{
			Port: *asset.Port, Transport: "tcp", State: "open",
			Protocol: firstNonEmptyString(asset.Service, asset.Type),
			Product:  firstNonEmptyString(asset.Service, asset.Type), Source: "strix",
		}
		if asset.URL != "" {
			svc.HTTP = &model.HTTP{URL: asset.URL}
		}
		host.Services = append(host.Services, svc)
	}
	hosts := make([]model.Host, 0, len(byIP))
	ips := make([]string, 0, len(byIP))
	for ip, host := range byIP {
		host.Hostnames = uniqueStrings(host.Hostnames)
		hosts = append(hosts, *host)
		ips = append(ips, ip)
	}
	if len(hosts) == 0 {
		return 0, nil
	}
	_, services, err := s.UpsertResults(ctx, "", hosts, "strix")
	if err != nil {
		return services, err
	}
	if strings.TrimSpace(orgID) != "" && len(ips) > 0 {
		_, err = s.Pool.Exec(ctx, `
			INSERT INTO org_assets (org_id, host_id, scope_id, first_seen, last_seen)
			SELECT $1::uuid, h.id, NULLIF($2,'')::uuid, now(), now()
			FROM hosts h WHERE host(h.ip) = ANY($3::text[])
			ON CONFLICT (org_id, host_id) DO UPDATE SET
				last_seen=now(), scope_id=COALESCE(org_assets.scope_id, EXCLUDED.scope_id)`,
			orgID, scopeID, ips)
	}
	return services, err
}

// UpsertStrixUsage records the latest cumulative usage for one framework
// task. Calls are idempotent; live sync updates the same row as counters grow.
func (s *Store) UpsertStrixUsage(ctx context.Context, framework, orgID, scopeID, taskID, runID string, usage strix.Usage) error {
	data, _ := json.Marshal(usage.Data)
	if len(data) == 0 || string(data) == "null" {
		data = []byte("{}")
	}
	hasUsage := usage.Requests > 0 || usage.InputTokens > 0 || usage.OutputTokens > 0 ||
		usage.CacheRead > 0 || usage.CacheWrite > 0 || usage.ReasoningTokens > 0 ||
		usage.TotalTokens > 0 || usage.CostUSD != 0
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO strix_framework_usage
			(framework, org_id, scope_id, task_id, run_id, provider, model, requests,
			 input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
			 reasoning_tokens, total_tokens, cost_usd, data)
		VALUES ($1, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12,
		        $13, $14, $15, $16::jsonb)
		ON CONFLICT (framework, org_id, scope_id, task_id) DO UPDATE SET
			run_id=CASE WHEN EXCLUDED.run_id <> '' THEN EXCLUDED.run_id ELSE strix_framework_usage.run_id END,
			provider=CASE WHEN EXCLUDED.provider <> '' THEN EXCLUDED.provider ELSE strix_framework_usage.provider END,
			model=CASE WHEN EXCLUDED.model <> '' THEN EXCLUDED.model ELSE strix_framework_usage.model END,
			requests=GREATEST(strix_framework_usage.requests, EXCLUDED.requests),
			input_tokens=GREATEST(strix_framework_usage.input_tokens, EXCLUDED.input_tokens),
			output_tokens=GREATEST(strix_framework_usage.output_tokens, EXCLUDED.output_tokens),
			cache_read_tokens=GREATEST(strix_framework_usage.cache_read_tokens, EXCLUDED.cache_read_tokens),
			cache_write_tokens=GREATEST(strix_framework_usage.cache_write_tokens, EXCLUDED.cache_write_tokens),
			reasoning_tokens=GREATEST(strix_framework_usage.reasoning_tokens, EXCLUDED.reasoning_tokens),
			total_tokens=GREATEST(strix_framework_usage.total_tokens, EXCLUDED.total_tokens),
			cost_usd=GREATEST(strix_framework_usage.cost_usd, EXCLUDED.cost_usd),
			data=CASE WHEN $17 THEN EXCLUDED.data ELSE strix_framework_usage.data END,
			last_seen=now()`,
		framework, orgID, scopeID, taskID, runID, usage.Provider, usage.Model,
		usage.Requests, usage.InputTokens, usage.OutputTokens, usage.CacheRead,
		usage.CacheWrite, usage.ReasoningTokens, usage.TotalTokens, usage.CostUSD, data, hasUsage)
	return err
}

func (s *Store) GetStrixUsage(ctx context.Context, framework, orgID, taskID string) (*StrixUsage, error) {
	var usage StrixUsage
	err := s.Pool.QueryRow(ctx, `
		SELECT id, framework, org_id, coalesce(scope_id::text,''), task_id, run_id, provider, model,
		       requests, input_tokens, output_tokens, cache_read_tokens,
		       cache_write_tokens, reasoning_tokens, total_tokens, cost_usd, data,
		       first_seen, last_seen
		FROM strix_framework_usage
		WHERE framework=$1 AND org_id=$2::uuid AND task_id=$3`,
		framework, orgID, taskID,
	).Scan(
		&usage.ID, &usage.Framework, &usage.OrgID, &usage.ScopeID, &usage.TaskID,
		&usage.RunID, &usage.Provider, &usage.Model, &usage.Requests, &usage.InputTokens,
		&usage.OutputTokens, &usage.CacheReadTokens, &usage.CacheWriteTokens,
		&usage.ReasoningTokens, &usage.TotalTokens, &usage.CostUSD, &usage.Data,
		&usage.FirstSeen, &usage.LastSeen,
	)
	if err != nil {
		return nil, err
	}
	return &usage, nil
}

func (s *Store) ListStrixUsage(ctx context.Context, framework, orgID, scopeID string, limit int) ([]StrixUsage, error) {
	if limit < 0 {
		limit = 0
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, framework, org_id, coalesce(scope_id::text,''), task_id, run_id, provider, model,
		       requests, input_tokens, output_tokens, cache_read_tokens,
		       cache_write_tokens, reasoning_tokens, total_tokens, cost_usd, data,
		       first_seen, last_seen
		FROM strix_framework_usage
		WHERE framework=$1 AND org_id=$2::uuid
		  AND ($3='' OR scope_id=NULLIF($3,'')::uuid)
		ORDER BY last_seen DESC, id DESC LIMIT NULLIF($4,0)`,
		framework, orgID, scopeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]StrixUsage, 0)
	for rows.Next() {
		var usage StrixUsage
		if err := rows.Scan(
			&usage.ID, &usage.Framework, &usage.OrgID, &usage.ScopeID, &usage.TaskID,
			&usage.RunID, &usage.Provider, &usage.Model, &usage.Requests,
			&usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens,
			&usage.CacheWriteTokens, &usage.ReasoningTokens, &usage.TotalTokens,
			&usage.CostUSD, &usage.Data, &usage.FirstSeen, &usage.LastSeen,
		); err != nil {
			return nil, err
		}
		out = append(out, usage)
	}
	return out, rows.Err()
}
