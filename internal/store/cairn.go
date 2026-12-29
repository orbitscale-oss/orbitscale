package store

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/cairn"
	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// CairnJob links one Orbitscale scope to one Cairn project. The project is Cairn's
// native execution unit.
type CairnJob struct {
	ID               string          `json:"id"`
	OrgID            string          `json:"org_id"`
	ScopeID          string          `json:"scope_id,omitempty"`
	TaskID           string          `json:"task_id"`
	Name             string          `json:"name"`
	Origin           string          `json:"origin"`
	Goal             string          `json:"goal"`
	BootstrapEnabled bool            `json:"bootstrap_enabled"`
	Status           string          `json:"status"`
	NativeStatus     string          `json:"native_status"`
	DispatchState    string          `json:"dispatch_state"`
	FactCount        int             `json:"fact_count"`
	IntentCount      int             `json:"intent_count"`
	WorkingIntents   int             `json:"working_intents"`
	UnclaimedIntents int             `json:"unclaimed_intents"`
	HintCount        int             `json:"hint_count"`
	Request          json.RawMessage `json:"-"`
	LastError        string          `json:"last_error,omitempty"`
	RemoteCreatedAt  *time.Time      `json:"remote_created_at,omitempty"`
	LastSyncedAt     *time.Time      `json:"last_synced_at,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// CairnAsset is a literal endpoint, host, IP, or CIDR observed in a fact.
type CairnAsset struct {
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
	Data       map[string]any `json:"data"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
}

// CairnFinding is one confirmed Cairn fact.
type CairnFinding struct {
	ID           string         `json:"id"`
	OrgID        string         `json:"org_id"`
	ScopeID      string         `json:"scope_id,omitempty"`
	TaskID       string         `json:"task_id"`
	ExternalID   string         `json:"external_id"`
	Title        string         `json:"title"`
	Summary      string         `json:"summary"`
	Severity     string         `json:"severity"`
	Status       string         `json:"status"`
	Category     string         `json:"category"`
	Verification string         `json:"verification"`
	SourceFactID string         `json:"source_fact_id"`
	Data         map[string]any `json:"data"`
	FirstSeen    time.Time      `json:"first_seen"`
	LastSeen     time.Time      `json:"last_seen"`
}

// CairnUsage is the generic framework usage row for one project.
type CairnUsage struct {
	ID          string         `json:"id"`
	Framework   string         `json:"framework"`
	OrgID       string         `json:"org_id"`
	ScopeID     string         `json:"scope_id,omitempty"`
	TaskID      string         `json:"task_id"`
	RunID       string         `json:"run_id,omitempty"`
	Provider    string         `json:"provider,omitempty"`
	Model       string         `json:"model,omitempty"`
	Requests    int64          `json:"requests"`
	TotalTokens int64          `json:"total_tokens"`
	CostUSD     float64        `json:"cost_usd"`
	Data        map[string]any `json:"data"`
	FirstSeen   time.Time      `json:"first_seen"`
	LastSeen    time.Time      `json:"last_seen"`
}

func (s *Store) CreateCairnJob(ctx context.Context, orgID, scopeID string, detail *cairn.ProjectDetail, req cairn.CreateProjectRequest) (*CairnJob, error) {
	if detail == nil {
		return nil, errCairnProjectRequired
	}
	rawReq, _ := json.Marshal(req)
	p := detail.Project
	origin, goal := cairnProjectEndpoints(detail)
	state := cairnDispatchState(detail)
	facts, intents, working, unclaimed, hints := cairnProjectCounts(detail)
	remoteCreated := cairnTime(p.CreatedAt)
	var job CairnJob
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO cairn_jobs
			(org_id, scope_id, task_id, name, origin, goal, bootstrap_enabled,
			 status, native_status, dispatch_state, fact_count, intent_count,
			 working_intents, unclaimed_intents, hint_count, request, remote_created_at)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $8, $9,
		        $10, $11, $12, $13, $14, $15::jsonb, $16)
		ON CONFLICT (org_id, task_id) DO UPDATE SET
			scope_id=EXCLUDED.scope_id, name=EXCLUDED.name, origin=EXCLUDED.origin,
			goal=EXCLUDED.goal, bootstrap_enabled=EXCLUDED.bootstrap_enabled,
			status=EXCLUDED.status, native_status=EXCLUDED.native_status,
			dispatch_state=EXCLUDED.dispatch_state, fact_count=EXCLUDED.fact_count,
			intent_count=EXCLUDED.intent_count, working_intents=EXCLUDED.working_intents,
			unclaimed_intents=EXCLUDED.unclaimed_intents, hint_count=EXCLUDED.hint_count,
			request=EXCLUDED.request, remote_created_at=EXCLUDED.remote_created_at,
			updated_at=now()
		RETURNING id, org_id, coalesce(scope_id::text,''), task_id, name, origin, goal,
		          bootstrap_enabled, status, native_status, dispatch_state, fact_count,
		          intent_count, working_intents, unclaimed_intents, hint_count, request,
		          last_error, remote_created_at, last_synced_at, created_at, updated_at`,
		orgID, scopeID, p.ID, p.Title, origin, goal, p.BootstrapEnabled, p.Status, state,
		facts, intents, working, unclaimed, hints, rawReq, remoteCreated,
	).Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Name, &job.Origin, &job.Goal,
		&job.BootstrapEnabled, &job.Status, &job.NativeStatus, &job.DispatchState,
		&job.FactCount, &job.IntentCount, &job.WorkingIntents, &job.UnclaimedIntents,
		&job.HintCount, &job.Request, &job.LastError, &job.RemoteCreatedAt,
		&job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &job, nil
}

func (s *Store) UpdateCairnJob(ctx context.Context, orgID, taskID string, detail *cairn.ProjectDetail, lastError string, synced bool) error {
	if detail == nil {
		return errCairnProjectRequired
	}
	p := detail.Project
	origin, goal := cairnProjectEndpoints(detail)
	state := cairnDispatchState(detail)
	facts, intents, working, unclaimed, hints := cairnProjectCounts(detail)
	remoteCreated := cairnTime(p.CreatedAt)
	_, err := s.Pool.Exec(ctx, `
		UPDATE cairn_jobs SET
			name=CASE WHEN $3 <> '' THEN $3 ELSE name END,
			origin=CASE WHEN $4 <> '' THEN $4 ELSE origin END,
			goal=CASE WHEN $5 <> '' THEN $5 ELSE goal END,
			bootstrap_enabled=$6, status=$7, native_status=$7, dispatch_state=$8,
			fact_count=$9, intent_count=$10, working_intents=$11,
			unclaimed_intents=$12, hint_count=$13, last_error=$14,
			remote_created_at=COALESCE($15, remote_created_at),
			last_synced_at=CASE WHEN $16 THEN now() ELSE last_synced_at END,
			updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, p.Title, origin, goal, p.BootstrapEnabled, p.Status, state,
		facts, intents, working, unclaimed, hints, lastError, remoteCreated, synced)
	return err
}

// UpdateCairnJobError records a fetch failure without discarding the last
// successfully imported graph counts or status.
func (s *Store) UpdateCairnJobError(ctx context.Context, orgID, taskID, lastError string) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE cairn_jobs SET last_error=$3, updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID, lastError)
	return err
}

func (s *Store) GetCairnJob(ctx context.Context, orgID, taskID string) (*CairnJob, error) {
	row := s.Pool.QueryRow(ctx, cairnJobSelect+` WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID)
	return scanCairnJob(row)
}

// DeleteCairnJob removes one tenant-owned project link and its imported graph
// evidence. Shared inventory projections are retained because other sources
// may still own those observations.
func (s *Store) DeleteCairnJob(ctx context.Context, orgID, taskID string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, query := range []string{
		`DELETE FROM cairn_framework_usage WHERE framework='cairn' AND org_id=$1::uuid AND task_id=$2`,
		`DELETE FROM cairn_findings WHERE org_id=$1::uuid AND task_id=$2`,
		`DELETE FROM cairn_assets WHERE org_id=$1::uuid AND task_id=$2`,
		`DELETE FROM cairn_jobs WHERE org_id=$1::uuid AND task_id=$2`,
	} {
		if _, err := tx.Exec(ctx, query, orgID, taskID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) ListCairnJobs(ctx context.Context, orgID, status string, limit, offset int) ([]CairnJob, int, error) {
	if limit == 0 {
		limit = 50
	}
	if limit < 0 {
		limit = -1
	}
	if offset < 0 {
		offset = 0
	}
	status = strings.ToLower(strings.TrimSpace(status))
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM cairn_jobs
		WHERE org_id=$1::uuid AND ($2='' OR lower(status)=lower($2))`,
		orgID, status).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, cairnJobSelect+`
		WHERE org_id=$1::uuid AND ($2='' OR lower(status)=lower($2))
		ORDER BY created_at DESC, id DESC LIMIT CASE WHEN $3 < 0 THEN NULL ELSE $3 END OFFSET $4`, orgID, status, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]CairnJob, 0)
	for rows.Next() {
		job, err := scanCairnJob(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *job)
	}
	return out, total, rows.Err()
}

// ListSyncableCairnJobs is the background-worker query across organizations.
func (s *Store) ListSyncableCairnJobs(ctx context.Context, limit int) ([]CairnJob, error) {
	return s.listSyncableCairnJobs(ctx, "", limit)
}

// ListSyncableCairnJobsForOrg is used by interactive sync and stays tenant-safe.
func (s *Store) ListSyncableCairnJobsForOrg(ctx context.Context, orgID string, limit int) ([]CairnJob, error) {
	return s.listSyncableCairnJobs(ctx, strings.TrimSpace(orgID), limit)
}

func (s *Store) listSyncableCairnJobs(ctx context.Context, orgID string, limit int) ([]CairnJob, error) {
	if limit == 0 {
		limit = 100
	}
	if limit < 0 {
		limit = -1
	}
	rows, err := s.Pool.Query(ctx, cairnJobSelect+`
		WHERE (NULLIF($1,'')::uuid IS NULL OR org_id=NULLIF($1,'')::uuid)
		  AND (lower(status) NOT IN ('completed','done','stopped','failed','cancelled','canceled','timeout','timed_out') OR last_synced_at IS NULL)
		ORDER BY updated_at ASC LIMIT CASE WHEN $2 < 0 THEN NULL ELSE $2 END`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CairnJob, 0)
	for rows.Next() {
		job, err := scanCairnJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

const cairnJobSelect = `
	SELECT id, org_id, coalesce(scope_id::text,''), task_id, name, origin, goal,
	       bootstrap_enabled, status, native_status, dispatch_state, fact_count,
	       intent_count, working_intents, unclaimed_intents, hint_count, request,
	       last_error, remote_created_at, last_synced_at, created_at, updated_at
	FROM cairn_jobs`

type cairnJobScanner interface {
	Scan(dest ...any) error
}

func scanCairnJob(row cairnJobScanner) (*CairnJob, error) {
	var job CairnJob
	err := row.Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Name, &job.Origin, &job.Goal,
		&job.BootstrapEnabled, &job.Status, &job.NativeStatus, &job.DispatchState,
		&job.FactCount, &job.IntentCount, &job.WorkingIntents, &job.UnclaimedIntents,
		&job.HintCount, &job.Request, &job.LastError, &job.RemoteCreatedAt,
		&job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt,
	)
	return &job, err
}

// UpsertCairnAssets stores only values literally present in Cairn facts.
func (s *Store) UpsertCairnAssets(ctx context.Context, orgID, scopeID, taskID string, assets []cairn.Asset) (int, error) {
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
			INSERT INTO cairn_assets
				(org_id, scope_id, task_id, external_id, type, value, domain, ip,
				 port, url, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8,
			        $9, $10, $11::jsonb)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
				scope_id=EXCLUDED.scope_id, type=EXCLUDED.type, value=EXCLUDED.value,
				domain=EXCLUDED.domain, ip=EXCLUDED.ip, port=EXCLUDED.port,
				url=EXCLUDED.url, data=EXCLUDED.data, last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, asset.ExternalID, asset.Type, asset.Value,
			asset.Domain, asset.IP, asset.Port, asset.URL, data)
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

// UpsertCairnFindings stores each non-structural Cairn fact as a confirmed
// finding. No finding is synthesized from prose outside the graph.
func (s *Store) UpsertCairnFindings(ctx context.Context, orgID, scopeID, taskID string, findings []cairn.Finding) (int, error) {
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
			INSERT INTO cairn_findings
				(org_id, scope_id, task_id, external_id, title, summary, severity,
				 status, category, verification, source_fact_id, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9,
			        $10, $11, $12::jsonb)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
				scope_id=EXCLUDED.scope_id, title=EXCLUDED.title, summary=EXCLUDED.summary,
				severity=EXCLUDED.severity, status=EXCLUDED.status,
				category=EXCLUDED.category, verification=EXCLUDED.verification,
				source_fact_id=EXCLUDED.source_fact_id, data=EXCLUDED.data,
				last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, finding.ExternalID, finding.Title, finding.Summary,
			finding.Severity, finding.Status, finding.Category, finding.Verification,
			finding.SourceFactID, data)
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

type CairnAssetFilter struct {
	TaskID  string
	ScopeID string
	Type    string
	Query   string
	Limit   int
	Offset  int
}

func (s *Store) ListCairnAssets(ctx context.Context, orgID string, filter CairnAssetFilter) ([]CairnAsset, int, error) {
	if filter.Limit == 0 {
		filter.Limit = 50
	}
	if filter.Limit < 0 {
		filter.Limit = -1
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	query := strings.TrimSpace(filter.Query)
	where := `FROM cairn_assets WHERE org_id=$1::uuid
		AND ($2='' OR task_id=$2)
		AND ($3='' OR scope_id=NULLIF($3,'')::uuid)
		AND ($4='' OR type=$4)
		AND ($5='' OR value ILIKE '%' || $5 || '%' OR domain ILIKE '%' || $5 || '%'
		     OR ip ILIKE '%' || $5 || '%' OR url ILIKE '%' || $5 || '%')`
	args := []any{orgID, filter.TaskID, filter.ScopeID, filter.Type, query}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id, org_id, coalesce(scope_id::text,''), task_id,
		external_id, type, value, domain, ip, port, url, data, first_seen, last_seen `+
		where+` ORDER BY last_seen DESC, id DESC LIMIT CASE WHEN $6 < 0 THEN NULL ELSE $6 END OFFSET $7`,
		append(args, filter.Limit, filter.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]CairnAsset, 0)
	for rows.Next() {
		var asset CairnAsset
		if err := rows.Scan(
			&asset.ID, &asset.OrgID, &asset.ScopeID, &asset.TaskID, &asset.ExternalID,
			&asset.Type, &asset.Value, &asset.Domain, &asset.IP, &asset.Port,
			&asset.URL, &asset.Data, &asset.FirstSeen, &asset.LastSeen,
		); err != nil {
			return nil, 0, err
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

type CairnFindingFilter struct {
	TaskID   string
	ScopeID  string
	Severity string
	Query    string
	Limit    int
	Offset   int
}

func (s *Store) ListCairnFindings(ctx context.Context, orgID string, filter CairnFindingFilter) ([]CairnFinding, int, error) {
	if filter.Limit == 0 {
		filter.Limit = 50
	}
	if filter.Limit < 0 {
		filter.Limit = -1
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	query := strings.TrimSpace(filter.Query)
	where := `FROM cairn_findings WHERE org_id=$1::uuid
		AND ($2='' OR task_id=$2)
		AND ($3='' OR scope_id=NULLIF($3,'')::uuid)
		AND ($4='' OR lower(severity)=lower($4))
		AND ($5='' OR title ILIKE '%' || $5 || '%' OR summary ILIKE '%' || $5 || '%'
		     OR category ILIKE '%' || $5 || '%' OR source_fact_id ILIKE '%' || $5 || '%')`
	args := []any{orgID, filter.TaskID, filter.ScopeID, filter.Severity, query}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id, org_id, coalesce(scope_id::text,''), task_id,
		external_id, title, summary, severity, status, category, verification,
		source_fact_id, data, first_seen, last_seen `+where+
		` ORDER BY last_seen DESC, id DESC LIMIT CASE WHEN $6 < 0 THEN NULL ELSE $6 END OFFSET $7`,
		append(args, filter.Limit, filter.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]CairnFinding, 0)
	for rows.Next() {
		var finding CairnFinding
		if err := rows.Scan(
			&finding.ID, &finding.OrgID, &finding.ScopeID, &finding.TaskID,
			&finding.ExternalID, &finding.Title, &finding.Summary, &finding.Severity,
			&finding.Status, &finding.Category, &finding.Verification,
			&finding.SourceFactID, &finding.Data, &finding.FirstSeen, &finding.LastSeen,
		); err != nil {
			return nil, 0, err
		}
		out = append(out, finding)
	}
	return out, total, rows.Err()
}

// ProjectCairnAssets adds literal IP facts to the shared tenant inventory.
// Domain-only evidence remains in cairn_assets because DNS resolution would
// create an observation Orbitscale did not receive from Cairn.
func (s *Store) ProjectCairnAssets(ctx context.Context, orgID, scopeID string, assets []cairn.Asset) (int, error) {
	byIP := map[string]model.Host{}
	for _, asset := range assets {
		raw := strings.TrimSpace(asset.IP)
		if raw == "" {
			raw = strings.TrimSpace(asset.Value)
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !isProjectableAddr(addr) {
			continue
		}
		ip := addr.String()
		host := byIP[ip]
		host.IP = ip
		if asset.Domain != "" {
			host.Hostnames = append(host.Hostnames, asset.Domain)
		}
		byIP[ip] = host
	}
	if len(byIP) == 0 {
		return 0, nil
	}
	hosts := make([]model.Host, 0, len(byIP))
	ips := make([]string, 0, len(byIP))
	for ip, host := range byIP {
		host.Hostnames = uniqueStrings(host.Hostnames)
		hosts = append(hosts, host)
		ips = append(ips, ip)
	}
	hostCount, _, err := s.UpsertResults(ctx, "", hosts, "cairn")
	if err != nil {
		return hostCount, err
	}
	if strings.TrimSpace(orgID) != "" {
		_, err = s.Pool.Exec(ctx, `
			INSERT INTO org_assets (org_id, host_id, scope_id, first_seen, last_seen)
			SELECT $1::uuid, h.id, NULLIF($2,'')::uuid, now(), now()
			FROM hosts h WHERE host(h.ip) = ANY($3::text[])
			ON CONFLICT (org_id, host_id) DO UPDATE SET
				last_seen=now(), scope_id=COALESCE(org_assets.scope_id, EXCLUDED.scope_id)`,
			orgID, scopeID, ips)
	}
	return hostCount, err
}

// UpsertCairnUsage records graph/dispatch evidence. Upstream Cairn does not
// expose LLM token or cost counters.
func (s *Store) UpsertCairnUsage(ctx context.Context, orgID, scopeID, taskID, runID string, usage cairn.Usage) error {
	data, _ := json.Marshal(usage.Data)
	if len(data) == 0 || string(data) == "null" {
		data = []byte("{}")
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO cairn_framework_usage
			(framework, org_id, scope_id, task_id, run_id, provider, model, requests,
			 input_tokens, output_tokens, total_tokens, cost_usd, data)
		VALUES ('cairn', $1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9,
		        $10, $11, $12::jsonb)
		ON CONFLICT (framework, org_id, task_id) DO UPDATE SET
			scope_id=EXCLUDED.scope_id,
			run_id=CASE WHEN EXCLUDED.run_id <> '' THEN EXCLUDED.run_id ELSE cairn_framework_usage.run_id END,
			provider=CASE WHEN EXCLUDED.provider <> '' THEN EXCLUDED.provider ELSE cairn_framework_usage.provider END,
			model=CASE WHEN EXCLUDED.model <> '' THEN EXCLUDED.model ELSE cairn_framework_usage.model END,
			requests=GREATEST(cairn_framework_usage.requests, EXCLUDED.requests),
			input_tokens=GREATEST(cairn_framework_usage.input_tokens, EXCLUDED.input_tokens),
			output_tokens=GREATEST(cairn_framework_usage.output_tokens, EXCLUDED.output_tokens),
			total_tokens=GREATEST(cairn_framework_usage.total_tokens, EXCLUDED.total_tokens),
			cost_usd=GREATEST(cairn_framework_usage.cost_usd, EXCLUDED.cost_usd),
			data=EXCLUDED.data, last_seen=now()`,
		orgID, scopeID, taskID, runID, usage.Provider, usage.Model, usage.Requests,
		usage.InputTokens, usage.OutputTokens, usage.TotalTokens, usage.CostUSD, data)
	return err
}

func (s *Store) GetCairnUsage(ctx context.Context, orgID, taskID string) (*CairnUsage, error) {
	var usage CairnUsage
	err := s.Pool.QueryRow(ctx, `
		SELECT id, framework, org_id, coalesce(scope_id::text,''), task_id, run_id,
		       provider, model, requests, total_tokens, cost_usd::float8, data,
		       first_seen, last_seen
		FROM cairn_framework_usage
		WHERE framework='cairn' AND org_id=$1::uuid AND task_id=$2`,
		orgID, taskID).Scan(
		&usage.ID, &usage.Framework, &usage.OrgID, &usage.ScopeID, &usage.TaskID,
		&usage.RunID, &usage.Provider, &usage.Model, &usage.Requests,
		&usage.TotalTokens, &usage.CostUSD, &usage.Data, &usage.FirstSeen, &usage.LastSeen,
	)
	if err != nil {
		return nil, err
	}
	return &usage, nil
}

func (s *Store) ListCairnUsage(ctx context.Context, orgID, scopeID string, limit int) ([]CairnUsage, error) {
	if limit == 0 {
		limit = 100
	}
	if limit < 0 {
		limit = -1
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, framework, org_id, coalesce(scope_id::text,''), task_id, run_id,
		       provider, model, requests, total_tokens, cost_usd::float8, data,
		       first_seen, last_seen
		FROM cairn_framework_usage
		WHERE framework='cairn' AND org_id=$1::uuid
		  AND ($2='' OR scope_id=NULLIF($2,'')::uuid)
		ORDER BY last_seen DESC, id DESC LIMIT CASE WHEN $3 < 0 THEN NULL ELSE $3 END`, orgID, scopeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CairnUsage, 0)
	for rows.Next() {
		var usage CairnUsage
		if err := rows.Scan(
			&usage.ID, &usage.Framework, &usage.OrgID, &usage.ScopeID, &usage.TaskID,
			&usage.RunID, &usage.Provider, &usage.Model, &usage.Requests,
			&usage.TotalTokens, &usage.CostUSD, &usage.Data, &usage.FirstSeen, &usage.LastSeen,
		); err != nil {
			return nil, err
		}
		out = append(out, usage)
	}
	return out, rows.Err()
}

func cairnProjectEndpoints(detail *cairn.ProjectDetail) (origin, goal string) {
	for _, fact := range detail.Facts {
		switch fact.ID {
		case "origin":
			origin = fact.Description
		case "goal":
			goal = fact.Description
		}
	}
	return origin, goal
}

func cairnProjectCounts(detail *cairn.ProjectDetail) (facts, intents, working, unclaimed, hints int) {
	facts = len(detail.Facts)
	intents = len(detail.Intents)
	hints = len(detail.Hints)
	for _, intent := range detail.Intents {
		if intent.To != nil {
			continue
		}
		if intent.Worker != nil && strings.TrimSpace(*intent.Worker) != "" {
			working++
		} else {
			unclaimed++
		}
	}
	return facts, intents, working, unclaimed, hints
}

func cairnDispatchState(detail *cairn.ProjectDetail) string {
	if detail == nil {
		return "unknown"
	}
	switch strings.ToLower(strings.TrimSpace(detail.Project.Status)) {
	case "completed":
		return "completed"
	case "stopped":
		return "stopped"
	}
	if detail.Project.Reason != nil {
		return "reasoning"
	}
	facts, _, working, unclaimed, _ := cairnProjectCounts(detail)
	switch {
	case working > 0:
		return "exploring"
	case unclaimed > 0:
		return "dispatching"
	case facts <= 2 && detail.Project.BootstrapEnabled:
		return "bootstrapping"
	default:
		return "waiting"
	}
}

func cairnTime(value string) *time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			parsed = parsed.UTC()
			return &parsed
		}
	}
	return nil
}

type cairnStoreError string

func (e cairnStoreError) Error() string { return string(e) }

const errCairnProjectRequired cairnStoreError = "cairn project detail is required"
