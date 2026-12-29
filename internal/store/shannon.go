package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/shannon"
)

// ShannonJob links one Orbitscale scope to one resumable Shannon workspace.
type ShannonJob struct {
	ID             string         `json:"id"`
	OrgID          string         `json:"org_id"`
	ScopeID        string         `json:"scope_id,omitempty"`
	TaskID         string         `json:"task_id"`
	Workspace      string         `json:"workspace"`
	WorkflowID     string         `json:"workflow_id"`
	TaskQueue      string         `json:"-"`
	ContainerID    string         `json:"-"`
	Name           string         `json:"name"`
	TargetURL      string         `json:"target_url"`
	Repository     string         `json:"repository"`
	Description    string         `json:"description"`
	Goal           string         `json:"goal"`
	Status         string         `json:"status"`
	TemporalStatus string         `json:"temporal_status,omitempty"`
	Phase          string         `json:"phase,omitempty"`
	LastError      string         `json:"last_error,omitempty"`
	Options        map[string]any `json:"-"`
	LastSyncedAt   *time.Time     `json:"last_synced_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// ShannonAsset is a complete imported framework asset.
type ShannonAsset struct {
	ID         string         `json:"id"`
	OrgID      string         `json:"org_id"`
	ScopeID    string         `json:"scope_id,omitempty"`
	TaskID     string         `json:"task_id"`
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Data       map[string]any `json:"data"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
}

// ShannonFinding is one imported Shannon finding.
type ShannonFinding struct {
	ID          string         `json:"id"`
	OrgID       string         `json:"org_id"`
	ScopeID     string         `json:"scope_id,omitempty"`
	TaskID      string         `json:"task_id"`
	ExternalID  string         `json:"external_id"`
	Title       string         `json:"title"`
	Category    string         `json:"category"`
	Severity    string         `json:"severity"`
	Status      string         `json:"status"`
	Confidence  string         `json:"confidence"`
	OWASP       string         `json:"owasp"`
	Location    string         `json:"location"`
	Summary     string         `json:"summary"`
	Evidence    string         `json:"evidence"`
	Remediation string         `json:"remediation"`
	Data        map[string]any `json:"data"`
	FirstSeen   time.Time      `json:"first_seen"`
	LastSeen    time.Time      `json:"last_seen"`
}

func (s *Store) CreateShannonJob(ctx context.Context, orgID, scopeID string, task shannon.Task, options map[string]any) (*ShannonJob, error) {
	raw, _ := json.Marshal(options)
	var job ShannonJob
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO shannon_jobs
		  (org_id, scope_id, task_id, workspace, workflow_id, task_queue, container_id,
		   name, target_url, repository, description, goal, status, options)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		RETURNING `+shannonJobColumns,
		orgID, scopeID, task.ID, task.Workspace, task.WorkflowID, task.TaskQueue, task.ContainerID,
		task.Name, task.TargetURL, task.Repository, task.Description, task.Goal, firstNonEmptyString(task.Status, "queued"), raw).Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Workspace, &job.WorkflowID,
		&job.TaskQueue, &job.ContainerID, &job.Name, &job.TargetURL, &job.Repository,
		&job.Description, &job.Goal, &job.Status, &job.TemporalStatus, &job.Phase,
		&job.LastError, &job.Options, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &job, nil
}

const shannonJobColumns = `id, org_id, coalesce(scope_id::text,''), task_id, workspace, workflow_id,
	task_queue, container_id, name, target_url, repository, description, goal, status,
	temporal_status, phase, last_error, options, last_synced_at, created_at, updated_at`

func (s *Store) GetShannonJob(ctx context.Context, orgID, taskID string) (*ShannonJob, error) {
	var job ShannonJob
	err := s.Pool.QueryRow(ctx, `
		SELECT `+shannonJobColumns+` FROM shannon_jobs
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID).Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Workspace, &job.WorkflowID,
		&job.TaskQueue, &job.ContainerID, &job.Name, &job.TargetURL, &job.Repository,
		&job.Description, &job.Goal, &job.Status, &job.TemporalStatus, &job.Phase,
		&job.LastError, &job.Options, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &job, nil
}

func (s *Store) ListShannonJobs(ctx context.Context, orgID string, limit int) ([]ShannonJob, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+shannonJobColumns+`
		FROM shannon_jobs WHERE org_id=$1::uuid ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShannonJob, 0)
	for rows.Next() {
		job, err := scanShannonJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

func (s *Store) ListSyncableShannonJobs(ctx context.Context, limit int) ([]ShannonJob, error) {
	return s.listSyncableShannonJobs(ctx, "", limit)
}

// ListSyncableShannonJobsForOrg bounds an interactive sync operation to the
// caller's organization. The background worker uses ListSyncableShannonJobs.
func (s *Store) ListSyncableShannonJobsForOrg(ctx context.Context, orgID string, limit int) ([]ShannonJob, error) {
	if strings.TrimSpace(orgID) == "" {
		return nil, errors.New("organization is required")
	}
	return s.listSyncableShannonJobs(ctx, orgID, limit)
}

func (s *Store) listSyncableShannonJobs(ctx context.Context, orgID string, limit int) ([]ShannonJob, error) {
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT ` + shannonJobColumns + `
		FROM shannon_jobs
		WHERE (lower(status) NOT IN ('completed','done','failed','cancelled','canceled','stopped','timeout','timed_out','budget_exceeded')
		   OR last_synced_at IS NULL)`
	args := []any{limit}
	if orgID != "" {
		query += ` AND org_id=$2::uuid`
		args = append(args, orgID)
	}
	query += ` ORDER BY updated_at ASC LIMIT $1`
	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShannonJob, 0)
	for rows.Next() {
		job, err := scanShannonJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

type shannonJobScanner interface {
	Scan(dest ...any) error
}

func scanShannonJob(row shannonJobScanner) (*ShannonJob, error) {
	var job ShannonJob
	err := row.Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Workspace, &job.WorkflowID,
		&job.TaskQueue, &job.ContainerID, &job.Name, &job.TargetURL, &job.Repository,
		&job.Description, &job.Goal, &job.Status, &job.TemporalStatus, &job.Phase,
		&job.LastError, &job.Options, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt)
	return &job, err
}

func (s *Store) UpdateShannonTask(ctx context.Context, orgID, taskID string, task shannon.Task, status shannon.Status, lastError string, synced bool) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE shannon_jobs SET
		  workflow_id=$3, task_queue=$4, container_id=$5, status=$6, temporal_status=$7,
		  phase=$8, last_error=$9,
		  last_synced_at=CASE WHEN $10 THEN now() ELSE last_synced_at END,
		  updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, task.WorkflowID, task.TaskQueue, task.ContainerID,
		firstNonEmptyString(status.Status, task.Status, "unknown"), status.TemporalStatus,
		status.Phase, lastError, synced)
	return err
}

func (s *Store) UpdateShannonLaunch(ctx context.Context, orgID, taskID string, task shannon.Task) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE shannon_jobs SET workflow_id=$3, task_queue=$4, container_id=$5,
		  status=$6, last_error='', updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`,
		orgID, taskID, task.WorkflowID, task.TaskQueue, task.ContainerID, task.Status)
	return err
}

func (s *Store) UpdateShannonModel(ctx context.Context, orgID, taskID, model string) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE shannon_jobs
		SET options=jsonb_set(options, '{model}', to_jsonb($3::text), true), updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID, model)
	return err
}

// UpdateShannonOptions merges mutable, non-secret launch settings into the
// tenant-owned task row. Credentials remain in the private workspace config.
// UpdateShannonTaskFields persists mutable launch fields edited for the next
// Shannon run.
func (s *Store) UpdateShannonTaskFields(ctx context.Context, orgID, taskID, targetURL, repository, description, goal string) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE shannon_jobs
		SET target_url=$3, repository=$4, description=$5, goal=$6, updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID, targetURL, repository, description, goal)
	return err
}

func (s *Store) UpdateShannonOptions(ctx context.Context, orgID, taskID string, patch map[string]any) error {
	if len(patch) == 0 {
		return nil
	}
	raw, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `
		UPDATE shannon_jobs
		SET options = options || $3::jsonb, updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID, raw)
	return err
}

func (s *Store) UpsertShannonAssets(ctx context.Context, orgID, scopeID, taskID string, assets []shannon.Asset) (int, error) {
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
		raw, _ := json.Marshal(asset)
		_, err := tx.Exec(ctx, `
			INSERT INTO shannon_assets (org_id, scope_id, task_id, external_id, type, value, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE
			SET type=EXCLUDED.type, value=EXCLUDED.value, data=EXCLUDED.data,
			    last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, asset.ExternalID, asset.Type, asset.Value, raw)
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

func (s *Store) UpsertShannonFindings(ctx context.Context, orgID, scopeID, taskID string, findings []shannon.Finding) (int, error) {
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
		raw, _ := json.Marshal(finding)
		_, err := tx.Exec(ctx, `
			INSERT INTO shannon_findings
			  (org_id, scope_id, task_id, external_id, title, category, severity, status,
			   confidence, owasp, location, summary, evidence, remediation, data)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8,
			        $9, $10, $11, $12, $13, $14, $15)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE SET
			  title=EXCLUDED.title, category=EXCLUDED.category, severity=EXCLUDED.severity,
			  status=EXCLUDED.status, confidence=EXCLUDED.confidence, owasp=EXCLUDED.owasp,
			  location=EXCLUDED.location, summary=EXCLUDED.summary,
			  evidence=EXCLUDED.evidence, remediation=EXCLUDED.remediation,
			  data=EXCLUDED.data, last_seen=now(), imported_at=now()`,
			orgID, scopeID, taskID, finding.ExternalID, finding.Title, finding.Category,
			finding.Severity, finding.Status, finding.Confidence, finding.OWASP,
			finding.Location, finding.Summary, finding.Evidence, finding.Remediation, raw)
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

func (s *Store) ListShannonAssets(ctx context.Context, orgID, taskID, typ string, limit, offset int) ([]ShannonAsset, int, error) {
	if limit <= 0 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	args := []any{orgID, strings.TrimSpace(taskID), strings.TrimSpace(typ)}
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM shannon_assets WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR type=$3)`, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id, type, value,
		       data, first_seen, last_seen
		FROM shannon_assets WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR type=$3)
		ORDER BY last_seen DESC LIMIT $4 OFFSET $5`, orgID, taskID, typ, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ShannonAsset, 0)
	for rows.Next() {
		var asset ShannonAsset
		if err := rows.Scan(&asset.ID, &asset.OrgID, &asset.ScopeID, &asset.TaskID, &asset.ExternalID,
			&asset.Type, &asset.Value, &asset.Data, &asset.FirstSeen, &asset.LastSeen); err != nil {
			return nil, 0, err
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

func (s *Store) ListShannonFindings(ctx context.Context, orgID, taskID, severity string, limit, offset int) ([]ShannonFinding, int, error) {
	if limit <= 0 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM shannon_findings WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR lower(severity)=lower($3))`,
		orgID, taskID, severity).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id, title, category,
		       severity, status, confidence, owasp, location, summary, evidence, remediation,
		       data, first_seen, last_seen
		FROM shannon_findings WHERE org_id=$1::uuid
		  AND ($2='' OR task_id=$2) AND ($3='' OR lower(severity)=lower($3))
		ORDER BY last_seen DESC LIMIT $4 OFFSET $5`, orgID, taskID, severity, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ShannonFinding, 0)
	for rows.Next() {
		var finding ShannonFinding
		if err := rows.Scan(&finding.ID, &finding.OrgID, &finding.ScopeID, &finding.TaskID,
			&finding.ExternalID, &finding.Title, &finding.Category, &finding.Severity,
			&finding.Status, &finding.Confidence, &finding.OWASP, &finding.Location,
			&finding.Summary, &finding.Evidence, &finding.Remediation, &finding.Data,
			&finding.FirstSeen, &finding.LastSeen); err != nil {
			return nil, 0, err
		}
		out = append(out, finding)
	}
	return out, total, rows.Err()
}

// ProjectShannonAssets projects IP/service discoveries into Orbitscale's shared
// tenant inventory. Domain-only assets remain in shannon_assets as evidence.
func (s *Store) ProjectShannonAssets(ctx context.Context, orgID, scopeID string, assets []shannon.Asset) (int, error) {
	scopeDomain := ""
	if strings.TrimSpace(scopeID) != "" {
		scope, err := s.GetCheckupScope(ctx, orgID, scopeID)
		if err != nil {
			return 0, fmt.Errorf("load Shannon scope: %w", err)
		}
		scopeDomain = strings.TrimSpace(scope.Domain)
		if scopeDomain == "" {
			scopeDomain = strings.TrimSpace(scope.Value)
		}
	}
	byIP := map[string]*model.Host{}
	for _, asset := range assets {
		if scopeDomain != "" && !shannonAssetInScope(scopeDomain, asset) {
			continue
		}
		rawIP := strings.TrimSpace(asset.IP)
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
		h := byIP[ip]
		if h == nil {
			h = &model.Host{IP: ip}
			byIP[ip] = h
		}
		if asset.Domain != "" {
			h.Hostnames = append(h.Hostnames, asset.Domain)
			h.Domains = append(h.Domains, asset.Domain)
		}
		if asset.Port <= 0 {
			continue
		}
		transport := "tcp"
		protocol := firstNonEmptyString(scheme(asset.URL), asset.Type)
		svc := model.Service{
			Port: asset.Port, Transport: transport, State: "open", Protocol: protocol,
			Product: "Shannon", Source: "shannon",
		}
		if asset.URL != "" {
			svc.HTTP = &model.HTTP{URL: asset.URL}
		}
		h.Services = append(h.Services, svc)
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
	_, services, err := s.UpsertResults(ctx, "", hosts, "shannon")
	if err != nil {
		return services, err
	}
	if orgID != "" && len(ips) > 0 {
		_, err = s.Pool.Exec(ctx, `
			INSERT INTO org_assets (org_id, host_id, scope_id, first_seen, last_seen)
			SELECT $1::uuid, h.id, NULLIF($2,'')::uuid, now(), now()
			FROM hosts h WHERE host(h.ip) = ANY($3::text[])
			ON CONFLICT (org_id, host_id) DO UPDATE SET last_seen=now()`, orgID, scopeID, ips)
	}
	return services, err
}

func shannonAssetInScope(scopeDomain string, asset shannon.Asset) bool {
	if strings.TrimSpace(asset.URL) != "" {
		return shannon.HostAllowed(scopeDomain, asset.URL)
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(asset.Domain)), ".")
	scope := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(scopeDomain)), ".")
	return host != "" && (host == scope || strings.HasSuffix(host, "."+scope))
}

func scheme(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Scheme
}
