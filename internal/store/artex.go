package store

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/artex"
	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// ArtexJob links one Orbitscale scope to one ARTEX task.
type ArtexJob struct {
	ID           string     `json:"id"`
	OrgID        string     `json:"org_id"`
	ScopeID      string     `json:"scope_id,omitempty"`
	TaskID       string     `json:"task_id"`
	Description  string     `json:"description"`
	Goal         string     `json:"goal"`
	Status       string     `json:"status"`
	LastError    string     `json:"last_error,omitempty"`
	LastSyncedAt *time.Time `json:"last_synced_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// ArtexAsset is one imported ARTEX asset. Data holds the complete framework row.
type ArtexAsset struct {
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

// ArtexFinding is one imported ARTEX finding.
type ArtexFinding struct {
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

func (s *Store) CreateArtexJob(ctx context.Context, orgID, scopeID, taskID, description, goal string) (*ArtexJob, error) {
	var job ArtexJob
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO artex_jobs (org_id, scope_id, task_id, description, goal)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5)
		RETURNING id, org_id, coalesce(scope_id::text,''), task_id, description, goal, status,
		          last_error, last_synced_at, created_at, updated_at`,
		orgID, scopeID, taskID, description, goal).Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Description, &job.Goal,
		&job.Status, &job.LastError, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &job, nil
}

func (s *Store) UpdateArtexJob(ctx context.Context, orgID, taskID, status, lastError string, synced bool) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE artex_jobs SET status=$3, last_error=$4,
		       last_synced_at=CASE WHEN $5 THEN now() ELSE last_synced_at END,
		       updated_at=now()
		WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID, status, lastError, synced)
	return err
}

// DeleteArtexJob removes the tenant's task record and imported mirror after the
// upstream task has been deleted. It is idempotent for already-removed tasks.
func (s *Store) DeleteArtexJob(ctx context.Context, orgID, taskID string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM artex_findings WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM artex_assets WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM artex_jobs WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) GetArtexJob(ctx context.Context, orgID, taskID string) (*ArtexJob, error) {
	var job ArtexJob
	err := s.Pool.QueryRow(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, description, goal, status,
		       last_error, last_synced_at, created_at, updated_at
		FROM artex_jobs WHERE org_id=$1::uuid AND task_id=$2`, orgID, taskID).Scan(
		&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Description, &job.Goal,
		&job.Status, &job.LastError, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &job, nil
}

// ListArtexTaskIDs returns every ARTEX task identifier owned by one tenant.
// Console routes use this set before forwarding any shared ARTEX resource.
func (s *Store) ListArtexTaskIDs(ctx context.Context, orgID string) (map[string]bool, error) {
	rows, err := s.Pool.Query(ctx, `SELECT task_id FROM artex_jobs WHERE org_id=$1::uuid`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var taskID string
		if err := rows.Scan(&taskID); err != nil {
			return nil, err
		}
		if strings.TrimSpace(taskID) != "" {
			out[taskID] = true
		}
	}
	return out, rows.Err()
}

func (s *Store) ListArtexJobs(ctx context.Context, orgID, status string, limit, offset int) ([]ArtexJob, int, error) {
	// Negative limit means no cap; zero uses the historical page default.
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
		SELECT count(*) FROM artex_jobs
		WHERE org_id=$1::uuid AND ($2='' OR lower(status)=$2)`, orgID, status).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, description, goal, status,
		       last_error, last_synced_at, created_at, updated_at
		FROM artex_jobs WHERE org_id=$1::uuid AND ($2='' OR lower(status)=$2)
		ORDER BY created_at DESC LIMIT CASE WHEN $3 < 0 THEN NULL ELSE $3 END OFFSET $4`, orgID, status, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ArtexJob, 0)
	for rows.Next() {
		var job ArtexJob
		if err := rows.Scan(&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Description, &job.Goal,
			&job.Status, &job.LastError, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, job)
	}
	return out, total, rows.Err()
}

// ListSyncableArtexJobs returns jobs that may still produce assets.
func (s *Store) ListSyncableArtexJobs(ctx context.Context, limit int) ([]ArtexJob, error) {
	return s.listSyncableArtexJobs(ctx, "", limit)
}

// ListSyncableArtexJobsForOrg is the tenant-scoped variant used by explicit API
// sync actions. An empty org remains an internal/admin-only all-orgs query.
func (s *Store) ListSyncableArtexJobsForOrg(ctx context.Context, orgID string, limit int) ([]ArtexJob, error) {
	return s.listSyncableArtexJobs(ctx, strings.TrimSpace(orgID), limit)
}

func (s *Store) listSyncableArtexJobs(ctx context.Context, orgID string, limit int) ([]ArtexJob, error) {
	if limit == 0 {
		limit = 100
	}
	if limit < 0 {
		limit = -1
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, description, goal, status,
		       last_error, last_synced_at, created_at, updated_at
		FROM artex_jobs
		WHERE (NULLIF($1,'')::uuid IS NULL OR org_id=NULLIF($1,'')::uuid)
		  AND (lower(status) NOT IN ('completed','done','failed','cancelled','canceled','stopped','timeout','timed_out','interrupted','error','succeeded')
		       OR last_synced_at IS NULL)
		ORDER BY updated_at ASC LIMIT CASE WHEN $2 < 0 THEN NULL ELSE $2 END`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ArtexJob, 0)
	for rows.Next() {
		var job ArtexJob
		if err := rows.Scan(&job.ID, &job.OrgID, &job.ScopeID, &job.TaskID, &job.Description, &job.Goal,
			&job.Status, &job.LastError, &job.LastSyncedAt, &job.CreatedAt, &job.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

// UpsertArtexAssets stores framework rows idempotently.
func (s *Store) UpsertArtexAssets(ctx context.Context, orgID, scopeID, taskID string, assets []artex.Asset) (int, error) {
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
		if asset.ID <= 0 {
			continue
		}
		data, _ := json.Marshal(asset)
		value := firstNonEmptyString(asset.URL, asset.Domain, asset.IP, asset.RootDomain, asset.AppName, asset.ServiceName)
		observedAt := artexObservedAt(asset.LastSeen)
		_, err := tx.Exec(ctx, `
			INSERT INTO artex_assets (org_id, scope_id, task_id, external_id, type, value, data, first_seen, last_seen)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $8)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE
			SET type=EXCLUDED.type, value=EXCLUDED.value, data=EXCLUDED.data,
			    last_seen=EXCLUDED.last_seen, imported_at=now()`,
			orgID, scopeID, taskID, strconv.FormatInt(asset.ID.Int64(), 10), asset.Type, value, data, observedAt)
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

// UpsertArtexFindings stores framework findings idempotently.
func (s *Store) UpsertArtexFindings(ctx context.Context, orgID, scopeID, taskID string, findings []artex.Finding) (int, error) {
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
		if f.ID <= 0 {
			continue
		}
		data, _ := json.Marshal(f)
		observedAt := artexObservedAt(f.LastSeen)
		_, err := tx.Exec(ctx, `
			INSERT INTO artex_findings (org_id, scope_id, task_id, external_id, vuln_class, name,
			                            severity, status, summary, evidence, verification, data, first_seen, last_seen)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
			ON CONFLICT (org_id, task_id, external_id) DO UPDATE
			SET vuln_class=EXCLUDED.vuln_class, name=EXCLUDED.name, severity=EXCLUDED.severity,
			    status=EXCLUDED.status, summary=EXCLUDED.summary, evidence=EXCLUDED.evidence,
			    verification=EXCLUDED.verification, data=EXCLUDED.data,
			    last_seen=EXCLUDED.last_seen, imported_at=now()`,
			orgID, scopeID, taskID, strconv.FormatInt(f.ID.Int64(), 10), f.VulnClass, f.Name,
			f.Severity, f.Status, f.Summary, f.Evidence, f.VerificationStatus, data, observedAt)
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

func (s *Store) ListArtexAssets(ctx context.Context, orgID, typ string, limit, offset int) ([]ArtexAsset, int, error) {
	if limit == 0 {
		limit = 50
	}
	if limit < 0 {
		limit = -1
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM artex_assets WHERE org_id=$1::uuid AND ($2='' OR type=$2)`,
		orgID, strings.TrimSpace(typ)).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id, type, value, data,
		       first_seen, last_seen
		FROM artex_assets WHERE org_id=$1::uuid AND ($2='' OR type=$2)
		ORDER BY last_seen DESC LIMIT CASE WHEN $3 < 0 THEN NULL ELSE $3 END OFFSET $4`, orgID, strings.TrimSpace(typ), limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ArtexAsset, 0)
	for rows.Next() {
		var a ArtexAsset
		if err := rows.Scan(&a.ID, &a.OrgID, &a.ScopeID, &a.TaskID, &a.ExternalID, &a.Type, &a.Value,
			&a.Data, &a.FirstSeen, &a.LastSeen); err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

func (s *Store) ListArtexFindings(ctx context.Context, orgID, severity string, limit, offset int) ([]ArtexFinding, int, error) {
	if limit == 0 {
		limit = 50
	}
	if limit < 0 {
		limit = -1
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM artex_findings WHERE org_id=$1::uuid AND ($2='' OR lower(severity)=lower($2))`,
		orgID, strings.TrimSpace(severity)).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id, coalesce(scope_id::text,''), task_id, external_id, vuln_class, name,
		       severity, status, summary, evidence, verification, data, first_seen, last_seen
		FROM artex_findings WHERE org_id=$1::uuid AND ($2='' OR lower(severity)=lower($2))
		ORDER BY last_seen DESC LIMIT CASE WHEN $3 < 0 THEN NULL ELSE $3 END OFFSET $4`, orgID, strings.TrimSpace(severity), limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ArtexFinding, 0)
	for rows.Next() {
		var f ArtexFinding
		if err := rows.Scan(&f.ID, &f.OrgID, &f.ScopeID, &f.TaskID, &f.ExternalID, &f.VulnClass,
			&f.Name, &f.Severity, &f.Status, &f.Summary, &f.Evidence, &f.Verification, &f.Data,
			&f.FirstSeen, &f.LastSeen); err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// ProjectArtexAssets projects ARTEX IP/service rows into Orbitscale's shared host
// and service inventory, then links those hosts to the tenant. Framework assets
// without an address stay in artex_assets as evidence.
func (s *Store) ProjectArtexAssets(ctx context.Context, orgID, scopeID string, assets []artex.Asset) (int, error) {
	byIP := map[string]*model.Host{}
	for _, asset := range assets {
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
		}
		if asset.RootDomain != "" {
			h.Domains = append(h.Domains, asset.RootDomain)
		}
		if asset.Type != "service" || asset.Port == nil || *asset.Port <= 0 || *asset.Port > 65535 {
			continue
		}
		svc := model.Service{
			Port: *asset.Port, Transport: "tcp", State: "open",
			Protocol: asset.ServiceType, Product: firstNonEmptyString(asset.ServiceName, asset.ServiceType),
			Source: "artex",
		}
		if asset.URL != "" || asset.StatusCode != nil || asset.PageTitle != "" {
			svc.HTTP = &model.HTTP{URL: asset.URL, Status: intValue(asset.StatusCode), Title: asset.PageTitle}
		}
		h.Services = append(h.Services, svc)
	}
	hosts := make([]model.Host, 0, len(byIP))
	ips := make([]string, 0, len(byIP))
	for ip, h := range byIP {
		hosts = append(hosts, *h)
		ips = append(ips, ip)
	}
	if len(hosts) == 0 {
		return 0, nil
	}
	_, services, err := s.UpsertResults(ctx, "", hosts, "artex")
	if err != nil {
		return services, err
	}
	if strings.TrimSpace(orgID) != "" && len(ips) > 0 {
		_, err = s.Pool.Exec(ctx, `
			INSERT INTO org_assets (org_id, host_id, scope_id, first_seen, last_seen)
			SELECT $1::uuid, h.id, NULLIF($2,'')::uuid, now(), now()
			FROM hosts h WHERE host(h.ip) = ANY($3::text[])
			ON CONFLICT (org_id, host_id) DO UPDATE SET last_seen=now()`,
			orgID, scopeID, ips)
	}
	return services, err
}

func intValue(v *int) int {
	if v == nil {
		return 0
	}
	return *v
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func artexObservedAt(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999-07", "2006-01-02 15:04:05-07"} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC()
		}
	}
	return time.Now().UTC()
}
