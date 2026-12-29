package store

import (
	"context"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/intel"
)

// VulnAlert is an asset-specific vulnerability event. It is deliberately
// separate from checkup findings: a CVE can become relevant after the last
// scan because NVD, KEV, or an exploit feed changed.
type VulnAlert struct {
	ID         string     `json:"id"`
	OrgID      string     `json:"org_id"`
	HostID     string     `json:"host_id"`
	ServiceID  string     `json:"service_id"`
	CVEID      string     `json:"cve_id"`
	Kind       string     `json:"kind"`
	Title      string     `json:"title"`
	Severity   string     `json:"severity"`
	CVSS       float64    `json:"cvss"`
	EPSS       float64    `json:"epss"`
	KEV        bool       `json:"kev"`
	Source     string     `json:"source"`
	Detail     string     `json:"detail"`
	FirstSeen  time.Time  `json:"first_seen"`
	LastSeen   time.Time  `json:"last_seen"`
	ReadAt     *time.Time `json:"read_at,omitempty"`
	NotifiedAt *time.Time `json:"notified_at,omitempty"`
	HostIP     string     `json:"host_ip,omitempty"`
	Port       int        `json:"port,omitempty"`
	Product    string     `json:"product,omitempty"`
}

// SyncVulnAlertsForCVEs inserts new (org, service, cve, kind) alerts for CVEs
// that currently match organizations' assets. Existing alerts are left alone;
// only newly inserted rows are returned.
func (s *Store) SyncVulnAlertsForCVEs(ctx context.Context, cveIDs []string, kind, source string) ([]VulnAlert, error) {
	if len(cveIDs) == 0 {
		return nil, nil
	}
	rows, err := s.Pool.Query(ctx, `
		WITH matched AS (
			SELECT DISTINCT oa.org_id, s.host_id, s.id AS service_id, sc.cve_id,
			       c.cvss_score, c.cvss_severity, c.kev, c.epss, c.description, s.port, s.product,
			       h.ip::text AS host_ip
			FROM service_cves sc
			JOIN cves c ON c.id=sc.cve_id
			JOIN services s ON s.id=sc.service_id
			JOIN hosts h ON h.id=s.host_id
			JOIN org_assets oa ON oa.host_id=s.host_id
			WHERE sc.cve_id = ANY($1::text[])
		)
		INSERT INTO vuln_alerts (org_id, host_id, service_id, cve_id, kind, title, severity,
			cvss, epss, kev, source, detail)
		SELECT org_id, host_id, service_id, cve_id, $2,
		       cve_id || ' on ' || coalesce(nullif(product,''), host_ip),
		       coalesce(cvss_severity,''), coalesce(cvss_score,0), coalesce(epss,0), kev, $3,
		       coalesce(description,'')
		FROM matched
		ON CONFLICT (org_id, service_id, cve_id, kind) DO NOTHING
		RETURNING id, org_id, host_id, service_id, cve_id, kind, title, severity, cvss,
		          epss, kev, source, detail, first_seen, last_seen, read_at, notified_at`,
		cveIDs, kind, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnAlert{}
	for rows.Next() {
		var a VulnAlert
		if err := rows.Scan(&a.ID, &a.OrgID, &a.HostID, &a.ServiceID, &a.CVEID, &a.Kind,
			&a.Title, &a.Severity, &a.CVSS, &a.EPSS, &a.KEV, &a.Source, &a.Detail,
			&a.FirstSeen, &a.LastSeen, &a.ReadAt, &a.NotifiedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SyncKEVVulnAlerts inserts alerts for recent KEV additions matched to assets.
func (s *Store) SyncKEVVulnAlerts(ctx context.Context) ([]VulnAlert, error) {
	rows, err := s.Pool.Query(ctx, `
		WITH matched AS (
			SELECT DISTINCT oa.org_id, s.host_id, s.id AS service_id, sc.cve_id,
			       c.cvss_score, c.cvss_severity, c.epss, c.description, s.port, s.product,
			       h.ip::text AS host_ip
			FROM service_cves sc
			JOIN cves c ON c.id=sc.cve_id
			JOIN services s ON s.id=sc.service_id
			JOIN hosts h ON h.id=s.host_id
			JOIN org_assets oa ON oa.host_id=s.host_id
			WHERE c.kev AND c.kev_added >= current_date - 30
		)
		INSERT INTO vuln_alerts (org_id, host_id, service_id, cve_id, kind, title, severity,
			cvss, epss, kev, source, detail)
		SELECT org_id, host_id, service_id, cve_id, 'kev_added',
		       cve_id || ' is in CISA KEV',
		       coalesce(cvss_severity,''), coalesce(cvss_score,0), coalesce(epss,0), true, 'cisa-kev',
		       coalesce(description,'')
		FROM matched
		ON CONFLICT (org_id, service_id, cve_id, kind) DO NOTHING
		RETURNING id, org_id, host_id, service_id, cve_id, kind, title, severity, cvss,
		          epss, kev, source, detail, first_seen, last_seen, read_at, notified_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnAlert{}
	for rows.Next() {
		var a VulnAlert
		if err := rows.Scan(&a.ID, &a.OrgID, &a.HostID, &a.ServiceID, &a.CVEID, &a.Kind,
			&a.Title, &a.Severity, &a.CVSS, &a.EPSS, &a.KEV, &a.Source, &a.Detail,
			&a.FirstSeen, &a.LastSeen, &a.ReadAt, &a.NotifiedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListVulnAlerts returns org alerts newest first with asset context.
func (s *Store) ListVulnAlerts(ctx context.Context, orgID string, limit int) ([]VulnAlert, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT a.id, a.org_id, a.host_id, a.service_id, a.cve_id, a.kind, a.title,
		       a.severity, a.cvss, a.epss, a.kev, a.source, a.detail, a.first_seen,
		       a.last_seen, a.read_at, a.notified_at, h.ip::text, s.port, s.product
		FROM vuln_alerts a
		JOIN hosts h ON h.id=a.host_id
		JOIN services s ON s.id=a.service_id
		WHERE a.org_id=$1
		ORDER BY a.first_seen DESC
		LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnAlert{}
	for rows.Next() {
		var a VulnAlert
		if err := rows.Scan(&a.ID, &a.OrgID, &a.HostID, &a.ServiceID, &a.CVEID, &a.Kind,
			&a.Title, &a.Severity, &a.CVSS, &a.EPSS, &a.KEV, &a.Source, &a.Detail,
			&a.FirstSeen, &a.LastSeen, &a.ReadAt, &a.NotifiedAt, &a.HostIP, &a.Port, &a.Product); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) MarkVulnAlertRead(ctx context.Context, orgID, id string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE vuln_alerts SET read_at=now() WHERE id=$1 AND org_id=$2`, id, orgID)
	return err
}

func (s *Store) MarkVulnAlertsNotified(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `UPDATE vuln_alerts SET notified_at=now() WHERE id = ANY($1::uuid[])`, ids)
	return err
}

// MatchedCVEIDsForOrg returns the CVEs already matched to an org's assets.
func (s *Store) MatchedCVEIDsForOrg(ctx context.Context, orgID string) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT sc.cve_id
		FROM service_cves sc
		JOIN services s ON s.id=sc.service_id
		JOIN org_assets oa ON oa.host_id=s.host_id
		WHERE oa.org_id=$1`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SyncKEVVulnAlertsForOrg is the org-scoped backfill variant.
func (s *Store) SyncKEVVulnAlertsForOrg(ctx context.Context, orgID string) ([]VulnAlert, error) {
	rows, err := s.Pool.Query(ctx, `
		WITH matched AS (
			SELECT DISTINCT oa.org_id, s.host_id, s.id AS service_id, sc.cve_id,
			       c.cvss_score, c.cvss_severity, c.epss, c.description, s.port, s.product,
			       h.ip::text AS host_ip
			FROM service_cves sc
			JOIN cves c ON c.id=sc.cve_id
			JOIN services s ON s.id=sc.service_id
			JOIN hosts h ON h.id=s.host_id
			JOIN org_assets oa ON oa.host_id=s.host_id
			WHERE oa.org_id=$1 AND c.kev AND c.kev_added >= current_date - 30
		)
		INSERT INTO vuln_alerts (org_id, host_id, service_id, cve_id, kind, title, severity,
			cvss, epss, kev, source, detail)
		SELECT org_id, host_id, service_id, cve_id, 'kev_added',
		       cve_id || ' is in CISA KEV',
		       coalesce(cvss_severity,''), coalesce(cvss_score,0), coalesce(epss,0), true, 'cisa-kev',
		       coalesce(description,'')
		FROM matched
		ON CONFLICT (org_id, service_id, cve_id, kind) DO NOTHING
		RETURNING id, org_id, host_id, service_id, cve_id, kind, title, severity, cvss,
		          epss, kev, source, detail, first_seen, last_seen, read_at, notified_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnAlert{}
	for rows.Next() {
		var a VulnAlert
		if err := rows.Scan(&a.ID, &a.OrgID, &a.HostID, &a.ServiceID, &a.CVEID, &a.Kind,
			&a.Title, &a.Severity, &a.CVSS, &a.EPSS, &a.KEV, &a.Source, &a.Detail,
			&a.FirstSeen, &a.LastSeen, &a.ReadAt, &a.NotifiedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SyncExploitAlerts raises alerts for CVEs referenced by a public exploit feed.
func (s *Store) SyncExploitAlerts(ctx context.Context, source string, items []intel.Item) error {
	seen := map[string]struct{}{}
	ids := make([]string, 0)
	for _, item := range items {
		for _, id := range item.CVEIDs {
			id = strings.ToUpper(strings.TrimSpace(id))
			if !strings.HasPrefix(id, "CVE-") {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := s.SyncVulnAlertsForCVEs(ctx, ids, "exploit_reported", "intel:"+source)
	return err
}
