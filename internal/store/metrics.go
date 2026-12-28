package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// CVEYearCount is one published-year bucket in the metrics snapshot.
type CVEYearCount struct {
	Year  int
	Count int64
}

// Metrics is a point-in-time operational snapshot used by /metrics.
type Metrics struct {
	Hosts              int64
	Services           int64
	CVEs               int64
	KEVCVEs            int64
	ServiceCVEs        int64
	VulnerableServices int64
	KEVServices        int64
	CVEPublishedMin    *time.Time
	CVEPublishedMax    *time.Time
	CVEYears           []CVEYearCount
	CVESyncStates      []CVESyncState
	ScansTotal         int64
	ScansRunning       int64
	TasksPending       int64
	TasksLeased        int64
	TasksDone          int64
	TasksFailed        int64
	AgentsTotal        int64
	AgentsActive       int64
	WebhooksActive     int64
	WebhookFailures    int64
	Events             int64

	Checkups           int64
	CheckupsRunning    int64
	CheckupsCompleted  int64
	CheckupsFailed     int64
	CheckupAssets      int64
	CheckupFindings    int64
	FindingsOpen       int64
	FindingsCritical   int64
	GraphNodes         int64
	GraphEdges         int64
	GraphBuilds        int64
	Policies           int64
	PolicyResults      int64
	PolicyResultsBlock int64
	GateRuns           int64
	GateRunsBlocked    int64
	Validations        int64
	ValidationsRunning int64
	ValidationsPending int64
	ValidationsFailed  int64
	OrgsPaid           int64
	UsageEvents30d     int64
	UsageAssets30d     int64
	UsageFindings30d   int64
}

const metricsCacheTTL = 15 * time.Second

func (s *Store) Metrics(ctx context.Context) (*Metrics, error) {
	s.metricsMu.Lock()
	if s.metricsCached != nil && time.Since(s.metricsAt) < metricsCacheTTL {
		copied := *s.metricsCached
		copied.CVEYears = append([]CVEYearCount(nil), s.metricsCached.CVEYears...)
		copied.CVESyncStates = append([]CVESyncState(nil), s.metricsCached.CVESyncStates...)
		s.metricsMu.Unlock()
		return &copied, nil
	}
	s.metricsMu.Unlock()

	m := &Metrics{}
	err := s.Pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM hosts),
		       (SELECT count(*) FROM services WHERE state='open'),
		       (SELECT count(*) FROM cves),
		       (SELECT count(*) FROM cves WHERE kev),
		       (SELECT count(*) FROM service_cves),
		       (SELECT count(*) FROM services WHERE state='open' AND cve_count>0),
		       (SELECT count(*) FROM services WHERE state='open' AND cve_has_kev),
		       (SELECT count(*) FROM scans),
		       (SELECT count(*) FROM scans WHERE status='running'),
		       (SELECT count(*) FROM scan_tasks WHERE state='pending'),
		       (SELECT count(*) FROM scan_tasks WHERE state='leased'),
		       (SELECT count(*) FROM scan_tasks WHERE state='done'),
		       (SELECT count(*) FROM scan_tasks WHERE state='failed'),
		       (SELECT count(*) FROM agents),
		       (SELECT count(*) FROM agents WHERE last_seen > now() - interval '2 minutes'),
		       (SELECT count(*) FROM webhooks WHERE active),
		       (SELECT coalesce(sum(failure_count),0) FROM webhooks),
		       (SELECT count(*) FROM events),
		       (SELECT count(*) FROM checkups),
		       (SELECT count(*) FROM checkups WHERE status='running'),
		       (SELECT count(*) FROM checkups WHERE status='completed'),
		       (SELECT count(*) FROM checkups WHERE status='failed'),
		       (SELECT count(*) FROM checkup_assets),
		       (SELECT count(*) FROM checkup_findings),
		       (SELECT count(*) FROM checkup_findings WHERE status IN ('open','acknowledged')),
		       (SELECT count(*) FROM checkup_findings WHERE status IN ('open','acknowledged') AND severity='critical'),
		       (SELECT count(*) FROM graph_nodes),
		       (SELECT count(*) FROM graph_edges),
		       (SELECT count(DISTINCT build_run) FROM graph_nodes WHERE build_run IS NOT NULL),
		       (SELECT count(*) FROM policies),
		       (SELECT count(*) FROM policy_results),
		       (SELECT count(*) FROM policy_results WHERE matched AND action='block'),
		       (SELECT count(*) FROM gate_runs),
		       (SELECT count(*) FROM gate_runs WHERE status='blocked'),
		       (SELECT count(*) FROM validation_runs),
		       (SELECT count(*) FROM validation_runs WHERE status='running'),
		       (SELECT count(*) FROM validation_runs WHERE status='pending_approval'),
		       (SELECT count(*) FROM validation_runs WHERE status='failed'),
		       (SELECT count(*) FROM orgs WHERE plan <> 'free'),
		       (SELECT count(*) FROM usage_events WHERE at > now() - interval '30 days'),
		       (SELECT coalesce(sum(asset_count),0) FROM usage_events WHERE at > now() - interval '30 days'),
		       (SELECT coalesce(sum(finding_count),0) FROM usage_events WHERE at > now() - interval '30 days')`).Scan(
		&m.Hosts, &m.Services, &m.CVEs, &m.KEVCVEs, &m.ServiceCVEs,
		&m.VulnerableServices, &m.KEVServices, &m.ScansTotal, &m.ScansRunning,
		&m.TasksPending, &m.TasksLeased, &m.TasksDone, &m.TasksFailed,
		&m.AgentsTotal, &m.AgentsActive, &m.WebhooksActive, &m.WebhookFailures, &m.Events,
		&m.Checkups, &m.CheckupsRunning, &m.CheckupsCompleted, &m.CheckupsFailed,
		&m.CheckupAssets, &m.CheckupFindings, &m.FindingsOpen, &m.FindingsCritical,
		&m.GraphNodes, &m.GraphEdges, &m.GraphBuilds, &m.Policies, &m.PolicyResults,
		&m.PolicyResultsBlock, &m.GateRuns, &m.GateRunsBlocked, &m.Validations,
		&m.ValidationsRunning, &m.ValidationsPending, &m.ValidationsFailed, &m.OrgsPaid,
		&m.UsageEvents30d, &m.UsageAssets30d, &m.UsageFindings30d)
	if err != nil {
		return m, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT (extract(year FROM published AT TIME ZONE 'UTC'))::integer, count(*)
		FROM cves WHERE published IS NOT NULL GROUP BY 1 ORDER BY 1`)
	if err != nil {
		return m, err
	}
	for rows.Next() {
		var y CVEYearCount
		if err := rows.Scan(&y.Year, &y.Count); err != nil {
			rows.Close()
			return m, err
		}
		m.CVEYears = append(m.CVEYears, y)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return m, err
	}
	var minPub, maxPub pgtype.Timestamptz
	if err := s.Pool.QueryRow(ctx, `SELECT min(published), max(published) FROM cves`).Scan(&minPub, &maxPub); err != nil {
		return m, err
	}
	if minPub.Valid {
		t := minPub.Time.UTC()
		m.CVEPublishedMin = &t
	}
	if maxPub.Valid {
		t := maxPub.Time.UTC()
		m.CVEPublishedMax = &t
	}
	m.CVESyncStates, err = s.CVESyncStates(ctx)
	if err == nil && ctx.Err() == nil {
		copied := *m
		copied.CVEYears = append([]CVEYearCount(nil), m.CVEYears...)
		copied.CVESyncStates = append([]CVESyncState(nil), m.CVESyncStates...)
		s.metricsMu.Lock()
		s.metricsCached = &copied
		s.metricsAt = time.Now()
		s.metricsMu.Unlock()
	}
	return m, err
}
