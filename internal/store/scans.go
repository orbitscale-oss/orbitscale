package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// CreateScan persists a scan and leases work in chunks of IPs. The scan starts
// immediately. options.chunk_size controls IPs per task (default 1).
func (s *Store) CreateScan(ctx context.Context, name string, targets, ips []string, ports []int, modules []string, options map[string]any, createdBy string) (*model.Scan, error) {
	return s.CreateScanForOrg(ctx, "", name, targets, ips, ports, modules, options, createdBy)
}

// CreateScanForOrg persists a scan optionally bound to orgID.
func (s *Store) CreateScanForOrg(ctx context.Context, orgID, name string, targets, ips []string, ports []int, modules []string, options map[string]any, createdBy string) (*model.Scan, error) {
	if len(ips) == 0 {
		return nil, errors.New("no scan targets")
	}
	if len(ports) == 0 {
		return nil, errors.New("no scan ports")
	}
	if len(modules) == 0 {
		modules = []string{"tcp", "banner", "tls", "http"}
	}
	if options == nil {
		options = map[string]any{}
	}
	defaults := map[string]any{
		"lease_ttl_seconds": 300,
		"max_attempts":      3,
		"rate_per_second":   200,
		"timeout_seconds":   5,
	}
	for k, v := range defaults {
		if _, ok := options[k]; !ok {
			options[k] = v
		}
	}
	chunkSize := optInt(options, "chunk_size", 1)
	if chunkSize < 1 {
		chunkSize = 1
	}
	if chunkSize > 4096 {
		chunkSize = 4096
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var scan model.Scan
	var created time.Time
	err = tx.QueryRow(ctx, `
		INSERT INTO scans (org_id, name, targets, ports, modules, status, kind, options, created_by, started_at, host_count)
		VALUES (NULLIF($1,'')::uuid,$2,$3,$4,$5,'running','scan',$6,$7,now(),$8)
		RETURNING id, name, targets, ports, modules, status, kind, coalesce(checkup_id::text,''),
		          options, created_by, created_at, started_at`,
		strings.TrimSpace(orgID), name, targets, ports, modules, options, createdBy, len(ips)).Scan(
		&scan.ID, &scan.Name, &scan.Targets, &scan.Ports, &scan.Modules, &scan.Status,
		&scan.Kind, &scan.CheckupID, &scan.Options, &scan.CreatedBy, &created, &scan.StartedAt)
	if err != nil {
		return nil, err
	}
	scan.CreatedAt = created

	batch := &pgx.Batch{}
	queued := 0
	chunks := chunkIPs(ips, chunkSize)
	for _, chunk := range chunks {
		batch.Queue(`INSERT INTO scan_tasks (scan_id, ip, ips, ports, modules) VALUES ($1,$2::inet,$3,$4,$5)`,
			scan.ID, chunk[0], chunk, ports, modules)
		queued++
		if queued >= 500 {
			if err := tx.SendBatch(ctx, batch).Close(); err != nil {
				return nil, fmt.Errorf("insert scan tasks: %w", err)
			}
			batch = &pgx.Batch{}
			queued = 0
		}
	}
	if queued > 0 {
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return nil, fmt.Errorf("insert scan tasks: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	scan.Progress.Total = int64(len(chunks))
	scan.Progress.Pending = int64(len(chunks))
	scan.Progress.HostsTotal = int64(len(ips))
	return &scan, nil
}

func optInt(opts map[string]any, key string, def int) int {
	v, ok := opts[key]
	if !ok {
		return def
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	}
	return def
}

func chunkIPs(ips []string, size int) [][]string {
	if size <= 0 {
		size = 1
	}
	out := make([][]string, 0, (len(ips)+size-1)/size)
	for len(ips) > 0 {
		n := min(size, len(ips))
		out = append(out, ips[:n])
		ips = ips[n:]
	}
	return out
}

// GetScan returns a scan with live progress.
func (s *Store) GetScan(ctx context.Context, id string) (*model.Scan, error) {
	return s.GetScanForOrg(ctx, "", id)
}

// GetScanForOrg returns a scan with live progress, scoped to orgID when set.
func (s *Store) GetScanForOrg(ctx context.Context, orgID, id string) (*model.Scan, error) {
	var scan model.Scan
	err := s.Pool.QueryRow(ctx, `
		SELECT id, name, targets, ports, modules, status, kind, coalesce(checkup_id::text,''),
		       options, created_by, created_at, started_at, finished_at, error,
		       hosts_seen, services_seen, host_count
		FROM scans
		WHERE id=$1 AND (NULLIF($2,'')::uuid IS NULL OR org_id=NULLIF($2,'')::uuid)`, id, strings.TrimSpace(orgID)).Scan(
		&scan.ID, &scan.Name, &scan.Targets, &scan.Ports, &scan.Modules, &scan.Status,
		&scan.Kind, &scan.CheckupID, &scan.Options, &scan.CreatedBy, &scan.CreatedAt,
		&scan.StartedAt, &scan.FinishedAt, &scan.Error,
		&scan.Progress.HostsSeen, &scan.Progress.Services, &scan.Progress.HostsTotal)
	if err != nil {
		return nil, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT state, count(*) FROM scan_tasks WHERE scan_id=$1 GROUP BY state`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var state string
		var n int64
		if err := rows.Scan(&state, &n); err != nil {
			return nil, err
		}
		scan.Progress.Total += n
		switch state {
		case "pending":
			scan.Progress.Pending = n
		case "leased":
			scan.Progress.Leased = n
		case "done":
			scan.Progress.Done = n
		case "failed":
			scan.Progress.Failed = n
		}
	}
	return &scan, rows.Err()
}

// ListScans returns the newest scans.
func (s *Store) ListScans(ctx context.Context, limit int) ([]model.Scan, error) {
	return s.ListScansForOrg(ctx, "", limit)
}

// ListScansForOrg returns the newest scans, scoped to orgID when set.
func (s *Store) ListScansForOrg(ctx context.Context, orgID string, limit int) ([]model.Scan, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, targets, ports, modules, status, kind, coalesce(checkup_id::text,''),
		       options, created_by, created_at, started_at, finished_at, error,
		       hosts_seen, services_seen, host_count,
		       (SELECT count(*) FROM scan_tasks t WHERE t.scan_id=scans.id),
		       (SELECT count(*) FROM scan_tasks t WHERE t.scan_id=scans.id AND t.state='pending'),
		       (SELECT count(*) FROM scan_tasks t WHERE t.scan_id=scans.id AND t.state='leased'),
		       (SELECT count(*) FROM scan_tasks t WHERE t.scan_id=scans.id AND t.state='done'),
		       (SELECT count(*) FROM scan_tasks t WHERE t.scan_id=scans.id AND t.state='failed')
		FROM scans
		WHERE (NULLIF($2,'')::uuid IS NULL OR org_id=NULLIF($2,'')::uuid)
		ORDER BY created_at DESC LIMIT $1`, limit, strings.TrimSpace(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Scan
	for rows.Next() {
		var scan model.Scan
		if err := rows.Scan(&scan.ID, &scan.Name, &scan.Targets, &scan.Ports, &scan.Modules, &scan.Status,
			&scan.Kind, &scan.CheckupID, &scan.Options, &scan.CreatedBy, &scan.CreatedAt,
			&scan.StartedAt, &scan.FinishedAt, &scan.Error, &scan.Progress.HostsSeen,
			&scan.Progress.Services, &scan.Progress.HostsTotal,
			&scan.Progress.Total, &scan.Progress.Pending, &scan.Progress.Leased,
			&scan.Progress.Done, &scan.Progress.Failed); err != nil {
			return nil, err
		}
		out = append(out, scan)
	}
	return out, rows.Err()
}

// CancelScan stops future task leases and marks pending work cancelled.
func (s *Store) CancelScan(ctx context.Context, id string) error {
	return s.CancelScanForOrg(ctx, "", id)
}

// CancelScanForOrg stops future task leases for a scan, scoped to orgID when set.
func (s *Store) CancelScanForOrg(ctx context.Context, orgID, id string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE scans SET status='cancelled', finished_at=now() WHERE id=$1 AND status='running' AND (NULLIF($2,'')::uuid IS NULL OR org_id=NULLIF($2,'')::uuid)`, id, strings.TrimSpace(orgID))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	_, err = tx.Exec(ctx, `UPDATE scan_tasks SET state='cancelled' WHERE scan_id=$1 AND state IN ('pending','leased')`, id)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// LeaseTasks atomically leases up to limit pending tasks for an agent.
func (s *Store) LeaseTasks(ctx context.Context, agentID, egressID string, limit int) ([]model.Task, error) {
	if limit <= 0 || limit > 100 {
		limit = 10
	}
	if agentID == "" {
		return nil, errors.New("agent id required")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `
		SELECT t.id, t.scan_id, coalesce(t.checkup_id::text,''), coalesce(t.kind,'probe'), host(t.ip),
		       coalesce((SELECT array_agg(host(x::inet)) FROM unnest(t.ips) x), ARRAY[host(t.ip)]),
		       t.ports, t.modules, t.attempts,
		       coalesce((s.options->>'lease_ttl_seconds')::int, 300), s.options
		FROM scan_tasks t JOIN scans s ON s.id=t.scan_id
		WHERE t.state='pending' AND s.status='running'
		  AND (coalesce(s.options->>'egress_id','') = '' OR coalesce(s.options->>'egress_id','') = $2)
		ORDER BY t.created_at, t.id
		LIMIT $1
		FOR UPDATE OF t SKIP LOCKED`, limit, egressID)
	if err != nil {
		return nil, err
	}
	var out []model.Task
	for rows.Next() {
		var t model.Task
		var opts map[string]any
		if err := rows.Scan(&t.ID, &t.ScanID, &t.CheckupID, &t.Kind, &t.IP, &t.IPs, &t.Ports, &t.Modules, &t.Attempts, &t.LeaseTTL, &opts); err != nil {
			rows.Close()
			return nil, err
		}
		t.Options = opts
		if t.LeaseTTL <= 0 {
			t.LeaseTTL = 300
		}
		out = append(out, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for i := range out {
		_, err := tx.Exec(ctx, `
			UPDATE scan_tasks SET state='leased', agent_id=$2, attempts=attempts+1,
			       lease_expires=$3, updated_at=now()
			WHERE id=$1`, out[i].ID, agentID, now.Add(time.Duration(out[i].LeaseTTL)*time.Second))
		if err != nil {
			return nil, err
		}
		out[i].Attempts++
	}
	_, _ = tx.Exec(ctx, `UPDATE scans SET started_at=coalesce(started_at, now()) WHERE status='running' AND id IN (SELECT DISTINCT scan_id FROM scan_tasks WHERE agent_id=$1 AND state='leased')`, agentID)
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// RequeueExpired returns abandoned leases to the queue and fails tasks that
// have exhausted their attempts.
func (s *Store) RequeueExpired(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE scan_tasks t SET state='pending', agent_id='', lease_expires=NULL, updated_at=now()
		FROM scans s
		WHERE t.scan_id=s.id AND t.state='leased' AND t.lease_expires < now()
		  AND t.attempts < coalesce((s.options->>'max_attempts')::int, 3)`)
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `
		UPDATE scan_tasks t SET state='failed', error='lease expired', updated_at=now()
		FROM scans s
		WHERE t.scan_id=s.id AND t.state='leased' AND t.lease_expires < now()
		  AND t.attempts >= coalesce((s.options->>'max_attempts')::int, 3)`)
	if err != nil {
		return err
	}
	return s.completeFinishedScans(ctx)
}

// HeartbeatTask renews a lease.
func (s *Store) HeartbeatTask(ctx context.Context, taskID, agentID string) error {
	tag, err := s.Pool.Exec(ctx, `
		UPDATE scan_tasks t SET lease_expires=now() + (coalesce((s.options->>'lease_ttl_seconds')::int,300) * interval '1 second'), updated_at=now()
		FROM scans s WHERE t.scan_id=s.id AND t.id=$1 AND t.agent_id=$2 AND t.state='leased'`, taskID, agentID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// CompleteTask ingests a task's results and marks it done.
func (s *Store) CompleteTask(ctx context.Context, taskID, agentID string, hosts []model.Host, source string) (*model.Scan, error) {
	if agentID == "" {
		return nil, errors.New("agent id required")
	}
	var scanID, taskAgent, state, checkupID, kind, taskIP string
	var taskIPs []string
	var taskPorts []int
	err := s.Pool.QueryRow(ctx, `
		SELECT scan_id, agent_id, state, coalesce(checkup_id::text,''), coalesce(kind,'probe'),
		       host(ip), ips, ports
		FROM scan_tasks WHERE id=$1`, taskID).Scan(
		&scanID, &taskAgent, &state, &checkupID, &kind, &taskIP, &taskIPs, &taskPorts)
	if err != nil {
		return nil, err
	}
	if taskAgent != agentID {
		return nil, errors.New("task is leased to another agent")
	}
	if state == "done" {
		return s.GetScan(ctx, scanID)
	}
	if state != "leased" {
		return nil, errors.New("task is not leased")
	}
	if source == "" {
		source = "probe"
	}
	// Checkup tasks are one-IP probes dispatched by the checkup engine. Keep
	// only hosts/ports the task actually asked for so a stale or buggy agent
	// cannot inject unrelated observations into the report.
	if kind == "checkup" {
		ips := taskIPs
		if len(ips) == 0 {
			ips = []string{taskIP}
		}
		hosts = filterCheckupHosts(hosts, ips, taskPorts)
	}
	hostsSeen, servicesSeen, err := s.UpsertResults(ctx, scanID, hosts, source)
	if err != nil {
		return nil, err
	}
	rawHosts, _ := json.Marshal(hosts)
	_, err = s.Pool.Exec(ctx, `
		INSERT INTO scan_task_results (task_id, scan_id, checkup_id, agent_id, source, hosts)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (task_id) DO UPDATE SET
			agent_id=EXCLUDED.agent_id, source=EXCLUDED.source, hosts=EXCLUDED.hosts`,
		taskID, scanID, nullUUID(checkupID), agentID, source, rawHosts)
	if err != nil {
		return nil, fmt.Errorf("persist task result: %w", err)
	}
	_, err = s.Pool.Exec(ctx, `
		UPDATE scan_tasks SET state='done', hosts_seen=$2, services_seen=$3, error='', updated_at=now()
		WHERE id=$1 AND state='leased' AND agent_id=$4`, taskID, hostsSeen, servicesSeen, agentID)
	if err != nil {
		return nil, err
	}
	_, _ = s.Pool.Exec(ctx, `
		UPDATE agents SET tasks_done=tasks_done+1, services_seen=services_seen+$2, last_seen=now()
		WHERE id=$1`, agentID, servicesSeen)
	if err := s.completeFinishedScans(ctx); err != nil {
		return nil, err
	}
	return s.GetScan(ctx, scanID)
}

// CheckupScanInput describes the scan row that owns one checkup's agent tasks.
type CheckupScanInput struct {
	CheckupID string
	OrgID     string
	Name      string
	Ports     []int
	Modules   []string
	Options   map[string]any
}

// EnsureCheckupScan returns the one scan row linked to a checkup, creating it
// on first use. It is safe to call concurrently from the checkup engine.
func (s *Store) EnsureCheckupScan(ctx context.Context, in CheckupScanInput) (*model.Scan, error) {
	if in.CheckupID == "" {
		return nil, errors.New("checkup id required")
	}
	if len(in.Ports) == 0 {
		return nil, errors.New("ports required")
	}
	if len(in.Modules) == 0 {
		in.Modules = []string{"tcp", "banner", "tls", "http"}
	}
	options := in.Options
	if options == nil {
		options = map[string]any{}
	}
	defaults := map[string]any{
		"lease_ttl_seconds": 300,
		"max_attempts":      3,
		"rate_per_second":   200,
		"timeout_seconds":   5,
		"kind":              "checkup",
	}
	for k, v := range defaults {
		if _, ok := options[k]; !ok {
			options[k] = v
		}
	}
	options["checkup_id"] = in.CheckupID
	options["kind"] = "checkup"
	name := in.Name
	if name == "" {
		name = "checkup " + in.CheckupID
	}
	var scan model.Scan
	var created time.Time
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO scans (name, targets, ports, modules, status, kind, checkup_id, options, created_by, started_at, host_count)
		VALUES ($1,'{}',$2,$3,'running','checkup',$4,$5,'checkup',now(),0)
		ON CONFLICT (checkup_id) WHERE checkup_id IS NOT NULL DO UPDATE SET
			ports=EXCLUDED.ports, modules=EXCLUDED.modules, options=EXCLUDED.options,
			status=CASE WHEN scans.status='cancelled' THEN 'running' ELSE scans.status END,
			started_at=coalesce(scans.started_at, now()), finished_at=NULL, error=''
		RETURNING id, name, targets, ports, modules, status, kind, coalesce(checkup_id::text,''),
		          options, created_by, created_at, started_at`,
		name, in.Ports, in.Modules, in.CheckupID, options).Scan(
		&scan.ID, &scan.Name, &scan.Targets, &scan.Ports, &scan.Modules, &scan.Status,
		&scan.Kind, &scan.CheckupID, &scan.Options, &scan.CreatedBy, &created, &scan.StartedAt)
	if err != nil {
		return nil, err
	}
	scan.CreatedAt = created
	return &scan, nil
}

// AddCheckupTask queues one IP for agent leasing and returns the task id. The
// task is idempotent per (scan, IP).
func (s *Store) AddCheckupTask(ctx context.Context, scanID, checkupID, ip string, ports []int, modules []string) (string, error) {
	if scanID == "" || checkupID == "" || ip == "" {
		return "", errors.New("scan id, checkup id and ip are required")
	}
	if len(ports) == 0 {
		return "", errors.New("ports required")
	}
	if len(modules) == 0 {
		modules = []string{"tcp", "banner", "tls", "http"}
	}
	var id string
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO scan_tasks (scan_id, ip, ips, ports, modules, checkup_id, kind)
		VALUES ($1,$2::inet,ARRAY[host($2::inet)]::text[],$3,$4,$5,'checkup')
		ON CONFLICT DO NOTHING
		RETURNING id`, scanID, ip, ports, modules, checkupID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		err = s.Pool.QueryRow(ctx, `
			SELECT id FROM scan_tasks
			WHERE scan_id=$1 AND ip=$2::inet AND checkup_id=$3`, scanID, ip, checkupID).Scan(&id)
	}
	if err != nil {
		return "", err
	}
	_, _ = s.Pool.Exec(ctx, `
		UPDATE scans SET host_count=(SELECT count(*) FROM scan_tasks WHERE scan_id=$1)
		WHERE id=$1`, scanID)
	return id, nil
}

// CheckupTaskResult is the agent result for one dispatched checkup task.
type CheckupTaskResult struct {
	TaskID       string       `json:"task_id"`
	ScanID       string       `json:"scan_id"`
	CheckupID    string       `json:"checkup_id,omitempty"`
	Kind         string       `json:"kind,omitempty"`
	State        string       `json:"state"`
	AgentID      string       `json:"agent_id,omitempty"`
	AgentEgress  string       `json:"agent_egress,omitempty"`
	Attempts     int          `json:"attempts"`
	HostsSeen    int          `json:"hosts_seen"`
	ServicesSeen int          `json:"services_seen"`
	Error        string       `json:"error,omitempty"`
	Hosts        []model.Host `json:"hosts,omitempty"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
}

// GetCheckupTaskResult returns the task state and the agent's persisted hosts.
func (s *Store) GetCheckupTaskResult(ctx context.Context, taskID string) (*CheckupTaskResult, error) {
	var out CheckupTaskResult
	var raw []byte
	err := s.Pool.QueryRow(ctx, `
		SELECT t.id, t.scan_id, coalesce(t.checkup_id::text,''), coalesce(t.kind,'probe'),
		       t.state, t.agent_id, coalesce(a.egress_id,''), t.attempts, t.hosts_seen,
		       t.services_seen, t.error, t.created_at, t.updated_at, r.hosts
		FROM scan_tasks t
		LEFT JOIN scan_task_results r ON r.task_id=t.id
		LEFT JOIN agents a ON a.id=t.agent_id
		WHERE t.id=$1`, taskID).Scan(
		&out.TaskID, &out.ScanID, &out.CheckupID, &out.Kind, &out.State, &out.AgentID,
		&out.AgentEgress, &out.Attempts, &out.HostsSeen, &out.ServicesSeen, &out.Error,
		&out.CreatedAt, &out.UpdatedAt, &raw)
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out.Hosts)
	}
	return &out, nil
}

// CancelCheckupTask prevents a late agent result from being applied after the
// checkup adapter has fallen back to local scanning. Completed tasks are left
// intact so the caller can re-read and use a result that won the race.
func (s *Store) CancelCheckupTask(ctx context.Context, taskID, reason string) error {
	if reason == "" {
		reason = "checkup task timed out"
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE scan_tasks SET state='cancelled', error=$2, updated_at=now()
		WHERE id=$1 AND state IN ('pending','leased')`, taskID, reason)
	return err
}

// UpdateCheckupExecution records live provenance while a checkup runs. Empty
// values do not erase previously observed agent/egress information.
func (s *Store) UpdateCheckupExecution(ctx context.Context, checkupID, mode, agent, egress, scanID string) error {
	if checkupID == "" {
		return nil
	}
	var sid any
	if scanID != "" {
		sid = scanID
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE checkups SET
			execution_mode=CASE WHEN $2<>'' THEN $2 ELSE execution_mode END,
			execution_agent=CASE WHEN $3<>'' THEN $3 ELSE execution_agent END,
			execution_egress=CASE WHEN $4<>'' THEN $4 ELSE execution_egress END,
			scan_id=COALESCE($5::uuid, scan_id)
		WHERE id=$1`, checkupID, mode, agent, egress, sid)
	return err
}

// CountOnlineAgents counts agents that have sent a heartbeat since the cutoff.
// An optional egress ID narrows the fleet to one dispatch lane.
func (s *Store) CountOnlineAgents(ctx context.Context, egressID string, since time.Time) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM agents
		WHERE state='active' AND last_seen >= $1
		  AND ($2 = '' OR egress_id=$2)`, since, egressID).Scan(&n)
	return n, err
}

// AgentTask is a recent task row for the agents operations page.
type AgentTask struct {
	ID           string    `json:"id"`
	ScanID       string    `json:"scan_id"`
	CheckupID    string    `json:"checkup_id,omitempty"`
	Domain       string    `json:"domain,omitempty"`
	Kind         string    `json:"kind"`
	IP           string    `json:"ip"`
	State        string    `json:"state"`
	AgentID      string    `json:"agent_id,omitempty"`
	AgentEgress  string    `json:"agent_egress,omitempty"`
	Attempts     int       `json:"attempts"`
	HostsSeen    int       `json:"hosts_seen"`
	ServicesSeen int       `json:"services_seen"`
	Error        string    `json:"error,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ListAgentTasks returns recent task activity, optionally filtered by kind.
func (s *Store) ListAgentTasks(ctx context.Context, kind string, limit int) ([]AgentTask, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT t.id, t.scan_id, coalesce(t.checkup_id::text,''), coalesce(c.domain,''),
		       coalesce(t.kind,'probe'), host(t.ip), t.state, t.agent_id,
		       coalesce(a.egress_id,''), t.attempts, t.hosts_seen, t.services_seen,
		       t.error, t.created_at, t.updated_at
		FROM scan_tasks t
		LEFT JOIN checkups c ON c.id=t.checkup_id
		LEFT JOIN agents a ON a.id=t.agent_id
		WHERE ($1 = '' OR coalesce(t.kind,'probe')=$1)
		ORDER BY t.updated_at DESC, t.id DESC
		LIMIT $2`, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AgentTask, 0)
	for rows.Next() {
		var t AgentTask
		if err := rows.Scan(&t.ID, &t.ScanID, &t.CheckupID, &t.Domain, &t.Kind, &t.IP,
			&t.State, &t.AgentID, &t.AgentEgress, &t.Attempts, &t.HostsSeen,
			&t.ServicesSeen, &t.Error, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// FailTask records a terminal task error.
func (s *Store) FailTask(ctx context.Context, taskID, agentID, message string) (*model.Scan, error) {
	if agentID == "" {
		return nil, errors.New("agent id required")
	}
	var scanID, taskAgent string
	var state string
	err := s.Pool.QueryRow(ctx, `SELECT scan_id, agent_id, state FROM scan_tasks WHERE id=$1`, taskID).Scan(&scanID, &taskAgent, &state)
	if err != nil {
		return nil, err
	}
	if taskAgent != agentID {
		return nil, errors.New("task is leased to another agent")
	}
	if state != "leased" {
		return nil, errors.New("task is not leased")
	}
	if message == "" {
		message = "agent reported failure"
	}
	_, err = s.Pool.Exec(ctx, `UPDATE scan_tasks SET state='failed', error=$2, updated_at=now() WHERE id=$1 AND state='leased' AND agent_id=$3`, taskID, message, agentID)
	if err != nil {
		return nil, err
	}
	if err := s.completeFinishedScans(ctx); err != nil {
		return nil, err
	}
	return s.GetScan(ctx, scanID)
}

func filterCheckupHosts(hosts []model.Host, ips []string, ports []int) []model.Host {
	normalizeIP := func(raw string) string {
		raw = strings.TrimSpace(raw)
		if addr, err := netip.ParseAddr(raw); err == nil {
			return addr.Unmap().String()
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			return prefix.Addr().Unmap().String()
		}
		return raw
	}
	allowedIPs := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if v := normalizeIP(ip); v != "" {
			allowedIPs[v] = struct{}{}
		}
	}
	allowedPorts := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		if port > 0 && port <= 65535 {
			allowedPorts[port] = struct{}{}
		}
	}
	out := make([]model.Host, 0, len(hosts))
	for _, h := range hosts {
		ip := normalizeIP(h.IP)
		if ip == "" && len(ips) == 1 {
			ip = normalizeIP(ips[0])
		}
		if _, ok := allowedIPs[ip]; !ok {
			continue
		}
		h.IP = ip
		if len(allowedPorts) > 0 {
			services := make([]model.Service, 0, len(h.Services))
			for _, svc := range h.Services {
				if _, ok := allowedPorts[svc.Port]; ok {
					services = append(services, svc)
				}
			}
			h.Services = services
		}
		out = append(out, h)
	}
	return out
}

func (s *Store) completeFinishedScans(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE scans s SET status='completed', finished_at=now()
		WHERE s.status='running'
		  AND NOT EXISTS (SELECT 1 FROM scan_tasks t WHERE t.scan_id=s.id AND t.state IN ('pending','leased'))`)
	return err
}

// MarkScanFailed is used when no agent could be initialized.
func (s *Store) MarkScanFailed(ctx context.Context, id, reason string) {
	_, _ = s.Pool.Exec(ctx, `UPDATE scans SET status='failed', error=$2, finished_at=now() WHERE id=$1 AND status='running'`, id, reason)
}

// AgentStats summarizes recent agent activity.
type AgentStats struct {
	AgentID   string     `json:"agent_id"`
	TasksDone int64      `json:"tasks_done"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

func (s *Store) AgentStats(ctx context.Context, limit int) ([]AgentStats, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT agent_id, count(*) FILTER (WHERE state='done'), max(updated_at)
		FROM scan_tasks WHERE agent_id <> '' GROUP BY agent_id ORDER BY max(updated_at) DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentStats
	for rows.Next() {
		var a AgentStats
		if err := rows.Scan(&a.AgentID, &a.TasksDone, &a.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
