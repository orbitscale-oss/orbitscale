package store

import (
	"context"
	"encoding/json"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

type Agent = model.Agent

// RegisterAgent upserts an agent's registration.
func (s *Store) RegisterAgent(ctx context.Context, a Agent) error {
	if a.ID == "" {
		return nil
	}
	if a.EgressID == "" {
		a.EgressID = "direct"
	}
	if a.Capabilities == nil {
		a.Capabilities = map[string]any{}
	}
	if a.State == "" {
		a.State = "active"
	}
	caps, _ := json.Marshal(a.Capabilities)
	var exit any
	if a.ExitIP != "" {
		exit = a.ExitIP
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO agents (id, egress_id, version, country, asn, exit_ip, capabilities, state)
		VALUES ($1,$2,$3,$4,$5,$6::inet,$7,$8)
		ON CONFLICT (id) DO UPDATE SET
			egress_id=EXCLUDED.egress_id, version=EXCLUDED.version,
			country=CASE WHEN EXCLUDED.country<>'' THEN EXCLUDED.country ELSE agents.country END,
			asn=CASE WHEN EXCLUDED.asn<>0 THEN EXCLUDED.asn ELSE agents.asn END,
			exit_ip=COALESCE(EXCLUDED.exit_ip, agents.exit_ip),
			capabilities=EXCLUDED.capabilities, state='active', last_seen=now()`,
		a.ID, a.EgressID, a.Version, a.Country, a.ASN, exit, string(caps), a.State)
	return err
}

// HeartbeatAgent updates liveness and counters.
func (s *Store) HeartbeatAgent(ctx context.Context, id, egressID string, tasksDone, servicesSeen int64) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE agents SET
			egress_id=CASE WHEN $2<>'' THEN $2 ELSE agents.egress_id END,
			state='active', last_seen=now(),
			tasks_done=GREATEST(agents.tasks_done,$3),
			services_seen=GREATEST(agents.services_seen,$4)
		WHERE id=$1`, id, egressID, tasksDone, servicesSeen)
	return err
}

// ListAgents returns registered agents ordered by recent liveness.
func (s *Store) ListAgents(ctx context.Context, limit int) ([]Agent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, egress_id, version, country, asn, coalesce(host(exit_ip),''),
		       capabilities, state, started_at, last_seen, tasks_done, services_seen
		FROM agents ORDER BY last_seen DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Agent, 0)
	for rows.Next() {
		var a Agent
		var caps []byte
		if err := rows.Scan(&a.ID, &a.EgressID, &a.Version, &a.Country, &a.ASN, &a.ExitIP,
			&caps, &a.State, &a.StartedAt, &a.LastSeen, &a.TasksDone, &a.ServicesSeen); err != nil {
			return nil, err
		}
		if len(caps) > 0 {
			_ = json.Unmarshal(caps, &a.Capabilities)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
