-- Offensive path exploration.
--
-- A run is a budgeted, agent-driven search for every credible way in (and,
-- backwards, every credible way to a critical asset). Each probe is recorded
-- with its planner rationale, the agent and egress that executed it, and the
-- evidence it captured. Dynamic discoveries are written to graph_nodes /
-- graph_edges by internal/graph so static path queries and snapshots include
-- what the agents actually observed.
--
-- The tables are deliberately separate from checkups: a checkup is a frozen
-- report for one domain, while an exploration is a living frontier with steps,
-- hypotheses, and graph deltas.

CREATE TABLE IF NOT EXISTS exploration_runs (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id               uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id             uuid,
    seed                 text NOT NULL DEFAULT '',
    seed_kind            text NOT NULL DEFAULT 'domain',
    destination          text NOT NULL DEFAULT '',
    seeds                jsonb NOT NULL DEFAULT '[]'::jsonb,
    destinations         jsonb NOT NULL DEFAULT '[]'::jsonb,
    aggression           text NOT NULL DEFAULT 'offensive'
                         CHECK (aggression IN ('passive','active','offensive','validated-exploit')),
    planner              text NOT NULL DEFAULT 'deterministic',
    status               text NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued','running','completed','failed','cancelled')),
    stop_reason          text NOT NULL DEFAULT '',
    budget               jsonb NOT NULL DEFAULT '{}'::jsonb,
    steps_used           integer NOT NULL DEFAULT 0,
    probes_used          integer NOT NULL DEFAULT 0,
    evidence_count       integer NOT NULL DEFAULT 0,
    hypothesis_count     integer NOT NULL DEFAULT 0,
    probe_limit          integer NOT NULL DEFAULT 60,
    step_limit           integer NOT NULL DEFAULT 60,
    time_limit_seconds   integer NOT NULL DEFAULT 900,
    planner_state        jsonb NOT NULL DEFAULT '{}'::jsonb,
    summary              jsonb NOT NULL DEFAULT '{}'::jsonb,
    error                text NOT NULL DEFAULT '',
    decision_log         jsonb NOT NULL DEFAULT '[]'::jsonb,
    claimed_by           text NOT NULL DEFAULT '',
    agent_id             text NOT NULL DEFAULT '',
    egress_id            text NOT NULL DEFAULT '',
    requested_by         text NOT NULL DEFAULT '',
    validation_run_id    uuid,
    started_at            timestamptz,
    completed_at         timestamptz,
    cancelled_at         timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS exploration_runs_org_created_idx
    ON exploration_runs (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS exploration_runs_status_created_idx
    ON exploration_runs (status, created_at, id);
CREATE INDEX IF NOT EXISTS exploration_runs_org_status_idx
    ON exploration_runs (org_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS exploration_runs_scope_idx
    ON exploration_runs (scope_id, created_at DESC, id DESC)
    WHERE scope_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS exploration_steps (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id        uuid NOT NULL REFERENCES exploration_runs(id) ON DELETE CASCADE,
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    seq           integer NOT NULL,
    direction     text NOT NULL DEFAULT 'forward'
                  CHECK (direction IN ('forward','backward')),
    tool          text NOT NULL,
    action        text NOT NULL DEFAULT '',
    target        text NOT NULL DEFAULT '',
    probe_key     text NOT NULL,
    status        text NOT NULL DEFAULT 'planned'
                  CHECK (status IN ('planned','running','succeeded','failed','skipped','blocked')),
    aggression    text NOT NULL DEFAULT 'offensive'
                  CHECK (aggression IN ('passive','active','offensive','validated-exploit')),
    score         integer NOT NULL DEFAULT 0,
    novelty       integer NOT NULL DEFAULT 0,
    risk          integer NOT NULL DEFAULT 0,
    confidence    integer NOT NULL DEFAULT 0,
    rationale     text NOT NULL DEFAULT '',
    agent_id      text NOT NULL DEFAULT '',
    egress_id     text NOT NULL DEFAULT '',
    evidence_ref  text NOT NULL DEFAULT '',
    error         text NOT NULL DEFAULT '',
    attrs         jsonb NOT NULL DEFAULT '{}'::jsonb,
    observations  jsonb NOT NULL DEFAULT '{}'::jsonb,
    started_at    timestamptz NOT NULL DEFAULT now(),
    completed_at  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, probe_key)
);

CREATE INDEX IF NOT EXISTS exploration_steps_run_seq_idx
    ON exploration_steps (run_id, seq, id);
CREATE INDEX IF NOT EXISTS exploration_steps_org_created_idx
    ON exploration_steps (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS exploration_steps_status_idx
    ON exploration_steps (run_id, status);

CREATE TABLE IF NOT EXISTS exploration_evidence (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id       uuid NOT NULL REFERENCES exploration_runs(id) ON DELETE CASCADE,
    step_id      uuid REFERENCES exploration_steps(id) ON DELETE SET NULL,
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    ref          text NOT NULL DEFAULT '',
    kind         text NOT NULL DEFAULT '',
    target       text NOT NULL DEFAULT '',
    method       text NOT NULL DEFAULT '',
    path         text NOT NULL DEFAULT '',
    status_code  integer NOT NULL DEFAULT 0,
    body_hash    text NOT NULL DEFAULT '',
    body_excerpt text NOT NULL DEFAULT '',
    tls          jsonb NOT NULL DEFAULT '{}'::jsonb,
    metadata     jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at  timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS exploration_evidence_run_idx
    ON exploration_evidence (run_id, observed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS exploration_evidence_org_idx
    ON exploration_evidence (org_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS exploration_hypotheses (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id             uuid NOT NULL REFERENCES exploration_runs(id) ON DELETE CASCADE,
    org_id             uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    path_key           text NOT NULL,
    from_node          text NOT NULL DEFAULT '',
    to_node            text NOT NULL DEFAULT '',
    nodes              jsonb NOT NULL DEFAULT '[]'::jsonb,
    edges              jsonb NOT NULL DEFAULT '[]'::jsonb,
    depth              integer NOT NULL DEFAULT 0,
    risk               text NOT NULL DEFAULT 'info',
    risk_score         integer NOT NULL DEFAULT 0,
    confidence         integer NOT NULL DEFAULT 0,
    auth               text NOT NULL DEFAULT 'unknown',
    status             text NOT NULL DEFAULT 'hypothesis'
                       CHECK (status IN ('hypothesis','confirmed','refuted','needs_exploit','validated')),
    rationale          text NOT NULL DEFAULT '',
    evidence_refs      jsonb NOT NULL DEFAULT '[]'::jsonb,
    step_id            uuid REFERENCES exploration_steps(id) ON DELETE SET NULL,
    validation_run_id  uuid,
    dynamic_edge_ids   jsonb NOT NULL DEFAULT '[]'::jsonb,
    first_seen         timestamptz NOT NULL DEFAULT now(),
    last_seen          timestamptz NOT NULL DEFAULT now(),
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, path_key)
);

CREATE INDEX IF NOT EXISTS exploration_hypotheses_run_risk_idx
    ON exploration_hypotheses (run_id, risk_score DESC, depth, id);
CREATE INDEX IF NOT EXISTS exploration_hypotheses_org_idx
    ON exploration_hypotheses (org_id, updated_at DESC, id);

-- The decision log is append-only and bounded by the run's own summary; the
-- planner also replays the persisted step keys on resume. Keeping a separate
-- table avoids rewriting a large JSON document on every probe.
CREATE TABLE IF NOT EXISTS exploration_decisions (
    id         bigserial PRIMARY KEY,
    run_id     uuid NOT NULL REFERENCES exploration_runs(id) ON DELETE CASCADE,
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    at         timestamptz NOT NULL DEFAULT now(),
    seq        integer NOT NULL DEFAULT 0,
    probe_key  text NOT NULL DEFAULT '',
    tool       text NOT NULL DEFAULT '',
    score      integer NOT NULL DEFAULT 0,
    reason     text NOT NULL DEFAULT '',
    data       jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS exploration_decisions_run_idx
    ON exploration_decisions (run_id, at DESC, id DESC);

COMMENT ON TABLE exploration_runs IS
    'Agent-driven offensive path search. Scope, aggression, budgets, and stop reason are authoritative.';
COMMENT ON TABLE exploration_steps IS
    'One probe attempt with the planner explanation, agent/egress identity, and normalized observation.';
COMMENT ON TABLE exploration_hypotheses IS
    'Agent-derived path hypotheses. Validated exploitation creates a normal validation run and links it here.';
COMMENT ON COLUMN exploration_runs.aggression IS
    'passive < active < offensive < validated-exploit. Offensive is the default for an authorized scope.';
