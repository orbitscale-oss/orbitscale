-- Cross-framework chain evaluation: trace-derived evidence graph + directional
-- chain hypotheses evaluated from framework traces, observations, and findings.
CREATE TABLE IF NOT EXISTS orchestrator_graph_nodes (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE CASCADE,
    scope_key     text NOT NULL DEFAULT '',
    run_id        uuid REFERENCES orchestrator_runs(id) ON DELETE SET NULL,
    kind          text NOT NULL,
    canonical_key text NOT NULL,
    label         text NOT NULL DEFAULT '',
    attrs         jsonb NOT NULL DEFAULT '{}'::jsonb,
    confidence    integer NOT NULL DEFAULT 0,
    evidence_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, scope_key, kind, canonical_key)
);
CREATE INDEX IF NOT EXISTS orchestrator_graph_nodes_scope_idx
    ON orchestrator_graph_nodes (org_id, scope_key, kind);

CREATE TABLE IF NOT EXISTS orchestrator_graph_edges (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE CASCADE,
    scope_key     text NOT NULL DEFAULT '',
    run_id        uuid REFERENCES orchestrator_runs(id) ON DELETE SET NULL,
    src_node_id   uuid NOT NULL REFERENCES orchestrator_graph_nodes(id) ON DELETE CASCADE,
    dst_node_id   uuid NOT NULL REFERENCES orchestrator_graph_nodes(id) ON DELETE CASCADE,
    relation      text NOT NULL,
    label         text NOT NULL DEFAULT '',
    confidence    integer NOT NULL DEFAULT 0,
    evidence_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, scope_key, src_node_id, dst_node_id, relation)
);
CREATE INDEX IF NOT EXISTS orchestrator_graph_edges_scope_idx
    ON orchestrator_graph_edges (org_id, scope_key, relation);

CREATE TABLE IF NOT EXISTS orchestrator_chains (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id       uuid REFERENCES scopes(id) ON DELETE SET NULL,
    scope_key      text NOT NULL DEFAULT '',
    run_id         uuid NOT NULL REFERENCES orchestrator_runs(id) ON DELETE CASCADE,
    fingerprint    text NOT NULL,
    title          text NOT NULL DEFAULT '',
    thesis         text NOT NULL DEFAULT '',
    summary        text NOT NULL DEFAULT '',
    severity       text NOT NULL DEFAULT 'info',
    impact_score   integer NOT NULL DEFAULT 0,
    confidence     integer NOT NULL DEFAULT 0,
    status         text NOT NULL DEFAULT 'candidate'
                   CHECK (status IN ('candidate','partially_validated','validated','rejected','inconclusive')),
    entry_node_id  uuid REFERENCES orchestrator_graph_nodes(id) ON DELETE SET NULL,
    impact_node_id uuid REFERENCES orchestrator_graph_nodes(id) ON DELETE SET NULL,
    steps          jsonb NOT NULL DEFAULT '[]'::jsonb,
    prerequisites  jsonb NOT NULL DEFAULT '[]'::jsonb,
    missing_links  jsonb NOT NULL DEFAULT '[]'::jsonb,
    evaluation     jsonb NOT NULL DEFAULT '{}'::jsonb,
    input_digest   text NOT NULL DEFAULT '',
    evidence_refs  jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS orchestrator_chains_run_idx
    ON orchestrator_chains (run_id, impact_score DESC, confidence DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS orchestrator_chains_scope_idx
    ON orchestrator_chains (org_id, scope_key, created_at DESC);
