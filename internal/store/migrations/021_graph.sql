-- Reachability graph: tenant-scoped nodes and evidence-backed edges.
--
-- The graph is materialized from checkup reports (scopes, assets, findings and
-- evidence). Every row carries org_id; node keys are stable per (org, kind,
-- key) so repeated builds upsert instead of duplicating. Edges are directed
-- observations, never inferred "maybe" connections: state='unknown' is the
-- explicit representation of a claim without proof.

CREATE TABLE IF NOT EXISTS graph_nodes (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    kind         text NOT NULL CHECK (kind IN (
        'internet', 'domain', 'subdomain', 'ip', 'service', 'endpoint',
        'origin', 'asn', 'cloud_account', 'iam_role', 'identity', 'secret',
        'data_store', 'agent', 'mcp_server', 'tool', 'certificate'
    )),
    key          text NOT NULL,
    label        text NOT NULL DEFAULT '',
    attrs        jsonb NOT NULL DEFAULT '{}',
    confidence   integer NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 100),
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    evidence_ref text NOT NULL DEFAULT '',
    -- verified: proof captured; observed: seen but not re-verified;
    -- unknown: claim present without supporting evidence.
    state        text NOT NULL DEFAULT 'observed'
                 CHECK (state IN ('observed', 'verified', 'unknown')),
    build_run    uuid,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, kind, key)
);
CREATE INDEX IF NOT EXISTS graph_nodes_org_kind_idx ON graph_nodes (org_id, kind, last_seen DESC);
CREATE INDEX IF NOT EXISTS graph_nodes_kind_key_idx ON graph_nodes (kind, key);
CREATE INDEX IF NOT EXISTS graph_nodes_build_idx ON graph_nodes (org_id, build_run);

CREATE TABLE IF NOT EXISTS graph_edges (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    src_id       uuid NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    dst_id       uuid NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    kind         text NOT NULL CHECK (kind IN (
        'resolves_to', 'exposes', 'served_by', 'redirects_to', 'behind_waf',
        'origin_of', 'trusts', 'can_assume', 'can_read', 'can_write',
        'invokes_tool', 'runs_on', 'has_permission'
    )),
    label        text NOT NULL DEFAULT '',
    attrs        jsonb NOT NULL DEFAULT '{}',
    confidence   integer NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 100),
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    evidence_ref text NOT NULL DEFAULT '',
    state        text NOT NULL DEFAULT 'observed'
                 CHECK (state IN ('observed', 'verified', 'unknown')),
    build_run    uuid,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, src_id, dst_id, kind)
);
CREATE INDEX IF NOT EXISTS graph_edges_org_src_idx ON graph_edges (org_id, src_id, kind);
CREATE INDEX IF NOT EXISTS graph_edges_org_dst_idx ON graph_edges (org_id, dst_id, kind);
CREATE INDEX IF NOT EXISTS graph_edges_build_idx ON graph_edges (org_id, build_run);
