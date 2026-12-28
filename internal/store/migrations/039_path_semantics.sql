-- Wave 6: real reachability semantics, path snapshots, and path diffs.
--
-- 1. Extend the graph vocabulary with certificate/CNAME/CDN/ASN/auth-boundary
--    and capability entities.
-- 2. Materialize edge endpoint kinds on graph_edges so path searches can apply
--    the semantic allow-list without joining graph_nodes on every recursive
--    step.
-- 3. Store immutable path snapshots and immutable per-path entries so a
--    checkup can diff new/removed/changed paths.
--
-- The allow-list below is mirrored by internal/graph/semantics.go. It is the
-- single database-side authority for "internet -> domain -> subdomain/CNAME ->
-- ip -> service -> endpoint -> auth boundary -> capability -> data/tool".
-- Direct internet -> ip rows are never traversed, even if a legacy materializer
-- or connector wrote one.

-- ---------------------------------------------------------------------------
-- Vocabulary
-- ---------------------------------------------------------------------------

ALTER TABLE graph_nodes DROP CONSTRAINT IF EXISTS graph_nodes_kind_check;
ALTER TABLE graph_nodes ADD CONSTRAINT graph_nodes_kind_check CHECK (kind IN (
    'internet', 'domain', 'subdomain', 'ip', 'service', 'endpoint',
    'origin', 'asn', 'cloud_account', 'iam_role', 'identity', 'secret',
    'data_store', 'agent', 'mcp_server', 'tool', 'certificate',
    'auth_boundary', 'capability', 'cdn'
));

ALTER TABLE graph_edges DROP CONSTRAINT IF EXISTS graph_edges_kind_check;
ALTER TABLE graph_edges ADD CONSTRAINT graph_edges_kind_check CHECK (kind IN (
    'resolves_to', 'exposes', 'served_by', 'redirects_to', 'behind_waf',
    'origin_of', 'trusts', 'can_assume', 'can_read', 'can_write',
    'invokes_tool', 'runs_on', 'has_permission', 'has_certificate',
    'cnames_to', 'fronted_by', 'in_asn', 'requires_auth',
    'grants_capability', 'reaches'
));

-- ---------------------------------------------------------------------------
-- Edge endpoint kinds
-- ---------------------------------------------------------------------------

ALTER TABLE graph_edges
    ADD COLUMN IF NOT EXISTS src_kind text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dst_kind text NOT NULL DEFAULT '';

UPDATE graph_edges e
SET src_kind = sn.kind,
    dst_kind = dn.kind
FROM graph_nodes sn, graph_nodes dn
WHERE sn.id = e.src_id
  AND dn.id = e.dst_id
  AND (e.src_kind = '' OR e.dst_kind = '');

CREATE OR REPLACE FUNCTION graph_edges_fill_kinds()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    SELECT kind INTO NEW.src_kind FROM graph_nodes WHERE id = NEW.src_id;
    SELECT kind INTO NEW.dst_kind FROM graph_nodes WHERE id = NEW.dst_id;
    NEW.src_kind = coalesce(NEW.src_kind, '');
    NEW.dst_kind = coalesce(NEW.dst_kind, '');
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS graph_edges_fill_kinds ON graph_edges;
CREATE TRIGGER graph_edges_fill_kinds
    BEFORE INSERT OR UPDATE OF src_id, dst_id ON graph_edges
    FOR EACH ROW EXECUTE FUNCTION graph_edges_fill_kinds();

-- Backfill any row whose kind changed after the initial backfill (for example
-- a node upgraded from domain to subdomain by a later materialization).
CREATE OR REPLACE FUNCTION graph_edges_sync_endpoint_kinds()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE graph_edges SET src_kind = NEW.kind WHERE src_id = NEW.id AND src_kind <> NEW.kind;
    UPDATE graph_edges SET dst_kind = NEW.kind WHERE dst_id = NEW.id AND dst_kind <> NEW.kind;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS graph_edges_sync_endpoint_kinds ON graph_nodes;
CREATE TRIGGER graph_edges_sync_endpoint_kinds
    AFTER UPDATE OF kind ON graph_nodes
    FOR EACH ROW EXECUTE FUNCTION graph_edges_sync_endpoint_kinds();

CREATE INDEX IF NOT EXISTS graph_edges_org_src_kind_idx
    ON graph_edges (org_id, src_kind, kind);
CREATE INDEX IF NOT EXISTS graph_edges_org_dst_kind_idx
    ON graph_edges (org_id, dst_kind, kind);
CREATE INDEX IF NOT EXISTS graph_edges_org_kind_src_idx
    ON graph_edges (org_id, kind, src_id);

-- ---------------------------------------------------------------------------
-- Semantic allow-list
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION graph_edge_permitted(from_kind text, edge_kind text, to_kind text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
AS $$
SELECT CASE lower(coalesce(from_kind, ''))
    WHEN 'internet' THEN
        lower(edge_kind) = 'exposes' AND lower(to_kind) IN ('domain', 'subdomain', 'origin')
    WHEN 'domain' THEN
        (lower(to_kind) IN ('domain', 'subdomain') AND lower(edge_kind) IN ('exposes', 'cnames_to'))
        OR (lower(to_kind) = 'ip' AND lower(edge_kind) = 'resolves_to')
        OR (lower(to_kind) = 'certificate' AND lower(edge_kind) = 'has_certificate')
        OR (lower(to_kind) = 'cdn' AND lower(edge_kind) IN ('fronted_by', 'served_by'))
        OR (lower(to_kind) = 'asn' AND lower(edge_kind) = 'in_asn')
        OR (lower(to_kind) = 'origin' AND lower(edge_kind) = 'origin_of')
        OR (lower(to_kind) IN ('service', 'endpoint') AND lower(edge_kind) = 'exposes')
    WHEN 'subdomain' THEN
        (lower(to_kind) IN ('domain', 'subdomain') AND lower(edge_kind) IN ('exposes', 'cnames_to'))
        OR (lower(to_kind) = 'ip' AND lower(edge_kind) = 'resolves_to')
        OR (lower(to_kind) = 'certificate' AND lower(edge_kind) = 'has_certificate')
        OR (lower(to_kind) = 'cdn' AND lower(edge_kind) IN ('fronted_by', 'served_by'))
        OR (lower(to_kind) = 'asn' AND lower(edge_kind) = 'in_asn')
        OR (lower(to_kind) = 'origin' AND lower(edge_kind) = 'origin_of')
        OR (lower(to_kind) IN ('service', 'endpoint') AND lower(edge_kind) = 'exposes')
    WHEN 'cdn' THEN
        (lower(to_kind) = 'ip' AND lower(edge_kind) = 'served_by')
        OR (lower(to_kind) = 'service' AND lower(edge_kind) = 'exposes')
    WHEN 'ip' THEN
        (lower(to_kind) = 'service' AND lower(edge_kind) IN ('exposes', 'served_by'))
        OR (lower(to_kind) = 'asn' AND lower(edge_kind) = 'in_asn')
        OR (lower(to_kind) = 'certificate' AND lower(edge_kind) = 'has_certificate')
        OR (lower(to_kind) = 'iam_role' AND lower(edge_kind) IN ('can_assume', 'runs_on'))
        OR (lower(to_kind) = 'identity' AND lower(edge_kind) = 'has_permission')
        OR (lower(to_kind) = 'cloud_account' AND lower(edge_kind) = 'exposes')
        OR (lower(to_kind) = 'ip' AND lower(edge_kind) IN ('exposes', 'resolves_to'))
    WHEN 'origin' THEN
        (lower(to_kind) IN ('service', 'endpoint') AND lower(edge_kind) = 'exposes')
        OR (lower(to_kind) = 'origin' AND lower(edge_kind) = 'redirects_to')
    WHEN 'service' THEN
        (lower(to_kind) IN ('endpoint', 'mcp_server') AND lower(edge_kind) = 'exposes')
        OR (lower(to_kind) = 'service' AND lower(edge_kind) IN ('exposes', 'served_by', 'redirects_to'))
    WHEN 'endpoint' THEN
        lower(to_kind) = 'auth_boundary' AND lower(edge_kind) = 'requires_auth'
    WHEN 'mcp_server' THEN
        (lower(to_kind) = 'auth_boundary' AND lower(edge_kind) = 'requires_auth')
        OR (lower(to_kind) = 'capability' AND lower(edge_kind) = 'grants_capability')
    WHEN 'auth_boundary' THEN
        lower(to_kind) = 'capability' AND lower(edge_kind) = 'grants_capability'
    WHEN 'capability' THEN
        lower(to_kind) IN ('data_store', 'tool', 'secret', 'iam_role', 'identity')
        AND lower(edge_kind) IN ('reaches', 'can_read', 'can_write', 'invokes_tool')
    WHEN 'tool' THEN
        lower(to_kind) IN ('data_store', 'secret')
        AND lower(edge_kind) IN ('can_read', 'can_write', 'reaches', 'invokes_tool')
    WHEN 'cloud_account' THEN
        (lower(to_kind) = 'iam_role' AND lower(edge_kind) = 'has_permission')
        OR (lower(to_kind) = 'data_store' AND lower(edge_kind) IN ('exposes', 'can_read', 'can_write'))
        OR (lower(to_kind) = 'ip' AND lower(edge_kind) = 'exposes')
        OR (lower(to_kind) = 'secret' AND lower(edge_kind) IN ('can_read', 'can_write'))
        OR (lower(to_kind) = 'cloud_account' AND lower(edge_kind) = 'exposes')
    WHEN 'iam_role' THEN
        lower(to_kind) IN ('data_store', 'secret', 'iam_role', 'identity', 'cloud_account')
        AND lower(edge_kind) IN ('can_read', 'can_write', 'can_assume', 'trusts', 'has_permission', 'exposes')
    WHEN 'identity' THEN
        lower(to_kind) IN ('iam_role', 'secret', 'data_store')
        AND lower(edge_kind) IN ('can_assume', 'can_read', 'can_write', 'has_permission')
    WHEN 'agent' THEN
        lower(to_kind) IN ('ip', 'service', 'endpoint', 'identity')
        AND lower(edge_kind) IN ('exposes', 'runs_on', 'can_assume')
    ELSE false
END
$$;

-- ---------------------------------------------------------------------------
-- Path snapshots and diffs
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS graph_path_snapshots (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    checkup_id    uuid,
    build_run     uuid,
    reason        text NOT NULL DEFAULT 'rebuild',
    source        text NOT NULL DEFAULT 'system',
    path_count    integer NOT NULL DEFAULT 0,
    critical_count integer NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS graph_path_snapshots_org_created_idx
    ON graph_path_snapshots (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS graph_path_snapshots_org_checkup_idx
    ON graph_path_snapshots (org_id, checkup_id) WHERE checkup_id IS NOT NULL;

-- Entries are immutable history. They intentionally do not reference
-- graph_nodes with a cascading FK: removing a stale node must not erase what a
-- previous checkup proved. Node and edge JSON is the point-in-time snapshot.
CREATE TABLE IF NOT EXISTS graph_path_entries (
    snapshot_id  uuid NOT NULL REFERENCES graph_path_snapshots(id) ON DELETE CASCADE,
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    path_id      text NOT NULL,
    from_node    uuid,
    to_node      uuid,
    depth        integer NOT NULL,
    risk         text NOT NULL DEFAULT 'info',
    risk_score   integer NOT NULL DEFAULT 0,
    auth         text NOT NULL DEFAULT 'unknown',
    verified     boolean NOT NULL DEFAULT false,
    unknown      boolean NOT NULL DEFAULT false,
    confidence   integer NOT NULL DEFAULT 0,
    first_seen   timestamptz,
    last_seen    timestamptz,
    nodes        jsonb NOT NULL DEFAULT '[]',
    edges        jsonb NOT NULL DEFAULT '[]',
    PRIMARY KEY (snapshot_id, path_id)
);
CREATE INDEX IF NOT EXISTS graph_path_entries_org_path_idx
    ON graph_path_entries (org_id, path_id);
CREATE INDEX IF NOT EXISTS graph_path_entries_snapshot_risk_idx
    ON graph_path_entries (snapshot_id, risk, depth);
CREATE INDEX IF NOT EXISTS graph_path_entries_snapshot_verified_idx
    ON graph_path_entries (snapshot_id, verified);

-- Bound retained history per org. 100 snapshots is several weeks of weekly
-- checkups plus connector-triggered rebuilds.
CREATE OR REPLACE FUNCTION graph_path_snapshots_trim()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    DELETE FROM graph_path_snapshots
    WHERE org_id = NEW.org_id
      AND id NOT IN (
          SELECT id FROM graph_path_snapshots
          WHERE org_id = NEW.org_id
          ORDER BY created_at DESC, id DESC
          LIMIT 100
      );
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS graph_path_snapshots_trim ON graph_path_snapshots;
CREATE TRIGGER graph_path_snapshots_trim
    AFTER INSERT ON graph_path_snapshots
    FOR EACH ROW EXECUTE FUNCTION graph_path_snapshots_trim();
