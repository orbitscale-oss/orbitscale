-- Safe surface fuzzing, virtual-host comparison and JavaScript endpoint
-- extraction.
--
-- Rows are scoped to one checkup so a rescan keeps a frozen snapshot. Path and
-- vhost identifiers are deterministic from the target and path/host. No
-- request bodies, credentials or exploit results are stored.

CREATE TABLE IF NOT EXISTS surface_paths (
    id           text NOT NULL,
    org_id       uuid NOT NULL,
    checkup_id   uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id     uuid,
    target       text NOT NULL DEFAULT '',
    url          text NOT NULL DEFAULT '',
    path         text NOT NULL,
    category     text NOT NULL DEFAULT '',
    method       text NOT NULL DEFAULT 'GET',
    status       integer NOT NULL DEFAULT 0,
    content_type text NOT NULL DEFAULT '',
    title        text NOT NULL DEFAULT '',
    body_hash    text NOT NULL DEFAULT '',
    location     text NOT NULL DEFAULT '',
    size         integer NOT NULL DEFAULT 0,
    source       text NOT NULL DEFAULT '',
    details      jsonb NOT NULL DEFAULT '{}',
    observed_at  timestamptz NOT NULL DEFAULT now(),
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (checkup_id, id)
);

CREATE INDEX IF NOT EXISTS surface_paths_org_checkup_idx
    ON surface_paths (org_id, checkup_id, target, category);
CREATE INDEX IF NOT EXISTS surface_paths_org_path_idx
    ON surface_paths (org_id, lower(path));
CREATE INDEX IF NOT EXISTS surface_paths_open_idx
    ON surface_paths (org_id, checkup_id)
    WHERE status BETWEEN 200 AND 299;

CREATE TABLE IF NOT EXISTS surface_vhosts (
    id            text NOT NULL,
    org_id        uuid NOT NULL,
    checkup_id    uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id      uuid,
    target        text NOT NULL DEFAULT '',
    host          text NOT NULL,
    url           text NOT NULL DEFAULT '',
    status        integer NOT NULL DEFAULT 0,
    content_type  text NOT NULL DEFAULT '',
    title         text NOT NULL DEFAULT '',
    body_hash     text NOT NULL DEFAULT '',
    baseline_hash text NOT NULL DEFAULT '',
    baseline_host text NOT NULL DEFAULT '',
    location      text NOT NULL DEFAULT '',
    is_distinct   boolean NOT NULL DEFAULT false,
    source        text NOT NULL DEFAULT '',
    details       jsonb NOT NULL DEFAULT '{}',
    observed_at   timestamptz NOT NULL DEFAULT now(),
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (checkup_id, id)
);

CREATE INDEX IF NOT EXISTS surface_vhosts_org_checkup_idx
    ON surface_vhosts (org_id, checkup_id, target);
CREATE INDEX IF NOT EXISTS surface_vhosts_distinct_idx
    ON surface_vhosts (org_id, checkup_id)
    WHERE is_distinct;

CREATE TABLE IF NOT EXISTS js_endpoints (
    id          text NOT NULL,
    org_id      uuid NOT NULL,
    checkup_id  uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id    uuid,
    service     text NOT NULL DEFAULT '',
    service_url text NOT NULL DEFAULT '',
    page_url    text NOT NULL DEFAULT '',
    asset_id    text NOT NULL DEFAULT '',
    asset_url   text NOT NULL DEFAULT '',
    url         text NOT NULL DEFAULT '',
    host        text NOT NULL DEFAULT '',
    path        text NOT NULL DEFAULT '',
    kind        text NOT NULL DEFAULT 'url',
    third_party boolean NOT NULL DEFAULT false,
    params      jsonb NOT NULL DEFAULT '[]',
    source      text NOT NULL DEFAULT '',
    occurrences integer NOT NULL DEFAULT 1,
    details     jsonb NOT NULL DEFAULT '{}',
    observed_at timestamptz NOT NULL DEFAULT now(),
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (checkup_id, id)
);

CREATE INDEX IF NOT EXISTS js_endpoints_org_checkup_idx
    ON js_endpoints (org_id, checkup_id, service, kind);
CREATE INDEX IF NOT EXISTS js_endpoints_org_kind_idx
    ON js_endpoints (org_id, kind);
CREATE INDEX IF NOT EXISTS js_endpoints_cloud_idx
    ON js_endpoints (org_id, checkup_id)
    WHERE kind = 'cloud_bucket';

COMMENT ON TABLE surface_paths IS
    'Read-only safe path probes from a curated reconFTW wordlist subset. Only GET/HEAD status, title, redirect and body hash are stored.';
COMMENT ON TABLE surface_vhosts IS
    'Host-header comparisons against a baseline origin. Only distinct responses are retained.';
COMMENT ON TABLE js_endpoints IS
    'Lexical URLs, API paths, cloud buckets and parameters extracted from client-side JavaScript. Extracted endpoints are never requested.';

ALTER TABLE js_assets
    ADD COLUMN IF NOT EXISTS endpoint_count integer NOT NULL DEFAULT 0;

COMMENT ON COLUMN js_assets.endpoint_count IS
    'Number of lexical endpoints extracted from this asset (see js_endpoints).';
