-- ARTEX offensive-framework integration. ARTEX owns the agent loop and tool
-- execution; Orbitscale stores the normalized assets/findings it records so they can
-- be monitored like any other tenant exposure.
CREATE TABLE IF NOT EXISTS artex_jobs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    description   text NOT NULL DEFAULT '',
    goal          text NOT NULL DEFAULT '',
    status        text NOT NULL DEFAULT 'created',
    last_error    text NOT NULL DEFAULT '',
    last_synced_at timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS artex_jobs_org_idx ON artex_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS artex_jobs_status_idx ON artex_jobs (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS artex_assets (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    external_id   text NOT NULL,
    type          text NOT NULL,
    value         text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS artex_assets_org_idx ON artex_assets (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS artex_assets_task_idx ON artex_assets (task_id);
CREATE INDEX IF NOT EXISTS artex_assets_type_idx ON artex_assets (org_id, type);

CREATE TABLE IF NOT EXISTS artex_findings (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    external_id   text NOT NULL,
    vuln_class    text NOT NULL DEFAULT '',
    name          text NOT NULL DEFAULT '',
    severity      text NOT NULL DEFAULT '',
    status        text NOT NULL DEFAULT '',
    summary       text NOT NULL DEFAULT '',
    evidence      text NOT NULL DEFAULT '',
    verification  text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS artex_findings_org_idx ON artex_findings (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS artex_findings_task_idx ON artex_findings (task_id);
CREATE INDEX IF NOT EXISTS artex_findings_sev_idx ON artex_findings (org_id, severity);
