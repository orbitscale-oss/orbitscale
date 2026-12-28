-- Shannon offsec framework integration. Shannon has no public REST API, so
-- Orbitscale stores the task identity, resumable workspace, imported SARIF/report
-- output, and normalized network projection.
CREATE TABLE IF NOT EXISTS shannon_jobs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id       uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id        text NOT NULL,
    workspace      text NOT NULL,
    workflow_id    text NOT NULL DEFAULT '',
    task_queue     text NOT NULL DEFAULT '',
    container_id   text NOT NULL DEFAULT '',
    name           text NOT NULL DEFAULT '',
    target_url     text NOT NULL,
    repository     text NOT NULL DEFAULT '.',
    description    text NOT NULL DEFAULT '',
    goal           text NOT NULL DEFAULT '',
    status         text NOT NULL DEFAULT 'queued',
    temporal_status text NOT NULL DEFAULT '',
    phase          text NOT NULL DEFAULT '',
    last_error     text NOT NULL DEFAULT '',
    options        jsonb NOT NULL DEFAULT '{}',
    last_synced_at timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS shannon_jobs_org_idx ON shannon_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS shannon_jobs_status_idx ON shannon_jobs (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS shannon_jobs_scope_idx ON shannon_jobs (scope_id);

CREATE TABLE IF NOT EXISTS shannon_assets (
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
CREATE INDEX IF NOT EXISTS shannon_assets_org_idx ON shannon_assets (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS shannon_assets_task_idx ON shannon_assets (org_id, task_id, type);

CREATE TABLE IF NOT EXISTS shannon_findings (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    external_id   text NOT NULL,
    title         text NOT NULL DEFAULT '',
    category      text NOT NULL DEFAULT '',
    severity      text NOT NULL DEFAULT '',
    status        text NOT NULL DEFAULT '',
    confidence    text NOT NULL DEFAULT '',
    owasp         text NOT NULL DEFAULT '',
    location      text NOT NULL DEFAULT '',
    summary       text NOT NULL DEFAULT '',
    evidence      text NOT NULL DEFAULT '',
    remediation   text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS shannon_findings_org_idx ON shannon_findings (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS shannon_findings_task_idx ON shannon_findings (org_id, task_id, severity);

-- Generic framework token/cost accounting. This is intentionally not named
-- after Shannon so future framework connectors can report through the same
-- per-task and aggregate surface.
CREATE TABLE IF NOT EXISTS shannon_framework_usage (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    framework        text NOT NULL,
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id         uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id          text NOT NULL,
    external_task_id text NOT NULL DEFAULT '',
    model            text NOT NULL DEFAULT '',
    input_tokens     bigint NOT NULL DEFAULT 0,
    output_tokens    bigint NOT NULL DEFAULT 0,
    cache_read_tokens bigint NOT NULL DEFAULT 0,
    cache_write_tokens bigint NOT NULL DEFAULT 0,
    total_tokens     bigint NOT NULL DEFAULT 0,
    turns            integer NOT NULL DEFAULT 0,
    cost_usd         numeric(14,6) NOT NULL DEFAULT 0,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (framework, org_id, task_id)
);
CREATE INDEX IF NOT EXISTS shannon_framework_usage_org_idx ON shannon_framework_usage (org_id, framework, updated_at DESC);
CREATE INDEX IF NOT EXISTS shannon_framework_usage_scope_idx ON shannon_framework_usage (scope_id);
