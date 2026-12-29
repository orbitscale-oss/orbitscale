-- Strix offensive-framework bridge. Strix owns the agent execution and
-- sandbox; Orbitscale stores tenant-owned task links, framework findings/assets, and
-- projects network observations into the shared inventory.
CREATE TABLE IF NOT EXISTS strix_jobs (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id         uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id          text NOT NULL,
    run_name         text NOT NULL DEFAULT '',
    name             text NOT NULL DEFAULT '',
    targets          jsonb NOT NULL DEFAULT '[]',
    instruction      text NOT NULL DEFAULT '',
    status           text NOT NULL DEFAULT 'queued',
    scan_mode        text NOT NULL DEFAULT 'deep',
    scope_mode       text NOT NULL DEFAULT 'auto',
    max_budget_usd   numeric(12, 4) NOT NULL DEFAULT 0,
    max_turns        integer NOT NULL DEFAULT 500,
    timeout_seconds  integer NOT NULL DEFAULT 7200,
    request          jsonb NOT NULL DEFAULT '{}',
    last_error       text NOT NULL DEFAULT '',
    last_synced_at   timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS strix_jobs_org_idx ON strix_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS strix_jobs_status_idx ON strix_jobs (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS strix_assets (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    task_id       text NOT NULL,
    external_id   text NOT NULL,
    type          text NOT NULL,
    value         text NOT NULL DEFAULT '',
    domain        text NOT NULL DEFAULT '',
    ip            text NOT NULL DEFAULT '',
    port          integer,
    url           text NOT NULL DEFAULT '',
    service       text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, scope_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS strix_assets_org_idx ON strix_assets (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS strix_assets_task_idx ON strix_assets (org_id, task_id, type);
CREATE INDEX IF NOT EXISTS strix_assets_value_idx ON strix_assets (org_id, type, value);

CREATE TABLE IF NOT EXISTS strix_findings (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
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
    UNIQUE (org_id, scope_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS strix_findings_org_idx ON strix_findings (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS strix_findings_task_idx ON strix_findings (org_id, task_id, severity);
CREATE INDEX IF NOT EXISTS strix_findings_sev_idx ON strix_findings (org_id, severity);

-- Generic cross-framework token/request accounting. Framework integrations
-- upsert one row per tenant, scope, and framework task so Orbitscale can show usage
-- per task and aggregate safely across providers and models.
CREATE TABLE IF NOT EXISTS strix_framework_usage (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    framework         text NOT NULL,
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id          uuid NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    task_id           text NOT NULL,
    run_id            text NOT NULL DEFAULT '',
    provider          text NOT NULL DEFAULT '',
    model             text NOT NULL DEFAULT '',
    requests          bigint NOT NULL DEFAULT 0,
    input_tokens      bigint NOT NULL DEFAULT 0,
    output_tokens     bigint NOT NULL DEFAULT 0,
    cache_read_tokens bigint NOT NULL DEFAULT 0,
    cache_write_tokens bigint NOT NULL DEFAULT 0,
    reasoning_tokens  bigint NOT NULL DEFAULT 0,
    total_tokens      bigint NOT NULL DEFAULT 0,
    cost_usd          numeric(14, 6) NOT NULL DEFAULT 0,
    data              jsonb NOT NULL DEFAULT '{}',
    first_seen        timestamptz NOT NULL DEFAULT now(),
    last_seen         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (framework, org_id, scope_id, task_id)
);
CREATE INDEX IF NOT EXISTS strix_framework_usage_org_idx
    ON strix_framework_usage (framework, org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS strix_framework_usage_task_idx
    ON strix_framework_usage (framework, org_id, scope_id, task_id);
