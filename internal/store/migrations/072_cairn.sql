-- Cairn fact-graph framework integration. A Cairn project is the Orbitscale task;
-- facts are confirmed results, and intents/hints are the native dispatch and
-- operator-guidance records. Orbitscale stores tenant links and imported evidence,
-- never the private server URL or dispatcher configuration.
CREATE TABLE IF NOT EXISTS cairn_jobs (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id          uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id           text NOT NULL,
    name              text NOT NULL DEFAULT '',
    origin            text NOT NULL DEFAULT '',
    goal              text NOT NULL DEFAULT '',
    bootstrap_enabled boolean NOT NULL DEFAULT true,
    status            text NOT NULL DEFAULT 'active',
    native_status     text NOT NULL DEFAULT 'active',
    dispatch_state    text NOT NULL DEFAULT 'waiting',
    fact_count        integer NOT NULL DEFAULT 0,
    intent_count      integer NOT NULL DEFAULT 0,
    working_intents   integer NOT NULL DEFAULT 0,
    unclaimed_intents integer NOT NULL DEFAULT 0,
    hint_count        integer NOT NULL DEFAULT 0,
    request           jsonb NOT NULL DEFAULT '{}',
    last_error        text NOT NULL DEFAULT '',
    remote_created_at timestamptz,
    last_synced_at    timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS cairn_jobs_org_idx ON cairn_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS cairn_jobs_status_idx ON cairn_jobs (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS cairn_jobs_scope_idx ON cairn_jobs (org_id, scope_id);

CREATE TABLE IF NOT EXISTS cairn_assets (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    external_id   text NOT NULL,
    type          text NOT NULL,
    value         text NOT NULL DEFAULT '',
    domain        text NOT NULL DEFAULT '',
    ip            text NOT NULL DEFAULT '',
    port          integer,
    url           text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS cairn_assets_org_idx ON cairn_assets (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS cairn_assets_task_idx ON cairn_assets (org_id, task_id, type);
CREATE INDEX IF NOT EXISTS cairn_assets_value_idx ON cairn_assets (org_id, type, value);

CREATE TABLE IF NOT EXISTS cairn_findings (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    external_id   text NOT NULL,
    title         text NOT NULL DEFAULT '',
    summary       text NOT NULL DEFAULT '',
    severity      text NOT NULL DEFAULT 'info',
    status        text NOT NULL DEFAULT 'confirmed',
    category      text NOT NULL DEFAULT 'fact',
    verification  text NOT NULL DEFAULT 'cairn_fact',
    source_fact_id text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS cairn_findings_org_idx ON cairn_findings (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS cairn_findings_task_idx ON cairn_findings (org_id, task_id, severity);
CREATE INDEX IF NOT EXISTS cairn_findings_sev_idx ON cairn_findings (org_id, severity);

CREATE TABLE IF NOT EXISTS cairn_framework_usage (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    framework         text NOT NULL DEFAULT 'cairn',
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id          uuid REFERENCES scopes(id) ON DELETE SET NULL,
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
    UNIQUE (framework, org_id, task_id)
);
CREATE INDEX IF NOT EXISTS cairn_framework_usage_org_idx
    ON cairn_framework_usage (framework, org_id, last_seen DESC);
