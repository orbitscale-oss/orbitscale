-- PentAGI offensive-framework integration. PentAGI owns agent execution;
-- Orbitscale stores tenant-owned flows and the normalized observations extracted
-- from their task, agent, and terminal output.
CREATE TABLE IF NOT EXISTS pentagi_jobs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id        uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id         text NOT NULL,
    name            text NOT NULL DEFAULT '',
    instruction     text NOT NULL DEFAULT '',
    framework_input text NOT NULL DEFAULT '',
    provider        text NOT NULL DEFAULT 'custom',
    status          text NOT NULL DEFAULT 'created',
    last_error      text NOT NULL DEFAULT '',
    options         jsonb NOT NULL DEFAULT '{}',
    deadline_at     timestamptz,
    max_tool_calls  integer NOT NULL DEFAULT 0,
    max_tokens      bigint NOT NULL DEFAULT 0,
    last_synced_at  timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS pentagi_jobs_org_idx ON pentagi_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS pentagi_jobs_status_idx ON pentagi_jobs (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS pentagi_assets (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    external_id   text NOT NULL,
    type          text NOT NULL,
    value         text NOT NULL DEFAULT '',
    ip            text NOT NULL DEFAULT '',
    domain        text NOT NULL DEFAULT '',
    port          integer,
    data          jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS pentagi_assets_org_idx ON pentagi_assets (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS pentagi_assets_task_idx ON pentagi_assets (org_id, task_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS pentagi_assets_type_idx ON pentagi_assets (org_id, type);

CREATE TABLE IF NOT EXISTS pentagi_findings (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    external_id   text NOT NULL,
    name          text NOT NULL DEFAULT '',
    severity      text NOT NULL DEFAULT 'info',
    status        text NOT NULL DEFAULT 'observed',
    summary       text NOT NULL DEFAULT '',
    evidence      text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS pentagi_findings_org_idx ON pentagi_findings (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS pentagi_findings_task_idx ON pentagi_findings (org_id, task_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS pentagi_findings_sev_idx ON pentagi_findings (org_id, severity);
