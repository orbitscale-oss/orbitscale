-- DeepAudit code-review framework integration. Orbitscale owns tenant-scoped
-- repository links, agent-audit jobs, imported code assets/findings, usage,
-- and cached report/export artifacts. The upstream DeepAudit database remains
-- private to the backend service.
CREATE TABLE IF NOT EXISTS deepaudit_repositories (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id        uuid REFERENCES scopes(id) ON DELETE SET NULL,
    project_id      text NOT NULL,
    name            text NOT NULL DEFAULT '',
    repository_url  text NOT NULL DEFAULT '',
    source_type     text NOT NULL DEFAULT 'repository',
    default_branch  text NOT NULL DEFAULT 'main',
    description     text NOT NULL DEFAULT '',
    data            jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_synced_at  timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, project_id)
);
CREATE INDEX IF NOT EXISTS deepaudit_repositories_org_idx
    ON deepaudit_repositories (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS deepaudit_repositories_scope_idx
    ON deepaudit_repositories (org_id, scope_id, created_at DESC);
CREATE INDEX IF NOT EXISTS deepaudit_repositories_project_idx
    ON deepaudit_repositories (org_id, project_id);

CREATE TABLE IF NOT EXISTS deepaudit_jobs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id        uuid REFERENCES scopes(id) ON DELETE SET NULL,
    project_id      text NOT NULL DEFAULT '',
    repository_id   text NOT NULL DEFAULT '',
    repository      text NOT NULL DEFAULT '',
    task_id         text NOT NULL,
    name            text NOT NULL DEFAULT '',
    description     text NOT NULL DEFAULT '',
    options         jsonb NOT NULL DEFAULT '{}'::jsonb,
    status          text NOT NULL DEFAULT 'pending',
    error           text NOT NULL DEFAULT '',
    summary         jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_synced_at  timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS deepaudit_jobs_org_idx
    ON deepaudit_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS deepaudit_jobs_scope_idx
    ON deepaudit_jobs (org_id, scope_id, created_at DESC);
CREATE INDEX IF NOT EXISTS deepaudit_jobs_project_idx
    ON deepaudit_jobs (org_id, project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS deepaudit_jobs_status_idx
    ON deepaudit_jobs (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS deepaudit_assets (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL DEFAULT '',
    project_id    text NOT NULL DEFAULT '',
    external_id   text NOT NULL,
    type          text NOT NULL DEFAULT 'file',
    value         text NOT NULL DEFAULT '',
    path          text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS deepaudit_assets_org_idx
    ON deepaudit_assets (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS deepaudit_assets_task_idx
    ON deepaudit_assets (org_id, task_id, type);
CREATE INDEX IF NOT EXISTS deepaudit_assets_project_idx
    ON deepaudit_assets (org_id, project_id, type);

CREATE TABLE IF NOT EXISTS deepaudit_findings (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id            uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id             text NOT NULL,
    project_id          text NOT NULL DEFAULT '',
    external_id         text NOT NULL,
    vulnerability_type  text NOT NULL DEFAULT '',
    title               text NOT NULL DEFAULT '',
    severity            text NOT NULL DEFAULT 'info',
    status              text NOT NULL DEFAULT 'new',
    file_path           text NOT NULL DEFAULT '',
    line_start          integer,
    line_end            integer,
    summary             text NOT NULL DEFAULT '',
    evidence            text NOT NULL DEFAULT '',
    suggestion          text NOT NULL DEFAULT '',
    cwe_id              text NOT NULL DEFAULT '',
    data                jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen          timestamptz NOT NULL DEFAULT now(),
    last_seen           timestamptz NOT NULL DEFAULT now(),
    imported_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS deepaudit_findings_org_idx
    ON deepaudit_findings (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS deepaudit_findings_task_idx
    ON deepaudit_findings (org_id, task_id, severity);
CREATE INDEX IF NOT EXISTS deepaudit_findings_sev_idx
    ON deepaudit_findings (org_id, severity, last_seen DESC);
CREATE INDEX IF NOT EXISTS deepaudit_findings_status_idx
    ON deepaudit_findings (org_id, status, last_seen DESC);

CREATE TABLE IF NOT EXISTS deepaudit_usage (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    framework          text NOT NULL DEFAULT 'deepaudit',
    org_id             uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id           uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id            text NOT NULL,
    project_id         text NOT NULL DEFAULT '',
    provider           text NOT NULL DEFAULT '',
    model              text NOT NULL DEFAULT '',
    requests           bigint NOT NULL DEFAULT 0,
    input_tokens       bigint NOT NULL DEFAULT 0,
    output_tokens      bigint NOT NULL DEFAULT 0,
    cache_read_tokens  bigint NOT NULL DEFAULT 0,
    cache_write_tokens bigint NOT NULL DEFAULT 0,
    reasoning_tokens   bigint NOT NULL DEFAULT 0,
    total_tokens       bigint NOT NULL DEFAULT 0,
    cost_usd           numeric(14, 6) NOT NULL DEFAULT 0,
    data               jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen         timestamptz NOT NULL DEFAULT now(),
    last_seen          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (framework, org_id, task_id)
);
CREATE INDEX IF NOT EXISTS deepaudit_usage_org_idx
    ON deepaudit_usage (framework, org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS deepaudit_usage_scope_idx
    ON deepaudit_usage (framework, org_id, scope_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS deepaudit_usage_task_idx
    ON deepaudit_usage (framework, org_id, task_id);

CREATE TABLE IF NOT EXISTS deepaudit_artifacts (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id       text NOT NULL,
    name          text NOT NULL,
    kind          text NOT NULL DEFAULT 'report',
    format        text NOT NULL DEFAULT '',
    content_type  text NOT NULL DEFAULT 'application/octet-stream',
    size          bigint NOT NULL DEFAULT 0,
    content       bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, name)
);
CREATE INDEX IF NOT EXISTS deepaudit_artifacts_task_idx
    ON deepaudit_artifacts (org_id, task_id, created_at DESC);
