-- Metis AI security code-review framework integration. Jobs link an
-- authorized organization/scope to a preserved per-task workspace and source
-- repository. Imported rows are tenant-owned and normalized for Orbitscale.
CREATE TABLE IF NOT EXISTS metis_jobs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id       uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id        text NOT NULL,
    workspace      text NOT NULL DEFAULT '',
    name           text NOT NULL DEFAULT '',
    repository     text NOT NULL DEFAULT '',
    goal           text NOT NULL DEFAULT '',
    command        text NOT NULL DEFAULT 'review_code',
    status         text NOT NULL DEFAULT 'queued',
    phase          text NOT NULL DEFAULT 'queued',
    last_error     text NOT NULL DEFAULT '',
    options        jsonb NOT NULL DEFAULT '{}'::jsonb,
    result_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_synced_at timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS metis_jobs_org_idx ON metis_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS metis_jobs_status_idx ON metis_jobs (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS metis_jobs_scope_idx ON metis_jobs (org_id, scope_id);

CREATE TABLE IF NOT EXISTS metis_findings (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id       uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id        text NOT NULL,
    external_id    text NOT NULL,
    title          text NOT NULL DEFAULT '',
    vuln_class     text NOT NULL DEFAULT '',
    cwe            text NOT NULL DEFAULT '',
    severity       text NOT NULL DEFAULT 'info',
    status         text NOT NULL DEFAULT 'reported',
    confidence     text NOT NULL DEFAULT '',
    summary        text NOT NULL DEFAULT '',
    evidence       text NOT NULL DEFAULT '',
    recommendation text NOT NULL DEFAULT '',
    file_path      text NOT NULL DEFAULT '',
    line_numbers   jsonb NOT NULL DEFAULT '[]'::jsonb,
    verification   text NOT NULL DEFAULT '',
    data           jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen     timestamptz NOT NULL DEFAULT now(),
    last_seen      timestamptz NOT NULL DEFAULT now(),
    imported_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS metis_findings_org_idx ON metis_findings (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS metis_findings_task_idx ON metis_findings (org_id, task_id, severity);
CREATE INDEX IF NOT EXISTS metis_findings_scope_idx ON metis_findings (org_id, scope_id);

CREATE TABLE IF NOT EXISTS metis_assets (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id    uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id     text NOT NULL,
    external_id text NOT NULL,
    type        text NOT NULL DEFAULT 'source_file',
    value       text NOT NULL DEFAULT '',
    path        text NOT NULL DEFAULT '',
    data        jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    imported_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS metis_assets_org_idx ON metis_assets (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS metis_assets_task_idx ON metis_assets (org_id, task_id, type);

CREATE TABLE IF NOT EXISTS metis_usage (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    framework         text NOT NULL DEFAULT 'metis',
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id          uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id           text NOT NULL,
    model             text NOT NULL DEFAULT '',
    requests          bigint NOT NULL DEFAULT 0,
    input_tokens      bigint NOT NULL DEFAULT 0,
    output_tokens     bigint NOT NULL DEFAULT 0,
    cache_read_tokens bigint NOT NULL DEFAULT 0,
    cache_write_tokens bigint NOT NULL DEFAULT 0,
    total_tokens      bigint NOT NULL DEFAULT 0,
    turns             bigint NOT NULL DEFAULT 0,
    cost_usd          numeric(14,6) NOT NULL DEFAULT 0,
    files_analyzed    integer NOT NULL DEFAULT 0,
    candidates        integer NOT NULL DEFAULT 0,
    data              jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS metis_usage_org_idx ON metis_usage (org_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS metis_usage_task_idx ON metis_usage (org_id, task_id);

CREATE TABLE IF NOT EXISTS metis_events (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id    uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id     text NOT NULL,
    external_id text NOT NULL,
    session     text NOT NULL DEFAULT '',
    kind        text NOT NULL DEFAULT 'text',
    label       text NOT NULL DEFAULT '',
    tool        text NOT NULL DEFAULT '',
    message     text NOT NULL DEFAULT '',
    is_error    boolean NOT NULL DEFAULT false,
    at          timestamptz,
    data        jsonb NOT NULL DEFAULT '{}'::jsonb,
    imported_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS metis_events_org_idx ON metis_events (org_id, imported_at DESC);
CREATE INDEX IF NOT EXISTS metis_events_task_idx ON metis_events (org_id, task_id, at);

CREATE TABLE IF NOT EXISTS metis_artifacts (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id     uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id      text NOT NULL,
    kind         text NOT NULL DEFAULT 'artifact',
    name         text NOT NULL DEFAULT '',
    path         text NOT NULL,
    content_type text NOT NULL DEFAULT '',
    size_bytes   bigint NOT NULL DEFAULT 0,
    modified_at  timestamptz,
    data         jsonb NOT NULL DEFAULT '{}'::jsonb,
    imported_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, path)
);
CREATE INDEX IF NOT EXISTS metis_artifacts_org_idx ON metis_artifacts (org_id, imported_at DESC);
CREATE INDEX IF NOT EXISTS metis_artifacts_task_idx ON metis_artifacts (org_id, task_id, kind);

CREATE TABLE IF NOT EXISTS metis_reports (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id     uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id      text NOT NULL,
    name         text NOT NULL DEFAULT '',
    path         text NOT NULL,
    format       text NOT NULL DEFAULT '',
    content_type text NOT NULL DEFAULT '',
    size_bytes   bigint NOT NULL DEFAULT 0,
    modified_at  timestamptz,
    data         jsonb NOT NULL DEFAULT '{}'::jsonb,
    imported_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, path)
);
CREATE INDEX IF NOT EXISTS metis_reports_org_idx ON metis_reports (org_id, imported_at DESC);
CREATE INDEX IF NOT EXISTS metis_reports_task_idx ON metis_reports (org_id, task_id);
