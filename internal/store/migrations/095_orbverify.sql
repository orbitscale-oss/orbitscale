-- Orbitscale Verify: built-in agentic validation harness. It consumes findings
-- from stored framework traces and produces verified findings, reports, and PoCs.
CREATE TABLE IF NOT EXISTS orbverify_jobs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id       uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id        text NOT NULL,
    workspace      text NOT NULL DEFAULT '',
    name           text NOT NULL DEFAULT '',
    goal           text NOT NULL DEFAULT '',
    frameworks     jsonb NOT NULL DEFAULT '[]'::jsonb,
    options        jsonb NOT NULL DEFAULT '{}'::jsonb,
    status         text NOT NULL DEFAULT 'queued',
    phase          text NOT NULL DEFAULT 'queued',
    last_error     text NOT NULL DEFAULT '',
    summary        jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_synced_at timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS orbverify_jobs_org_idx ON orbverify_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS orbverify_jobs_status_idx ON orbverify_jobs (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS orbverify_jobs_scope_idx ON orbverify_jobs (org_id, scope_id);

CREATE TABLE IF NOT EXISTS orbverify_findings (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id         uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id          text NOT NULL,
    external_id      text NOT NULL,
    candidate_ids    jsonb NOT NULL DEFAULT '[]'::jsonb,
    title            text NOT NULL DEFAULT '',
    severity         text NOT NULL DEFAULT 'info',
    vuln_class       text NOT NULL DEFAULT '',
    cwe              text NOT NULL DEFAULT '',
    repository       text NOT NULL DEFAULT '',
    file_path        text NOT NULL DEFAULT '',
    verdict          text NOT NULL DEFAULT 'inconclusive',
    confidence       integer NOT NULL DEFAULT 0,
    summary          text NOT NULL DEFAULT '',
    attacker_path    text NOT NULL DEFAULT '',
    falsification    text NOT NULL DEFAULT '',
    missing_evidence text NOT NULL DEFAULT '',
    remediation      text NOT NULL DEFAULT '',
    report_markdown  text NOT NULL DEFAULT '',
    poc_markdown     text NOT NULL DEFAULT '',
    sources          jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence         jsonb NOT NULL DEFAULT '{}'::jsonb,
    data             jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, external_id)
);
CREATE INDEX IF NOT EXISTS orbverify_findings_org_idx ON orbverify_findings (org_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS orbverify_findings_task_idx ON orbverify_findings (org_id, task_id, severity);

CREATE TABLE IF NOT EXISTS orbverify_events (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id    uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id     text NOT NULL,
    event_id    text NOT NULL,
    seq         bigint NOT NULL DEFAULT 0,
    at          timestamptz NOT NULL DEFAULT now(),
    session     text NOT NULL DEFAULT '',
    worker      text NOT NULL DEFAULT '',
    kind        text NOT NULL DEFAULT 'event',
    label       text NOT NULL DEFAULT '',
    tool        text NOT NULL DEFAULT '',
    message     text NOT NULL DEFAULT '',
    is_error    boolean NOT NULL DEFAULT false,
    data        jsonb NOT NULL DEFAULT '{}'::jsonb,
    imported_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id, event_id)
);
CREATE INDEX IF NOT EXISTS orbverify_events_org_idx ON orbverify_events (org_id, imported_at DESC);
CREATE INDEX IF NOT EXISTS orbverify_events_task_idx ON orbverify_events (org_id, task_id, at);

CREATE TABLE IF NOT EXISTS orbverify_usage (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    framework        text NOT NULL DEFAULT 'orbverify',
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id         uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id          text NOT NULL,
    model            text NOT NULL DEFAULT '',
    requests         bigint NOT NULL DEFAULT 0,
    input_tokens     bigint NOT NULL DEFAULT 0,
    output_tokens    bigint NOT NULL DEFAULT 0,
    cache_read_tokens bigint NOT NULL DEFAULT 0,
    cache_write_tokens bigint NOT NULL DEFAULT 0,
    total_tokens     bigint NOT NULL DEFAULT 0,
    turns            bigint NOT NULL DEFAULT 0,
    cost_usd         numeric(14,6) NOT NULL DEFAULT 0,
    data             jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS orbverify_usage_org_idx ON orbverify_usage (org_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS orbverify_usage_task_idx ON orbverify_usage (org_id, task_id);
