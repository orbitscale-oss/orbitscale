-- Campaign orchestration and unified findings. A campaign is one scoped run
-- across one or more offensive frameworks; framework-specific execution
-- remains in the API runner layer.

CREATE TABLE IF NOT EXISTS campaigns (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id       uuid NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    name           text NOT NULL,
    objective      text NOT NULL DEFAULT '',
    frameworks     text[] NOT NULL DEFAULT '{}',
    status         text NOT NULL DEFAULT 'queued',
    budget_tokens  bigint NOT NULL DEFAULT 10000000,
    used_tokens    bigint NOT NULL DEFAULT 0,
    budget_seconds integer NOT NULL DEFAULT 43200,
    started_at     timestamptz,
    completed_at   timestamptz,
    error          text NOT NULL DEFAULT '',
    summary        jsonb NOT NULL DEFAULT '{}',
    created_by     text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS campaign_steps (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id  uuid NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    framework    text NOT NULL,
    task_id      text NOT NULL DEFAULT '',
    status       text NOT NULL DEFAULT 'queued',
    tokens       bigint NOT NULL DEFAULT 0,
    assets       integer NOT NULL DEFAULT 0,
    findings     integer NOT NULL DEFAULT 0,
    error        text NOT NULL DEFAULT '',
    details      jsonb NOT NULL DEFAULT '{}',
    started_at   timestamptz,
    completed_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (campaign_id, framework)
);

CREATE TABLE IF NOT EXISTS campaign_findings (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id       uuid NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id          uuid REFERENCES scopes(id) ON DELETE SET NULL,
    source            text NOT NULL,
    source_task_id    text NOT NULL DEFAULT '',
    source_finding_id text NOT NULL DEFAULT '',
    fingerprint       text NOT NULL,
    title             text NOT NULL,
    summary           text NOT NULL DEFAULT '',
    severity          text NOT NULL DEFAULT 'info',
    cvss              numeric(4,2) NOT NULL DEFAULT 0,
    cve_id            text NOT NULL DEFAULT '',
    cwe               text NOT NULL DEFAULT '',
    kind              text NOT NULL DEFAULT '',
    asset             text NOT NULL DEFAULT '',
    target            text NOT NULL DEFAULT '',
    url               text NOT NULL DEFAULT '',
    evidence          jsonb NOT NULL DEFAULT '{}',
    native            jsonb NOT NULL DEFAULT '{}',
    validation_state  text NOT NULL DEFAULT 'candidate',
    confidence        integer NOT NULL DEFAULT 0,
    status            text NOT NULL DEFAULT 'open',
    first_seen        timestamptz NOT NULL DEFAULT now(),
    last_seen         timestamptz NOT NULL DEFAULT now(),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (campaign_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS campaigns_org_created_idx
    ON campaigns (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS campaign_findings_campaign_severity_idx
    ON campaign_findings (campaign_id, severity);
CREATE INDEX IF NOT EXISTS campaign_findings_source_idx
    ON campaign_findings (source);
