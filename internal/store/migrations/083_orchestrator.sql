-- Cross-framework orchestrator: canonical observations, deduplicated findings,
-- evidence validation records.
CREATE TABLE IF NOT EXISTS orchestrator_runs (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id     uuid REFERENCES scopes(id) ON DELETE SET NULL,
    mode         text NOT NULL DEFAULT 'analyze',
    status       text NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued','running','completed','failed','cancelled','stopped')),
    stop_reason  text NOT NULL DEFAULT '',
    requested_by text NOT NULL DEFAULT '',
    options      jsonb NOT NULL DEFAULT '{}'::jsonb,
    budget       jsonb NOT NULL DEFAULT '{}'::jsonb,
    progress     jsonb NOT NULL DEFAULT '{}'::jsonb,
    summary      jsonb NOT NULL DEFAULT '{}'::jsonb,
    error        text NOT NULL DEFAULT '',
    started_at   timestamptz,
    completed_at timestamptz,
    cancelled_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS orchestrator_runs_org_created_idx
    ON orchestrator_runs (org_id, created_at DESC, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS orchestrator_runs_one_active_per_org
    ON orchestrator_runs (org_id)
    WHERE status IN ('queued','running');

CREATE TABLE IF NOT EXISTS orchestrator_steps (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    run_id       uuid NOT NULL REFERENCES orchestrator_runs(id) ON DELETE CASCADE,
    seq          integer NOT NULL,
    stage        text NOT NULL,
    title        text NOT NULL DEFAULT '',
    status       text NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','running','completed','failed','skipped','cancelled')),
    detail       text NOT NULL DEFAULT '',
    stats        jsonb NOT NULL DEFAULT '{}'::jsonb,
    error        text NOT NULL DEFAULT '',
    started_at   timestamptz,
    completed_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, seq),
    UNIQUE (run_id, stage)
);
CREATE INDEX IF NOT EXISTS orchestrator_steps_run_idx
    ON orchestrator_steps (run_id, seq);

CREATE TABLE IF NOT EXISTS orchestrator_observations (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    run_id           uuid NOT NULL REFERENCES orchestrator_runs(id) ON DELETE CASCADE,
    scope_id         uuid REFERENCES scopes(id) ON DELETE SET NULL,
    source_key       text NOT NULL,
    source_kind      text NOT NULL DEFAULT 'framework',
    framework        text NOT NULL,
    task_id          text NOT NULL DEFAULT '',
    task_name        text NOT NULL DEFAULT '',
    trace_id         uuid,
    source_finding_id text NOT NULL DEFAULT '',
    title            text NOT NULL DEFAULT '',
    summary          text NOT NULL DEFAULT '',
    severity         text NOT NULL DEFAULT 'info',
    cvss             numeric(4,2) NOT NULL DEFAULT 0,
    cve_id           text NOT NULL DEFAULT '',
    cwe              text NOT NULL DEFAULT '',
    vuln_class       text NOT NULL DEFAULT '',
    asset            text NOT NULL DEFAULT '',
    target           text NOT NULL DEFAULT '',
    url              text NOT NULL DEFAULT '',
    route            text NOT NULL DEFAULT '',
    parameter        text NOT NULL DEFAULT '',
    repository       text NOT NULL DEFAULT '',
    commit_ref       text NOT NULL DEFAULT '',
    file_path        text NOT NULL DEFAULT '',
    symbol           text NOT NULL DEFAULT '',
    package_name     text NOT NULL DEFAULT '',
    package_version  text NOT NULL DEFAULT '',
    status           text NOT NULL DEFAULT '',
    validation_state text NOT NULL DEFAULT 'candidate',
    confidence       integer NOT NULL DEFAULT 0,
    evidence         jsonb NOT NULL DEFAULT '{}'::jsonb,
    raw_ref          jsonb NOT NULL DEFAULT '{}'::jsonb,
    raw              jsonb NOT NULL DEFAULT '{}'::jsonb,
    fingerprint      text NOT NULL DEFAULT '',
    aliases          jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, source_key)
);
CREATE INDEX IF NOT EXISTS orchestrator_observations_org_fp_idx
    ON orchestrator_observations (org_id, fingerprint);
CREATE INDEX IF NOT EXISTS orchestrator_observations_run_idx
    ON orchestrator_observations (run_id, created_at);

CREATE TABLE IF NOT EXISTS orchestrator_findings (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id         uuid REFERENCES scopes(id) ON DELETE SET NULL,
    exposure_finding_id uuid REFERENCES exposure_findings(id) ON DELETE SET NULL,
    fingerprint      text NOT NULL,
    title            text NOT NULL DEFAULT '',
    summary          text NOT NULL DEFAULT '',
    severity         text NOT NULL DEFAULT 'info',
    cvss             numeric(4,2) NOT NULL DEFAULT 0,
    cve_id           text NOT NULL DEFAULT '',
    cwe              text NOT NULL DEFAULT '',
    vuln_class       text NOT NULL DEFAULT '',
    asset            text NOT NULL DEFAULT '',
    target           text NOT NULL DEFAULT '',
    url              text NOT NULL DEFAULT '',
    route            text NOT NULL DEFAULT '',
    parameter        text NOT NULL DEFAULT '',
    repository       text NOT NULL DEFAULT '',
    commit_ref       text NOT NULL DEFAULT '',
    file_path        text NOT NULL DEFAULT '',
    symbol           text NOT NULL DEFAULT '',
    package_name     text NOT NULL DEFAULT '',
    package_version  text NOT NULL DEFAULT '',
    status           text NOT NULL DEFAULT 'open',
    validation_state text NOT NULL DEFAULT 'candidate',
    confidence       integer NOT NULL DEFAULT 0,
    evidence         jsonb NOT NULL DEFAULT '{}'::jsonb,
    raw_refs         jsonb NOT NULL DEFAULT '[]'::jsonb,
    sources          jsonb NOT NULL DEFAULT '[]'::jsonb,
    first_seen       timestamptz NOT NULL DEFAULT now(),
    last_seen        timestamptz NOT NULL DEFAULT now(),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS orchestrator_findings_org_severity_idx
    ON orchestrator_findings (org_id, severity, last_seen DESC);
CREATE INDEX IF NOT EXISTS orchestrator_findings_org_state_idx
    ON orchestrator_findings (org_id, validation_state, last_seen DESC);

CREATE TABLE IF NOT EXISTS orchestrator_finding_aliases (
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    alias      text NOT NULL,
    finding_id uuid NOT NULL REFERENCES orchestrator_findings(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, alias)
);
CREATE INDEX IF NOT EXISTS orchestrator_finding_aliases_finding_idx
    ON orchestrator_finding_aliases (finding_id);

CREATE TABLE IF NOT EXISTS orchestrator_finding_sources (
    id                bigserial PRIMARY KEY,
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    finding_id        uuid NOT NULL REFERENCES orchestrator_findings(id) ON DELETE CASCADE,
    observation_id    uuid NOT NULL REFERENCES orchestrator_observations(id) ON DELETE CASCADE,
    run_id            uuid NOT NULL REFERENCES orchestrator_runs(id) ON DELETE CASCADE,
    framework         text NOT NULL,
    task_id           text NOT NULL DEFAULT '',
    source_finding_id text NOT NULL DEFAULT '',
    trace_id          uuid,
    relation          text NOT NULL DEFAULT 'primary',
    created_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (finding_id, observation_id)
);
CREATE INDEX IF NOT EXISTS orchestrator_finding_sources_finding_idx
    ON orchestrator_finding_sources (finding_id, created_at);
CREATE INDEX IF NOT EXISTS orchestrator_finding_sources_run_idx
    ON orchestrator_finding_sources (org_id, run_id);

CREATE TABLE IF NOT EXISTS orchestrator_validations (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    finding_id        uuid NOT NULL REFERENCES orchestrator_findings(id) ON DELETE CASCADE,
    run_id            uuid REFERENCES orchestrator_runs(id) ON DELETE SET NULL,
    scope_id          uuid REFERENCES scopes(id) ON DELETE SET NULL,
    evidence_hash     text NOT NULL,
    validator_version text NOT NULL DEFAULT 'evidence-check-v1',
    kind              text NOT NULL DEFAULT 'evidence_check',
    status            text NOT NULL DEFAULT 'pending',
    verdict           text NOT NULL DEFAULT '',
    summary           text NOT NULL DEFAULT '',
    evidence_check    jsonb NOT NULL DEFAULT '{}'::jsonb,
    plan              jsonb NOT NULL DEFAULT '{}'::jsonb,
    result            jsonb NOT NULL DEFAULT '{}'::jsonb,
    signature         text NOT NULL DEFAULT '',
    requested_by      text NOT NULL DEFAULT '',
    started_at        timestamptz,
    completed_at      timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS orchestrator_validations_finding_idx
    ON orchestrator_validations (finding_id, created_at DESC);
CREATE INDEX IF NOT EXISTS orchestrator_validations_org_idx
    ON orchestrator_validations (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS orchestrator_validations_cache_idx
    ON orchestrator_validations (finding_id, evidence_hash, validator_version, created_at DESC);

CREATE TABLE IF NOT EXISTS orchestrator_usage (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    run_id         uuid NOT NULL REFERENCES orchestrator_runs(id) ON DELETE CASCADE,
    model          text NOT NULL DEFAULT '',
    input_tokens   bigint NOT NULL DEFAULT 0,
    output_tokens  bigint NOT NULL DEFAULT 0,
    total_tokens   bigint NOT NULL DEFAULT 0,
    cost_usd       numeric(14,6) NOT NULL DEFAULT 0,
    source_tasks   integer NOT NULL DEFAULT 0,
    observations   integer NOT NULL DEFAULT 0,
    findings       integer NOT NULL DEFAULT 0,
    validations    integer NOT NULL DEFAULT 0,
    data           jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id)
);
CREATE INDEX IF NOT EXISTS orchestrator_usage_org_idx
    ON orchestrator_usage (org_id, created_at DESC);
