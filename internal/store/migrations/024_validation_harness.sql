-- Offensive validation harness.
--
-- A validation run is an explicitly authorized, sandboxed execution of an
-- offensive framework (for example PentAGI) against one verified scope. The
-- harness is deliberately a separate ledger from passive exposure checkups:
-- runs carry their own rules of engagement, approvals, budgets, sandbox
-- manifest, and signed normalized output.
--
-- The normalized evidence/findings/paths are stored twice on purpose:
--   * as JSONB snapshots on validation_runs (the frozen, signed result), and
--   * as child rows (validation_evidence/findings/paths) for joins and gates.
-- Child rows are written from the same immutable result inside one transaction.

CREATE TABLE IF NOT EXISTS validation_runs (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                uuid NOT NULL,
    scope_id              uuid,
    domain                text NOT NULL DEFAULT '',
    framework             text NOT NULL,
    framework_version     text NOT NULL DEFAULT '',
    objective_summary     text NOT NULL DEFAULT '',
    objective             jsonb NOT NULL DEFAULT '{}'::jsonb,
    rules_of_engagement   jsonb NOT NULL DEFAULT '{}'::jsonb,
    scope                 jsonb NOT NULL DEFAULT '{}'::jsonb,
    status                text NOT NULL DEFAULT 'pending_approval'
                          CHECK (status IN ('pending_approval','approved','running','completed','failed','cancelled','rejected')),
    approvals             jsonb NOT NULL DEFAULT '[]'::jsonb,
    token_budget          integer NOT NULL DEFAULT 0,
    tokens_used           integer NOT NULL DEFAULT 0,
    time_budget_seconds   integer NOT NULL DEFAULT 0,
    duration_ms           bigint NOT NULL DEFAULT 0,
    evidence              jsonb NOT NULL DEFAULT '[]'::jsonb,
    findings              jsonb NOT NULL DEFAULT '[]'::jsonb,
    paths                 jsonb NOT NULL DEFAULT '[]'::jsonb,
    summary               jsonb NOT NULL DEFAULT '{}'::jsonb,
    manifest              jsonb NOT NULL DEFAULT '{}'::jsonb,
    sandbox               jsonb NOT NULL DEFAULT '{}'::jsonb,
    signature             text NOT NULL DEFAULT '',
    error                 text NOT NULL DEFAULT '',
    request_digest        text NOT NULL DEFAULT '',
    dry_run               boolean NOT NULL DEFAULT false,
    requested_by          text NOT NULL DEFAULT '',
    approved_by           text NOT NULL DEFAULT '',
    approved_at           timestamptz,
    started_at            timestamptz,
    completed_at          timestamptz,
    cancelled_at          timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS validation_runs_org_created_idx
    ON validation_runs (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS validation_runs_scope_created_idx
    ON validation_runs (scope_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS validation_runs_status_created_idx
    ON validation_runs (status, created_at);
CREATE INDEX IF NOT EXISTS validation_runs_framework_idx
    ON validation_runs (framework, created_at DESC);
CREATE INDEX IF NOT EXISTS validation_runs_domain_idx
    ON validation_runs (lower(domain), created_at DESC);
-- A scope may only have one live validation at a time. This prevents a retry
-- loop, a second operator, or a compromised key from doubling target traffic.
CREATE UNIQUE INDEX IF NOT EXISTS validation_runs_one_active_per_scope
    ON validation_runs (scope_id)
    WHERE scope_id IS NOT NULL AND status IN ('pending_approval','approved','running');

CREATE TABLE IF NOT EXISTS validation_evidence (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id       uuid NOT NULL REFERENCES validation_runs(id) ON DELETE CASCADE,
    org_id       uuid NOT NULL,
    ref          text NOT NULL DEFAULT '',
    kind         text NOT NULL DEFAULT '',
    target       text NOT NULL DEFAULT '',
    method       text NOT NULL DEFAULT '',
    path         text NOT NULL DEFAULT '',
    status_code  integer NOT NULL DEFAULT 0,
    body_hash    text NOT NULL DEFAULT '',
    body_excerpt text NOT NULL DEFAULT '',
    tls          jsonb NOT NULL DEFAULT '{}'::jsonb,
    metadata     jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at  timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, ref)
);
CREATE INDEX IF NOT EXISTS validation_evidence_org_idx
    ON validation_evidence (org_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS validation_evidence_run_idx
    ON validation_evidence (run_id);

CREATE TABLE IF NOT EXISTS validation_findings (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id         uuid NOT NULL REFERENCES validation_runs(id) ON DELETE CASCADE,
    org_id         uuid NOT NULL,
    domain         text NOT NULL DEFAULT '',
    fingerprint    text NOT NULL,
    kind           text NOT NULL DEFAULT '',
    title          text NOT NULL DEFAULT '',
    severity       text NOT NULL DEFAULT 'medium',
    asset          text NOT NULL DEFAULT '',
    path           text NOT NULL DEFAULT '',
    description    text NOT NULL DEFAULT '',
    remediation    text NOT NULL DEFAULT '',
    confidence     integer NOT NULL DEFAULT 0,
    evidence_refs  text[] NOT NULL DEFAULT '{}',
    details        jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS validation_findings_org_severity_idx
    ON validation_findings (org_id, severity, created_at DESC);
CREATE INDEX IF NOT EXISTS validation_findings_run_idx
    ON validation_findings (run_id);
CREATE INDEX IF NOT EXISTS validation_findings_fingerprint_idx
    ON validation_findings (org_id, domain, fingerprint);

CREATE TABLE IF NOT EXISTS validation_paths (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id        uuid NOT NULL REFERENCES validation_runs(id) ON DELETE CASCADE,
    org_id        uuid NOT NULL,
    from_node     text NOT NULL DEFAULT '',
    to_node       text NOT NULL DEFAULT '',
    via           text[] NOT NULL DEFAULT '{}',
    auth          text NOT NULL DEFAULT '',
    verified      boolean NOT NULL DEFAULT false,
    risk          text NOT NULL DEFAULT '',
    evidence_refs text[] NOT NULL DEFAULT '{}',
    details       jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS validation_paths_org_idx
    ON validation_paths (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS validation_paths_run_idx
    ON validation_paths (run_id);

CREATE TABLE IF NOT EXISTS validation_events (
    id          bigserial PRIMARY KEY,
    run_id      uuid NOT NULL REFERENCES validation_runs(id) ON DELETE CASCADE,
    org_id      uuid NOT NULL,
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text NOT NULL DEFAULT '',
    action      text NOT NULL,
    from_status text NOT NULL DEFAULT '',
    to_status   text NOT NULL DEFAULT '',
    note        text NOT NULL DEFAULT '',
    data        jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS validation_events_run_idx
    ON validation_events (run_id, at DESC);
CREATE INDEX IF NOT EXISTS validation_events_org_idx
    ON validation_events (org_id, at DESC);
