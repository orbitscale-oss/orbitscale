-- Policy engine, release gates, and baseline snapshots.
--
-- Policy YAML is versioned per org. A gate run pins the exact policy document
-- (and checksum) it evaluated, the baseline it diffed, and every violation.
-- Baselines are immutable snapshots; refreshing a baseline appends a new row.

CREATE TABLE IF NOT EXISTS policies (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    policy_key     text NOT NULL,
    description    text NOT NULL DEFAULT '',
    assertion      text NOT NULL DEFAULT '',
    severity       text NOT NULL DEFAULT 'medium',
    action         text NOT NULL DEFAULT 'warn',
    baseline_aware boolean NOT NULL DEFAULT true,
    latest_version integer NOT NULL DEFAULT 1,
    checksum       text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, policy_key)
);
CREATE INDEX IF NOT EXISTS policies_org_updated_idx ON policies (org_id, updated_at DESC, id);

CREATE TABLE IF NOT EXISTS policy_versions (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id  uuid NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    version    integer NOT NULL,
    rule       jsonb NOT NULL DEFAULT '{}',
    yaml       text NOT NULL DEFAULT '',
    checksum   text NOT NULL,
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (policy_id, version)
);
CREATE INDEX IF NOT EXISTS policy_versions_org_idx ON policy_versions (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS policy_versions_policy_idx ON policy_versions (policy_id, version DESC);

-- Immutable baseline snapshots. A new snapshot is appended for the same name;
-- readers use the newest row. Items preserve closed status so a reappearance is
-- classified as a regression rather than "new".
CREATE TABLE IF NOT EXISTS baseline_snapshots (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id   uuid,
    domain     text NOT NULL DEFAULT '',
    name       text NOT NULL DEFAULT '',
    source     text NOT NULL DEFAULT 'api',
    item_count integer NOT NULL DEFAULT 0,
    checksum   text NOT NULL DEFAULT '',
    payload    jsonb NOT NULL DEFAULT '{}',
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS baseline_snapshots_lookup_idx
    ON baseline_snapshots (org_id, scope_id, name, created_at DESC);
CREATE INDEX IF NOT EXISTS baseline_snapshots_org_idx ON baseline_snapshots (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS baseline_items (
    id           bigserial PRIMARY KEY,
    snapshot_id  uuid NOT NULL REFERENCES baseline_snapshots(id) ON DELETE CASCADE,
    org_id       uuid NOT NULL,
    fingerprint  text NOT NULL,
    policy_key   text NOT NULL DEFAULT '',
    kind         text NOT NULL DEFAULT '',
    asset        text NOT NULL DEFAULT '',
    path         text NOT NULL DEFAULT '',
    severity     text NOT NULL DEFAULT '',
    status       text NOT NULL DEFAULT 'open',
    first_seen   timestamptz,
    last_seen    timestamptz,
    details      jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS baseline_items_snapshot_idx ON baseline_items (snapshot_id);
CREATE INDEX IF NOT EXISTS baseline_items_org_fp_idx ON baseline_items (org_id, fingerprint);

CREATE TABLE IF NOT EXISTS gate_runs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id        uuid,
    domain          text NOT NULL DEFAULT '',
    baseline_name   text NOT NULL DEFAULT '',
    baseline_id     uuid,
    status          text NOT NULL DEFAULT 'passed',
    passed          boolean NOT NULL DEFAULT true,
    exit_code       integer NOT NULL DEFAULT 0,
    mode            text NOT NULL DEFAULT 'new',
    policy_version  text NOT NULL DEFAULT '',
    policy_document jsonb NOT NULL DEFAULT '{}',
    policy_checksum text NOT NULL DEFAULT '',
    counts          jsonb NOT NULL DEFAULT '{}',
    result          jsonb NOT NULL DEFAULT '{}',
    reason          text NOT NULL DEFAULT '',
    repo            text NOT NULL DEFAULT '',
    branch          text NOT NULL DEFAULT '',
    commit_sha      text NOT NULL DEFAULT '',
    pr_number       integer NOT NULL DEFAULT 0,
    requested_by    text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz
);
CREATE INDEX IF NOT EXISTS gate_runs_org_created_idx ON gate_runs (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS gate_runs_scope_created_idx ON gate_runs (scope_id, created_at DESC);
CREATE INDEX IF NOT EXISTS gate_runs_status_idx ON gate_runs (org_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS policy_results (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    policy_id      uuid REFERENCES policies(id) ON DELETE SET NULL,
    policy_key     text NOT NULL DEFAULT '',
    policy_version integer NOT NULL DEFAULT 0,
    policy_checksum text NOT NULL DEFAULT '',
    gate_run_id    uuid REFERENCES gate_runs(id) ON DELETE CASCADE,
    scope_id       uuid,
    domain         text NOT NULL DEFAULT '',
    finding_id     uuid,
    fingerprint    text NOT NULL DEFAULT '',
    severity       text NOT NULL DEFAULT '',
    action         text NOT NULL DEFAULT '',
    matched        boolean NOT NULL DEFAULT true,
    suppressed     boolean NOT NULL DEFAULT false,
    baseline_state text NOT NULL DEFAULT '',
    reason         text NOT NULL DEFAULT '',
    evidence_id    uuid,
    asset          text NOT NULL DEFAULT '',
    path           text NOT NULL DEFAULT '',
    details        jsonb NOT NULL DEFAULT '{}',
    evaluated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS policy_results_org_idx ON policy_results (org_id, evaluated_at DESC);
CREATE INDEX IF NOT EXISTS policy_results_gate_idx ON policy_results (gate_run_id);
CREATE INDEX IF NOT EXISTS policy_results_policy_idx ON policy_results (policy_id, evaluated_at DESC);
CREATE INDEX IF NOT EXISTS policy_results_finding_idx ON policy_results (finding_id);
