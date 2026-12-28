-- External exposure control plane: orgs/scopes compatibility, checkups,
-- immutable evidence, findings, shareable reports, notifications, and
-- scheduler bookkeeping.
--
-- The identity workstream owns the canonical orgs/scopes tables. This
-- migration is intentionally defensive: it creates minimal tables when the
-- product is deployed standalone and adds the columns the control plane needs
-- when the richer tenant tables already exist.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Orgs. Minimal compatibility shape; extra tenant columns are left untouched.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS orgs (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL DEFAULT '',
    slug       text NOT NULL DEFAULT '',
    plan       text NOT NULL DEFAULT 'free',
    status     text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE orgs ADD COLUMN IF NOT EXISTS name text NOT NULL DEFAULT '';
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS slug text NOT NULL DEFAULT '';
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS plan text NOT NULL DEFAULT 'free';
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'active';
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS settings jsonb NOT NULL DEFAULT '{}';
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS kill_switch boolean NOT NULL DEFAULT false;
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS kill_reason text NOT NULL DEFAULT '';
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS orgs_created_idx ON orgs (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS orgs_status_idx ON orgs (status);

-- ---------------------------------------------------------------------------
-- Scopes. The canonical verification flow lives in the identity workstream;
-- these columns make the scheduler and checkup API functional on their own.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scopes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL,
    domain     text NOT NULL DEFAULT '',
    status     text NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Canonical identity columns (present when the identity workstream is merged;
-- added defensively for standalone deployments).
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'domain';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS value text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS challenge text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS verification_method text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS last_verification_status text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS last_error text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS expires_at timestamptz;
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS last_checked_at timestamptz;
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS metadata jsonb NOT NULL DEFAULT '{}';

ALTER TABLE scopes ADD COLUMN IF NOT EXISTS org_id uuid;
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS domain text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'pending';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS verified_at timestamptz;
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS proof_kind text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS proof_token text NOT NULL DEFAULT '';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS schedule text NOT NULL DEFAULT 'weekly';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS enabled boolean NOT NULL DEFAULT true;
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS max_assets integer NOT NULL DEFAULT 1000;
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS ports integer[] NOT NULL DEFAULT '{80,443,8080,8443}';
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS last_checkup_at timestamptz;
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS next_checkup_at timestamptz;
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE scopes ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

-- Keep domain/value in sync in both directions so identity onboarding and the
-- checkup scheduler can each use their natural field.
UPDATE scopes SET value = lower(domain) WHERE (value IS NULL OR value = '') AND domain <> '';
UPDATE scopes SET domain = lower(value) WHERE (domain IS NULL OR domain = '') AND value <> '';

CREATE OR REPLACE FUNCTION orbitscale_sync_scope_domain() RETURNS trigger AS $$
BEGIN
    IF NEW.kind IS NULL OR NEW.kind = '' THEN
        NEW.kind := 'domain';
    END IF;
    IF NEW.value IS NULL OR NEW.value = '' THEN
        NEW.value := lower(coalesce(NEW.domain, ''));
    END IF;
    IF NEW.domain IS NULL OR NEW.domain = '' THEN
        NEW.domain := lower(coalesce(NEW.value, ''));
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS scopes_sync_domain ON scopes;
CREATE TRIGGER scopes_sync_domain BEFORE INSERT OR UPDATE ON scopes
    FOR EACH ROW EXECUTE FUNCTION orbitscale_sync_scope_domain();

CREATE UNIQUE INDEX IF NOT EXISTS scopes_org_kind_value_uidx ON scopes (org_id, kind, value);
CREATE INDEX IF NOT EXISTS scopes_org_domain_idx ON scopes (org_id, lower(domain));
CREATE INDEX IF NOT EXISTS scopes_schedule_due_idx
    ON scopes (next_checkup_at, id)
    WHERE enabled AND status = 'verified';

-- Org-scoped API keys. Existing tenant migrations may already provide this.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS org_id uuid;
CREATE INDEX IF NOT EXISTS api_keys_org_idx ON api_keys (org_id) WHERE org_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Checkups. A checkup is one execution of the exposure engine for a scope.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS checkups (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL,
    scope_id      uuid NOT NULL,
    domain        text NOT NULL DEFAULT '',
    status        text NOT NULL DEFAULT 'queued',
    trigger_kind  text NOT NULL DEFAULT 'manual',
    requested_by  text NOT NULL DEFAULT '',
    authorized_by text NOT NULL DEFAULT '',
    max_assets    integer NOT NULL DEFAULT 1000,
    ports         integer[] NOT NULL DEFAULT '{80,443,8080,8443}',
    summary       jsonb NOT NULL DEFAULT '{}',
    policy        jsonb NOT NULL DEFAULT '{}',
    error         text NOT NULL DEFAULT '',
    started_at    timestamptz,
    completed_at  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS checkups_org_created_idx ON checkups (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS checkups_scope_created_idx ON checkups (scope_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS checkups_status_created_idx ON checkups (status, created_at);
CREATE INDEX IF NOT EXISTS checkups_domain_idx ON checkups (lower(domain));
-- One live run per scope. This is what keeps a slow scheduler tick, a user
-- click, and a public report rescan from racing each other.
CREATE UNIQUE INDEX IF NOT EXISTS checkups_one_active_per_scope
    ON checkups (scope_id)
    WHERE status IN ('queued', 'running');

CREATE TABLE IF NOT EXISTS checkup_assets (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL,
    checkup_id uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id   uuid NOT NULL,
    target     text NOT NULL DEFAULT '',
    host       text NOT NULL DEFAULT '',
    ip         text NOT NULL DEFAULT '',
    kind       text NOT NULL DEFAULT '',
    protocol   text NOT NULL DEFAULT '',
    service    text NOT NULL DEFAULT '',
    port       integer NOT NULL DEFAULT 0,
    details    jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS checkup_assets_checkup_idx ON checkup_assets (checkup_id);
CREATE INDEX IF NOT EXISTS checkup_assets_org_host_idx ON checkup_assets (org_id, lower(host));

-- ---------------------------------------------------------------------------
-- Evidence. Append-only; a finding points at the observation that proved it.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS checkup_evidence (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL,
    checkup_id   uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    finding_id   uuid,
    ref          text NOT NULL DEFAULT '',
    kind         text NOT NULL DEFAULT '',
    target       text NOT NULL DEFAULT '',
    method       text NOT NULL DEFAULT '',
    path         text NOT NULL DEFAULT '',
    status_code  integer NOT NULL DEFAULT 0,
    body_hash    text NOT NULL DEFAULT '',
    body_excerpt text NOT NULL DEFAULT '',
    tls          jsonb NOT NULL DEFAULT '{}',
    metadata     jsonb NOT NULL DEFAULT '{}',
    observed_at  timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS checkup_evidence_checkup_idx ON checkup_evidence (checkup_id);
CREATE INDEX IF NOT EXISTS checkup_evidence_finding_idx ON checkup_evidence (finding_id);

-- ---------------------------------------------------------------------------
-- Findings. Deduplicated by a stable fingerprint within an org+domain so the
-- same exposure regresses and closes across checkups instead of duplicating.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS checkup_findings (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id               uuid NOT NULL,
    scope_id             uuid NOT NULL,
    domain               text NOT NULL DEFAULT '',
    checkup_id           uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    fingerprint          text NOT NULL,
    kind                 text NOT NULL DEFAULT '',
    title                text NOT NULL DEFAULT '',
    severity             text NOT NULL DEFAULT 'medium',
    status               text NOT NULL DEFAULT 'open',
    review_state         text NOT NULL DEFAULT 'none',
    owner                text NOT NULL DEFAULT '',
    path                 text NOT NULL DEFAULT '',
    asset                text NOT NULL DEFAULT '',
    target               text NOT NULL DEFAULT '',
    description          text NOT NULL DEFAULT '',
    remediation          text NOT NULL DEFAULT '',
    evidence_id          uuid REFERENCES checkup_evidence(id) ON DELETE SET NULL,
    resolution_evidence_id uuid REFERENCES checkup_evidence(id) ON DELETE SET NULL,
    confidence           integer NOT NULL DEFAULT 0,
    policies             text[] NOT NULL DEFAULT '{}',
    details              jsonb NOT NULL DEFAULT '{}',
    first_seen           timestamptz NOT NULL DEFAULT now(),
    last_seen            timestamptz NOT NULL DEFAULT now(),
    resolved_at          timestamptz,
    reopened_count       integer NOT NULL DEFAULT 0,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, domain, fingerprint)
);
CREATE INDEX IF NOT EXISTS checkup_findings_org_status_idx
    ON checkup_findings (org_id, status, severity, last_seen DESC);
CREATE INDEX IF NOT EXISTS checkup_findings_scope_status_idx
    ON checkup_findings (scope_id, status, last_seen DESC);
CREATE INDEX IF NOT EXISTS checkup_findings_checkup_idx ON checkup_findings (checkup_id);
CREATE INDEX IF NOT EXISTS checkup_findings_review_idx
    ON checkup_findings (review_state, last_seen DESC)
    WHERE review_state <> 'none';

CREATE TABLE IF NOT EXISTS checkup_finding_observations (
    checkup_id  uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    finding_id  uuid NOT NULL REFERENCES checkup_findings(id) ON DELETE CASCADE,
    org_id      uuid NOT NULL,
    state       text NOT NULL DEFAULT 'observed',
    evidence_id uuid REFERENCES checkup_evidence(id) ON DELETE SET NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (checkup_id, finding_id)
);
CREATE INDEX IF NOT EXISTS checkup_finding_observations_org_idx
    ON checkup_finding_observations (org_id, checkup_id);

CREATE TABLE IF NOT EXISTS finding_events (
    id          bigserial PRIMARY KEY,
    org_id      uuid NOT NULL,
    finding_id  uuid NOT NULL REFERENCES checkup_findings(id) ON DELETE CASCADE,
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text NOT NULL DEFAULT '',
    action      text NOT NULL,
    from_status text NOT NULL DEFAULT '',
    to_status   text NOT NULL DEFAULT '',
    note        text NOT NULL DEFAULT '',
    data        jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS finding_events_finding_idx ON finding_events (finding_id, at DESC);

-- ---------------------------------------------------------------------------
-- Shareable reports. Payload is a frozen snapshot so a report cannot change
-- after it has been shared. Public access is by unguessable token only.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS checkup_reports (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL,
    checkup_id     uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id       uuid NOT NULL,
    domain         text NOT NULL DEFAULT '',
    token          text NOT NULL UNIQUE,
    payload        jsonb NOT NULL DEFAULT '{}',
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    views          integer NOT NULL DEFAULT 0,
    last_viewed_at timestamptz,
    UNIQUE (checkup_id)
);
CREATE INDEX IF NOT EXISTS checkup_reports_org_idx ON checkup_reports (org_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Notifications and preferences.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notification_settings (
    org_id             uuid PRIMARY KEY,
    email              text NOT NULL DEFAULT '',
    enabled            boolean NOT NULL DEFAULT true,
    critical_immediate boolean NOT NULL DEFAULT true,
    weekly_digest      boolean NOT NULL DEFAULT true,
    digest_weekday     integer NOT NULL DEFAULT 1,
    digest_hour        integer NOT NULL DEFAULT 9,
    unsubscribe_token  text NOT NULL UNIQUE,
    last_digest_at     timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS notifications (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL,
    kind        text NOT NULL,
    recipient   text NOT NULL DEFAULT '',
    subject     text NOT NULL DEFAULT '',
    body_text   text NOT NULL DEFAULT '',
    body_html   text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'pending',
    error       text NOT NULL DEFAULT '',
    checkup_id  uuid,
    finding_id  uuid,
    dedupe_key  text NOT NULL UNIQUE,
    created_at  timestamptz NOT NULL DEFAULT now(),
    sent_at     timestamptz
);
CREATE INDEX IF NOT EXISTS notifications_org_created_idx ON notifications (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS notifications_status_idx ON notifications (status, created_at);

-- ---------------------------------------------------------------------------
-- Usage accounting and global control state.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS usage_events (
    id            bigserial PRIMARY KEY,
    org_id        uuid NOT NULL,
    at            timestamptz NOT NULL DEFAULT now(),
    kind          text NOT NULL,
    checkup_id    uuid,
    asset_count   integer NOT NULL DEFAULT 0,
    finding_count integer NOT NULL DEFAULT 0,
    duration_ms   integer NOT NULL DEFAULT 0,
    data          jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS usage_events_org_at_idx ON usage_events (org_id, at DESC);

CREATE TABLE IF NOT EXISTS exposure_settings (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL DEFAULT '{}',
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO exposure_settings (key, value)
VALUES ('kill_switch', '{"enabled": false, "reason": ""}'::jsonb)
ON CONFLICT (key) DO NOTHING;
