-- Tenancy, scopes, proof-of-control, and org asset isolation.
-- Every tenant row carries org_id from day one. Existing global host/service
-- observations remain shared; an org only sees the hosts mapped in org_assets.

CREATE TABLE IF NOT EXISTS orgs (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL,
    slug       text NOT NULL UNIQUE,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    settings   jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS orgs_created_idx ON orgs (created_at DESC);

CREATE TABLE IF NOT EXISTS memberships (
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX IF NOT EXISTS memberships_user_idx ON memberships (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS memberships_org_role_idx ON memberships (org_id, role);

CREATE TABLE IF NOT EXISTS scopes (
    id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                   uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    kind                     text NOT NULL CHECK (kind IN ('domain', 'cidr', 'asn', 'cloud_account')),
    value                    text NOT NULL,
    label                    text NOT NULL DEFAULT '',
    challenge                text NOT NULL,
    status                   text NOT NULL DEFAULT 'pending'
                              CHECK (status IN ('pending', 'verified', 'failed', 'expired', 'revoked')),
    verification_method      text NOT NULL DEFAULT '',
    last_verification_status text NOT NULL DEFAULT '',
    last_error               text NOT NULL DEFAULT '',
    verified_at              timestamptz,
    expires_at               timestamptz,
    last_checked_at          timestamptz,
    created_by               uuid REFERENCES users(id) ON DELETE SET NULL,
    metadata                 jsonb NOT NULL DEFAULT '{}',
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, kind, value)
);
CREATE INDEX IF NOT EXISTS scopes_org_idx ON scopes (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS scopes_status_idx ON scopes (status, expires_at);
CREATE INDEX IF NOT EXISTS scopes_due_idx ON scopes (expires_at) WHERE status = 'verified' AND kind = 'domain';

CREATE TABLE IF NOT EXISTS scope_verifications (
    id         bigserial PRIMARY KEY,
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id   uuid NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    method     text NOT NULL,
    status     text NOT NULL CHECK (status IN ('success', 'failure')),
    challenge  text NOT NULL DEFAULT '',
    observed   text NOT NULL DEFAULT '',
    error      text NOT NULL DEFAULT '',
    evidence   jsonb NOT NULL DEFAULT '{}',
    checked_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz
);
CREATE INDEX IF NOT EXISTS scope_verifications_org_idx ON scope_verifications (org_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS scope_verifications_scope_idx ON scope_verifications (scope_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS org_assets (
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    host_id     uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    scope_id    uuid REFERENCES scopes(id) ON DELETE SET NULL,
    criticality text NOT NULL DEFAULT '',
    owner       text NOT NULL DEFAULT '',
    attrs       jsonb NOT NULL DEFAULT '{}',
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, host_id)
);
CREATE INDEX IF NOT EXISTS org_assets_org_idx ON org_assets (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS org_assets_scope_idx ON org_assets (scope_id);
CREATE INDEX IF NOT EXISTS org_assets_host_idx ON org_assets (host_id);

-- Optional tenant ownership on legacy tables. NULL means "global / server
-- managed", which keeps existing API-key and agent workflows working.
ALTER TABLE scans ADD COLUMN IF NOT EXISTS org_id uuid REFERENCES orgs(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS scans_org_idx ON scans (org_id, created_at DESC);

ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS org_id uuid REFERENCES orgs(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS api_keys_org_idx ON api_keys (org_id) WHERE org_id IS NOT NULL;
