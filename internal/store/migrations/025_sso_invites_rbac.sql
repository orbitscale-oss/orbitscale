-- Wave 3 identity: viewer role, enterprise SSO, email invites, and external
-- identity links.
--
-- All tenant rows are scoped by org_id. SSO client secrets are never stored in
-- plaintext: org_sso_configs.client_secret is an AES-GCM ciphertext keyed from
-- the installation secret, and API responses only expose has_client_secret.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- RBAC: add the least-privilege viewer role.
-- ---------------------------------------------------------------------------
ALTER TABLE memberships DROP CONSTRAINT IF EXISTS memberships_role_check;
ALTER TABLE memberships ADD CONSTRAINT memberships_role_check
    CHECK (role IN ('owner', 'admin', 'member', 'viewer'));

-- ---------------------------------------------------------------------------
-- Org-level OIDC SSO. Global SSO can also be configured through environment
-- variables; an org config overrides it for that tenant.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS org_sso_configs (
    org_id            uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    enabled           boolean NOT NULL DEFAULT false,
    issuer            text NOT NULL DEFAULT '',
    client_id         text NOT NULL DEFAULT '',
    client_secret     bytea,
    default_role      text NOT NULL DEFAULT 'member'
                      CHECK (default_role IN ('admin', 'member', 'viewer')),
    allowed_domains   text[] NOT NULL DEFAULT '{}',
    allowed_emails    text[] NOT NULL DEFAULT '{}',
    auto_join         boolean NOT NULL DEFAULT true,
    button_label      text NOT NULL DEFAULT '',
    created_by        text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS org_sso_configs_enabled_idx
    ON org_sso_configs (enabled) WHERE enabled;

-- One-time state/nonce rows for the authorization-code flow. Only a hash of
-- the state value is stored. Rows are consumed atomically on callback.
CREATE TABLE IF NOT EXISTS sso_states (
    state_hash    text PRIMARY KEY,
    nonce         text NOT NULL,
    org_id        uuid REFERENCES orgs(id) ON DELETE CASCADE,
    source        text NOT NULL DEFAULT 'global' CHECK (source IN ('global', 'org')),
    redirect_path text NOT NULL DEFAULT '',
    request_ip    text NOT NULL DEFAULT '',
    user_agent    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    consumed_at   timestamptz
);
CREATE INDEX IF NOT EXISTS sso_states_expiry_idx
    ON sso_states (expires_at) WHERE consumed_at IS NULL;

-- Stable link between an external OIDC subject and a Orbitscale user.
CREATE TABLE IF NOT EXISTS user_identities (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer     text NOT NULL,
    subject    text NOT NULL,
    email      text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);
CREATE INDEX IF NOT EXISTS user_identities_user_idx ON user_identities (user_id);

-- ---------------------------------------------------------------------------
-- Email invites. Tokens are hashed at rest, single-use, and expire.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS org_invites (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    email       text NOT NULL,
    role        text NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    token_hash  text NOT NULL UNIQUE,
    invited_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    accepted_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    accepted_at timestamptz,
    revoked_at  timestamptz
);
CREATE INDEX IF NOT EXISTS org_invites_org_idx ON org_invites (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS org_invites_email_idx ON org_invites (org_id, lower(email));
CREATE UNIQUE INDEX IF NOT EXISTS org_invites_pending_idx
    ON org_invites (org_id, lower(email))
    WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS org_invites_expiry_idx
    ON org_invites (expires_at) WHERE accepted_at IS NULL AND revoked_at IS NULL;
