-- Wave 3: Slack integrations, signed closure attestations, and weekly
-- exposure reports. Every row is org-scoped. Secret webhook URLs are stored
-- only as AES-GCM ciphertext; read models expose a short hint instead.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Slack incoming webhooks. One integration per org for now; the URL is
-- encrypted with a key derived from the installation server secret.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS slack_integrations (
    org_id              uuid PRIMARY KEY,
    webhook_cipher      bytea,
    webhook_hint        text NOT NULL DEFAULT '',
    enabled             boolean NOT NULL DEFAULT true,
    critical_enabled    boolean NOT NULL DEFAULT true,
    digest_enabled      boolean NOT NULL DEFAULT true,
    channel             text NOT NULL DEFAULT '',
    last_error          text NOT NULL DEFAULT '',
    consecutive_failures integer NOT NULL DEFAULT 0,
    last_sent_at        timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS slack_integrations_enabled_idx
    ON slack_integrations (org_id) WHERE enabled;

-- ---------------------------------------------------------------------------
-- Closure attestations. payload is the canonical JSON document; canonical is
-- retained so a verifier can prove the exact signed bytes. A tampered payload
-- fails HMAC verification even though the stored signature is unchanged.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS closure_attestations (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL,
    finding_id    uuid NOT NULL,
    token         text NOT NULL UNIQUE,
    payload       jsonb NOT NULL DEFAULT '{}',
    canonical     text NOT NULL DEFAULT '',
    signature     text NOT NULL,
    algorithm     text NOT NULL DEFAULT 'HMAC-SHA256',
    key_version   text NOT NULL DEFAULT 'v1',
    actor         text NOT NULL DEFAULT '',
    note          text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz
);
CREATE INDEX IF NOT EXISTS closure_attestations_org_idx
    ON closure_attestations (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS closure_attestations_finding_idx
    ON closure_attestations (org_id, finding_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Weekly exposure reports. One frozen, signed report per org per week. The
-- unique period key makes report generation idempotent, which also prevents
-- repeated email/Slack delivery from creating duplicate reports.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS weekly_reports (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id             uuid NOT NULL,
    period_start       timestamptz NOT NULL,
    period_end         timestamptz NOT NULL,
    token              text NOT NULL UNIQUE,
    payload            jsonb NOT NULL DEFAULT '{}',
    canonical          text NOT NULL DEFAULT '',
    signature          text NOT NULL,
    algorithm          text NOT NULL DEFAULT 'HMAC-SHA256',
    created_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz,
    delivered_email_at timestamptz,
    delivered_slack_at timestamptz,
    UNIQUE (org_id, period_start)
);
CREATE INDEX IF NOT EXISTS weekly_reports_org_idx
    ON weekly_reports (org_id, period_start DESC);
CREATE INDEX IF NOT EXISTS weekly_reports_token_idx
    ON weekly_reports (token);
