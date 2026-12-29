-- Validation adapter marketplace.
--
-- The registry of adapter manifests lives in code (internal/validation) because
-- a manifest is a safety contract, not customer-editable data. This table only
-- records which reviewed adapter an org installed, the exact image digest it
-- pinned, and whether the org enabled it for validation runs.
--
-- A digest is immutable after install: changing it would silently change the
-- code that runs inside the sandbox. Operators must install a new adapter id or
-- upgrade the catalog through a reviewed release.

CREATE TABLE IF NOT EXISTS validation_marketplace_installs (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL,
    adapter_id        text NOT NULL,
    vendor            text NOT NULL DEFAULT '',
    name              text NOT NULL DEFAULT '',
    version           text NOT NULL DEFAULT '',
    image             text NOT NULL,
    pinned_digest     text NOT NULL,
    sbom              text NOT NULL DEFAULT '',
    checksum          text NOT NULL DEFAULT '',
    manifest          jsonb NOT NULL DEFAULT '{}'::jsonb,
    status            text NOT NULL DEFAULT 'installed'
                      CHECK (status IN ('installed','enabled','disabled')),
    review_status     text NOT NULL DEFAULT 'pending'
                      CHECK (review_status IN ('pending','approved','rejected')),
    safety_tier       text NOT NULL DEFAULT 'guarded',
    approval_required boolean NOT NULL DEFAULT true,
    installed_by      text NOT NULL DEFAULT '',
    installed_at      timestamptz NOT NULL DEFAULT now(),
    enabled_at        timestamptz,
    disabled_at       timestamptz,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, adapter_id)
);

CREATE INDEX IF NOT EXISTS validation_marketplace_org_idx
    ON validation_marketplace_installs (org_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS validation_marketplace_adapter_idx
    ON validation_marketplace_installs (adapter_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS validation_marketplace_status_idx
    ON validation_marketplace_installs (org_id, status);
