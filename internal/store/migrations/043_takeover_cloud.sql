-- Wave 7D: bounded outside-in takeover and cloud-bucket observations.
--
-- These tables are immutable snapshots of one checkup. They never store
-- exploit output or full object listings: bucket observations keep only the
-- classification, a bounded evidence excerpt, and an object-entry count.
-- Findings and HTTP evidence remain in checkup_findings/checkup_evidence so
-- lifecycle, remediation and report behavior stay consistent.

CREATE TABLE IF NOT EXISTS takeover_observations (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL,
    checkup_id   uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id     uuid NOT NULL,
    host         text NOT NULL DEFAULT '',
    cname        text NOT NULL DEFAULT '',
    provider     text NOT NULL DEFAULT '',
    service      text NOT NULL DEFAULT '',
    status       text NOT NULL DEFAULT 'potential',
    confidence   integer NOT NULL DEFAULT 0,
    severity     text NOT NULL DEFAULT 'medium',
    title        text NOT NULL DEFAULT '',
    detail       text NOT NULL DEFAULT '',
    fix          text NOT NULL DEFAULT '',
    url          text NOT NULL DEFAULT '',
    http_status  integer NOT NULL DEFAULT 0,
    body_hash    text NOT NULL DEFAULT '',
    evidence_id  uuid,
    details      jsonb NOT NULL DEFAULT '{}',
    observed_at  timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS takeover_observations_org_checkup_idx
    ON takeover_observations (org_id, checkup_id, host);
CREATE INDEX IF NOT EXISTS takeover_observations_org_status_idx
    ON takeover_observations (org_id, status, observed_at DESC);
CREATE INDEX IF NOT EXISTS takeover_observations_org_service_idx
    ON takeover_observations (org_id, service, observed_at DESC);

CREATE TABLE IF NOT EXISTS cloud_bucket_observations (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          uuid NOT NULL,
    checkup_id      uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id        uuid NOT NULL,
    bucket          text NOT NULL DEFAULT '',
    provider        text NOT NULL DEFAULT '',
    provider_name   text NOT NULL DEFAULT '',
    url             text NOT NULL DEFAULT '',
    classification  text NOT NULL DEFAULT 'ambiguous',
    status          integer NOT NULL DEFAULT 0,
    public_listing  boolean NOT NULL DEFAULT false,
    object_count    integer NOT NULL DEFAULT 0,
    title           text NOT NULL DEFAULT '',
    detail          text NOT NULL DEFAULT '',
    body_hash       text NOT NULL DEFAULT '',
    body_excerpt    text NOT NULL DEFAULT '',
    evidence_id     uuid,
    details         jsonb NOT NULL DEFAULT '{}',
    observed_at     timestamptz NOT NULL DEFAULT now(),
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS cloud_bucket_observations_org_checkup_idx
    ON cloud_bucket_observations (org_id, checkup_id, classification, bucket);
CREATE INDEX IF NOT EXISTS cloud_bucket_observations_org_public_idx
    ON cloud_bucket_observations (org_id, checkup_id)
    WHERE public_listing;

COMMENT ON TABLE takeover_observations IS
    'Bounded CNAME takeover candidates and provider body-fingerprint results for one checkup.';
COMMENT ON TABLE cloud_bucket_observations IS
    'Safe HEAD/GET bucket checks. Only bucket-root classification and a bounded excerpt are stored; object contents are never downloaded.';
