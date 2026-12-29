-- Client-side asset inventory and JavaScript secret findings.
--
-- Assets are scoped to one checkup and one discovered service. IDs are
-- deterministic from the service URL, asset kind and canonical URL/hash, so a
-- rescan reuses the same identifier while the checkup keeps its own snapshot.
-- Secret values are never stored; only a short mask and a SHA-256 fingerprint
-- are persisted.

CREATE TABLE IF NOT EXISTS js_assets (
    id                 text NOT NULL,
    org_id             uuid NOT NULL,
    checkup_id         uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id           uuid,
    service            text NOT NULL DEFAULT '',
    service_url        text NOT NULL DEFAULT '',
    page_url           text NOT NULL DEFAULT '',
    url                text NOT NULL DEFAULT '',
    path               text NOT NULL DEFAULT '',
    registrable_domain text NOT NULL DEFAULT '',
    kind               text NOT NULL DEFAULT 'script',
    inline             boolean NOT NULL DEFAULT false,
    external           boolean NOT NULL DEFAULT false,
    same_origin        boolean NOT NULL DEFAULT false,
    third_party        boolean NOT NULL DEFAULT false,
    module             boolean NOT NULL DEFAULT false,
    type               text NOT NULL DEFAULT '',
    size               integer NOT NULL DEFAULT 0,
    integrity          text NOT NULL DEFAULT '',
    has_sri            boolean NOT NULL DEFAULT false,
    crossorigin        text NOT NULL DEFAULT '',
    hash               text NOT NULL DEFAULT '',
    fetched            boolean NOT NULL DEFAULT false,
    truncated          boolean NOT NULL DEFAULT false,
    status             integer NOT NULL DEFAULT 0,
    secret_count       integer NOT NULL DEFAULT 0,
    source_map         text NOT NULL DEFAULT '',
    details            jsonb NOT NULL DEFAULT '{}',
    observed_at        timestamptz NOT NULL DEFAULT now(),
    first_seen         timestamptz NOT NULL DEFAULT now(),
    last_seen          timestamptz NOT NULL DEFAULT now(),
    created_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (checkup_id, id)
);

CREATE INDEX IF NOT EXISTS js_assets_org_checkup_idx
    ON js_assets (org_id, checkup_id, service, kind);
CREATE INDEX IF NOT EXISTS js_assets_org_domain_idx
    ON js_assets (org_id, lower(registrable_domain));
CREATE INDEX IF NOT EXISTS js_assets_third_party_idx
    ON js_assets (org_id, checkup_id)
    WHERE third_party;
CREATE INDEX IF NOT EXISTS js_assets_secrets_idx
    ON js_assets (org_id, checkup_id)
    WHERE secret_count > 0;

CREATE TABLE IF NOT EXISTS js_findings (
    id          text NOT NULL,
    fingerprint text NOT NULL,
    org_id      uuid NOT NULL,
    checkup_id  uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id    uuid,
    service     text NOT NULL DEFAULT '',
    service_url text NOT NULL DEFAULT '',
    page_url    text NOT NULL DEFAULT '',
    asset_id    text NOT NULL DEFAULT '',
    asset_url   text NOT NULL DEFAULT '',
    kind        text NOT NULL DEFAULT '',
    severity    text NOT NULL DEFAULT 'info',
    title       text NOT NULL DEFAULT '',
    detail      text NOT NULL DEFAULT '',
    fix         text NOT NULL DEFAULT '',
    confidence  integer NOT NULL DEFAULT 0,
    secret_kind text NOT NULL DEFAULT '',
    redacted    text NOT NULL DEFAULT '',
    size        integer NOT NULL DEFAULT 0,
    details     jsonb NOT NULL DEFAULT '{}',
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (checkup_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS js_findings_org_checkup_fingerprint_uidx
    ON js_findings (org_id, checkup_id, fingerprint);
CREATE INDEX IF NOT EXISTS js_findings_org_severity_idx
    ON js_findings (org_id, severity, last_seen DESC);
CREATE INDEX IF NOT EXISTS js_findings_org_checkup_idx
    ON js_findings (org_id, checkup_id, kind);

COMMENT ON TABLE js_assets IS
    'Client-side assets inventoried from discovered HTTP services. Cross-origin scripts are never fetched.';
COMMENT ON TABLE js_findings IS
    'Client-side asset findings. Secret values are masked; only a short prefix and hash fingerprint are stored.';
