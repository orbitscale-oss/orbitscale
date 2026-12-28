-- Wave 5: public exploit and vulnerability intelligence aggregation.
--
-- Feed items are observable public records. They are global by default
-- (org_id IS NULL) and may be scoped to a single organization for private
-- sources. Nothing here mutates the CVE catalog owned by the CVE backfill
-- workstream; intel items link to CVEs by identifier and resolve to cves rows
-- when a catalog entry exists.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Source registry and fetch state. Definitions are seeded from code but can
-- be extended at runtime (for example with another public RSS feed). Fetch
-- state lives beside the definition so conditional requests and backoff
-- survive restarts.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS intel_sources (
    id                     text PRIMARY KEY,
    name                   text NOT NULL,
    kind                   text NOT NULL DEFAULT 'rss',
    url                    text NOT NULL,
    homepage               text NOT NULL DEFAULT '',
    description            text NOT NULL DEFAULT '',
    license                text NOT NULL DEFAULT '',
    enabled                boolean NOT NULL DEFAULT true,
    min_interval_seconds   integer NOT NULL DEFAULT 900,
    etag                   text NOT NULL DEFAULT '',
    last_modified          text NOT NULL DEFAULT '',
    cursor                 jsonb NOT NULL DEFAULT '{}',
    last_sync_at           timestamptz,
    last_success_at        timestamptz,
    last_error             text NOT NULL DEFAULT '',
    consecutive_failures   integer NOT NULL DEFAULT 0,
    next_sync_at           timestamptz NOT NULL DEFAULT now(),
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS intel_sources_due_idx
    ON intel_sources (next_sync_at)
    WHERE enabled;

-- ---------------------------------------------------------------------------
-- Normalized items. org_id is NULL for global public intel. source_id is the
-- stable id inside the upstream source (GHSA id, mailing-list path, exploit
-- id). A cross-source duplicate keeps its own row but points at the oldest
-- item through merged_into so the feed can present one entry without losing
-- source attribution.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS intel_items (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id             uuid,
    source             text NOT NULL,
    source_id          text NOT NULL DEFAULT '',
    url                text NOT NULL,
    title              text NOT NULL DEFAULT '',
    summary            text NOT NULL DEFAULT '',
    published          timestamptz,
    modified           timestamptz,
    cve_ids            text[] NOT NULL DEFAULT '{}',
    severity           text NOT NULL DEFAULT '',
    cvss               numeric(4,2) NOT NULL DEFAULT 0,
    exploit_available  boolean NOT NULL DEFAULT false,
    tags               text[] NOT NULL DEFAULT '{}',
    author             text NOT NULL DEFAULT '',
    refs               jsonb NOT NULL DEFAULT '[]',
    raw                jsonb NOT NULL DEFAULT '{}',
    content_hash       text NOT NULL DEFAULT '',
    merged_into        uuid REFERENCES intel_items(id) ON DELETE SET NULL,
    first_seen         timestamptz NOT NULL DEFAULT now(),
    last_seen          timestamptz NOT NULL DEFAULT now(),
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    search_text        text NOT NULL DEFAULT '',
    search_tsv         tsvector GENERATED ALWAYS AS
        (to_tsvector('simple', coalesce(search_text, ''))) STORED
);

-- Identity is per visibility scope. coalesce keeps NULL org rows comparable
-- so two global entries with the same source id cannot both exist.
CREATE UNIQUE INDEX IF NOT EXISTS intel_items_source_sid_idx
    ON intel_items (coalesce(org_id, '00000000-0000-0000-0000-000000000000'::uuid), source, source_id)
    WHERE source_id <> '';
CREATE UNIQUE INDEX IF NOT EXISTS intel_items_source_url_idx
    ON intel_items (coalesce(org_id, '00000000-0000-0000-0000-000000000000'::uuid), source, url);
CREATE INDEX IF NOT EXISTS intel_items_feed_idx
    ON intel_items (published DESC NULLS LAST, first_seen DESC, id)
    WHERE merged_into IS NULL;
CREATE INDEX IF NOT EXISTS intel_items_source_feed_idx
    ON intel_items (source, published DESC NULLS LAST)
    WHERE merged_into IS NULL;
CREATE INDEX IF NOT EXISTS intel_items_severity_idx
    ON intel_items (severity, published DESC)
    WHERE merged_into IS NULL;
CREATE INDEX IF NOT EXISTS intel_items_exploit_idx
    ON intel_items (published DESC)
    WHERE exploit_available AND merged_into IS NULL;
CREATE INDEX IF NOT EXISTS intel_items_org_idx
    ON intel_items (org_id, published DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS intel_items_merged_idx
    ON intel_items (merged_into)
    WHERE merged_into IS NOT NULL;
CREATE INDEX IF NOT EXISTS intel_items_cves_idx
    ON intel_items USING gin (cve_ids);
CREATE INDEX IF NOT EXISTS intel_items_tags_idx
    ON intel_items USING gin (tags);
CREATE INDEX IF NOT EXISTS intel_items_search_tsv_idx
    ON intel_items USING gin (search_tsv);

CREATE OR REPLACE FUNCTION orbitscale_set_intel_search() RETURNS trigger AS $$
BEGIN
    NEW.search_text := concat_ws(' ', NEW.title, NEW.summary, NEW.author,
        array_to_string(NEW.cve_ids, ' '), array_to_string(NEW.tags, ' '));
    RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS intel_items_search ON intel_items;
CREATE TRIGGER intel_items_search BEFORE INSERT OR UPDATE ON intel_items
    FOR EACH ROW EXECUTE FUNCTION orbitscale_set_intel_search();

-- CVE links are intentionally not foreign-keyed to cves. An advisory can
-- reference a CVE before the CVE catalog has been backfilled, and the intel
-- workstream must never block or mutate the catalog importer.
CREATE TABLE IF NOT EXISTS intel_item_cves (
    item_id  uuid NOT NULL REFERENCES intel_items(id) ON DELETE CASCADE,
    cve_id   text NOT NULL,
    PRIMARY KEY (item_id, cve_id)
);
CREATE INDEX IF NOT EXISTS intel_item_cves_cve_idx ON intel_item_cves (cve_id);

-- ---------------------------------------------------------------------------
-- Sync audit and health. A failed source is isolated: its run is recorded,
-- its next attempt is backed off, and other sources continue.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS intel_sync_runs (
    id          bigserial PRIMARY KEY,
    source      text NOT NULL,
    mode        text NOT NULL DEFAULT 'incremental',
    status      text NOT NULL DEFAULT 'running',
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    fetched     integer NOT NULL DEFAULT 0,
    imported    integer NOT NULL DEFAULT 0,
    updated     integer NOT NULL DEFAULT 0,
    deduped     integer NOT NULL DEFAULT 0,
    not_modified boolean NOT NULL DEFAULT false,
    error       text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS intel_sync_runs_source_idx
    ON intel_sync_runs (source, started_at DESC);
CREATE INDEX IF NOT EXISTS intel_sync_runs_started_idx
    ON intel_sync_runs (started_at DESC);

-- Seed the built-in public sources. ON CONFLICT DO NOTHING keeps runtime
-- edits (URLs, enablement, intervals) authoritative after the first boot.
INSERT INTO intel_sources (id, name, kind, url, homepage, description, license, min_interval_seconds, enabled)
VALUES
    ('ghsa', 'GitHub Security Advisories', 'github_advisories',
     'https://api.github.com/advisories', 'https://github.com/advisories',
     'Reviewed open-source security advisories published by GitHub.', 'CC-BY-4.0', 3600, true),
    ('oss-security', 'Openwall oss-security', 'openwall',
     'https://www.openwall.com/lists/oss-security/', 'https://www.openwall.com/lists/oss-security/',
     'Public oss-security mailing list archive.', 'List archive terms', 1800, true),
    ('full-disclosure', 'Full Disclosure', 'seclists',
     'https://seclists.org/fulldisclosure/', 'https://seclists.org/fulldisclosure/',
     'Public Full Disclosure mailing list archive.', 'List archive terms', 1800, true),
    ('exploit-db', 'Exploit-DB', 'rss',
     'https://www.exploit-db.com/rss.xml', 'https://www.exploit-db.com/',
     'Public exploit archive RSS feed.', 'GPLv2', 1800, true),
    ('packetstorm', 'Packet Storm', 'packetstorm',
     'https://api.packetstormsecurity.com/v31337.20240702/api', 'https://packetstorm.news/',
     'Authorized Packet Storm API feed. Disabled until ORBITSCALE_INTEL_PACKETSTORM_SECRET is configured.', 'Commercial API agreement', 86400, false)
ON CONFLICT (id) DO NOTHING;
