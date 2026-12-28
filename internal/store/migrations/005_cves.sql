-- CVE intelligence, affected-version rules, and per-service matches.
CREATE TABLE IF NOT EXISTS cves (
    id              text PRIMARY KEY,
    description     text NOT NULL DEFAULT '',
    published       timestamptz,
    modified        timestamptz,
    cvss_score      numeric(3,1) NOT NULL DEFAULT 0,
    cvss_severity   text NOT NULL DEFAULT '',
    cvss_vector     text NOT NULL DEFAULT '',
    cwe             text[] NOT NULL DEFAULT '{}',
    refs            jsonb NOT NULL DEFAULT '[]',
    kev             boolean NOT NULL DEFAULT false,
    kev_added       date,
    kev_due         date,
    epss            numeric(6,5) NOT NULL DEFAULT 0,
    epss_percentile numeric(6,5) NOT NULL DEFAULT 0,
    source          text NOT NULL DEFAULT '',
    search_text     text NOT NULL DEFAULT '',
    search_tsv      tsvector GENERATED ALWAYS AS (to_tsvector('simple', coalesce(search_text, ''))) STORED,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION orbitscale_set_cve_search() RETURNS trigger AS $$
BEGIN
    NEW.search_text := concat_ws(' ', NEW.id, NEW.description, NEW.cvss_severity, array_to_string(NEW.cwe, ' '));
    RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS cves_search ON cves;
CREATE TRIGGER cves_search BEFORE INSERT OR UPDATE ON cves
    FOR EACH ROW EXECUTE FUNCTION orbitscale_set_cve_search();

CREATE INDEX IF NOT EXISTS cves_published_idx ON cves (published DESC);
CREATE INDEX IF NOT EXISTS cves_cvss_idx ON cves (cvss_score DESC);
CREATE INDEX IF NOT EXISTS cves_severity_idx ON cves (cvss_severity);
CREATE INDEX IF NOT EXISTS cves_kev_idx ON cves (kev) WHERE kev;
CREATE INDEX IF NOT EXISTS cves_epss_idx ON cves (epss DESC);
CREATE INDEX IF NOT EXISTS cves_search_tsv_idx ON cves USING gin (search_tsv);

CREATE TABLE IF NOT EXISTS cve_affected (
    id                    bigserial PRIMARY KEY,
    cve_id                text NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    vendor                text NOT NULL DEFAULT '',
    product               text NOT NULL DEFAULT '',
    version               text NOT NULL DEFAULT '',
    version_start_including text NOT NULL DEFAULT '',
    version_start_excluding text NOT NULL DEFAULT '',
    version_end_including text NOT NULL DEFAULT '',
    version_end_excluding text NOT NULL DEFAULT '',
    criteria              text NOT NULL DEFAULT '',
    target_sw             text NOT NULL DEFAULT '',
    vulnerable            boolean NOT NULL DEFAULT true,
    UNIQUE (cve_id, criteria, version_start_including, version_start_excluding, version_end_including, version_end_excluding)
);
CREATE INDEX IF NOT EXISTS cve_affected_product_idx ON cve_affected (product);
CREATE INDEX IF NOT EXISTS cve_affected_vendor_product_idx ON cve_affected (vendor, product);
CREATE INDEX IF NOT EXISTS cve_affected_cve_idx ON cve_affected (cve_id);

CREATE TABLE IF NOT EXISTS service_cves (
    service_id  uuid NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    cve_id      text NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    matched_by  text NOT NULL DEFAULT '',
    confidence  integer NOT NULL DEFAULT 0,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (service_id, cve_id)
);
CREATE INDEX IF NOT EXISTS service_cves_cve_idx ON service_cves (cve_id);
CREATE INDEX IF NOT EXISTS service_cves_service_idx ON service_cves (service_id);

ALTER TABLE services ADD COLUMN IF NOT EXISTS cve_count integer NOT NULL DEFAULT 0;
ALTER TABLE services ADD COLUMN IF NOT EXISTS cve_max_cvss numeric(3,1) NOT NULL DEFAULT 0;
ALTER TABLE services ADD COLUMN IF NOT EXISTS cve_has_kev boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS services_cve_count_idx ON services (cve_count DESC) WHERE cve_count > 0;
CREATE INDEX IF NOT EXISTS services_cve_kev_idx ON services (cve_has_kev) WHERE cve_has_kev;

CREATE TABLE IF NOT EXISTS cve_sync_runs (
    id          bigserial PRIMARY KEY,
    source      text NOT NULL,
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    status      text NOT NULL DEFAULT 'running',
    imported    integer NOT NULL DEFAULT 0,
    error       text NOT NULL DEFAULT ''
);
