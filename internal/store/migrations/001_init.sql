-- Orbitscale initial schema.
-- Postgres 15+ is required (generated columns, JSONB, GIN, inet operators).

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    integer PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS meta (
    key   text PRIMARY KEY,
    value text NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL,
    prefix       text NOT NULL UNIQUE,
    key_hash     text NOT NULL,
    scopes       text[] NOT NULL DEFAULT '{}',
    allowed_cidrs cidr[] NOT NULL DEFAULT '{}',
    rate_limit   integer NOT NULL DEFAULT 600,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at   timestamptz
);

CREATE TABLE IF NOT EXISTS hosts (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ip            inet NOT NULL UNIQUE,
    hostnames     text[] NOT NULL DEFAULT '{}',
    domains       text[] NOT NULL DEFAULT '{}',
    country       text NOT NULL DEFAULT '',
    country_name  text NOT NULL DEFAULT '',
    region        text NOT NULL DEFAULT '',
    city          text NOT NULL DEFAULT '',
    asn           bigint NOT NULL DEFAULT 0,
    as_name       text NOT NULL DEFAULT '',
    org           text NOT NULL DEFAULT '',
    os            text NOT NULL DEFAULT '',
    tags          text[] NOT NULL DEFAULT '{}',
    hostnames_text text NOT NULL DEFAULT '',
    domains_text   text NOT NULL DEFAULT '',
    tags_text      text NOT NULL DEFAULT '',
    search_text    text NOT NULL DEFAULT '',
    search_tsv     tsvector GENERATED ALWAYS AS (to_tsvector('simple', coalesce(search_text, ''))) STORED,
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    last_scan_id  uuid,
    extra         jsonb NOT NULL DEFAULT '{}'
);

CREATE OR REPLACE FUNCTION orbitscale_set_host_search() RETURNS trigger AS $$
BEGIN
    NEW.hostnames_text := lower(coalesce(array_to_string(NEW.hostnames, ' '), ''));
    NEW.domains_text := lower(coalesce(array_to_string(NEW.domains, ' '), ''));
    NEW.tags_text := lower(coalesce(array_to_string(NEW.tags, ' '), ''));
    NEW.search_text := concat_ws(' ',
        NEW.hostnames_text, NEW.domains_text, NEW.tags_text,
        NEW.country, NEW.country_name, NEW.region, NEW.city, NEW.org, NEW.as_name, NEW.os);
    RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS hosts_search ON hosts;
CREATE TRIGGER hosts_search BEFORE INSERT OR UPDATE ON hosts
    FOR EACH ROW EXECUTE FUNCTION orbitscale_set_host_search();

CREATE INDEX IF NOT EXISTS hosts_ip_gist ON hosts USING gist (ip inet_ops);
CREATE INDEX IF NOT EXISTS hosts_last_seen_idx ON hosts (last_seen DESC, id DESC);
CREATE INDEX IF NOT EXISTS hosts_first_seen_idx ON hosts (first_seen DESC, id DESC);
CREATE INDEX IF NOT EXISTS hosts_country_idx ON hosts (country);
CREATE INDEX IF NOT EXISTS hosts_asn_idx ON hosts (asn);
CREATE INDEX IF NOT EXISTS hosts_tags_gin ON hosts USING gin (tags);
CREATE INDEX IF NOT EXISTS hosts_hostnames_gin ON hosts USING gin (hostnames);
CREATE INDEX IF NOT EXISTS hosts_search_tsv_gin ON hosts USING gin (search_tsv);
CREATE INDEX IF NOT EXISTS hosts_hostnames_trgm ON hosts USING gin (hostnames_text gin_trgm_ops);
CREATE INDEX IF NOT EXISTS hosts_domains_trgm ON hosts USING gin (domains_text gin_trgm_ops);
CREATE INDEX IF NOT EXISTS hosts_tags_trgm ON hosts USING gin (tags_text gin_trgm_ops);
CREATE INDEX IF NOT EXISTS hosts_org_trgm ON hosts USING gin (lower(org) gin_trgm_ops);
CREATE INDEX IF NOT EXISTS hosts_as_name_trgm ON hosts USING gin (lower(as_name) gin_trgm_ops);

CREATE TABLE IF NOT EXISTS services (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id       uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port          integer NOT NULL,
    transport     text NOT NULL DEFAULT 'tcp',
    state         text NOT NULL DEFAULT 'open',
    protocol      text NOT NULL DEFAULT '',
    product       text NOT NULL DEFAULT '',
    version       text NOT NULL DEFAULT '',
    cpe           text NOT NULL DEFAULT '',
    banner        text NOT NULL DEFAULT '',
    banner_hash   text NOT NULL DEFAULT '',
    banner_base64 text NOT NULL DEFAULT '',
    banner_truncated boolean NOT NULL DEFAULT false,
    tls           jsonb,
    http          jsonb,
    ssh           jsonb,
    favicon_hash  bigint,
    scripts       jsonb NOT NULL DEFAULT '[]',
    source        text NOT NULL DEFAULT '',
    confidence    integer NOT NULL DEFAULT 0,
    search_text   text NOT NULL DEFAULT '',
    search_tsv    tsvector GENERATED ALWAYS AS (to_tsvector('simple', coalesce(search_text, ''))) STORED,
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    last_scan_id  uuid,
    extra         jsonb NOT NULL DEFAULT '{}',
    UNIQUE (host_id, port, transport)
);

CREATE OR REPLACE FUNCTION orbitscale_set_service_search() RETURNS trigger AS $$
BEGIN
    NEW.search_text := concat_ws(' ',
        NEW.protocol, NEW.product, NEW.version, NEW.cpe, NEW.banner,
        NEW.http->>'title', NEW.http->>'server',
        NEW.tls->>'subject', NEW.tls->>'subject_cn', NEW.tls->>'issuer',
        NEW.tls->>'issuer_cn', NEW.tls->>'sans',
        NEW.ssh->>'banner', NEW.ssh->>'product', NEW.ssh->>'version', NEW.ssh->>'os',
        NEW.scripts::text);
    RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS services_search ON services;
CREATE TRIGGER services_search BEFORE INSERT OR UPDATE ON services
    FOR EACH ROW EXECUTE FUNCTION orbitscale_set_service_search();

CREATE INDEX IF NOT EXISTS services_host_idx ON services (host_id);
CREATE INDEX IF NOT EXISTS services_port_idx ON services (port) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_protocol_idx ON services (protocol) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_product_trgm ON services USING gin (lower(product) gin_trgm_ops) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_banner_trgm ON services USING gin (lower(banner) gin_trgm_ops) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_search_tsv_gin ON services USING gin (search_tsv) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_http_gin ON services USING gin (http jsonb_path_ops) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_tls_gin ON services USING gin (tls jsonb_path_ops) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_http_title_trgm ON services USING gin (lower(coalesce(http->>'title','')) gin_trgm_ops) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_http_server_trgm ON services USING gin (lower(coalesce(http->>'server','')) gin_trgm_ops) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_tls_cn_trgm ON services USING gin (lower(coalesce(tls->>'subject_cn','')) gin_trgm_ops) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_tls_issuer_trgm ON services USING gin (lower(coalesce(tls->>'issuer_cn','')) gin_trgm_ops) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS services_favicon_idx ON services (favicon_hash) WHERE favicon_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS services_last_seen_idx ON services (last_seen DESC) WHERE state = 'open';

CREATE TABLE IF NOT EXISTS scans (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL DEFAULT '',
    targets      text[] NOT NULL DEFAULT '{}',
    ports        integer[] NOT NULL DEFAULT '{}',
    modules      text[] NOT NULL DEFAULT '{}',
    status       text NOT NULL DEFAULT 'pending',
    options      jsonb NOT NULL DEFAULT '{}',
    created_by   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz,
    error        text NOT NULL DEFAULT '',
    hosts_seen   bigint NOT NULL DEFAULT 0,
    services_seen bigint NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS scans_status_idx ON scans (status, created_at DESC);

CREATE TABLE IF NOT EXISTS scan_tasks (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id       uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip            inet NOT NULL,
    ports         integer[] NOT NULL DEFAULT '{}',
    modules       text[] NOT NULL DEFAULT '{}',
    state         text NOT NULL DEFAULT 'pending',
    attempts      integer NOT NULL DEFAULT 0,
    agent_id      text NOT NULL DEFAULT '',
    lease_expires timestamptz,
    hosts_seen    integer NOT NULL DEFAULT 0,
    services_seen integer NOT NULL DEFAULT 0,
    error         text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_id, ip)
);
CREATE INDEX IF NOT EXISTS scan_tasks_scan_state_idx ON scan_tasks (scan_id, state);
CREATE INDEX IF NOT EXISTS scan_tasks_lease_idx ON scan_tasks (state, lease_expires);
CREATE INDEX IF NOT EXISTS scan_tasks_agent_idx ON scan_tasks (agent_id, state);

CREATE TABLE IF NOT EXISTS events (
    id      bigserial PRIMARY KEY,
    at      timestamptz NOT NULL DEFAULT now(),
    type    text NOT NULL,
    ip      inet,
    port    integer,
    scan_id uuid,
    data    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS events_at_idx ON events (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_type_idx ON events (type, at DESC);
CREATE INDEX IF NOT EXISTS events_ip_idx ON events (ip, at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    id     bigserial PRIMARY KEY,
    at     timestamptz NOT NULL DEFAULT now(),
    actor  text NOT NULL DEFAULT '',
    action text NOT NULL,
    target text NOT NULL DEFAULT '',
    data   jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_at_idx ON audit_log (at DESC);
