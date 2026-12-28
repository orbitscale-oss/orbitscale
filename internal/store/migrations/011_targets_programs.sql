-- Target sources, exclusions, and scheduled crawl programs.
CREATE TABLE IF NOT EXISTS target_sources (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL DEFAULT '',
    kind         text NOT NULL,
    value        text NOT NULL,
    enabled      boolean NOT NULL DEFAULT true,
    last_refresh timestamptz,
    last_error   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS target_prefixes (
    id         bigserial PRIMARY KEY,
    source_id  uuid NOT NULL REFERENCES target_sources(id) ON DELETE CASCADE,
    cidr       cidr NOT NULL,
    country    text NOT NULL DEFAULT '',
    asn        bigint NOT NULL DEFAULT 0,
    org        text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source_id, cidr)
);
CREATE INDEX IF NOT EXISTS target_prefixes_source_idx ON target_prefixes (source_id, id);
CREATE INDEX IF NOT EXISTS target_prefixes_cidr_idx ON target_prefixes USING gist (cidr inet_ops);

CREATE TABLE IF NOT EXISTS target_exclusions (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cidr       cidr NOT NULL UNIQUE,
    reason     text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS crawl_programs (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name             text NOT NULL DEFAULT '',
    source_id        uuid NOT NULL REFERENCES target_sources(id) ON DELETE CASCADE,
    ports            integer[] NOT NULL DEFAULT '{}',
    modules          text[] NOT NULL DEFAULT '{}',
    chunk_size       integer NOT NULL DEFAULT 64,
    egress_id        text NOT NULL DEFAULT '',
    interval_seconds integer NOT NULL DEFAULT 86400,
    max_hosts        integer NOT NULL DEFAULT 65536,
    rate_per_second  integer NOT NULL DEFAULT 200,
    allow_public     boolean NOT NULL DEFAULT false,
    enabled          boolean NOT NULL DEFAULT true,
    last_run         timestamptz,
    next_run         timestamptz NOT NULL DEFAULT now(),
    last_scan_id     uuid,
    last_error       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS crawl_programs_due_idx ON crawl_programs (next_run, id) WHERE enabled;
