CREATE TABLE IF NOT EXISTS agents (
    id            text PRIMARY KEY,
    egress_id     text NOT NULL DEFAULT '',
    version       text NOT NULL DEFAULT '',
    country       text NOT NULL DEFAULT '',
    asn           bigint NOT NULL DEFAULT 0,
    exit_ip       inet,
    capabilities  jsonb NOT NULL DEFAULT '{}',
    state         text NOT NULL DEFAULT 'active',
    started_at    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    tasks_done    bigint NOT NULL DEFAULT 0,
    services_seen bigint NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS agents_last_seen_idx ON agents (last_seen DESC);
CREATE INDEX IF NOT EXISTS agents_egress_idx ON agents (egress_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS scans_egress_idx ON scans ((options->>'egress_id')) WHERE status='running';
