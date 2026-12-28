-- Inside-out exposure: read-only cloud connectors, internal sensors, and the
-- graph vertices/edges both write. Every row is tenant scoped by org_id.
--
-- Credentials are never stored in plaintext. credential_secret is an AES-GCM
-- ciphertext keyed from the installation's server secret, and API responses
-- only ever expose the non-secret access key id.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Cloud connectors. One row per provider account connected by an org.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cloud_accounts (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL,
    provider          text NOT NULL DEFAULT 'aws',
    name              text NOT NULL,
    account_id        text NOT NULL DEFAULT '',
    region            text NOT NULL DEFAULT '',
    role_arn          text NOT NULL DEFAULT '',
    external_id       text NOT NULL DEFAULT '',
    credential_mode   text NOT NULL DEFAULT 'none',
    credential_key_id text NOT NULL DEFAULT '',
    credential_secret bytea,
    status            text NOT NULL DEFAULT 'disabled',
    disabled_reason   text NOT NULL DEFAULT '',
    last_sync_at      timestamptz,
    last_sync_status  text NOT NULL DEFAULT '',
    last_error        text NOT NULL DEFAULT '',
    summary           jsonb NOT NULL DEFAULT '{}',
    created_by        text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider, name)
);
CREATE INDEX IF NOT EXISTS cloud_accounts_org_idx ON cloud_accounts (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS cloud_accounts_status_idx ON cloud_accounts (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS cloud_connector_runs (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL,
    connector_id uuid NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
    provider     text NOT NULL DEFAULT 'aws',
    status       text NOT NULL DEFAULT 'running',
    counts       jsonb NOT NULL DEFAULT '{}',
    error        text NOT NULL DEFAULT '',
    started_at   timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cloud_connector_runs_connector_idx
    ON cloud_connector_runs (connector_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Internal sensors. A sensor is installed inside a private network and is
-- bound to an explicit CIDR allow-list. It may only scan addresses inside that
-- list, and public ranges are rejected even if a caller asks for them.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sensors (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL,
    scope_id     uuid,
    name         text NOT NULL,
    token_prefix text NOT NULL UNIQUE,
    token_hash   text NOT NULL,
    status       text NOT NULL DEFAULT 'active',
    cidrs        text[] NOT NULL DEFAULT '{}',
    ports        integer[] NOT NULL DEFAULT '{22,80,443,3306,5432,6379,8080,8443,9200,27017}',
    modules      text[] NOT NULL DEFAULT '{tcp,banner,tls,http}',
    allow_public boolean NOT NULL DEFAULT false,
    last_seen_at timestamptz,
    last_scan_at timestamptz,
    created_by   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);
CREATE INDEX IF NOT EXISTS sensors_org_idx ON sensors (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS sensors_status_idx ON sensors (status, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS sensor_runs (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL,
    sensor_id    uuid NOT NULL REFERENCES sensors(id) ON DELETE CASCADE,
    status       text NOT NULL DEFAULT 'queued',
    cidrs        text[] NOT NULL DEFAULT '{}',
    ports        integer[] NOT NULL DEFAULT '{}',
    modules      text[] NOT NULL DEFAULT '{}',
    requested_by text NOT NULL DEFAULT '',
    summary      jsonb NOT NULL DEFAULT '{}',
    error        text NOT NULL DEFAULT '',
    started_at   timestamptz,
    completed_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sensor_runs_sensor_idx ON sensor_runs (sensor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS sensor_runs_org_idx ON sensor_runs (org_id, created_at DESC);
-- One live run per sensor keeps two operators (and a retry) from scanning the
-- same private network at the same time.
CREATE UNIQUE INDEX IF NOT EXISTS sensor_runs_one_active_per_sensor
    ON sensor_runs (sensor_id)
    WHERE status IN ('queued', 'running');

-- ---------------------------------------------------------------------------
-- Inside-out graph. These tables are the narrow persistence behind
-- internal/connectorgraph. They deliberately do not reuse graph_nodes/edges:
-- the control-plane graph materializes from checkups and owns its own schema.
-- When that workstream merges, a small adapter can fan the same Writer calls
-- into internal/graph without changing cloud or sensor code.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS connector_graph_nodes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL,
    kind       text NOT NULL,
    key        text NOT NULL,
    label      text NOT NULL DEFAULT '',
    attrs      jsonb NOT NULL DEFAULT '{}',
    confidence integer NOT NULL DEFAULT 0,
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, kind, key)
);
CREATE INDEX IF NOT EXISTS connector_graph_nodes_org_kind_idx
    ON connector_graph_nodes (org_id, kind, last_seen DESC);

CREATE TABLE IF NOT EXISTS connector_graph_edges (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL,
    from_kind  text NOT NULL,
    from_key   text NOT NULL,
    relation   text NOT NULL,
    to_kind    text NOT NULL,
    to_key     text NOT NULL,
    attrs      jsonb NOT NULL DEFAULT '{}',
    confidence integer NOT NULL DEFAULT 0,
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, from_kind, from_key, relation, to_kind, to_key)
);
CREATE INDEX IF NOT EXISTS connector_graph_edges_org_idx
    ON connector_graph_edges (org_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS connector_graph_edges_from_idx
    ON connector_graph_edges (org_id, from_kind, from_key);
CREATE INDEX IF NOT EXISTS connector_graph_edges_to_idx
    ON connector_graph_edges (org_id, to_kind, to_key);
