-- Wave 5: resumable CVE backfill checkpoints and continuous sync state.
--
-- Additive and idempotent. The existing cve_sync_runs audit table is kept as
-- the append-only history; cve_sync_state holds the current health of each
-- feed so the API, /metrics, and the server loop can make backoff decisions
-- without scanning history.

CREATE TABLE IF NOT EXISTS cve_sync_state (
    source                text PRIMARY KEY,
    last_attempt_at       timestamptz,
    last_success_at       timestamptz,
    next_attempt_at       timestamptz,
    last_error            text NOT NULL DEFAULT '',
    consecutive_failures  integer NOT NULL DEFAULT 0,
    imported_total        bigint NOT NULL DEFAULT 0,
    updated_at            timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS cve_sync_state_success_idx
    ON cve_sync_state (last_success_at DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS cve_sync_state_due_idx
    ON cve_sync_state (next_attempt_at)
    WHERE next_attempt_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS cve_backfill_checkpoints (
    name          text PRIMARY KEY,
    range_start   timestamptz NOT NULL,
    range_end     timestamptz NOT NULL,
    cursor        timestamptz NOT NULL,
    chunk_days    integer NOT NULL DEFAULT 120,
    status        text NOT NULL DEFAULT 'running',
    imported      bigint NOT NULL DEFAULT 0,
    chunks_done   integer NOT NULL DEFAULT 0,
    chunks_total  integer NOT NULL DEFAULT 0,
    last_error    text NOT NULL DEFAULT '',
    started_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    completed_at  timestamptz,
    CONSTRAINT cve_backfill_chunk_days_valid CHECK (chunk_days > 0 AND chunk_days <= 120)
);

CREATE INDEX IF NOT EXISTS cve_backfill_checkpoints_status_idx
    ON cve_backfill_checkpoints (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS cve_backfill_checkpoints_updated_idx
    ON cve_backfill_checkpoints (updated_at DESC);

-- Year filters/facets use the existing published index. PostgreSQL does not
-- allow a plain published-year expression index on timestamptz because the
-- extraction depends on the session time zone.

-- Sync health views order by source; the run audit table already exists.
CREATE INDEX IF NOT EXISTS cve_sync_runs_source_finished_idx
    ON cve_sync_runs (source, finished_at DESC);
