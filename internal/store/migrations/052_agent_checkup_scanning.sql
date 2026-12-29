-- Agent-backed checkup port scanning.
--
-- A checkup keeps owning the report, but the discovered IP/port work can be
-- leased to registered agents through the existing scan_tasks protocol. The
-- link is recorded on both the scan and each task, and the raw agent hosts are
-- retained so the checkup engine can consume the same model.Host values it
-- would have produced locally.
--
-- execution_* records the provenance shown by the API and UI. Empty values mean
-- an older run that predates agent-backed scanning.

ALTER TABLE scans ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'scan';
ALTER TABLE scans ADD COLUMN IF NOT EXISTS checkup_id uuid;

ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'probe';
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS checkup_id uuid;

ALTER TABLE checkups ADD COLUMN IF NOT EXISTS execution_mode text NOT NULL DEFAULT '';
ALTER TABLE checkups ADD COLUMN IF NOT EXISTS execution_agent text NOT NULL DEFAULT '';
ALTER TABLE checkups ADD COLUMN IF NOT EXISTS execution_egress text NOT NULL DEFAULT '';
ALTER TABLE checkups ADD COLUMN IF NOT EXISTS scan_id uuid;

-- One scan per checkup makes EnsureCheckupScan idempotent even when the engine
-- dispatches several IPs concurrently.
CREATE UNIQUE INDEX IF NOT EXISTS scans_checkup_unique
    ON scans (checkup_id) WHERE checkup_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS scans_checkup_kind_idx
    ON scans (checkup_id, kind) WHERE checkup_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS scan_tasks_checkup_state_idx
    ON scan_tasks (checkup_id, state) WHERE checkup_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS scan_tasks_kind_state_idx
    ON scan_tasks (kind, state);
-- The checkup engine dispatches one task per discovered IP. This keeps a
-- retried dispatch idempotent without changing the historical scan_tasks
-- uniqueness rules used by crawl scans.
CREATE UNIQUE INDEX IF NOT EXISTS scan_tasks_checkup_ip_unique
    ON scan_tasks (scan_id, ip) WHERE checkup_id IS NOT NULL;

-- Agent results are immutable evidence for the checkup adapter. They are kept
-- separately from the global host/service upsert so a checkup can consume the
-- exact per-task result it dispatched without re-reading global state.
CREATE TABLE IF NOT EXISTS scan_task_results (
    task_id    uuid PRIMARY KEY REFERENCES scan_tasks(id) ON DELETE CASCADE,
    scan_id    uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    checkup_id uuid,
    agent_id   text NOT NULL DEFAULT '',
    source     text NOT NULL DEFAULT '',
    hosts      jsonb NOT NULL DEFAULT '[]',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS scan_task_results_checkup_idx
    ON scan_task_results (checkup_id) WHERE checkup_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS scan_task_results_scan_idx ON scan_task_results (scan_id);

COMMENT ON COLUMN scans.kind IS
    'scan for operator/crawl work, checkup for an exposure checkup port pass.';
COMMENT ON COLUMN scan_tasks.checkup_id IS
    'Set when this task was dispatched by an agent-backed checkup.';
COMMENT ON COLUMN checkups.execution_mode IS
    'agent, local, or mixed. Empty for runs completed before agent-backed checkups.';
COMMENT ON TABLE scan_task_results IS
    'Raw model.Host results posted by agents for one task, retained for checkup result integrity.';
