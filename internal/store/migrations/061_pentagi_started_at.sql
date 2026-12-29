-- Flow start time is distinct from the Orbitscale task-record creation time. Approval
-- gated tasks can wait indefinitely before an upstream PentAGI flow starts.
ALTER TABLE pentagi_jobs ADD COLUMN IF NOT EXISTS started_at timestamptz;
