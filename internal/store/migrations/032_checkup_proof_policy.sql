-- Proof policy: safe external checkups monitor any enabled, non-revoked
-- domain scope. Domain proof of control is optional for monitoring (a trust
-- badge) and mandatory only for active offensive validation runs.
--
-- The old due index required status='verified', which silently skipped
-- pending, failed, and expired scopes. Replace it so the scheduler can queue
-- monitoring work before proof is published and after a proof expires.

DROP INDEX IF EXISTS scopes_schedule_due_idx;
CREATE INDEX IF NOT EXISTS scopes_schedule_due_idx
    ON scopes (next_checkup_at, id)
    WHERE enabled AND coalesce(status, '') <> 'revoked';

-- Fast lookup for the validation gate: org-owned scopes that currently hold an
-- active proof.
CREATE INDEX IF NOT EXISTS scopes_validation_ready_idx
    ON scopes (org_id, id, expires_at)
    WHERE enabled AND status = 'verified';

COMMENT ON COLUMN scopes.status IS
    'Domain proof status. Proof is optional for checkups (trust badge) and required for validation.';
COMMENT ON COLUMN scopes.enabled IS
    'Operator switch. Disabled scopes are skipped by checkups and rejected by validation.';
