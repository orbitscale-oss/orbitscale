-- Wave 9A: port guard policies, continuous checkup schedules.
--
-- A port policy is org-scoped and may be narrowed to one scope. Deny policies
-- list forbidden ports; allow policies list the only reachable ports. Findings
-- produced by evaluation live in checkup_findings, so their dedupe, evidence,
-- resolution, report and notification lifecycle stays exactly the same as every
-- other exposure finding.

CREATE TABLE IF NOT EXISTS port_policies (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id    uuid REFERENCES scopes(id) ON DELETE CASCADE,
    name        text NOT NULL,
    mode        text NOT NULL CHECK (mode IN ('allow', 'deny')),
    ports       integer[] NOT NULL DEFAULT '{}',
    enabled     boolean NOT NULL DEFAULT true,
    action      text NOT NULL DEFAULT 'warn' CHECK (action IN ('warn', 'block')),
    description text NOT NULL DEFAULT '',
    created_by  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT port_policies_ports_nonempty CHECK (cardinality(ports) > 0)
);

CREATE INDEX IF NOT EXISTS port_policies_org_idx
    ON port_policies (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS port_policies_scope_idx
    ON port_policies (org_id, scope_id);
CREATE INDEX IF NOT EXISTS port_policies_enabled_idx
    ON port_policies (org_id, enabled) WHERE enabled;

COMMENT ON TABLE port_policies IS
    'Org-scoped allow/deny rules for observed open ports. scope_id NULL applies to every scope in the org.';
COMMENT ON COLUMN port_policies.mode IS
    'allow: only listed ports may be open. deny: listed ports must not be open.';
COMMENT ON COLUMN port_policies.action IS
    'warn: record the finding without blocking. block: mark the decision as blocking for consumers.';

-- ---------------------------------------------------------------------------
-- Continuous cadences. Existing scopes keep their effective cadence: empty
-- values become continuous, unknown legacy values fall back to weekly, and the
-- supported values get a database-level check.
-- ---------------------------------------------------------------------------
ALTER TABLE scopes ALTER COLUMN schedule SET DEFAULT 'continuous';
UPDATE scopes SET schedule = 'continuous' WHERE schedule IS NULL OR btrim(schedule) = '';
UPDATE scopes SET schedule = 'weekly'
 WHERE lower(btrim(schedule)) NOT IN ('continuous', 'hourly', '6h', '12h', 'daily', 'weekly');
UPDATE scopes SET schedule = lower(btrim(schedule))
 WHERE btrim(schedule) <> lower(btrim(schedule));

ALTER TABLE scopes DROP CONSTRAINT IF EXISTS scopes_schedule_check;
ALTER TABLE scopes ADD CONSTRAINT scopes_schedule_check
    CHECK (schedule IN ('continuous', 'hourly', '6h', '12h', 'daily', 'weekly'));

COMMENT ON COLUMN scopes.schedule IS
    'Checkup cadence: continuous (6h), hourly, 6h, 12h, daily, or weekly. New scopes default to continuous.';
