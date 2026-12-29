-- Track multi-framework scan orchestrations launched from the orchestrator UI
-- and optionally auto-start live validation once every selected scan finishes.
CREATE TABLE IF NOT EXISTS orchestrator_orchestrations (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id             uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id           uuid REFERENCES scopes(id) ON DELETE SET NULL,
    status             text NOT NULL DEFAULT 'waiting'
                       CHECK (status IN ('waiting','validating','completed','failed')),
    validate_after_scan boolean NOT NULL DEFAULT true,
    tasks              jsonb NOT NULL DEFAULT '[]'::jsonb,
    validation_run_id  uuid REFERENCES orchestrator_runs(id) ON DELETE SET NULL,
    error              text NOT NULL DEFAULT '',
    created_by         text NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    completed_at       timestamptz
);
CREATE INDEX IF NOT EXISTS orchestrator_orchestrations_org_created_idx
    ON orchestrator_orchestrations (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS orchestrator_orchestrations_active_idx
    ON orchestrator_orchestrations (status, created_at)
    WHERE status IN ('waiting','validating');
