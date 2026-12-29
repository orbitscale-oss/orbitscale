-- Audit hardening: nullable Strix scope_id columns (matching strix_jobs)
-- and composite/partial indexes for hot polling, retention, webhook, chain,
-- and orbverify queries.

ALTER TABLE strix_assets ALTER COLUMN scope_id DROP NOT NULL;
ALTER TABLE strix_assets DROP CONSTRAINT IF EXISTS strix_assets_scope_id_fkey;
ALTER TABLE strix_assets
    ADD CONSTRAINT strix_assets_scope_id_fkey
    FOREIGN KEY (scope_id) REFERENCES scopes(id) ON DELETE SET NULL;
ALTER TABLE strix_assets DROP CONSTRAINT IF EXISTS strix_assets_org_id_scope_id_task_id_external_id_key;
ALTER TABLE strix_assets
    ADD CONSTRAINT strix_assets_org_id_scope_id_task_id_external_id_key
    UNIQUE NULLS NOT DISTINCT (org_id, scope_id, task_id, external_id);

ALTER TABLE strix_findings ALTER COLUMN scope_id DROP NOT NULL;
ALTER TABLE strix_findings DROP CONSTRAINT IF EXISTS strix_findings_scope_id_fkey;
ALTER TABLE strix_findings
    ADD CONSTRAINT strix_findings_scope_id_fkey
    FOREIGN KEY (scope_id) REFERENCES scopes(id) ON DELETE SET NULL;
ALTER TABLE strix_findings DROP CONSTRAINT IF EXISTS strix_findings_org_id_scope_id_task_id_external_id_key;
ALTER TABLE strix_findings
    ADD CONSTRAINT strix_findings_org_id_scope_id_task_id_external_id_key
    UNIQUE NULLS NOT DISTINCT (org_id, scope_id, task_id, external_id);

ALTER TABLE strix_framework_usage ALTER COLUMN scope_id DROP NOT NULL;
ALTER TABLE strix_framework_usage DROP CONSTRAINT IF EXISTS strix_framework_usage_scope_id_fkey;
ALTER TABLE strix_framework_usage
    ADD CONSTRAINT strix_framework_usage_scope_id_fkey
    FOREIGN KEY (scope_id) REFERENCES scopes(id) ON DELETE SET NULL;
ALTER TABLE strix_framework_usage DROP CONSTRAINT IF EXISTS strix_framework_usage_framework_org_id_scope_id_task_id_key;
ALTER TABLE strix_framework_usage
    ADD CONSTRAINT strix_framework_usage_framework_org_id_scope_id_task_id_key
    UNIQUE NULLS NOT DISTINCT (framework, org_id, scope_id, task_id);

CREATE INDEX IF NOT EXISTS scan_tasks_pending_lease_idx
    ON scan_tasks (created_at, id) WHERE state = 'pending';

CREATE INDEX IF NOT EXISTS services_all_last_seen_idx
    ON services (last_seen);

CREATE INDEX IF NOT EXISTS webhooks_active_idx
    ON webhooks (id) WHERE active = TRUE;

CREATE INDEX IF NOT EXISTS orchestrator_chains_org_rank_idx
    ON orchestrator_chains (org_id, impact_score DESC, confidence DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS orchestrator_chains_org_scope_idx
    ON orchestrator_chains (org_id, scope_id);

CREATE INDEX IF NOT EXISTS orbverify_events_org_task_seq_idx
    ON orbverify_events (org_id, task_id, seq);
