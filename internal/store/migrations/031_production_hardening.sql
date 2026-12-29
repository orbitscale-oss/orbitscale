-- Wave 4: production hardening indexes for audit export, usage/billing
-- rollups, exposure reads, and validation/policy dashboards.
--
-- All statements are additive and idempotent. No table or column is dropped,
-- renamed, or rewritten, so a rolling deploy can apply this migration while
-- older API processes continue serving.

-- Audit export filters (actor/action/time) and the default descending scan.
CREATE INDEX IF NOT EXISTS audit_actor_at_idx ON audit_log (actor, at DESC, id DESC);
CREATE INDEX IF NOT EXISTS audit_action_at_idx ON audit_log (action, at DESC, id DESC);

-- Billing/usage rollups query one org and kind over a time window.
CREATE INDEX IF NOT EXISTS usage_events_kind_at_idx ON usage_events (kind, at DESC);
CREATE INDEX IF NOT EXISTS usage_events_org_kind_at_idx ON usage_events (org_id, kind, at DESC);

-- Evidence and asset reads for report/export paths.
CREATE INDEX IF NOT EXISTS checkup_evidence_org_observed_idx
    ON checkup_evidence (org_id, observed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS checkup_assets_org_checkup_idx
    ON checkup_assets (org_id, checkup_id, created_at DESC);
CREATE INDEX IF NOT EXISTS checkup_findings_org_first_seen_idx
    ON checkup_findings (org_id, first_seen DESC, id DESC);

-- Notification delivery dashboards and weekly digest lookups.
CREATE INDEX IF NOT EXISTS notifications_org_kind_created_idx
    ON notifications (org_id, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS notifications_pending_idx
    ON notifications (status, created_at)
    WHERE status = 'pending';

-- Graph summary and node detail without scanning every kind.
CREATE INDEX IF NOT EXISTS graph_nodes_org_last_seen_idx
    ON graph_nodes (org_id, last_seen DESC, id DESC);

-- Policy dashboards filter block matches by org and time.
CREATE INDEX IF NOT EXISTS policy_results_org_action_idx
    ON policy_results (org_id, action, evaluated_at DESC)
    WHERE matched;

-- Validation queue and operator views.
CREATE INDEX IF NOT EXISTS validation_runs_org_status_idx
    ON validation_runs (org_id, status, created_at DESC);

-- Lease reaping and pending-task scans touch state + updated_at together.
CREATE INDEX IF NOT EXISTS scan_tasks_state_updated_idx
    ON scan_tasks (state, updated_at)
    WHERE state IN ('pending', 'leased');
