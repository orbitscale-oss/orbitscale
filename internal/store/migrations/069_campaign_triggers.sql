-- Automatic campaign triggers. A trigger watches one verified scope and
-- queues a framework-agnostic campaign when new findings or assets appear.

CREATE TABLE IF NOT EXISTS campaign_triggers (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id          uuid NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    enabled           boolean NOT NULL DEFAULT true,
    min_severity      text NOT NULL DEFAULT 'high'
                      CHECK (min_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    budget_tokens     bigint NOT NULL DEFAULT 10000000
                      CHECK (budget_tokens > 0 AND budget_tokens <= 1000000000),
    budget_seconds    integer NOT NULL DEFAULT 43200
                      CHECK (budget_seconds >= 60 AND budget_seconds <= 2592000),
    cooldown_seconds  integer NOT NULL DEFAULT 3600
                      CHECK (cooldown_seconds >= 0 AND cooldown_seconds <= 2592000),
    last_triggered_at timestamptz,
    last_asset_count  integer NOT NULL DEFAULT 0 CHECK (last_asset_count >= 0),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, scope_id)
);

CREATE INDEX IF NOT EXISTS campaign_triggers_org_idx
    ON campaign_triggers (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS campaign_triggers_scope_idx
    ON campaign_triggers (scope_id);
CREATE INDEX IF NOT EXISTS campaign_triggers_due_idx
    ON campaign_triggers (last_triggered_at, created_at)
    WHERE enabled;
CREATE INDEX IF NOT EXISTS campaigns_org_status_idx
    ON campaigns (org_id, status);
CREATE INDEX IF NOT EXISTS campaigns_scope_status_idx
    ON campaigns (scope_id, status);
