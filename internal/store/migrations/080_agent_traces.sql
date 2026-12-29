-- Recorded agent traces for every framework scan. Each row stores the full
-- native trace document plus a normalized event stream used by the Orbitscale
-- orchestrator for dedupe, validation, and finding chaining.
CREATE TABLE IF NOT EXISTS agent_traces (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    framework     text NOT NULL,
    task_id       text NOT NULL,
    task_name     text NOT NULL DEFAULT '',
    task_status   text NOT NULL DEFAULT '',
    scope_id      uuid REFERENCES scopes(id) ON DELETE SET NULL,
    collected_at  timestamptz NOT NULL DEFAULT now(),
    revision      integer NOT NULL DEFAULT 1,
    sha256        text NOT NULL DEFAULT '',
    size_bytes    bigint NOT NULL DEFAULT 0,
    event_count   integer NOT NULL DEFAULT 0,
    asset_count   integer NOT NULL DEFAULT 0,
    finding_count integer NOT NULL DEFAULT 0,
    metadata      jsonb NOT NULL DEFAULT '{}'::jsonb,
    trace         jsonb NOT NULL DEFAULT '{}'::jsonb,
    events        jsonb NOT NULL DEFAULT '[]'::jsonb,
    UNIQUE (org_id, framework, task_id)
);

CREATE INDEX IF NOT EXISTS agent_traces_org_idx
    ON agent_traces (org_id, collected_at DESC);
CREATE INDEX IF NOT EXISTS agent_traces_task_idx
    ON agent_traces (org_id, framework, task_id);
CREATE INDEX IF NOT EXISTS agent_traces_scope_idx
    ON agent_traces (org_id, scope_id, collected_at DESC);
