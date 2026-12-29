-- Live validation console events for orchestrator runs. Every stage and every
-- per-finding validation attempt is appended here so the framework console can
-- stream the actual validation work and the downloaded trace contains it.
CREATE TABLE IF NOT EXISTS orchestrator_run_events (
    id         bigserial PRIMARY KEY,
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    run_id     uuid NOT NULL REFERENCES orchestrator_runs(id) ON DELETE CASCADE,
    session    text NOT NULL DEFAULT 'run',
    worker     text NOT NULL DEFAULT '',
    kind       text NOT NULL DEFAULT 'text',
    label      text NOT NULL DEFAULT '',
    tool       text NOT NULL DEFAULT '',
    message    text NOT NULL DEFAULT '',
    is_error   boolean NOT NULL DEFAULT false,
    data       jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS orchestrator_run_events_run_idx
    ON orchestrator_run_events (run_id, id);
CREATE INDEX IF NOT EXISTS orchestrator_run_events_org_idx
    ON orchestrator_run_events (org_id, created_at DESC);
