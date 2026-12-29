-- Vercel DeepSec code-scanning framework integration. A job links one
-- authorized scope to one server-side DeepSec workspace and source repository.
CREATE TABLE IF NOT EXISTS deepsec_jobs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id       uuid REFERENCES scopes(id) ON DELETE SET NULL,
    task_id        text NOT NULL,
    workspace      text NOT NULL DEFAULT '',
    name           text NOT NULL DEFAULT '',
    repository     text NOT NULL DEFAULT '.',
    goal           text NOT NULL DEFAULT '',
    status         text NOT NULL DEFAULT 'queued',
    phase          text NOT NULL DEFAULT 'queued',
    last_error     text NOT NULL DEFAULT '',
    result_summary jsonb NOT NULL DEFAULT '{}',
    last_synced_at timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, task_id)
);
CREATE INDEX IF NOT EXISTS deepsec_jobs_org_idx ON deepsec_jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS deepsec_jobs_status_idx ON deepsec_jobs (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS deepsec_jobs_scope_idx ON deepsec_jobs (org_id, scope_id);
