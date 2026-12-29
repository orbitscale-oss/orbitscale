-- Token usage reported by each offensive framework. Generic across providers so
-- ARTEX, Strix, PentAGI, Shannon and future integrations share one ledger.
CREATE TABLE IF NOT EXISTS framework_usage (
    org_id             uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    framework          text NOT NULL,
    task_id            text NOT NULL,
    input_tokens       bigint NOT NULL DEFAULT 0,
    output_tokens      bigint NOT NULL DEFAULT 0,
    cache_read_tokens  bigint NOT NULL DEFAULT 0,
    cache_write_tokens bigint NOT NULL DEFAULT 0,
    total_tokens       bigint NOT NULL DEFAULT 0,
    tool_calls         bigint NOT NULL DEFAULT 0,
    updated_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, framework, task_id)
);
CREATE INDEX IF NOT EXISTS framework_usage_org_idx ON framework_usage (org_id, updated_at DESC);
