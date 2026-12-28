CREATE TABLE IF NOT EXISTS webhooks (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name           text NOT NULL DEFAULT '',
    url            text NOT NULL,
    secret         text NOT NULL DEFAULT '',
    events         text[] NOT NULL DEFAULT '{}',
    active         boolean NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_success_at timestamptz,
    last_error     text NOT NULL DEFAULT '',
    failure_count  integer NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id             bigserial PRIMARY KEY,
    webhook_id     uuid NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_id       bigint NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    attempts       integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    status         text NOT NULL DEFAULT 'pending',
    last_error     text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    delivered_at   timestamptz,
    UNIQUE (webhook_id, event_id)
);
CREATE INDEX IF NOT EXISTS webhook_deliveries_due_idx
    ON webhook_deliveries (next_attempt_at, id) WHERE status='pending';

CREATE OR REPLACE FUNCTION orbitscale_queue_webhooks() RETURNS trigger AS $$
BEGIN
    INSERT INTO webhook_deliveries (webhook_id, event_id)
    SELECT w.id, NEW.id
    FROM webhooks w
    WHERE w.active AND (w.events && ARRAY[NEW.type, '*']::text[])
    ON CONFLICT DO NOTHING;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS events_webhook_queue ON events;
CREATE TRIGGER events_webhook_queue AFTER INSERT ON events
    FOR EACH ROW EXECUTE FUNCTION orbitscale_queue_webhooks();
