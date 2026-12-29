-- Wave 4: plans, subscriptions, usage counters, Stripe checkout/webhooks,
-- and idempotent billing event storage.
--
-- Plan definitions live in internal/billing (one source of truth shared by the
-- API, UI, and enforcement). This migration owns the tenant billing state:
-- one subscription row per org, periodic usage snapshots for the UI/admin, and
-- a processed-event ledger so a replayed Stripe webhook cannot double-apply.
--
-- Free beta orgs have a subscription row with source='free'; billing is still
-- usable with no Stripe account. No price, invoice, or payment data is invented
-- here: amounts are always read from Stripe when a real integration is present.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- One subscription per org. `plan` mirrors orgs.plan for fast reads; the
-- service treats this row as authoritative when it exists.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS billing_subscriptions (
    org_id                 uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    plan                   text NOT NULL DEFAULT 'free',
    status                 text NOT NULL DEFAULT 'active'
                           CHECK (status IN ('active','trialing','past_due','canceled','incomplete','incomplete_expired','unpaid','paused')),
    source                 text NOT NULL DEFAULT 'free'
                           CHECK (source IN ('free','admin','stripe')),
    stripe_customer_id     text NOT NULL DEFAULT '',
    stripe_subscription_id text NOT NULL DEFAULT '',
    stripe_price_id        text NOT NULL DEFAULT '',
    current_period_start   timestamptz,
    current_period_end     timestamptz,
    cancel_at_period_end   boolean NOT NULL DEFAULT false,
    trial_end              timestamptz,
    grace_until            timestamptz,
    canceled_at            timestamptz,
    last_event_id          text NOT NULL DEFAULT '',
    metadata               jsonb NOT NULL DEFAULT '{}',
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS billing_subscriptions_status_idx
    ON billing_subscriptions (status, updated_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS billing_subscriptions_customer_uidx
    ON billing_subscriptions (stripe_customer_id) WHERE stripe_customer_id <> '';
CREATE UNIQUE INDEX IF NOT EXISTS billing_subscriptions_stripe_sub_uidx
    ON billing_subscriptions (stripe_subscription_id) WHERE stripe_subscription_id <> '';

-- Existing orgs start on the free beta plan. New orgs default through
-- orgs.plan and lazily receive their row on first billing read.
INSERT INTO billing_subscriptions (org_id, plan, status, source)
SELECT id, COALESCE(NULLIF(plan, ''), 'free'), 'active', 'free'
FROM orgs
ON CONFLICT (org_id) DO NOTHING;

-- ---------------------------------------------------------------------------
-- Periodic usage snapshot. Counts are recomputed from the authoritative
-- tenant tables; snapshots give the UI/admin a stable period view and make
-- overage visible even after resources are deleted.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS billing_usage_snapshots (
    id            bigserial PRIMARY KEY,
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    period_start  timestamptz NOT NULL,
    period_end    timestamptz NOT NULL,
    domains       integer NOT NULL DEFAULT 0,
    assets        integer NOT NULL DEFAULT 0,
    checkups      integer NOT NULL DEFAULT 0,
    connectors    integer NOT NULL DEFAULT 0,
    validations   integer NOT NULL DEFAULT 0,
    gates         integer NOT NULL DEFAULT 0,
    api_requests  integer NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, period_start)
);
CREATE INDEX IF NOT EXISTS billing_usage_snapshots_org_idx
    ON billing_usage_snapshots (org_id, period_start DESC);

-- ---------------------------------------------------------------------------
-- Stripe webhook idempotency. A row is inserted before processing so two
-- concurrent deliveries with the same event id cannot both apply. Failed
-- events remain retryable; processed events are acknowledged as duplicates.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS billing_webhook_events (
    event_id     text PRIMARY KEY,
    type         text NOT NULL DEFAULT '',
    org_id       uuid,
    payload      jsonb NOT NULL DEFAULT '{}',
    status       text NOT NULL DEFAULT 'processing'
                 CHECK (status IN ('processing','processed','failed')),
    error        text NOT NULL DEFAULT '',
    attempts     integer NOT NULL DEFAULT 1,
    received_at  timestamptz NOT NULL DEFAULT now(),
    processed_at timestamptz
);
CREATE INDEX IF NOT EXISTS billing_webhook_events_status_idx
    ON billing_webhook_events (status, received_at);
CREATE INDEX IF NOT EXISTS billing_webhook_events_org_idx
    ON billing_webhook_events (org_id, received_at DESC);
