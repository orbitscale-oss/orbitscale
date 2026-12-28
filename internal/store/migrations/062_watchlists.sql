-- Product/vendor/keyword watchlists for CVE and advisory notifications.
CREATE TABLE IF NOT EXISTS watchlists (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name           text NOT NULL DEFAULT '',
    kind           text NOT NULL CHECK (kind IN ('vendor', 'product', 'keyword')),
    value          text NOT NULL,
    schedule       text NOT NULL DEFAULT 'weekly' CHECK (schedule IN ('hourly', 'daily', 'weekly', 'monthly')),
    min_severity   text NOT NULL DEFAULT '',
    channels       text[] NOT NULL DEFAULT '{email}',
    rss_token      text NOT NULL UNIQUE,
    enabled        boolean NOT NULL DEFAULT true,
    last_checked_at timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS watchlists_org_kind_value_idx
    ON watchlists (org_id, kind, lower(value));
CREATE INDEX IF NOT EXISTS watchlists_org_idx ON watchlists (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS watchlist_matches (
    id            bigserial PRIMARY KEY,
    watchlist_id  uuid NOT NULL REFERENCES watchlists(id) ON DELETE CASCADE,
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    source        text NOT NULL,
    external_id   text NOT NULL,
    item_kind     text NOT NULL DEFAULT 'cve',
    cve_id        text NOT NULL DEFAULT '',
    title         text NOT NULL DEFAULT '',
    summary       text NOT NULL DEFAULT '',
    severity      text NOT NULL DEFAULT '',
    cvss          numeric(4,2) NOT NULL DEFAULT 0,
    url           text NOT NULL DEFAULT '',
    published     timestamptz,
    payload       jsonb NOT NULL DEFAULT '{}'::jsonb,
    notified_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (watchlist_id, source, external_id)
);
CREATE INDEX IF NOT EXISTS watchlist_matches_org_idx
    ON watchlist_matches (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS watchlist_matches_watch_idx
    ON watchlist_matches (watchlist_id, created_at DESC);
CREATE INDEX IF NOT EXISTS watchlist_matches_unnotified_idx
    ON watchlist_matches (org_id, created_at)
    WHERE notified_at IS NULL;
