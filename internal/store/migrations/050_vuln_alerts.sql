CREATE TABLE IF NOT EXISTS vuln_alerts (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    host_id      uuid NOT NULL,
    service_id   uuid NOT NULL,
    cve_id       text NOT NULL,
    kind         text NOT NULL,
    title        text NOT NULL DEFAULT '',
    severity     text NOT NULL DEFAULT '',
    cvss         double precision NOT NULL DEFAULT 0,
    epss         double precision NOT NULL DEFAULT 0,
    kev          boolean NOT NULL DEFAULT false,
    source       text NOT NULL DEFAULT '',
    detail       text NOT NULL DEFAULT '',
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    read_at      timestamptz,
    notified_at  timestamptz,
    UNIQUE (org_id, service_id, cve_id, kind)
);
CREATE INDEX IF NOT EXISTS vuln_alerts_org_seen_idx ON vuln_alerts (org_id, first_seen DESC);
CREATE INDEX IF NOT EXISTS vuln_alerts_org_unread_idx ON vuln_alerts (org_id, read_at) WHERE read_at IS NULL;
