-- Tenant ownership for PentAGI objects that upstream stores on the shared
-- connector identity. The upstream object remains authoritative; this table
-- only limits which Orbitscale organization may list or mutate it.
CREATE TABLE IF NOT EXISTS pentagi_console_objects (
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    kind         text NOT NULL,
    upstream_id  text NOT NULL,
    name         text NOT NULL DEFAULT '',
    metadata     jsonb NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, kind, upstream_id)
);

CREATE INDEX IF NOT EXISTS pentagi_console_objects_org_kind_idx
    ON pentagi_console_objects (org_id, kind, updated_at DESC);
CREATE INDEX IF NOT EXISTS pentagi_console_objects_kind_name_idx
    ON pentagi_console_objects (kind, name);
