ALTER TABLE services ADD COLUMN IF NOT EXISTS jarm text NOT NULL DEFAULT '';
ALTER TABLE services ADD COLUMN IF NOT EXISTS hassh text NOT NULL DEFAULT '';
ALTER TABLE services ADD COLUMN IF NOT EXISTS screenshot jsonb;
CREATE INDEX IF NOT EXISTS services_jarm_idx ON services (jarm) WHERE jarm <> '';
CREATE INDEX IF NOT EXISTS services_hassh_idx ON services (hassh) WHERE hassh <> '';
CREATE INDEX IF NOT EXISTS services_screenshot_idx ON services ((screenshot->>'hash')) WHERE screenshot IS NOT NULL;
