-- Code-owned framework templates can be selected by a campaign. The campaign
-- persists the exact template identity, rendered instructions, and request
-- metadata so execution and later review never depend on mutable client input.

ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS template_id text NOT NULL DEFAULT '';
ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS template_version text NOT NULL DEFAULT '';
ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS template_instructions text NOT NULL DEFAULT '';
ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS template_request jsonb NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS campaigns_org_template_idx
    ON campaigns (org_id, template_id) WHERE template_id <> '';
