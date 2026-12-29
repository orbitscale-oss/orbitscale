ALTER TABLE campaign_steps ADD COLUMN IF NOT EXISTS position integer NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS campaign_steps_campaign_position_idx ON campaign_steps (campaign_id, position, created_at);
