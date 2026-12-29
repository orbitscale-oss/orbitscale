-- Extend the framework token ledger with the fields reported by PentAGI's
-- usage API. ARTEX and future adapters use the same table.
ALTER TABLE framework_usage ADD COLUMN IF NOT EXISTS id uuid DEFAULT gen_random_uuid();
ALTER TABLE framework_usage ADD COLUMN IF NOT EXISTS scope_id uuid REFERENCES scopes(id) ON DELETE SET NULL;
ALTER TABLE framework_usage ADD COLUMN IF NOT EXISTS input_cost numeric(20,8) NOT NULL DEFAULT 0;
ALTER TABLE framework_usage ADD COLUMN IF NOT EXISTS output_cost numeric(20,8) NOT NULL DEFAULT 0;
ALTER TABLE framework_usage ADD COLUMN IF NOT EXISTS data jsonb NOT NULL DEFAULT '{}';
ALTER TABLE framework_usage ADD COLUMN IF NOT EXISTS recorded_at timestamptz NOT NULL DEFAULT now();
UPDATE framework_usage SET id = gen_random_uuid() WHERE id IS NULL;
ALTER TABLE framework_usage ALTER COLUMN id SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS framework_usage_id_uidx ON framework_usage (id);
