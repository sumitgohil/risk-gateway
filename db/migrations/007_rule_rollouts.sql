ALTER TABLE tenant_decision_settings ADD COLUMN IF NOT EXISTS rollout_version TEXT;
ALTER TABLE tenant_decision_settings ADD COLUMN IF NOT EXISTS rollout_percentage INTEGER CHECK (rollout_percentage BETWEEN 1 AND 100);
ALTER TABLE tenant_decision_settings ADD COLUMN IF NOT EXISTS rollout_starts_at TIMESTAMPTZ;
