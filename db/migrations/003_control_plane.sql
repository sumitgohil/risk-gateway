ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'viewer'
  CHECK (role IN ('viewer', 'analyst', 'admin'));
ALTER TABLE rule_versions ADD COLUMN IF NOT EXISTS shadow BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE rule_versions ADD COLUMN IF NOT EXISTS created_by TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS one_shadow_rule_version_per_tenant ON rule_versions (tenant_id) WHERE shadow;
