CREATE TABLE IF NOT EXISTS tenant_decision_settings (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id),
  redis_failure_policy TEXT NOT NULL DEFAULT 'fail_open' CHECK (redis_failure_policy IN ('fail_open', 'fail_closed')),
  shadow_version TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS risk_list_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  kind TEXT NOT NULL CHECK (kind IN ('allow', 'block')),
  subject_type TEXT NOT NULL CHECK (subject_type IN ('ip', 'account', 'visitor', 'request')),
  value_hash TEXT NOT NULL,
  created_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (tenant_id, kind, subject_type, value_hash)
);
