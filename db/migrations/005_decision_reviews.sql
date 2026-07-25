CREATE TABLE IF NOT EXISTS decision_reviews (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  decision_id UUID NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('confirmed_fraud', 'false_positive', 'inconclusive')),
  note TEXT,
  reviewer TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS decision_reviews_tenant_created ON decision_reviews (tenant_id, created_at DESC);
