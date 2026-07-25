ALTER TABLE risk_decision_events ADD COLUMN IF NOT EXISTS shadowDecision LowCardinality(String) DEFAULT '';
ALTER TABLE risk_decision_events ADD COLUMN IF NOT EXISTS shadowRiskScore UInt8 DEFAULT 0;
ALTER TABLE risk_decision_events ADD COLUMN IF NOT EXISTS shadowRuleVersion LowCardinality(String) DEFAULT '';
