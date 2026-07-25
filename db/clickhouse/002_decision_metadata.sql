ALTER TABLE risk_decisions ADD COLUMN IF NOT EXISTS decisionId UUID DEFAULT generateUUIDv4();
ALTER TABLE risk_decisions ADD COLUMN IF NOT EXISTS degraded Bool DEFAULT false;
ALTER TABLE risk_decisions ADD COLUMN IF NOT EXISTS dependencyFailures Array(String) DEFAULT [];
