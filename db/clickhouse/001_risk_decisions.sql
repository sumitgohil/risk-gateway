CREATE TABLE IF NOT EXISTS risk_decision_events (
  decisionId UUID,
  occurredAt DateTime64(3),
  tenantId String,
  eventType LowCardinality(String),
  requestIdHash FixedString(64),
  ipHash FixedString(64),
  accountIdHash Nullable(FixedString(64)),
  visitorIdHash Nullable(FixedString(64)),
  decision LowCardinality(String),
  riskScore UInt8,
  reasons Array(String),
  ruleVersion String,
  evaluationMs Float64,
  degraded Bool,
  dependencyFailures Array(String)
)
ENGINE = MergeTree
ORDER BY (tenantId, occurredAt, requestIdHash)
TTL toDateTime(occurredAt) + INTERVAL 90 DAY;
