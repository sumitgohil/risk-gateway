CREATE TABLE IF NOT EXISTS risk_decisions (
  decisionId UUID,
  occurredAt DateTime64(3),
  tenantId String,
  eventType LowCardinality(String),
  requestId String,
  ipHash FixedString(64),
  accountId Nullable(String),
  visitorId Nullable(String),
  decision LowCardinality(String),
  riskScore UInt8,
  reasons Array(String),
  ruleVersion String,
  evaluationMs Float64,
  degraded Bool,
  dependencyFailures Array(String)
)
ENGINE = MergeTree
ORDER BY (tenantId, occurredAt, requestId)
TTL toDateTime(occurredAt) + INTERVAL 30 DAY;
