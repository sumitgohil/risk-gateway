---
title: ClickHouse Analytics & Investigations
description: Privacy-preserving decision logs, cursor search, time-bucket summaries, and analyst review queues.
---

The `@risk-gateway/clickhouse` package provides asynchronous, high-throughput decision event persistence and investigation queries.

---

## 🔒 Privacy-Preserving Event Schema

To ensure full compliance with GDPR and privacy regulations, raw IP addresses, account IDs, visitor tokens, and request IDs are **never stored** in persistent analytics.

Before inserting into ClickHouse `risk_decision_events`, identifiers are hashed via HMAC SHA-256 using `IP_HASH_SECRET`:

| Field Name          | Type          | Description                                               |
| :------------------ | :------------ | :-------------------------------------------------------- |
| `decisionId`        | UUID          | Unique decision identifier.                               |
| `occurredAt`        | DateTime64    | ISO-8601 evaluation timestamp.                            |
| `tenantId`          | String        | Tenant ID.                                                |
| `eventType`         | String        | Evaluated event type (e.g. `login_attempt`).              |
| `requestIdHash`     | String        | HMAC hash of request ID.                                  |
| `ipHash`            | String        | HMAC hash of client IP address.                           |
| `accountIdHash`     | String        | HMAC hash of account ID.                                  |
| `visitorIdHash`     | String        | HMAC hash of visitor ID.                                  |
| `decision`          | String        | Action output (`allow`, `monitor`, `challenge`, `block`). |
| `riskScore`         | UInt8         | Final calculated risk score (0–100).                      |
| `reasons`           | Array(String) | Array of matched rule reasons.                            |
| `ruleVersion`       | String        | Version ID of active rule set.                            |
| `evaluationMs`      | Float32       | Evaluation latency in milliseconds.                       |
| `degraded`          | UInt8         | `1` if evaluated under Degraded Mode, `0` otherwise.      |
| `shadowDecision`    | String        | Decision from shadow rule set (if configured).            |
| `shadowRiskScore`   | UInt8         | Risk score from shadow rule set.                          |
| `shadowRuleVersion` | String        | Version ID of shadow rule set.                            |

> ⏳ **Retention Policy**: ClickHouse table partition rows automatically expire after **30 days** (`TTL occurredAt + INTERVAL 30 DAY`).

---

## 🔍 Cursor-Based Decision Search

Query historical decision events via `GET /v1/tenants/:tenantId/decisions`:

```bash
GET /v1/tenants/acme/decisions?limit=50&decision=block&from=2026-07-26T00:00:00Z
```

### Search Filtering Options

- **Date Range**: `from` and `to` ISO timestamps.
- **Decision Filter**: `decision=block`, `decision=challenge`, `decision=allow`.
- **Version Filter**: `ruleVersion=v2.1.0`.
- **Degraded Filter**: `degraded=true`.
- **Identifier Hash Search**: Searching by raw IP, account ID, or visitor ID automatically hashes the search input before querying ClickHouse.
- **Cursor Pagination**: Returns `nextCursor` in payload (`occurredAt|decisionId` tuple) for deterministic pagination over millions of rows.

---

## 📈 Analytics Summary API

Retrieve time-bucketed aggregation metrics via `GET /v1/tenants/:tenantId/analytics/summary`:

```bash
GET /v1/tenants/acme/analytics/summary?bucket=hour&from=2026-07-25T00:00:00Z
```

### Returned Aggregations

- **Total Requests**: Grouped by bucket (`hour` or `day`), decision, rule version, shadow version, and degraded status.
- **`shadowDivergence`**: Count of requests where `shadowDecision != activeDecision`, allowing security teams to quantify false positive shifts before promoting candidate rules.

---

## 📋 Analyst Review Queue & Manual Tagging

### Query Suspicious Queue

`GET /v1/tenants/:tenantId/review-queue?minRiskScore=50&limit=50`

- Returns high-risk `challenge` and `block` decision events that have not yet been reviewed by a human security analyst.

### Submit Review Feedback

`POST /v1/tenants/:tenantId/decisions/:decisionId/reviews`

```json
{
  "outcome": "confirmed_fraud",
  "note": "Credential stuffing attack pattern confirmed from ASN 13335"
}
```

- Allowed outcomes: `confirmed_fraud`, `false_positive`, `inconclusive`.
- Automatically enqueues a `review.created` webhook notification.
