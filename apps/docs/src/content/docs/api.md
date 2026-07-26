---
title: REST API Reference
description: Complete endpoint specification matching the apps/server Fastify REST API implementation.
---

The Risk Gateway HTTP server (`apps/server`) exposes a RESTful API for real-time risk evaluations, control-plane management, and investigation queries.

All request bodies use JSON format (`Content-Type: application/json`). Authentication is performed via the `x-api-key` HTTP header.

---

## 🔑 Authentication & Access Control

| Header          |  Required   | Description                                                                                |
| :-------------- | :---------: | :----------------------------------------------------------------------------------------- |
| `x-api-key`     |   **Yes**   | Tenant API key string (e.g. `rg_live_...`).                                                |
| `Content-Type`  |   **Yes**   | Must be `application/json` for `POST`, `PUT`, and `PATCH` requests.                        |
| `Authorization` | Conditional | Required as `Bearer <token>` when Prometheus `/metrics` exposure is configured to `token`. |

### Role-Based Access Control (RBAC) Requirements

Each endpoint enforces minimum role requirements on the authenticated API key:

- **`viewer`**: Can query decisions, analytics summaries, review queues, rule versions, webhooks, audit records, and risk lists.
- **`analyst`**: Can draft rule versions, set shadow versions, and submit decision review outcomes.
- **`admin`**: Full administrative access (activate/rollback rules, set canary rollouts, create/revoke API keys, manage risk lists, register webhooks).

---

## ⚡ Real-Time Evaluation API

### `POST /v1/risk/evaluate`

Interprets and scores incoming request events in real time against active tenant rules and risk lists.

**Role Required**: Any valid Tenant API Key (`viewer`, `analyst`, or `admin`).

#### Request Body

```json
{
  "tenantId": "acme",
  "eventType": "login_attempt",
  "requestId": "req_123456789",
  "ip": "203.0.113.45",
  "accountId": "user_9876",
  "visitorId": "vis_abc123",
  "outcome": "failure",
  "payload": {
    "transaction": { "amount": 1500 },
    "cardCountry": "RU",
    "ipCountry": "US"
  }
}
```

| Property    | Type   | Required | Schema Constraints                                                            |
| :---------- | :----- | :------: | :---------------------------------------------------------------------------- |
| `tenantId`  | string | **Yes**  | 1–128 chars, regex `^[A-Za-z0-9][A-Za-z0-9._-]*$`. Must match API key tenant. |
| `eventType` | string | **Yes**  | 1–128 chars, regex `^[A-Za-z][A-Za-z0-9._-]*$`.                               |
| `requestId` | string | **Yes**  | 1–128 chars. Used for replay detection (`SET NX PX`).                         |
| `ip`        | string | **Yes**  | Valid IPv4 or IPv6 address string.                                            |
| `accountId` | string |    No    | 1–128 chars. Account or user ID.                                              |
| `visitorId` | string |    No    | 1–128 chars. Cookie/device token.                                             |
| `outcome`   | string |    No    | `"success"` or `"failure"`. Tracks failure concentration.                     |
| `payload`   | object |    No    | Key-value object accessible via `payload.*` in rule expressions.              |

#### Response (`200 OK`)

```json
{
  "decisionId": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "decision": "block",
  "riskScore": 85,
  "reasons": ["high_request_velocity", "high_value_country_mismatch"],
  "matchedRules": [
    {
      "ruleId": "ip-login-velocity",
      "reason": "high_request_velocity",
      "score": 55,
      "feature": "ip.login_attempt.1m",
      "observed": 12
    },
    {
      "ruleId": "cross-border-mismatch",
      "reason": "high_value_country_mismatch",
      "score": 30,
      "feature": "payload.transaction.amount",
      "observed": 1500
    }
  ],
  "features": {
    "ip.login_attempt.1m": 12,
    "ip.login_attempt.1h": 40,
    "ipPrefix.login_attempt.1h": 110,
    "ip.login_attempt.fixed1m": 12,
    "replayed": false
  },
  "evaluationMs": 1.42,
  "ruleVersion": "v2.1.0",
  "degraded": false,
  "dependencyFailures": []
}
```

---

## 🛠️ Rule Control Plane & Rollout APIs

### `GET /v1/tenants/:tenantId/rule-versions`

Lists all historic and current rule versions for a tenant.

- **Role Required**: `viewer`

### `POST /v1/tenants/:tenantId/rule-versions`

Creates a new draft rule version.

- **Role Required**: `analyst`
- **Body**: `{ "version": "v2.2.0", "rules": [ ... ] }`
- **Response (`201 Created`)**: `{ "version": "v2.2.0", "state": "draft" }`

### `POST /v1/tenants/:tenantId/rule-versions/:version/shadow`

Sets a rule version to run in shadow mode alongside live production traffic.

- **Role Required**: `analyst`
- **Response (`200 OK`)**: `{ "version": "v2.2.0", "state": "shadow" }`

### `POST /v1/tenants/:tenantId/rule-versions/:version/activate`

Promotes a rule version to become the active production version.

- **Role Required**: `admin`
- **Response (`200 OK`)**: `{ "version": "v2.2.0", "state": "active" }`

### `POST /v1/tenants/:tenantId/rule-versions/:version/rollback`

Performs an emergency rollback to a historic rule version.

- **Role Required**: `admin`
- **Response (`200 OK`)**: `{ "version": "v2.1.0", "state": "active" }`

### `GET /v1/tenants/:tenantId/rule-rollout`

Fetches the active canary percentage rollout configuration.

- **Role Required**: `viewer`
- **Response (`200 OK`)**: `{ "rollout": { "version": "v2.2.0", "percentage": 25, "startsAt": "2026-07-26T12:00:00Z" } }`

### `PUT /v1/tenants/:tenantId/rule-rollout`

Sets a percentage canary rollout for a candidate rule version.

- **Role Required**: `admin`
- **Body**: `{ "version": "v2.2.0", "percentage": 25, "startsAt": "2026-07-26T12:00:00Z" }`

### `DELETE /v1/tenants/:tenantId/rule-rollout`

Cancels the active canary rollout.

- **Role Required**: `admin`
- **Response (`204 No Content`)**

---

## 🎛️ Risk Lists & Policy APIs

### `GET /v1/tenants/:tenantId/risk-lists?kind=block`

Lists entries in allowlist or blocklist (`kind` parameter optional: `allow` or `block`).

- **Role Required**: `viewer`

### `POST /v1/tenants/:tenantId/risk-lists/:kind`

Adds an entry to allowlist or blocklist (`kind` = `allow` | `block`).

- **Role Required**: `admin`
- **Body**: `{ "subjectType": "ip", "value": "203.0.113.50" }`
  _(Valid `subjectType`: `"ip"`, `"account"`, `"visitor"`, `"request"`)_
- **Response (`201 Created`)**: `{ "kind": "block", "subjectType": "ip" }`

### `DELETE /v1/tenants/:tenantId/risk-lists/:id`

Deletes a risk list entry by UUID.

- **Role Required**: `admin`
- **Response (`204 No Content`)**

### `GET /v1/tenants/:tenantId/decision-policy`

Fetches tenant Redis failure policy (`fail_open` or `fail_closed`).

- **Role Required**: `viewer`

### `PUT /v1/tenants/:tenantId/decision-policy`

Updates tenant Redis failure policy.

- **Role Required**: `admin`
- **Body**: `{ "redisFailurePolicy": "fail_closed", "shadowVersion": "v3.0.0" }`

---

## 🔑 API Key Governance APIs

### `GET /v1/tenants/:tenantId/api-keys`

Lists all API key metadata for a tenant.

- **Role Required**: `admin`

### `POST /v1/tenants/:tenantId/api-keys`

Generates a new API key. The key secret string is returned **only once** on creation.

- **Role Required**: `admin`
- **Body**: `{ "label": "SDK Key", "role": "admin", "expiresAt": "2026-12-31T23:59:59Z", "rateLimitPerMinute": 1000 }`
- **Response (`201 Created`)**:
  ```json
  {
    "key": "rg_live_a1b2c3d4e5f6...",
    "metadata": {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "label": "SDK Key",
      "role": "admin",
      "createdAt": "2026-07-26T12:00:00Z",
      "expiresAt": "2026-12-31T23:59:59Z",
      "rateLimitPerMinute": 1000,
      "rotationDue": false
    }
  }
  ```

### `PATCH /v1/tenants/:tenantId/api-keys/:id`

Updates API key expiry date or per-minute rate limits.

- **Role Required**: `admin`
- **Body**: `{ "expiresAt": "2027-06-30T23:59:59Z", "rateLimitPerMinute": 2500 }`

### `DELETE /v1/tenants/:tenantId/api-keys/:id`

Revokes an API key instantly.

- **Role Required**: `admin`
- **Response (`204 No Content`)**

---

## 🔔 Webhook Management & Delivery APIs

### `GET /v1/tenants/:tenantId/webhooks`

Lists registered webhook endpoints.

- **Role Required**: `viewer`

### `POST /v1/tenants/:tenantId/webhooks`

Registers an HTTPS webhook endpoint.

- **Role Required**: `admin`
- **Body**: `{ "url": "https://example.com/webhook", "events": ["decision.blocked", "decision.degraded", "review.created"] }`
- **Response (`201 Created`)**: `{ "id": "...", "url": "...", "events": [...], "enabled": true, "createdAt": "...", "signingSecret": "..." }`

### `PATCH /v1/tenants/:tenantId/webhooks/:id`

Enables or disables a webhook endpoint.

- **Role Required**: `admin`
- **Body**: `{ "enabled": false }`
- **Response (`200 OK`)**: `{ "id": "...", "enabled": false }`

### `GET /v1/tenants/:tenantId/webhook-deliveries?limit=50`

Lists delivery history and status logs.

- **Role Required**: `viewer`

### `POST /v1/tenants/:tenantId/webhook-deliveries/:id/retry`

Triggers an immediate delivery retry for a pending or failed webhook.

- **Role Required**: `admin`
- **Response (`200 OK`)**: `{ "id": "...", "status": "pending" }`

---

## 🔍 Analytics & Investigation APIs

### `GET /v1/tenants/:tenantId/decisions`

Searches historical decision events in ClickHouse.

- **Role Required**: `viewer`
- **Query Parameters**: `limit` (default 50), `cursor`, `from`, `to`, `decision`, `ruleVersion`, `degraded` (`"true"`/`"false"`), `ip`, `accountId`, `visitorId`, `requestId`.

### `GET /v1/tenants/:tenantId/analytics/summary`

Retrieves time-bucketed analytics summaries and shadow divergence counts.

- **Role Required**: `viewer`
- **Query Parameters**: `bucket` (`"hour"` or `"day"`, default `"day"`), `from`, `to`.

### `GET /v1/tenants/:tenantId/review-queue`

Lists unreviewed suspicious decisions (`challenge` or `block`).

- **Role Required**: `viewer`
- **Query Parameters**: `minRiskScore` (0–100, default 50), `limit` (default 50).

### `POST /v1/tenants/:tenantId/decisions/:decisionId/reviews`

Submits manual review feedback for a decision.

- **Role Required**: `analyst`
- **Body**: `{ "outcome": "confirmed_fraud", "note": "Verified brute force" }`
  _(Valid `outcome`: `"confirmed_fraud"`, `"false_positive"`, `"inconclusive"`)_
- **Response (`201 Created`)**: `{ "decisionId": "...", "outcome": "confirmed_fraud" }`

### `GET /v1/tenants/:tenantId/reviews`

Lists the tenant's submitted analyst review records.

- **Role Required**: `viewer`

### `GET /v1/tenants/:tenantId/audit-records`

Queries tenant administrative audit logs.

- **Role Required**: `viewer`
- **Query Parameters**: `limit` (default 50), `before` (ISO datetime string).

---

## 📈 Health & Prometheus Metrics

### `GET /health` & `GET /ready`

Returns `{ "status": "ok" }` / `{ "status": "ready" }`.

### `GET /metrics`

Returns Prometheus metrics format. Access is governed by `METRICS_EXPOSURE` (`private`, `token`, `public`, `disabled`).

---

## ⚠️ Server Error Code Reference

| Status Code | Error Message Code               | Cause                                                                 |
| :---------: | :------------------------------- | :-------------------------------------------------------------------- |
|    `400`    | `invalid_request`                | Body or query parameter failed JSON parsing / Zod schema validation.  |
|    `400`    | `invalid_event`                  | Request event body failed `riskEventSchema` validation.               |
|    `400`    | `invalid_webhook`                | Webhook URL violates HTTPS requirement or resolves to a private IP.   |
|    `401`    | `missing_api_key`                | Omitted `x-api-key` HTTP header.                                      |
|    `401`    | `invalid_api_key`                | Provided API key hash was not found, revoked, or expired.             |
|    `403`    | `forbidden`                      | API key role is insufficient (`viewer` attempting admin action).      |
|    `403`    | `tenant_mismatch`                | Event `tenantId` does not match the API key tenant ID.                |
|    `404`    | `tenant_configuration_not_found` | No active rule set exists for tenant.                                 |
|    `429`    | `rate_limited`                   | Exceeded tenant or API key rate limit. Includes `Retry-After` header. |
|    `503`    | `analytics_unavailable`          | ClickHouse dependency unreachable.                                    |
|    `503`    | `delivery_unavailable`           | Webhook delivery store uninitialized.                                 |
