---
title: REST API Reference
description: Complete endpoint specification for evaluation, rule control plane, risk lists, API keys, webhooks, and analytics.
---

The Risk Gateway HTTP server provides a RESTful API for real-time risk evaluations and tenant control-plane operations.

All management and evaluation endpoints require authentication via an `x-api-key` header unless otherwise specified.

---

## 🔑 Authentication & Headers

| Header          |  Required   | Description                                                         |
| :-------------- | :---------: | :------------------------------------------------------------------ |
| `x-api-key`     |   **Yes**   | Tenant API key (e.g. `rg_live_...`).                                |
| `Content-Type`  |   **Yes**   | Must be `application/json` for POST/PUT/PATCH requests.             |
| `Authorization` | Conditional | `Bearer <token>` when `/metrics` exposure is configured to `token`. |

---

## ⚡ Risk Evaluation API

### `POST /v1/risk/evaluate`

Evaluates an incoming request event in real time against active tenant rules and override risk lists.

**Authentication**: Any valid, non-revoked API key for the matching tenant. Evaluation does not require a management role.

#### Request Body

```json
{
  "tenantId": "acme",
  "eventType": "login_attempt",
  "requestId": "req_987654321",
  "ip": "203.0.113.45",
  "accountId": "user_12345",
  "visitorId": "vis_abc123",
  "outcome": "failure",
  "payload": {
    "transaction": { "amount": 1500 },
    "cardCountry": "RU",
    "ipCountry": "US",
    "environment": "production"
  }
}
```

| Field       | Type   | Required | Description                                                                                        |
| :---------- | :----- | :------: | :------------------------------------------------------------------------------------------------- |
| `tenantId`  | string | **Yes**  | Unique tenant identifier (1-128 chars, `^[A-Za-z0-9][A-Za-z0-9._-]*$`). Must match API key tenant. |
| `eventType` | string | **Yes**  | Action or endpoint being evaluated (1-128 chars).                                                  |
| `requestId` | string | **Yes**  | Unique request identifier (used for replay detection).                                             |
| `ip`        | string | **Yes**  | Valid IPv4 or IPv6 address.                                                                        |
| `accountId` | string |    No    | Unique account or user ID.                                                                         |
| `visitorId` | string |    No    | Device token or cookie visitor ID.                                                                 |
| `outcome`   | string |    No    | Either `"success"` or `"failure"`. Used for failure concentration tracking.                        |
| `payload`   | object |    No    | Arbitrary JSON key-value object used for expression matching (`payload.*`).                        |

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
      "observed": 14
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
    "ip.login_attempt.1m": 14,
    "ip.login_attempt.1h": 42,
    "ipPrefix.login_attempt.1h": 120,
    "ip.login_attempt.fixed1m": 14,
    "replayed": false
  },
  "evaluationMs": 1.42,
  "ruleVersion": "v2.1.0",
  "degraded": false,
  "dependencyFailures": [],
  "shadow": {
    "decisionId": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
    "decision": "challenge",
    "riskScore": 60,
    "reasons": ["experimental_rule_match"],
    "matchedRules": [],
    "features": {},
    "evaluationMs": 1.42,
    "ruleVersion": "v3.0.0-shadow",
    "degraded": false,
    "dependencyFailures": []
  }
}
```

---

## 🛠️ Rule Control Plane APIs

### `GET /v1/tenants/:tenantId/rule-versions`

Lists all historic and current rule versions for a tenant.

- **Role Required**: `viewer`

### `POST /v1/tenants/:tenantId/rule-versions`

Creates a new draft rule version.

- **Role Required**: `analyst`
- **Body**:
  ```json
  {
    "version": "v2.2.0",
    "rules": [
      {
        "id": "brute-force-guard",
        "when": "ip.login_attempt.1m > 10 AND ip.failures.1m >= 5",
        "score": 85,
        "reason": "brute_force_detected"
      }
    ]
  }
  ```
- **Response**: `201 Created` — `{ "version": "v2.2.0", "state": "draft" }`

### `POST /v1/tenants/:tenantId/rule-versions/:version/shadow`

Sets a rule version to run in **shadow mode** alongside live traffic.

- **Role Required**: `analyst`
- **Response**: `200 OK` — `{ "version": "v2.2.0", "state": "shadow" }`

### `POST /v1/tenants/:tenantId/rule-versions/:version/activate`

Promotes a rule version to become the **active production version**.

- **Role Required**: `admin`
- **Response**: `200 OK` — `{ "version": "v2.2.0", "state": "active" }`

### `POST /v1/tenants/:tenantId/rule-versions/:version/rollback`

Performs an emergency rollback to a previous active rule version.

- **Role Required**: `admin`
- **Response**: `200 OK` — `{ "version": "v2.1.0", "state": "active" }`

---

## 🎲 Rule Rollout (Canary Deployment) APIs

### `GET /v1/tenants/:tenantId/rule-rollout`

Fetches the active percentage rollout configuration.

- **Role Required**: `viewer`

### `PUT /v1/tenants/:tenantId/rule-rollout`

Configures a percentage-based canary rollout for a candidate rule version.

- **Role Required**: `admin`
- **Body**:
  ```json
  {
    "version": "v2.2.0",
    "percentage": 25,
    "startsAt": "2026-07-26T12:00:00Z"
  }
  ```

### `DELETE /v1/tenants/:tenantId/rule-rollout`

Cancels the active canary rollout.

- **Role Required**: `admin`
- **Response**: `204 No Content`

---

## 🎛️ Risk Lists & Decision Policy APIs

### `GET /v1/tenants/:tenantId/risk-lists?kind=block`

Lists active entries in the allowlist or blocklist (`kind` can be `allow` or `block`).

- **Role Required**: `viewer`

### `POST /v1/tenants/:tenantId/risk-lists/:kind`

Adds an entry to the specified list (`kind` = `allow` | `block`).

- **Role Required**: `admin`
- **Body**:
  ```json
  {
    "subjectType": "ip",
    "value": "203.0.113.50"
  }
  ```
  _(Valid `subjectType` values: `ip`, `account`, `visitor`, `request`)_.

### `DELETE /v1/tenants/:tenantId/risk-lists/:id`

Deletes an entry from a risk list by ID.

- **Role Required**: `admin`
- **Response**: `204 No Content`

### `GET /v1/tenants/:tenantId/decision-policy`

Fetches tenant resilience policies.

- **Role Required**: `viewer`

### `PUT /v1/tenants/:tenantId/decision-policy`

Updates Redis failure policy (`fail_open` or `fail_closed`).

- **Role Required**: `admin`
- **Body**: `{ "redisFailurePolicy": "fail_closed" }`

---

## 🔑 API Key Governance APIs

### `GET /v1/tenants/:tenantId/api-keys`

Lists all API key metadata for a tenant (does not reveal secrets).

- **Role Required**: `admin`

### `POST /v1/tenants/:tenantId/api-keys`

Generates a new tenant API key. The key value is returned **only once**.

- **Role Required**: `admin`
- **Body**:
  ```json
  {
    "label": "CI Evaluation Key",
    "role": "admin",
    "expiresAt": "2026-12-31T23:59:59Z",
    "rateLimitPerMinute": 1000
  }
  ```
- **Response**: `201 Created`
  ```json
  {
    "key": "rg_live_a1b2c3d4e5f6...",
    "metadata": {
      "id": "key_123",
      "label": "CI Evaluation Key",
      "role": "admin",
      "createdAt": "2026-07-26T12:00:00Z",
      "rotationDue": false
    }
  }
  ```

### `PATCH /v1/tenants/:tenantId/api-keys/:id`

Updates API key expiry date or per-minute rate limits.

- **Role Required**: `admin`
- **Body**: `{ "rateLimitPerMinute": 2500 }`

### `DELETE /v1/tenants/:tenantId/api-keys/:id`

Instantly revokes an API key.

- **Role Required**: `admin`
- **Response**: `204 No Content`

---

## 🔔 Webhook Management & Delivery APIs

### `GET /v1/tenants/:tenantId/webhooks`

Lists registered webhook endpoints.

- **Role Required**: `viewer`

### `POST /v1/tenants/:tenantId/webhooks`

Registers a new HTTPS webhook destination.

- **Role Required**: `admin`
- **Body**:
  ```json
  {
    "url": "https://api.example.com/webhooks/risk",
    "events": ["decision.blocked", "decision.degraded", "review.created"]
  }
  ```

### `PATCH /v1/tenants/:tenantId/webhooks/:id`

Enables or disables a webhook endpoint.

- **Role Required**: `admin`
- **Body**: `{ "enabled": false }`

### `GET /v1/tenants/:tenantId/webhook-deliveries?limit=50`

Queries the delivery queue history and failure logs.

- **Role Required**: `viewer`

### `POST /v1/tenants/:tenantId/webhook-deliveries/:id/retry`

Triggers an immediate manual delivery retry for a pending or failed webhook.

- **Role Required**: `admin`

---

## 🔍 Analytics & Investigation APIs

### `GET /v1/tenants/:tenantId/decisions`

Searches historical decision events logged in ClickHouse.

- **Role Required**: `viewer`
- **Query Parameters**: `limit`, `cursor`, `from`, `to`, `decision`, `ruleVersion`, `degraded`, `ip`, `accountId`, `visitorId`, `requestId`.

### `GET /v1/tenants/:tenantId/analytics/summary`

Retrieves time-bucketed analytics summaries and shadow divergence counts.

- **Role Required**: `viewer`
- **Query Parameters**: `from`, `to`, `bucket` (`hour` | `day`).

### `GET /v1/tenants/:tenantId/review-queue`

Lists unreviewed suspicious decisions (`challenge` / `block`).

- **Role Required**: `viewer`
- **Query Parameters**: `limit`, `minRiskScore` (default 50).

### `POST /v1/tenants/:tenantId/decisions/:decisionId/reviews`

Submits manual review feedback for a decision.

- **Role Required**: `analyst`
- **Body**:
  ```json
  {
    "outcome": "confirmed_fraud",
    "note": "Brute force attack confirmed by security team"
  }
  ```

### `GET /v1/tenants/:tenantId/audit-records`

Queries the tenant operation audit log.

- **Role Required**: `viewer`
- **Query Parameters**: `limit`, `before`.

---

## 📈 Health & Telemetry APIs

### `GET /health`, `GET /health/live`, and `GET /health/ready`

`/health` and `/health/live` return `{ "status": "ok" }`; readiness endpoints return `{ "status": "ready" }`.

### `GET /metrics`

Prometheus metrics scraping endpoint. Behavior depends on `METRICS_EXPOSURE` configuration:

- `private`: Accessible only via loopback IP (`127.0.0.1` / `::1`).
- `token`: Requires `Authorization: Bearer <token>`.
- `public`: Open access.
- `disabled`: Returns `404 Not Found`.

---

## ⚠️ Error Responses

All non-2xx responses include an `error` code. Validation failures may also include structured `details`; clients should use the code and status rather than error-message text.

```json
{
  "error": "rate_limited"
}
```

| HTTP Code | Error String                     | Description                                                       |
| :-------: | :------------------------------- | :---------------------------------------------------------------- |
|   `400`   | `invalid_request`                | Invalid JSON syntax or failed query parameter validation.         |
|   `400`   | `invalid_event`                  | Request body failed Zod schema validation.                        |
|   `401`   | `missing_api_key`                | Request omitted the `x-api-key` header.                           |
|   `401`   | `invalid_api_key`                | Provided API key was invalid or revoked.                          |
|   `403`   | `forbidden`                      | API key lacks required role (`viewer`, `analyst`, `admin`).       |
|   `403`   | `tenant_mismatch`                | Event `tenantId` does not match API key tenant.                   |
|   `404`   | `tenant_configuration_not_found` | Active rule version missing for tenant.                           |
|   `429`   | `rate_limited`                   | Tenant or key rate limit exceeded. Includes `Retry-After` header. |
|   `503`   | `analytics_unavailable`          | ClickHouse dependency unreachable.                                |
