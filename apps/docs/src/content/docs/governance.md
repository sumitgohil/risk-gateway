---
title: Tenant Governance & Risk Lists
description: Allowlists, blocklists, decision policies, API key RBAC, and operational audit trails.
---

Risk Gateway provides tenant-level controls to enforce overrides, manage security credentials, configure fail-safes, and track operational changes.

---

## 🎛️ Risk Lists (Allowlists & Blocklists)

Risk lists allow security administrators to force immediate `allow` or `block` decisions, bypassing the rule engine entirely.

### List Kinds

- **`allow`**: Requests matching an allowlist entry instantly return `decision: "allow"` with a score of `0`.
- **`block`**: Requests matching a blocklist entry instantly return `decision: "block"` with a score of `100`.

### Subject Types

Entries can target four subject types:

1. **`ip`**: Matches client IP address.
2. **`account`**: Matches `accountId`.
3. **`visitor`**: Matches `visitorId` token.
4. **`request`**: Matches specific `requestId`.

> 🔒 **Privacy Hashing**: Subject values entered into risk lists are anonymized using HMAC SHA-256 before being saved to PostgreSQL storage.

---

## 🔐 API Key Governance & RBAC

API keys authenticate requests and enforce Role-Based Access Control (RBAC).

### Role Matrix

| Endpoint Group                               | `viewer`  | `analyst` | `admin` |
| :------------------------------------------- | :-------: | :-------: | :-----: |
| Evaluate Requests (`POST /v1/risk/evaluate`) |    ✅     |    ✅     |   ✅    |
| List Rule Versions & Rollouts                |    ✅     |    ✅     |   ✅    |
| Draft New Rule Versions                      |    ❌     |    ✅     |   ✅    |
| Set Shadow Rule Version                      |    ❌     |    ✅     |   ✅    |
| Activate / Rollback Rule Versions            |    ❌     |    ❌     |   ✅    |
| Set Canary Rollout Percentage                |    ❌     |    ❌     |   ✅    |
| Manage Risk Lists (Allow/Block)              |    ❌     |    ❌     |   ✅    |
| Create / Revoke / Update API Keys            |    ❌     |    ❌     |   ✅    |
| View Review Queue & Submit Reviews           | Read-only |    ✅     |   ✅    |
| View Audit Logs & Webhooks                   |    ✅     |    ✅     |   ✅    |

### Key Lifecycle & 90-Day Rotation

- **Generation**: API keys start with `rg_live_` followed by 24 cryptographically random base64url bytes.
- **Single Reveal**: Secret key strings are returned **only once** on creation and stored in PostgreSQL as SHA-256 hashes.
- **Rotation Due Warning**: The API key metadata returns `rotationDue: true` if the key was created more than 90 days ago.
- **Dynamic Updates**: Admins can update a key's expiration date or per-minute rate limit via `PATCH /v1/tenants/:tenantId/api-keys/:id`.

---

## 🛡️ Tenant Decision Policy (Redis Fail-Safes)

When Redis is unreachable or timing out, the engine enforces the tenant's decision policy:

- **`fail_open` (Default)**: Returns `decision: "monitor"` with a score of `0` and `degraded: true`. Application traffic continues uninterrupted.
- **`fail_closed`**: Returns `decision: "block"` with a score of `100` and `degraded: true`. Application traffic is protected against un-scored requests.

Update policy via `PUT /v1/tenants/:tenantId/decision-policy`:

```json
{
  "redisFailurePolicy": "fail_closed"
}
```

---

## 📋 Operational Audit Logs

Every administrative change is appended to the tenant audit trail. Query records using `GET /v1/tenants/:tenantId/audit-records`.

### Catalog of Audited Actions

| Action Name                            | Triggering Event                                 |
| :------------------------------------- | :----------------------------------------------- |
| `api_key_created`                      | Generation of a new tenant API key               |
| `api_key_revoked`                      | Revocation of an API key                         |
| `api_key_updated`                      | Modification of key expiry or rate limits        |
| `rule_version_created`                 | Creation of a new draft rule set                 |
| `rule_version_activated`               | Promotion of a rule version to active production |
| `rule_version_rolled_back`             | Rolling back to a historic rule version          |
| `rule_version_shadowed`                | Assignment of a shadow rule version              |
| `rule_rollout_configured`              | Configuration of a percentage canary deployment  |
| `rule_rollout_cleared`                 | Cancellation of a canary deployment              |
| `decision_policy_updated`              | Updating Redis failure policy                    |
| `risk_list_entry_added`                | Addition of an IP/account to allow or block list |
| `risk_list_entry_removed`              | Removal of an entry from risk lists              |
| `webhook_created`                      | Registration of an HTTPS webhook endpoint        |
| `webhook_enabled` / `webhook_disabled` | Enabling or disabling a webhook endpoint         |
