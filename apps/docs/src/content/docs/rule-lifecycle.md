---
title: Rule Versioning, Shadow Mode & Rollouts
description: 4-stage rule lifecycle, shadow divergence testing, percentage canary deployments, and emergency rollbacks.
---

Risk Gateway provides a safe, multi-stage workflow to test, validate, and deploy new risk rules without risking false-positive outages in production.

```text
Draft ───────► Shadow ───────► Canary Rollout ───────► Active Production
                │                                             │
                └─────── Track Divergence ◄───────────────────┴── Rollback
```

---

## 🔄 The 4-Stage Rule Lifecycle

### Stage 1: Draft (`draft`)

Create a new rule set without affecting any traffic:

```bash
POST /v1/tenants/acme/rule-versions
{
  "version": "v2.2.0",
  "rules": [ ... ]
}
```

### Stage 2: Shadow Mode (`shadow`)

Run the candidate rule version in **shadow mode** alongside active production traffic:

```bash
POST /v1/tenants/acme/rule-versions/v2.2.0/shadow
```

- During evaluation (`POST /v1/risk/evaluate`), the core engine evaluates both active rules and shadow rules in parallel.
- The active decision is returned to the client.
- The shadow decision is logged inside `decision.shadow` and written to ClickHouse.
- ClickHouse records **shadow divergence** whenever `shadowDecision != activeDecision`.

### Stage 3: Canary Rollout (`rollout`)

Gradually shift a percentage of live traffic to the candidate rule version:

```bash
PUT /v1/tenants/acme/rule-rollout
{
  "version": "v2.2.0",
  "percentage": 20,
  "startsAt": "2026-07-26T14:00:00Z"
}
```

- Traffic is dynamically split based on `accountId` or `visitorId`.
- **Sticky Hashing**: Uses `isInRollout(identifier, percentage, secret)` with HMAC-SHA256 to ensure individual users consistently receive the same rule version.

### Stage 4: Active Production (`active`)

Promote candidate version to 100% active traffic:

```bash
POST /v1/tenants/acme/rule-versions/v2.2.0/activate
```

- Automatically deactivates previous versions and clears active rollouts.

---

## ⏪ Emergency Rollback

If false positives spike in production, execute an instant rollback to a known stable version:

```bash
POST /v1/tenants/acme/rule-versions/v2.1.0/rollback
```

- Promotes `v2.1.0` back to active status immediately.
- Appends a `rule_version_rolled_back` record to the tenant audit trail.
