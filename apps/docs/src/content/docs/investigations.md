---
title: Investigations and reviews
description: Search privacy-safe decisions and capture analyst feedback.
---

Viewer-or-higher keys can query tenant decisions, aggregate them into hour or day buckets, and inspect a review queue. Filters include a time range, decision, rule version, degraded status, and identifier values. Identifier filters are HMAC-hashed server-side; raw values are not returned from ClickHouse.

```text
GET /v1/tenants/:tenantId/decisions
GET /v1/tenants/:tenantId/analytics/summary
GET /v1/tenants/:tenantId/review-queue?minRiskScore=50&limit=50
```

The review queue contains unreviewed `challenge` and `block` decisions. Analysts label a decision with one of:

- `confirmed_fraud`
- `false_positive`
- `inconclusive`

Include an optional note and reviewer name when creating a review. Reviews live in PostgreSQL and reference the immutable ClickHouse decision ID. A `review.created` webhook is queued after successful creation.
