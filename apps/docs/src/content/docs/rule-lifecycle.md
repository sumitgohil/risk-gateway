---
title: Rule versions and rollouts
description: Safely promote, shadow, roll out, and roll back a rule version.
---

Rule versions move through a controlled lifecycle:

```text
draft ──► shadow ──► active
  │                    │
  └────── rollback ◄───┘
```

Analysts can create and validate drafts and set a shadow version. Administrators activate, roll back, or configure rollouts. Every mutation is tenant-locked, version-checked, and audited.

## Shadow evaluation

A shadow version runs beside the live version but never changes a live response. Decision events record the shadow decision, score, and rule version, which makes divergence visible in analytics before promotion.

## Canary rollouts

An administrator may configure one rollout version with a percentage and optional `startsAt` time. Assignment is deterministic: the gateway HMACs the tenant ID, candidate rule version, and a stable subject. It chooses `accountId`, then `visitorId`; anonymous requests stay on active rules. The same subject therefore stays inside or outside the rollout.

Promoting a rollout atomically makes its version active and clears rollout state. Cancelling restores evaluation to the active version. Use a shadow version first, then start with a small percentage, inspect divergence, and keep a prior active version available for rollback.
