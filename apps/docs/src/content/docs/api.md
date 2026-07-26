---
title: REST API
description: Use the OpenAPI contract for request and response schemas.
---

The canonical machine-readable API reference is the repository OpenAPI document. It defines every path, schema, example, response code, and role requirement.

## Evaluation

```text
POST /v1/risk/evaluate
x-api-key: rg_live_…
```

Send a tenant ID, event type, request ID, valid IP address, and optional account, visitor, outcome, and payload. A response contains `decisionId`, `decision`, `riskScore`, `matchedRules`, `features`, `ruleVersion`, `degraded`, and `dependencyFailures`.

## Control-plane groups

- Rule versions: create drafts, set shadows, activate, and roll back.
- Rollouts: inspect, configure, cancel, and promote a percentage rollout.
- Governance: read and change decision policy and risk lists.
- Keys: create, list, update metadata, and revoke tenant keys.
- Webhooks: create, list, enable/disable, inspect delivery history, and retry.
- Investigations: search decisions, query summaries, review queues, reviews, and audit records.

Stable error responses use an HTTP status and a code such as `invalid_request`, `missing_api_key`, `invalid_api_key`, `forbidden`, `tenant_mismatch`, `rate_limited`, or `analytics_unavailable`. Do not rely on an error message for program logic.

Inspect `docs/openapi/openapi.yaml` in the repository for the complete contract.
