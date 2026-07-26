---
title: Architecture
description: How requests, rules, configuration, and analytics move through the system.
---

```text
Application / SDK
       │
       ▼
Fastify server or embedded engine ──► Redis feature store
       │                                      │
       │                                      └─ atomic windows, replay, buckets
       ▼
Rule evaluator ──► decision response
       │
       ├──► PostgreSQL: tenants, API keys, rules, policies, audit, outbox
       └──► outbox worker ──► ClickHouse: privacy-safe decision analytics
                              └──► webhook worker: signed delivery jobs
```

## Request path

The evaluation path authenticates the API key, checks tenant state and rate limits, applies allow/block lists, collects features, evaluates the active rules, and returns an explainable decision. A durable, privacy-safe event and outbox record are committed before the response. ClickHouse analytics are delivered asynchronously, so a temporary analytics outage does not delay a valid decision.

## Control plane

PostgreSQL is the source of truth for tenant configuration: versioned rules, shadow versions, canary rollouts, risk lists, key metadata, reviews, webhook endpoints, and audit records. State transitions use tenant-scoped locking and are audited.

## Analytics and privacy

ClickHouse receives immutable decision events through the outbox. The storage representation uses HMAC-derived identifiers and an idempotent decision ID. Queries return decision data and aggregates, never the raw identifiers supplied by an application.
