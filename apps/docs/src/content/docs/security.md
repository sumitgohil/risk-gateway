---
title: API keys and security
description: Tenant-scoped roles, key lifecycle, privacy, and request limits.
---

Every request uses an `x-api-key` header. Keys are tenant-scoped, stored as hashes, and their secret is returned only when a key is created.

| Role      | Typical access                                                                  |
| --------- | ------------------------------------------------------------------------------- |
| `viewer`  | Decisions, analytics, audit records, reviews, and delivery history.             |
| `analyst` | Viewer access plus rule drafts, shadows, and review labels.                     |
| `admin`   | Full tenant configuration, activation, lists, webhooks, and API-key management. |

## Key lifecycle

Create a replacement key, deploy it, then revoke the old key. Metadata includes creation time, expiry, last use, optional requests-per-minute limit, and `rotationDue`, which defaults to 90 days after creation. `lastUsedAt` is persisted at most once per hour to avoid write amplification.

Evaluation keys can have a per-minute limit enforced by a Redis token bucket keyed by tenant and key ID. Exhausted keys receive `429` plus `Retry-After`. Limits also protect authentication, analytics, and management endpoints.

## Privacy and network safety

Raw identifiers are used in the live decision path only. Analytics and stored list subjects use HMAC-derived values. Webhook destinations must be public HTTPS hosts: loopback, private, link-local, reserved ranges, unsafe ports, redirects, and oversized responses are rejected at delivery time.

Read `docs/THREAT_MODEL.md` in the repository before deploying.
