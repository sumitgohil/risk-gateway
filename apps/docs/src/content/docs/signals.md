---
title: Signals and Redis
description: Automatic signals, window semantics, and degraded operation.
---

The Redis feature store uses Lua scripts so a signal update and read are atomic. Keys use HMAC-derived identifiers and tenant-scoped names to avoid storing raw identifiers in Redis keys.

| Signal                      | Storage      | Meaning                                             |
| --------------------------- | ------------ | --------------------------------------------------- |
| `ip.<event>.1m`             | Sorted set   | Rolling one-minute IP event count.                  |
| `ip.<event>.1h`             | Sorted set   | Rolling one-hour IP event count.                    |
| `ipPrefix.<event>.1h`       | Sorted set   | One-hour count for IPv4 `/24` or IPv6 `/56` prefix. |
| `ip.<event>.fixed1m`        | Counter      | Fixed one-minute IP event count.                    |
| `account.<event>.1m`        | Sorted set   | Rolling per-account count.                          |
| `ip.failures.1m`            | Sorted set   | Rolling failures when `outcome` is `failure`.       |
| `ip.uniqueAccounts.1m`      | Set          | Distinct accounts targeted by an IP.                |
| `visitor.uniqueAccounts.1m` | Set          | Distinct accounts targeted by a visitor.            |
| `ip.bucket.remaining`       | Token bucket | Remaining tokens in an atomic bucket.               |
| `replayed`                  | `SET NX PX`  | Whether the request ID was recently accepted.       |

## Resilience behavior

The feature store has a short timeout, a bounded retry budget, and a circuit breaker. Configure each tenant with one of two Redis failure policies:

- `fail_open` returns a degraded `monitor` decision.
- `fail_closed` returns a degraded `block` decision.

Management and analytics operations fail closed when Redis cannot enforce their safety limits. Metrics expose dependency failures and circuit state; use these to investigate rather than treating a degraded decision as a normal allow.
