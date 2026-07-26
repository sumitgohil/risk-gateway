---
title: Operations
description: Health, metrics, migrations, failures, and deployment checks.
---

## Health endpoints

| Endpoint               | Purpose                                                           |
| ---------------------- | ----------------------------------------------------------------- |
| `/health/live`         | Process is alive.                                                 |
| `/health/ready`        | Ready for traffic; PostgreSQL is required.                        |
| `/health/dependencies` | Detailed dependency state; keep on a private operational network. |

ClickHouse is not a readiness dependency after the transactional outbox is enabled. Redis degradation is reported so traffic can follow the tenant’s failure policy.

## Metrics exposure

Metrics are configurable rather than always public:

| `METRICS_EXPOSURE` | Behavior                                                               |
| ------------------ | ---------------------------------------------------------------------- |
| `private`          | Default. Dedicated private operational listener.                       |
| `token`            | API listener; requires `METRICS_AUTH_TOKEN`.                           |
| `public`           | Explicit opt-in; production also requires `ALLOW_PUBLIC_METRICS=true`. |
| `disabled`         | No metrics endpoint.                                                   |

Prometheus metrics cover evaluation totals and latency, rule matches, management outcomes, degraded decisions, Redis circuit state, ClickHouse failures, webhook backlog, and outbox depth/age. Keep labels bounded; do not add raw identifiers or unbounded rule text.

## Shutdown and recovery

On `SIGTERM` or `SIGINT`, the service becomes unready, stops accepting traffic, drains in-flight work, flushes telemetry, and closes dependencies before the configured deadline. The outbox worker retries delivery with jitter and is safe to resume after a restart.

For deployment, backups, restore verification, secret rotation, alerts, and incident response, follow the runbooks in the repository’s infrastructure and operational documentation. Terraform provides an ECS/Fargate deployment scaffold; state, plans, and credentials are not committed.
