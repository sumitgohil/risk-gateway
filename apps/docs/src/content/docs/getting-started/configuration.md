---
title: Configuration
description: Environment variables, secrets, and migration setup.
---

The server validates configuration at startup. Use managed secrets in production; do not put credentials in source control or plain-text deployment variables.

| Variable                 | Required    | Purpose                                                |
| ------------------------ | ----------- | ------------------------------------------------------ |
| `DATABASE_URL`           | Yes         | PostgreSQL connection string.                          |
| `REDIS_URL`              | Yes         | Redis connection string.                               |
| `CLICKHOUSE_URL`         | Yes         | ClickHouse HTTP endpoint.                              |
| `IP_HASH_SECRET`         | Yes         | HMAC secret for privacy-safe identifier storage.       |
| `ROLLOUT_HASH_SECRET`    | Yes         | HMAC secret for stable rollout assignment.             |
| `WEBHOOK_SIGNING_SECRET` | Yes         | Server secret used to derive webhook signing keys.     |
| `METRICS_EXPOSURE`       | No          | `private` (default), `token`, `public`, or `disabled`. |
| `METRICS_AUTH_TOKEN`     | Conditional | Required with `METRICS_EXPOSURE=token`.                |
| `ALLOW_PUBLIC_METRICS`   | Conditional | Must be `true` to allow public metrics in production.  |

Run database migrations as a separate deployment step:

```bash
pnpm migrate
```

The migration runner uses a PostgreSQL advisory lock and ledger. It supports fresh installs and upgrades without relying on a container entrypoint to mutate the schema.
