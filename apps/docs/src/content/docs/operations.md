---
title: Operations & Deployment Guide
description: Docker Compose setup, environment variables, Prometheus telemetry, rate limits, and production checklists.
---

Risk Gateway is designed for low-latency, containerized deployment using Docker, Docker Compose, or Kubernetes.

---

## 🐳 Docker Compose Stack (`docker-compose.yml`)

The repository includes a production-like Docker Compose file starting all required services:

```yaml
services:
  redis:
    image: redis:7-alpine
  postgres:
    image: postgres:16-alpine
  clickhouse:
    image: clickhouse/clickhouse-server:24.12-alpine
  server:
    build: .
    ports: ['3000:3000']
  admin:
    build:
      context: .
      dockerfile: apps/admin/Dockerfile
    ports: ['8080:80']
```

Start the stack:

```bash
docker compose up -d
```

---

## ⚙️ Server Environment Variables Reference

| Variable Name            |  Type  |         Default          | Description                                                         |
| :----------------------- | :----: | :----------------------: | :------------------------------------------------------------------ |
| `REDIS_URL`              | string | `redis://localhost:6379` | Redis connection string.                                            |
| `DATABASE_URL`           | string |     `postgres://...`     | PostgreSQL connection string.                                       |
| `CLICKHOUSE_URL`         | string | `http://localhost:8123`  | ClickHouse HTTP URL.                                                |
| `CLICKHOUSE_USER`        | string |      `risk_gateway`      | ClickHouse username.                                                |
| `CLICKHOUSE_PASSWORD`    | string |      `risk_gateway`      | ClickHouse password.                                                |
| `IP_HASH_SECRET`         | string |       **Required**       | Secret key used for HMAC SHA-256 IP anonymization.                  |
| `SERVER_PORT`            | number |          `3000`          | Port listening for incoming HTTP requests.                          |
| `METRICS_EXPOSURE`       | string |        `private`         | Prometheus exposure mode: `private`, `token`, `public`, `disabled`. |
| `METRICS_AUTH_TOKEN`     | string |            -             | Authorization token required when `METRICS_EXPOSURE=token`.         |
| `ROLLOUT_HASH_SECRET`    | string |       **Required**       | HMAC secret used for canary rollout user hashing.                   |
| `WEBHOOK_SIGNING_SECRET` | string |       **Required**       | Secret used for deriving per-endpoint webhook HMAC keys.            |

---

## 📊 Prometheus Telemetry (`/metrics`)

Prometheus telemetry records operational counters and latency histograms:

### Metrics Scraped

- `risk_gateway_decisions_total` (labels: `decision`, `degraded`).
- `risk_gateway_evaluation_duration_ms` (latency histogram).
- `risk_gateway_management_requests_total` (labels: `route`, `status`).

### Security Exposure Modes (`METRICS_EXPOSURE`)

- **`private` (Default)**: Accessible **only** from loopback addresses (`127.0.0.1` / `::1`). Blocked for remote requests.
- **`token`**: Requires HTTP `Authorization: Bearer <METRICS_TOKEN>`.
- **`public`**: Unauthenticated metrics scraping.
- **`disabled`**: Returns `404 Not Found`.

---

## 🛞 Tiered Rate Limits

To prevent noisy-neighbor interference and DDoS attacks, Risk Gateway enforces per-minute token bucket rate limits:

| Scope                       | Default Limit | Description                                               |
| :-------------------------- | :-----------: | :-------------------------------------------------------- |
| `evaluationTenantPerMinute` |  6,000 / min  | Max evaluation requests per tenant per minute.            |
| `analyticsPerMinute`        |   120 / min   | Max investigation search & summary queries per minute.    |
| `managementPerMinute`       |   60 / min    | Max control-plane rule/list mutation requests per minute. |
| `keyCreationPerMinute`      |   10 / min    | Max new API key generation requests per minute.           |

Exhausted limits return HTTP `429 Too Many Requests` with a `Retry-After: <seconds>` header.

---

## 🗄️ Database Migrations & Transaction Locking

PostgreSQL database schemas are versioned under `db/migrations/` (migrations `001` through `010`).

- When launching multiple server replicas simultaneously, Risk Gateway executes migrations inside a PostgreSQL transaction advisory lock (`pg_advisory_xact_lock`).
- Prevents race conditions or schema corruption during automated Kubernetes container rollouts.

---

## ✅ Production Readiness Checklist

Before deploying Risk Gateway to live production environments:

1. [ ] **Secrets**: Replace default development secrets (`IP_HASH_SECRET`, `ROLLOUT_HASH_SECRET`, `WEBHOOK_SIGNING_SECRET`) with 64-byte random hex keys stored in standard secrets vaults.
2. [ ] **TLS**: Ensure reverse proxies (Nginx / Caddy / Cloudflare) enforce TLS 1.3 encryption.
3. [ ] **Redis Persistence**: Configure Redis RDB + AOF persistence to prevent signal loss on server restarts.
4. [ ] **ClickHouse Retention**: Verify ClickHouse table TTL rules are active to auto-purge rows after 30 days.
5. [ ] **Monitoring Probes**: Configure Kubernetes liveness probes against `/health` and readiness probes against `/ready`.
