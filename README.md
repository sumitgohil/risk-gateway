# Risk Gateway

An open-source TypeScript toolkit for explainable, real-time API abuse decisions. It combines atomic Redis signals with transparent scoring rules so an application can allow, challenge, monitor, or block suspicious requests.

## Why it exists

Risk Gateway is a developer-focused, self-hosted fraud and API-abuse service. It emphasizes low-latency decisions, replay safety, failure-aware integrations, privacy-safe analytics, and operational evidence.

```text
Application / SDK ──> Core engine ──> Redis signals ──> decision
                                 │                       │
                                 └──── ClickHouse <───────┘
Self-hosted API ──> PostgreSQL tenant + versioned rules
```

## Quick start

```bash
pnpm install
pnpm build
pnpm test
pnpm emulate
```

`pnpm emulate` starts Redis, PostgreSQL, ClickHouse, and the API; validates allow, velocity-block, and replay-block flows; then runs a short k6 smoke test. It cleans up the Compose stack when finished.

## v0.4 operations

Evaluation keys can have an optional per-minute limit; exhausted keys receive `429` and `Retry-After`. Webhooks are HTTPS-only and their secret is write-only. Deliveries are at-least-once, signed with HMAC-SHA256 and use stable event IDs so receivers can deduplicate. The internal admin console is available on port 8080 in Compose and stores entered credentials only in browser `sessionStorage`.

## SDK usage

```ts
import { createRiskEngine } from '@risk-gateway/core';

const engine = createRiskEngine({
  featureStore,
  rules: [{ id: 'login-velocity', when: 'ip.login_attempt.1m > 10', score: 55 }],
});

const decision = await engine.evaluate({
  tenantId: 'acme',
  eventType: 'login_attempt',
  requestId: 'req_123',
  ip: '203.0.113.10',
  accountId: 'user_123',
});
```

The result includes the action, score, rule version, matched rules, signal values, and elapsed evaluation time.

## Packages

- `@risk-gateway/core` — rule evaluation and explainable decision traces.
- `@risk-gateway/redis` — Lua-backed windows, token buckets, identifier reuse, and replay detection.
- `@risk-gateway/fastify` — request hook for Fastify applications.
- `@risk-gateway/config` — PostgreSQL tenant/API-key/rule-version access.
- `@risk-gateway/clickhouse` — asynchronous, IP-hashed decision event writer.
- `@risk-gateway/server` — optional self-hosted `POST /v1/risk/evaluate` service.

## API

Use an `x-api-key` header with `POST /v1/risk/evaluate`.

```json
{
  "tenantId": "acme",
  "eventType": "login_attempt",
  "requestId": "req_123",
  "ip": "203.0.113.10",
  "accountId": "user_123",
  "visitorId": "visitor_abc",
  "outcome": "failure"
}
```

See [the OpenAPI contract](docs/openapi/openapi.yaml), [the migration guide](docs/MIGRATIONS.md), and [the changelog](CHANGELOG.md).

## Privacy and security

Raw IP addresses are used only while evaluating live traffic. Redis and ClickHouse use HMAC-derived identifier keys, and ClickHouse events expire after 30 days. Review [SECURITY.md](SECURITY.md) before using this project in a real environment.

## Development

Run `pnpm format:check`, `pnpm lint`, `pnpm typecheck`, `pnpm test`, and `pnpm pack:check` before a release. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution expectations.

## Documentation & Interactive Playground

The developer documentation and interactive rule playground live in the Astro Starlight site under `apps/docs`.

- Try out the **Interactive Rule Playground** to test AST expressions and context payloads live in your browser.
- Run `pnpm docs:dev` (or `pnpm --filter @risk-gateway/docs dev`) to work on documentation locally.
- Run `pnpm docs:build` (or `pnpm --filter @risk-gateway/docs build`) to produce the static site build.
- Run `pnpm docs:preview` after a build to serve that production-style output locally.

Licensed under [Apache-2.0](LICENSE).
