<p align="center">
  <img src="./RiskGatewayLogo.png" width="240" alt="Risk Gateway logo" />
</p>

<h1 align="center">Risk Gateway</h1>

<p align="center">
  Explainable, privacy-aware risk decisions for APIs and event-driven applications.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/TypeScript-5.7-3178C6?logo=typescript&logoColor=white" alt="TypeScript 5.7" />
  <img src="https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white" alt="Node.js 20 or later" />
  <img src="https://img.shields.io/badge/pnpm-9-F69220?logo=pnpm&logoColor=white" alt="pnpm 9" />
  <img src="https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white" alt="GitHub Actions CI" />
  <img src="https://img.shields.io/badge/OpenAPI-3.1-6BA539?logo=openapiinitiative&logoColor=white" alt="OpenAPI 3.1" />
  <img src="https://img.shields.io/badge/license-Apache--2.0-0F766E" alt="Apache-2.0 license" />
  <img src="https://img.shields.io/badge/self--hosted-Docker-2496ED?logo=docker&logoColor=white" alt="Docker self-hosted" />
</p>

Risk Gateway is an open-source TypeScript monorepo for making fast, explainable decisions about API abuse and suspicious events. It combines deterministic rules, atomic Redis signals, versioned tenant configuration, and privacy-safe decision analytics to return an `allow`, `monitor`, `challenge`, or `block` outcome.

It can be embedded as a Node.js package or run as a self-hosted service with a REST control plane.

## Contents

- [What it provides](#what-it-provides)
- [Quick start](#quick-start)
- [Use the SDK](#use-the-sdk)
- [Run the self-hosted service](#run-the-self-hosted-service)
- [Documentation and interactive labs](#documentation-and-interactive-labs)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Development and validation](#development-and-validation)
- [Security, privacy, and operations](#security-privacy-and-operations)
- [Contributing](#contributing)

## What it provides

- **Explainable rules.** A small, typed expression language supports comparisons, `AND`/`OR`/`NOT`, list membership, string containment, regular expressions, and custom `payload.*` fields.
- **Real-time signals.** Redis Lua scripts provide atomic counters, replay prevention, token buckets, and identifier-reuse signals.
- **Predictable decisions.** Rules contribute scores or force `challenge`/`block`; each result includes matched rules, observed features, a rule version, and an evaluation trace.
- **Tenant control plane.** Version rules as drafts, shadow them, roll them out deterministically, activate or roll back changes, and record audit activity.
- **Failure-aware behavior.** Per-tenant Redis policies support degraded `monitor` (`fail_open`) or degraded `block` (`fail_closed`) outcomes.
- **Investigations and review.** Store privacy-safe decision events, search and aggregate decisions, and label outcomes for analyst review.
- **Webhook delivery.** Subscribe to blocked, degraded, and review-created events with signed, at-least-once deliveries.
- **Operational tooling.** Prometheus metrics, optional OTLP configuration, Docker emulation, k6 smoke scenarios, an admin application, and Terraform deployment scaffolding.

## Quick start

### Prerequisites

- Node.js 20 or newer
- pnpm 9
- Docker Desktop or Docker Engine with Compose, for the self-hosted stack and emulation

```bash
git clone <your-fork-or-clone-url>
cd risk-gateway
pnpm install
pnpm build
pnpm test
```

Run the complete local workflow:

```bash
pnpm emulate
```

The emulation starts Redis, PostgreSQL, ClickHouse, the migrator, and the server; exercises representative decision flows; runs a short k6 smoke scenario; writes a timestamped local report; and cleans up the stack. Generated reports are intentionally ignored by Git.

## Use the SDK

Install the core package in an existing Node.js application:

```ts
import { createRiskEngine } from '@risk-gateway/core';

const engine = createRiskEngine({
  featureStore,
  ruleVersion: '2026-07-01',
  rules: [
    {
      id: 'login-velocity',
      when: "ip.login_attempt.1m > 10 AND payload.userAgent CONTAINS 'curl'",
      score: 55,
      reason: 'high_login_velocity',
    },
  ],
});

const decision = await engine.evaluate({
  tenantId: 'acme',
  eventType: 'login_attempt',
  requestId: 'req_123',
  ip: '203.0.113.10',
  accountId: 'user_123',
  payload: { userAgent: 'curl/8.0' },
});

console.log(decision.decision); // "challenge"
console.log(decision.matchedRules);
```

Use [`@risk-gateway/redis`](./packages/redis) to supply production Redis-backed signals, or provide an application-specific `FeatureStore` implementation when embedding the core engine.

## Run the self-hosted service

The Compose stack includes Redis, PostgreSQL, ClickHouse, the migration job, the API server, and the optional admin app.

```bash
docker compose up --build
```

| Service      | Local address                    | Purpose                                                                 |
| ------------ | -------------------------------- | ----------------------------------------------------------------------- |
| Decision API | `http://localhost:3000`          | `POST /v1/risk/evaluate`, health, control-plane, and investigation APIs |
| Admin app    | `http://localhost:8080`          | Browser-based operational workflow using the documented REST API        |
| Metrics      | Configured by `METRICS_EXPOSURE` | Prometheus endpoint; local Compose defaults to token access             |

The Compose file uses local development credentials only. Read the [configuration guide](./apps/docs/src/content/docs/getting-started/configuration.md) before connecting external services or deploying an environment.

### Evaluate an event

```bash
curl http://localhost:3000/v1/risk/evaluate \
  -H 'content-type: application/json' \
  -H 'x-api-key: <tenant-api-key>' \
  --data '{
    "tenantId": "acme",
    "eventType": "login_attempt",
    "requestId": "req_123",
    "ip": "203.0.113.10",
    "outcome": "failure"
  }'
```

The response contains a decision ID, decision, risk score, matched rules, feature values, rule version, latency, and any degraded dependency metadata. See the [REST API reference](./apps/docs/src/content/docs/api.md) and [OpenAPI contract](./docs/openapi/openapi.yaml) for the full interface.

## Documentation and interactive labs

The Astro Starlight documentation site is part of this repository.

```bash
pnpm docs:dev
pnpm docs:build
pnpm docs:preview
```

The docs include:

- [Rule language](./apps/docs/src/content/docs/rules.mdx) — expression syntax, values, and examples.
- [Interactive Rule Playground](./apps/docs/src/content/docs/playground.mdx) — evaluate expressions and inspect their canonical comparison trace in the browser.
- [Scenario Tester](./apps/docs/src/content/docs/scenario-tester.mdx) — step through velocity, replay, Redis degradation, recovery, and decision side effects.
- [Rule lifecycle and rollouts](./apps/docs/src/content/docs/rule-lifecycle.md) — drafts, shadow evaluation, deterministic canaries, activation, and rollback.
- [Investigations and reviews](./apps/docs/src/content/docs/investigations.md) — decision search, aggregates, and review records.
- [Operations](./apps/docs/src/content/docs/operations.md) — metrics, logs, health checks, and local emulation.

## Architecture

```text
                       ┌─────────────────────┐
                       │  Node.js SDKs       │
                       │  Fastify / Express  │
                       └─────────┬───────────┘
                                 │
                       ┌─────────▼───────────┐
                       │ Risk Gateway core   │
                       │ rules + scoring     │
                       └──────┬────────┬─────┘
                              │        │
                 ┌────────────▼──┐  ┌──▼────────────────┐
                 │ Redis         │  │ PostgreSQL         │
                 │ signals/rates │  │ tenants/rules/audit│
                 └───────────────┘  └──────┬─────────────┘
                                            │
                                  ┌─────────▼───────────┐
                                  │ transactional outbox│
                                  └──────┬────────┬─────┘
                                         │        │
                              ┌──────────▼──┐  ┌──▼─────────────┐
                              │ ClickHouse  │  │ webhook worker │
                              │ analytics   │  │ signed retries │
                              └─────────────┘  └────────────────┘
```

Raw IP addresses remain in the live evaluation path. Persisted identifier values are HMAC-derived before analytics storage or list matching. More detail is available in the [architecture guide](./apps/docs/src/content/docs/architecture.md), [threat model](./docs/THREAT_MODEL.md), and [migration guide](./docs/MIGRATIONS.md).

## Repository layout

```text
apps/
  admin/          Operational React application
  docs/           Astro Starlight documentation and interactive labs
  server/         Self-hosted Fastify API, migrations, workers, telemetry
packages/
  core/           Rule parser, evaluator, scoring, and decision traces
  redis/          Redis/Lua signal collection and rate limiting
  config/         PostgreSQL tenant, key, policy, and rule configuration
  clickhouse/     Privacy-safe decision analytics
  fastify/        Fastify integration
examples/
  express-login/  Express integration example
  fastify-api/    Fastify integration example
infra/terraform/  AWS ECS deployment scaffolding
```

## Development and validation

| Command                 | What it checks                                      |
| ----------------------- | --------------------------------------------------- |
| `pnpm format:check`     | Prettier formatting                                 |
| `pnpm lint`             | ESLint rules                                        |
| `pnpm typecheck`        | Workspace TypeScript builds and type checks         |
| `pnpm test`             | Unit, example, server, and documentation tests      |
| `pnpm test:integration` | Docker-backed integration coverage where configured |
| `pnpm emulate`          | End-to-end Compose emulation and k6 validation      |
| `pnpm pack:check`       | Package archive contents                            |
| `pnpm openapi:check`    | Required OpenAPI contract entries and YAML style    |
| `pnpm terraform:check`  | Terraform formatting and validation                 |

GitHub Actions validates pull requests targeting `main` and every push to `main`. It runs formatting, linting, type checks, unit and example tests, docs build, OpenAPI guard, package verification, Terraform validation, Docker emulation, and both k6 validation scenarios. Emulation reports are attached to the workflow run. Documentation Pages deploys from `main`.

### Publishing packages

The **Publish npm packages** workflow is manual by design. It reruns the release checks before publishing the five public `@risk-gateway/*` packages with npm provenance.

Before its first use, configure an `NPM_TOKEN` repository secret with permission to publish to the `@risk-gateway` scope, then run the workflow with `confirm` set to `publish`. The server and applications are intentionally not published as npm packages.

## Security, privacy, and operations

- Read [SECURITY.md](./SECURITY.md) before reporting a vulnerability. Do not post sensitive reports in public issues.
- Read the [threat model](./docs/THREAT_MODEL.md) and [security guide](./apps/docs/src/content/docs/security.md) before production deployment.
- Use managed secrets and TLS-verified dependency URLs outside development. Do not reuse the Compose credentials or example secrets.
- Configure metrics exposure explicitly. Detailed dependency health must stay on private operational surfaces.
- Plan backups, key rotation, migration upgrades, and retention according to the [operations documentation](./apps/docs/src/content/docs/operations.md).

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](./CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) before opening an issue or pull request.

Use focused branches (`features/<name>` or `fix/<name>`), keep commits conventional, include tests with behavior changes, and run the relevant validation commands before submitting work.

## License

Risk Gateway is licensed under [Apache-2.0](./LICENSE).
