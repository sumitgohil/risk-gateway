---
title: 5-minute quickstart
description: Run a local stack or embed the engine in a Node.js service.
---

## Prerequisites

- Node.js 20 or newer
- pnpm 9
- Docker Desktop for the self-hosted stack and emulation

## Run the repository stack

```bash
pnpm install
pnpm build
pnpm test
pnpm emulate
```

`pnpm emulate` starts Redis, PostgreSQL, ClickHouse, the API server, and the admin app. It verifies normal decisions, replay protection, configuration workflows, degraded dependencies, and short k6 smoke scenarios. Timestamped reports are kept locally and are not committed.

To keep services running for manual testing:

```bash
docker compose up --build
```

The server listens on port `3000` and the admin application on port `8080` in the default Compose configuration.

## Embed the engine

Install the core package and a feature-store implementation in an existing Node.js service.

```bash
pnpm add @risk-gateway/core @risk-gateway/redis
```

```ts
import { createRiskEngine } from '@risk-gateway/core';

const engine = createRiskEngine({
  featureStore,
  rules: [
    {
      id: 'login-velocity',
      when: 'ip.login_attempt.1m > 10',
      score: 55,
      reason: 'too_many_login_attempts',
    },
  ],
});

const decision = await engine.evaluate({
  tenantId: 'acme',
  eventType: 'login_attempt',
  requestId: 'req_123',
  ip: '203.0.113.10',
  accountId: 'user_123',
  outcome: 'failure',
});
```

Use the optional server when several applications need one central rule set, investigations, webhooks, and analytics.
