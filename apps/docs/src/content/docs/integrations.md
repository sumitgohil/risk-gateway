---
title: Framework Integration SDKs
description: Integrate Risk Gateway into Fastify, Express, or custom Node.js frameworks.
---

Risk Gateway provides pre-built plugins and middleware adapters for popular Node.js HTTP frameworks.

---

## ⚡ Fastify Plugin (`@risk-gateway/fastify`)

The `@risk-gateway/fastify` package registers an asynchronous request hook (`onRequest` or `preHandler`) that evaluates risk before route handlers execute.

### Installation

```bash
pnpm add @risk-gateway/fastify @risk-gateway/core @risk-gateway/redis
```

### Complete Fastify Setup Example

```ts
import Fastify from 'fastify';
import riskGatewayPlugin from '@risk-gateway/fastify';
import { createRiskEngine } from '@risk-gateway/core';
import { createRedisFeatureStore } from '@risk-gateway/redis';
import { createClient } from 'redis';

const app = Fastify();
const redis = createClient({ url: 'redis://localhost:6379' });
await redis.connect();

const featureStore = createRedisFeatureStore(redis);
const engine = createRiskEngine({
  featureStore,
  rules: [
    {
      id: 'login-velocity',
      when: 'ip.login_attempt.1m > 10',
      score: 85,
      action: 'block',
    },
  ],
});

await app.register(riskGatewayPlugin, {
  engine,
  extractEvent: (request) => ({
    tenantId: 'acme',
    eventType: request.routeOptions.url ?? 'api_request',
    requestId: (request.id as string) ?? 'req_auto',
    ip: request.ip,
    accountId: (request.headers['x-account-id'] as string) ?? undefined,
  }),
  onBlock: (request, reply, decision) => {
    reply.code(403).send({
      error: 'request_blocked',
      reason: decision.reasons,
    });
  },
});

app.post('/api/v1/login', async (request, reply) => {
  return { status: 'authenticated' };
});

await app.listen({ port: 3000 });
```

---

## 🚂 Express.js Integration

To integrate with Express.js, wrap `engine.evaluate()` inside standard Express middleware:

```ts
import express from 'express';
import { createRiskEngine } from '@risk-gateway/core';

const app = express();
app.use(express.json());

const riskMiddleware = (engine: ReturnType<typeof createRiskEngine>) => {
  return async (req: express.Request, res: express.Response, next: express.NextFunction) => {
    try {
      const decision = await engine.evaluate({
        tenantId: 'acme',
        eventType: req.path,
        requestId: (req.headers['x-request-id'] as string) || `req_${Date.now()}`,
        ip: req.ip || '127.0.0.1',
        accountId: req.body?.accountId,
        payload: req.body,
      });

      if (decision.decision === 'block') {
        return res.status(403).json({
          error: 'access_denied',
          reasons: decision.reasons,
        });
      }

      // Attach decision object to request context for downstream handlers
      (req as any).riskDecision = decision;
      next();
    } catch (error) {
      // Degraded fallback if error occurs
      next();
    }
  };
};

app.post('/api/login', riskMiddleware(engine), (req, res) => {
  res.json({ success: true });
});
```

---

## 🛠️ Building Custom `FeatureStore` Drivers

If you store risk signals in an alternative database (DynamoDB, Aerospike, Cassandra, Memcached), implement the `FeatureStore` interface:

```ts
import type { FeatureStore, RiskEvent, RiskFeatures } from '@risk-gateway/core';

export class CustomDynamoFeatureStore implements FeatureStore {
  async collect(event: RiskEvent): Promise<RiskFeatures> {
    // 1. Query your custom feature database
    const velocityCount = await queryDynamoVelocity(event.tenantId, event.ip);

    // 2. Return feature key-value map
    return {
      'ip.login_attempt.1m': velocityCount,
      replayed: false,
    };
  }
}
```
