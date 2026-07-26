---
title: SDK integrations
description: Embed Risk Gateway in Fastify, Express, or a custom feature store.
---

## Fastify

`@risk-gateway/fastify` adds a request hook and exposes the decision on the request.

```ts
import riskPlugin from '@risk-gateway/fastify';

await app.register(riskPlugin, {
  engine,
  extractEvent: (request) => ({
    tenantId: 'acme',
    eventType: 'login_attempt',
    requestId: request.id,
    ip: request.ip,
  }),
});
```

Choose how your routes respond to `challenge`, `block`, or `monitor`. Keep authentication and request validation in your application; the plugin focuses on producing a decision.

## Express

Express does not need a special dependency. Build a small middleware wrapper around `engine.evaluate()` and attach its result to `res.locals`. The example in `examples/express-login` exercises the same semantics as the Fastify example.

```ts
const risk = await engine.evaluate(eventFromRequest(req));
res.locals.risk = risk;
if (risk.decision === 'block') return res.status(403).json({ error: 'blocked' });
next();
```

## Custom feature store

Implement the `FeatureStore` interface when Redis is not the appropriate signal source:

```ts
interface FeatureStore {
  collect(event: RiskEvent): Promise<Record<string, number | boolean | string | string[]>>;
}
```

Return only the feature names your rules use. Preserve tenant isolation, bounded latency, identifier privacy, and clear failure behavior; otherwise decisions become difficult to operate safely.
