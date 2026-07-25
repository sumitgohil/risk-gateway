import express, { type Express, type RequestHandler } from 'express';
import { createRiskEngine, type FeatureStore } from '@risk-gateway/core';

export function createLoginHandler(engine: ReturnType<typeof createRiskEngine>): RequestHandler {
  return async (request, response) => {
    const decision = await engine.evaluate({
      tenantId: 'demo',
      eventType: 'login_attempt',
      requestId: String(request.headers['x-request-id'] ?? crypto.randomUUID()),
      ip: request.ip ?? '127.0.0.1',
      accountId: request.body?.accountId,
      outcome: 'failure',
    });
    if (decision.decision === 'block') return response.status(403).json(decision);
    return response.json({ authenticated: true, decision });
  };
}

export function createExpressLoginApp(featureStore: FeatureStore): Express {
  const app = express();
  app.use(express.json());
  const engine = createRiskEngine({
    featureStore,
    rules: [
      {
        id: 'velocity',
        when: 'ip.login_attempt.1m > 10',
        score: 80,
        reason: 'high_request_velocity',
      },
    ],
  });
  app.post('/login', createLoginHandler(engine));
  return app;
}
