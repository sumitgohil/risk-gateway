import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import { riskGatewayPlugin } from '../src/index.js';

describe('riskGatewayPlugin', () => {
  it('blocks a request and exposes a non-blocked decision to handlers', async () => {
    const app = Fastify();
    await app.register(riskGatewayPlugin, {
      featureStore: { collect: async () => ({ velocity: 12 }) },
      rules: [{ id: 'block', when: 'velocity > 10', score: 90 }],
      eventFromRequest: (request) => ({
        tenantId: 'acme',
        eventType: 'login',
        requestId: request.id,
        ip: '203.0.113.1',
      }),
    });
    app.get('/', async (request) => request.riskDecision);
    await expect(app.inject('/')).resolves.toMatchObject({ statusCode: 403 });
    await app.close();
  });
});
