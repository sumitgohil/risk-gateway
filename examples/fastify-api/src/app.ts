import Fastify from 'fastify';
import { riskGatewayPlugin } from '@risk-gateway/fastify';

export async function createFastifyApi() {
  const app = Fastify();
  await app.register(riskGatewayPlugin, {
    featureStore: { collect: async () => ({ 'ip.api_call.1m': 1 }) },
    rules: [{ id: 'api-velocity', when: 'ip.api_call.1m > 100', score: 90 }],
    eventFromRequest: (request) => ({
      tenantId: 'demo',
      eventType: 'api_call',
      requestId: request.id,
      ip: request.ip,
    }),
  });
  app.get('/protected', async (request) => ({ ok: true, decision: request.riskDecision }));
  return app;
}
