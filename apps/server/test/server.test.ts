import { describe, expect, it, vi } from 'vitest';
import { buildServer } from '../src/server.js';

const configStore = {
  authenticate: async (key: string) =>
    key === 'demo-api-key'
      ? { keyId: 'demo-key', tenantId: 'acme', role: 'admin' as const }
      : undefined,
  activeConfig: async () => ({
    tenantId: 'acme',
    ruleVersion: 'v1',
    rules: [{ id: 'velocity', when: 'ip.login_attempt.1m > 2', score: 80 }],
  }),
  listRuleVersions: async () => [],
  createRuleVersion: async () => undefined,
  setShadowVersion: async () => undefined,
  activateRuleVersion: async () => undefined,
  policy: async () => ({ redisFailurePolicy: 'fail_open' as const }),
  setPolicy: async () => undefined,
  addRiskListEntry: async () => undefined,
  matchRiskList: async () => undefined,
  addReview: async () => undefined,
  listReviews: async () => [],
  listAuditRecords: async () => [],
  listRiskListEntries: async () => [],
  removeRiskListEntry: async () => false,
  listApiKeys: async () => [],
  createApiKey: async () => ({
    key: 'rg_live_test',
    metadata: { id: 'key-1', role: 'viewer' as const, createdAt: 'now', rotationDue: false },
  }),
  revokeApiKey: async () => true,
  markApiKeyUsed: async () => undefined,
  rollout: async () => undefined,
  ruleVersion: async () => undefined,
  setRollout: async () => undefined,
  clearRollout: async () => undefined,
  listWebhooks: async () => [],
  createWebhook: async () => ({
    id: 'hook-1',
    url: 'https://example.com/hooks',
    events: [],
    enabled: true,
    createdAt: 'now',
  }),
  setWebhookEnabled: async () => true,
};
const featureStore = { collect: async () => ({ 'ip.login_attempt.1m': 3 }) };

describe('self-hosted API', () => {
  it('validates tenant API keys and returns a decision trace', async () => {
    const app = buildServer({ configStore, featureStore });
    const response = await app.inject({
      method: 'POST',
      url: '/v1/risk/evaluate',
      headers: { 'x-api-key': 'demo-api-key' },
      payload: { tenantId: 'acme', eventType: 'login_attempt', requestId: 'r1', ip: '203.0.113.1' },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ decision: 'block', ruleVersion: 'v1' });
    const metrics = await app.inject('/metrics');
    expect(metrics.body).toContain('risk_gateway_decisions_total');
    await app.close();
  });

  it('rejects unknown keys and does not block on analytics errors', async () => {
    const analytics = { write: vi.fn().mockRejectedValue(new Error('unavailable')) };
    const app = buildServer({ configStore, featureStore, analytics });
    await expect(
      app.inject({ method: 'POST', url: '/v1/risk/evaluate', payload: {} }),
    ).resolves.toMatchObject({ statusCode: 401 });
    await expect(app.inject({ method: 'GET', url: '/health' })).resolves.toMatchObject({
      statusCode: 200,
    });
    await app.close();
  });

  it('allows an admin to activate a version', async () => {
    const app = buildServer({ configStore, featureStore });
    await expect(
      app.inject({
        method: 'POST',
        url: '/v1/tenants/acme/rule-versions/v2/activate',
        headers: { 'x-api-key': 'demo-api-key' },
      }),
    ).resolves.toMatchObject({ statusCode: 200 });
    await app.close();
  });

  it('rejects malformed investigation input with a stable client error', async () => {
    const app = buildServer({
      configStore,
      featureStore,
      investigations: { search: async () => ({ items: [] }), summary: async () => [] },
    });
    const response = await app.inject({
      method: 'GET',
      url: '/v1/tenants/acme/decisions?limit=not-a-number',
      headers: { 'x-api-key': 'demo-api-key' },
    });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: 'invalid_request' });
    await app.close();
  });

  it('enforces tenant evaluation limits before evaluating a request', async () => {
    const app = buildServer({
      configStore,
      featureStore,
      rateLimiter: {
        consume: async () => ({ allowed: false, retryAfterSeconds: 12 }),
      },
    });
    const response = await app.inject({
      method: 'POST',
      url: '/v1/risk/evaluate',
      headers: { 'x-api-key': 'demo-api-key' },
      payload: { tenantId: 'acme', eventType: 'login_attempt', requestId: 'r1', ip: '203.0.113.1' },
    });
    expect(response.statusCode).toBe(429);
    expect(response.headers['retry-after']).toBe('12');
    expect(response.json()).toEqual({ error: 'rate_limited' });
    await app.close();
  });
});
