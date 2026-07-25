import { describe, expect, it } from 'vitest';
import { createRiskEngine, type FeatureStore } from '../src/index.js';

const event = {
  tenantId: 'acme',
  eventType: 'login_attempt',
  requestId: 'req-1',
  ip: '203.0.113.1',
};
const featureStore: FeatureStore = {
  collect: async () => ({ 'ip.loginAttempts.1m': 11, replayed: false }),
};

describe('createRiskEngine', () => {
  it('returns an explainable challenge decision', async () => {
    const engine = createRiskEngine({
      featureStore,
      ruleVersion: 'v1',
      rules: [
        {
          id: 'login-velocity',
          when: 'ip.loginAttempts.1m > 10',
          score: 55,
          reason: 'high_request_velocity',
        },
      ],
    });
    await expect(engine.evaluate(event)).resolves.toMatchObject({
      decision: 'challenge',
      riskScore: 55,
      reasons: ['high_request_velocity'],
      ruleVersion: 'v1',
    });
  });

  it('supports forced actions and shadow rules without changing the live decision', async () => {
    const engine = createRiskEngine({
      featureStore,
      rules: [{ id: 'live', when: 'ip.loginAttempts.1m > 10', score: 10 }],
      shadowRules: [{ id: 'shadow', when: 'ip.loginAttempts.1m > 10', score: 90 }],
    });
    const decision = await engine.evaluate(event);
    expect(decision.decision).toBe('allow');
    expect(decision.shadow?.decision).toBe('block');
  });

  it('rejects malformed events and rules', async () => {
    expect(() =>
      createRiskEngine({ featureStore, rules: [{ id: 'bad', when: 'bad syntax', score: 1 }] }),
    ).toThrow('Invalid rule expression');
    const engine = createRiskEngine({ featureStore, rules: [] });
    await expect(engine.evaluate({ ...event, tenantId: '' })).rejects.toThrow();
    await expect(engine.evaluate({ ...event, ip: 'not-an-ip' })).rejects.toThrow();
    await expect(engine.evaluate({ ...event, ignored: true })).rejects.toThrow();
  });
});
