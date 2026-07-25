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

  it('evaluates compound, list, string, and custom payload expressions', async () => {
    const engine = createRiskEngine({
      featureStore: {
        collect: async () => ({
          'ip.loginAttempts.1m': 12,
          userAgent: 'curl/8.0',
          country: 'RU',
        }),
      },
      rules: [
        {
          id: 'compound',
          when: "(ip.loginAttempts.1m > 10 AND userAgent CONTAINS 'curl') OR country IN ('RU', 'CN')",
          score: 85,
        },
        {
          id: 'payload-comparison',
          when: 'payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry',
          score: 10,
        },
        { id: 'not-sandbox', when: "NOT payload.environment == 'sandbox'", score: 5 },
      ],
    });
    const decision = await engine.evaluate({
      ...event,
      payload: {
        transaction: { amount: 1500 },
        cardCountry: 'RU',
        ipCountry: 'US',
        environment: 'production',
      },
    });
    expect(decision.decision).toBe('block');
    expect(decision.matchedRules.map((rule) => rule.ruleId)).toEqual([
      'compound',
      'payload-comparison',
      'not-sandbox',
    ]);
  });
});
