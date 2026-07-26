import { describe, expect, it } from 'vitest';
import { createRiskEngine, evaluateRiskExpression, type FeatureStore } from '../src/index.js';
import {
  evaluateRiskExpression as evaluateBrowserExpression,
  inspectRiskExpression,
} from '../src/expression.js';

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

  it('evaluates a standalone expression with the same semantics used by risk rules', () => {
    const result = evaluateRiskExpression(
      "payload.country IN ('RU', 'CN') AND ip.loginAttempts.1m > 10",
      { features: { 'ip.loginAttempts.1m': 11 }, payload: { country: 'RU' } },
    );
    expect(result.matched).toBe(true);
    expect(result.ast.kind).toBe('logical');
  });

  it('does not match direct comparisons when an expression path is absent', () => {
    expect(
      evaluateRiskExpression("payload.country NOT IN ('US', 'CA')", { features: {}, payload: {} })
        .matched,
    ).toBe(false);
  });

  it('keeps the browser-safe expression entry point aligned with the engine evaluator', () => {
    const context = {
      features: { replayed: false, 'ip.loginAttempts.1m': 12, countries: ['RU', 'CN'] },
      payload: { userAgent: 'curl/8.0', country: 'RU', amount: 1500 },
    };
    for (const source of [
      "payload.userAgent CONTAINS 'curl' OR replayed == true",
      "payload.country IN ('RU', 'CN') AND ip.loginAttempts.1m >= 10",
      "payload.userAgent REGEX '^curl/.*'",
      'NOT replayed == true AND payload.amount > 1000',
      "countries CONTAINS 'RU'",
    ])
      expect(evaluateBrowserExpression(source, context)).toEqual(
        evaluateRiskExpression(source, context),
      );
  });

  it('returns a canonical comparison trace for browser-based explainability', () => {
    const context = {
      features: { 'ip.loginAttempts.1m': 12 },
      payload: { country: 'RU' },
    };
    const inspected = inspectRiskExpression(
      "ip.loginAttempts.1m > 10 AND payload.country IN ('RU', 'CN')",
      context,
    );

    expect(inspected.matched).toBe(
      evaluateBrowserExpression(
        "ip.loginAttempts.1m > 10 AND payload.country IN ('RU', 'CN')",
        context,
      ).matched,
    );
    expect(inspected.trace).toEqual([
      {
        path: 'ip.loginAttempts.1m',
        operator: '>',
        observed: 12,
        expected: 10,
        matched: true,
      },
      {
        path: 'payload.country',
        operator: 'IN',
        observed: 'RU',
        expected: ['RU', 'CN'],
        matched: true,
      },
    ]);
  });
});
