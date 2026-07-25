import { describe, expect, it } from 'vitest';
import { createLoginHandler } from '../src/app.js';
import { createRiskEngine } from '@risk-gateway/core';

describe('Express login example', () => {
  it('uses the SDK decision before authenticating', async () => {
    const handler = createLoginHandler(
      createRiskEngine({
        featureStore: { collect: async () => ({ 'ip.login_attempt.1m': 11 }) },
        rules: [{ id: 'velocity', when: 'ip.login_attempt.1m > 10', score: 80 }],
      }),
    );
    const response = {
      statusCode: 200,
      status(code: number) {
        this.statusCode = code;
        return this;
      },
      json(body: unknown) {
        return body;
      },
    };
    await handler(
      { headers: { 'x-request-id': 'r1' }, ip: '203.0.113.1', body: {} } as never,
      response as never,
      () => undefined,
    );
    expect(response.statusCode).toBe(403);
  });
});
