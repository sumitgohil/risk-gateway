import { describe, expect, it, vi } from 'vitest';
import {
  createClickHouseInvestigationStore,
  createClickHouseWriter,
  createDecisionEvent,
  hashIp,
} from '../src/index.js';

const event = { tenantId: 'acme', eventType: 'login_attempt', requestId: 'r1', ip: '203.0.113.1' };
const decision = {
  decisionId: 'a43e6215-b83f-4d5c-93e8-c33afecdb123',
  decision: 'block' as const,
  riskScore: 90,
  reasons: ['replay'],
  matchedRules: [],
  features: {},
  evaluationMs: 2,
  ruleVersion: 'v1',
  degraded: false,
  dependencyFailures: [],
};

describe('ClickHouse writer', () => {
  it('writes an immutable event without raw IP data', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response('', { status: 200 }));
    const writer = createClickHouseWriter({
      url: 'http://clickhouse:8123',
      ipHashSecret: 'secret',
      username: 'risk_gateway',
      password: 'risk_gateway',
      fetch,
    });
    await writer.write(event, decision);
    const body = String(fetch.mock.calls[0]?.[1]?.body);
    expect(body).toContain(hashIp(event.ip, 'secret'));
    expect(body).not.toContain(event.ip);
    expect(fetch.mock.calls[0]?.[1]?.headers).toMatchObject({
      authorization: expect.stringMatching(/^Basic /),
    });
  });

  it('surfaces ClickHouse failures for callers to isolate asynchronously', async () => {
    const writer = createClickHouseWriter({
      url: 'http://clickhouse:8123',
      ipHashSecret: 'secret',
      fetch: async () => new Response('', { status: 500 }),
    });
    await expect(writer.write(event, decision)).rejects.toThrow('500');
    expect(createDecisionEvent(event, decision, 'secret').ipHash).not.toBe(event.ip);
  });

  it('binds investigation filters as ClickHouse parameters', async () => {
    const fetch = vi
      .fn()
      .mockResolvedValue(new Response(JSON.stringify({ data: [] }), { status: 200 }));
    const store = createClickHouseInvestigationStore({
      url: 'http://clickhouse:8123',
      ipHashSecret: 'secret',
      fetch,
    });
    await store.search({ tenantId: "acme' OR 1=1", decision: 'block', limit: 10 });
    const requestUrl = new URL(String(fetch.mock.calls[0]?.[0]));
    expect(String(fetch.mock.calls[0]?.[1]?.body)).toContain('tenantId = {tenantId:String}');
    expect(requestUrl.searchParams.get('param_tenantId')).toBe("acme' OR 1=1");
    expect(String(fetch.mock.calls[0]?.[1]?.body)).not.toContain("acme' OR 1=1");
  });
});
