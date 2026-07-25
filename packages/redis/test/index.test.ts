import { describe, expect, it } from 'vitest';
import {
  createRedisFeatureStore,
  ipPrefix,
  slidingWindowLua,
  tokenBucketLua,
  type RedisCommands,
} from '../src/index.js';

function fakeRedis(): RedisCommands & { keys: string[] } {
  const sets = new Map<string, Set<string>>();
  return {
    keys: [],
    async eval(script, { keys }) {
      this.keys.push(keys[0] ?? '');
      return script === slidingWindowLua ? 11 : 9;
    },
    async set() {
      return 'OK';
    },
    async sAdd(key, member) {
      const values = sets.get(key) ?? new Set();
      values.add(member);
      sets.set(key, values);
      return 1;
    },
    async sCard(key) {
      return sets.get(key)?.size ?? 0;
    },
    async pExpire() {
      return 1;
    },
  };
}

describe('createRedisFeatureStore', () => {
  it('collects velocity, reuse, failure, and bucket features', async () => {
    const redis = fakeRedis();
    const store = createRedisFeatureStore(redis, {
      hashIdentifier: (value) => Buffer.from(value).toString('base64url'),
      tokenBucket: { capacity: 10, refillPerSecond: 1 },
    });
    await expect(
      store.collect({
        tenantId: 'acme',
        eventType: 'login',
        requestId: 'r1',
        ip: '1.2.3.4',
        accountId: 'a1',
        visitorId: 'v1',
        outcome: 'failure',
      }),
    ).resolves.toMatchObject({
      'ip.login.1m': 11,
      'account.login.1m': 11,
      'ip.failures.1m': 11,
      'ip.uniqueAccounts.1m': 1,
      'visitor.uniqueAccounts.1m': 1,
      'ip.bucket.remaining': 9,
      replayed: false,
    });
    expect(redis.keys.every((key) => !key.includes('1.2.3.4'))).toBe(true);
  });

  it('marks a duplicate request as replayed', async () => {
    const redis = fakeRedis();
    redis.set = async () => null;
    const store = createRedisFeatureStore(redis);
    await expect(
      store.collect({ tenantId: 'acme', eventType: 'login', requestId: 'r1', ip: '1.2.3.4' }),
    ).resolves.toMatchObject({ replayed: true });
  });

  it('exports the atomic Lua scripts for operational inspection', () => {
    expect(slidingWindowLua).toContain('ZREMRANGEBYSCORE');
    expect(tokenBucketLua).toContain('HMSET');
  });

  it('opens its circuit after repeated Redis failures', async () => {
    const redis = fakeRedis();
    redis.set = async () => {
      throw new Error('unavailable');
    };
    const store = createRedisFeatureStore(redis, {
      retryBudget: 0,
      circuitBreaker: { failureThreshold: 2, resetMs: 60_000 },
    });
    const event = { tenantId: 'acme', eventType: 'login', requestId: 'r1', ip: '1.2.3.4' };
    await expect(store.collect(event)).rejects.toThrow('Redis feature collection failed');
    await expect(store.collect({ ...event, requestId: 'r2' })).rejects.toThrow(
      'Redis circuit is open',
    );
    await expect(store.collect({ ...event, requestId: 'r3' })).rejects.toThrow(
      'Redis circuit is open',
    );
  });

  it('normalizes IPv4 and IPv6 network prefixes', () => {
    expect(ipPrefix('203.0.113.42')).toBe('203.0.113.0/24');
    expect(ipPrefix('2001:db8:85a3::8a2e:370:7334')).toBe('2001:0db8:85a3:0000::/56');
  });
});
