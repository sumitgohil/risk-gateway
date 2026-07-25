import type { FeatureStore, RiskEvent, RiskFeatures } from '@risk-gateway/core';

export const slidingWindowLua = `
local key, now, window, member = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), ARGV[3]
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
redis.call('ZADD', key, now, member)
local count = redis.call('ZCARD', key)
redis.call('PEXPIRE', key, window)
return count
`;

export const tokenBucketLua = `
local key, now, capacity, refill = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
local values = redis.call('HMGET', key, 'tokens', 'updatedAt')
local tokens = tonumber(values[1]) or capacity
local updatedAt = tonumber(values[2]) or now
tokens = math.min(capacity, tokens + ((now - updatedAt) / 1000) * refill)
if tokens >= 1 then tokens = tokens - 1 end
redis.call('HMSET', key, 'tokens', tokens, 'updatedAt', now)
redis.call('PEXPIRE', key, math.ceil((capacity / refill) * 2000))
return tokens
`;

export const fixedWindowLua = `
local key, ttl = KEYS[1], tonumber(ARGV[1])
local count = redis.call('INCR', key)
if count == 1 then redis.call('PEXPIRE', key, ttl) end
return count
`;

export interface RedisCommands {
  eval(script: string, options: { keys: string[]; arguments: string[] }): Promise<unknown>;
  set(key: string, value: string, options: { NX: true; PX: number }): Promise<string | null>;
  sAdd(key: string, member: string): Promise<number>;
  sCard(key: string): Promise<number>;
  pExpire(key: string, milliseconds: number): Promise<number | boolean>;
  ping?(): Promise<string>;
}

export interface RedisFeatureStoreOptions {
  prefix?: string;
  windowMs?: number;
  longWindowMs?: number;
  fixedWindowMs?: number;
  replayTtlMs?: number;
  tokenBucket?: { capacity: number; refillPerSecond: number };
  hashIdentifier?: (value: string) => string;
  timeoutMs?: number;
  retryBudget?: number;
  circuitBreaker?: { failureThreshold: number; resetMs: number };
}

export interface RedisFeatureStore extends FeatureStore {
  readonly scripts: { slidingWindow: string; tokenBucket: string; fixedWindow: string };
  health(): Promise<{ healthy: boolean; circuitOpen: boolean }>;
}

export interface ApiKeyRateLimiter {
  consume(
    tenantId: string,
    keyId: string,
    perMinute: number,
    scope?: 'evaluation' | 'analytics' | 'management' | 'key_creation' | 'authentication',
  ): Promise<{ allowed: boolean; retryAfterSeconds: number }>;
}

const apiKeyRateLimitLua = `
local key, now, capacity, refill = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
local values = redis.call('HMGET', key, 'tokens', 'updatedAt')
local tokens = tonumber(values[1]) or capacity
local updatedAt = tonumber(values[2]) or now
tokens = math.min(capacity, tokens + ((now - updatedAt) / 1000) * refill)
local allowed = 0
if tokens >= 1 then tokens = tokens - 1; allowed = 1 end
redis.call('HMSET', key, 'tokens', tokens, 'updatedAt', now)
redis.call('PEXPIRE', key, math.ceil((capacity / refill) * 2000))
return {allowed, tokens}
`;

/** Atomic Redis token bucket. A distinct key per tenant/key prevents cross-tenant interference. */
export function createApiKeyRateLimiter(
  client: RedisCommands,
  prefix = 'risk-gateway:v1',
): ApiKeyRateLimiter {
  return {
    async consume(tenantId, keyId, perMinute, scope = 'evaluation') {
      const raw = await client.eval(apiKeyRateLimitLua, {
        keys: [`${prefix}:rate-limit:${scope}:${tenantId}:${keyId}`],
        arguments: [String(Date.now()), String(perMinute), String(perMinute / 60)],
      });
      const values = raw as [number, number];
      const allowed = Number(values[0]) === 1;
      const tokens = Number(values[1]);
      return {
        allowed,
        retryAfterSeconds: Math.max(1, Math.ceil(Math.max(0, 1 - tokens) / (perMinute / 60))),
      };
    },
  };
}

export class RedisFeatureStoreError extends Error {
  constructor(
    readonly cause: unknown,
    readonly circuitOpen: boolean,
  ) {
    super(circuitOpen ? 'Redis circuit is open' : 'Redis feature collection failed');
  }
}

export function ipPrefix(ip: string): string {
  const parts = ip.split('.');
  if (parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part)))
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  const groups = ip.toLowerCase().split('::');
  if (groups.length > 2) return `${ip}/56`;
  const left = groups[0] ? groups[0].split(':').filter(Boolean) : [];
  const right = groups[1] ? groups[1].split(':').filter(Boolean) : [];
  const expanded = [
    ...left,
    ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'),
    ...right,
  ].map((group) => group.padStart(4, '0'));
  return `${expanded.slice(0, 3).join(':')}:${expanded[3]?.slice(0, 2)}00::/56`;
}

export function createRedisFeatureStore(
  client: RedisCommands,
  options: RedisFeatureStoreOptions = {},
): RedisFeatureStore {
  const prefix = options.prefix ?? 'risk-gateway:v1';
  const windowMs = options.windowMs ?? 60_000;
  const longWindowMs = options.longWindowMs ?? 3_600_000;
  const fixedWindowMs = options.fixedWindowMs ?? 60_000;
  const replayTtlMs = options.replayTtlMs ?? 300_000;
  const hash = options.hashIdentifier ?? ((value: string) => value);
  const key = (...parts: string[]) => [prefix, ...parts].join(':');
  const timeoutMs = options.timeoutMs ?? 75;
  const retryBudget = options.retryBudget ?? 1;
  const breaker = options.circuitBreaker ?? { failureThreshold: 3, resetMs: 5_000 };
  const tokenBucket = options.tokenBucket;
  let failures = 0;
  let circuitOpenedAt: number | undefined;

  const withTimeout = async <T>(operation: () => Promise<T>): Promise<T> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        operation(),
        new Promise<T>((_, reject) => {
          timer = setTimeout(() => reject(new Error('Redis operation timed out')), timeoutMs);
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  };
  const withRetry = async <T>(operation: () => Promise<T>): Promise<T> => {
    let lastError: unknown;
    for (let attempt = 0; attempt <= retryBudget; attempt += 1) {
      try {
        return await withTimeout(operation);
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError;
  };

  return {
    scripts: {
      slidingWindow: slidingWindowLua,
      tokenBucket: tokenBucketLua,
      fixedWindow: fixedWindowLua,
    },
    async health() {
      const open = circuitOpenedAt !== undefined && Date.now() - circuitOpenedAt < breaker.resetMs;
      if (open) return { healthy: false, circuitOpen: true };
      try {
        if (client.ping) await withTimeout(() => client.ping!());
        return { healthy: true, circuitOpen: false };
      } catch {
        return { healthy: false, circuitOpen: false };
      }
    },
    async collect(event: RiskEvent): Promise<RiskFeatures> {
      if (circuitOpenedAt !== undefined && Date.now() - circuitOpenedAt < breaker.resetMs)
        throw new RedisFeatureStoreError(undefined, true);
      try {
        const now = Date.now();
        const tenant = hash(event.tenantId);
        const ip = hash(event.ip);
        const prefixId = hash(ipPrefix(event.ip));
        const account = event.accountId ? hash(event.accountId) : undefined;
        const visitor = event.visitorId ? hash(event.visitorId) : undefined;
        const requestKey = key(tenant, 'request', hash(event.requestId));
        const replayResult = await withRetry(() =>
          client.set(requestKey, '1', { NX: true, PX: replayTtlMs }),
        );
        const requests: Array<Promise<unknown>> = [
          withRetry(() =>
            client.eval(slidingWindowLua, {
              keys: [key(tenant, 'ip', ip, event.eventType, '1m')],
              arguments: [String(now), String(windowMs), event.requestId],
            }),
          ),
          withRetry(() =>
            client.eval(slidingWindowLua, {
              keys: [key(tenant, 'ip', ip, event.eventType, '1h')],
              arguments: [String(now), String(longWindowMs), event.requestId],
            }),
          ),
          withRetry(() =>
            client.eval(slidingWindowLua, {
              keys: [key(tenant, 'prefix', prefixId, event.eventType, '1h')],
              arguments: [String(now), String(longWindowMs), event.requestId],
            }),
          ),
          withRetry(() =>
            client.eval(fixedWindowLua, {
              keys: [
                key(tenant, 'fixed', ip, event.eventType, String(Math.floor(now / fixedWindowMs))),
              ],
              arguments: [String(fixedWindowMs)],
            }),
          ),
        ];
        if (account) {
          requests.push(
            withRetry(() =>
              client.eval(slidingWindowLua, {
                keys: [key(tenant, 'account', account, event.eventType)],
                arguments: [String(now), String(windowMs), event.requestId],
              }),
            ),
          );
        }
        if (event.outcome === 'failure') {
          requests.push(
            withRetry(() =>
              client.eval(slidingWindowLua, {
                keys: [key(tenant, 'ip', ip, 'failed')],
                arguments: [String(now), String(windowMs), event.requestId],
              }),
            ),
          );
        }
        if (account) {
          const setKey = key(tenant, 'ip-accounts', ip);
          requests.push(
            withRetry(() => client.sAdd(setKey, account)).then(async () => {
              await withRetry(() => client.pExpire(setKey, windowMs));
              return withRetry(() => client.sCard(setKey));
            }),
          );
        }
        if (visitor && account) {
          const setKey = key(tenant, 'visitor-accounts', visitor);
          requests.push(
            withRetry(() => client.sAdd(setKey, account)).then(async () => {
              await withRetry(() => client.pExpire(setKey, windowMs));
              return withRetry(() => client.sCard(setKey));
            }),
          );
        }
        if (tokenBucket) {
          requests.push(
            withRetry(() =>
              client.eval(tokenBucketLua, {
                keys: [key(tenant, 'bucket', ip)],
                arguments: [
                  String(now),
                  String(tokenBucket.capacity),
                  String(tokenBucket.refillPerSecond),
                ],
              }),
            ),
          );
        }
        const results = await Promise.all(requests);
        const [ipVelocity, ipVelocity1h, prefixVelocity1h, fixedVelocity, ...remaining] = results;
        const features: RiskFeatures = {
          [`ip.${event.eventType}.1m`]: Number(ipVelocity),
          [`ip.${event.eventType}.1h`]: Number(ipVelocity1h),
          [`ipPrefix.${event.eventType}.1h`]: Number(prefixVelocity1h),
          [`ip.${event.eventType}.fixed1m`]: Number(fixedVelocity),
          replayed: replayResult === null,
        };
        let index = 0;
        if (account) features[`account.${event.eventType}.1m`] = Number(remaining[index++]);
        if (event.outcome === 'failure') features['ip.failures.1m'] = Number(remaining[index++]);
        if (account) features['ip.uniqueAccounts.1m'] = Number(remaining[index++]);
        if (visitor && account) features['visitor.uniqueAccounts.1m'] = Number(remaining[index++]);
        if (tokenBucket) features['ip.bucket.remaining'] = Number(remaining[index]);
        failures = 0;
        circuitOpenedAt = undefined;
        return features;
      } catch (error) {
        failures += 1;
        if (failures >= breaker.failureThreshold) circuitOpenedAt = Date.now();
        throw new RedisFeatureStoreError(error, circuitOpenedAt !== undefined);
      }
    },
  };
}
