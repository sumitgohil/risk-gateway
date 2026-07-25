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

export interface RedisCommands {
  eval(script: string, options: { keys: string[]; arguments: string[] }): Promise<unknown>;
  set(key: string, value: string, options: { NX: true; PX: number }): Promise<string | null>;
  sAdd(key: string, member: string): Promise<number>;
  sCard(key: string): Promise<number>;
  pExpire(key: string, milliseconds: number): Promise<number | boolean>;
}

export interface RedisFeatureStoreOptions {
  prefix?: string;
  windowMs?: number;
  replayTtlMs?: number;
  tokenBucket?: { capacity: number; refillPerSecond: number };
  hashIdentifier?: (value: string) => string;
}

export interface RedisFeatureStore extends FeatureStore {
  readonly scripts: { slidingWindow: string; tokenBucket: string };
}

export function createRedisFeatureStore(
  client: RedisCommands,
  options: RedisFeatureStoreOptions = {},
): RedisFeatureStore {
  const prefix = options.prefix ?? 'risk-gateway:v1';
  const windowMs = options.windowMs ?? 60_000;
  const replayTtlMs = options.replayTtlMs ?? 300_000;
  const hash = options.hashIdentifier ?? ((value: string) => value);
  const key = (...parts: string[]) => [prefix, ...parts.map(hash)].join(':');

  return {
    scripts: { slidingWindow: slidingWindowLua, tokenBucket: tokenBucketLua },
    async collect(event: RiskEvent): Promise<RiskFeatures> {
      const now = Date.now();
      const ip = hash(event.ip);
      const account = event.accountId ? hash(event.accountId) : undefined;
      const visitor = event.visitorId ? hash(event.visitorId) : undefined;
      const requestKey = key(event.tenantId, 'request', event.requestId);
      const replayResult = await client.set(requestKey, '1', { NX: true, PX: replayTtlMs });
      const requests: Array<Promise<unknown>> = [
        client.eval(slidingWindowLua, {
          keys: [key(event.tenantId, 'ip', ip, event.eventType)],
          arguments: [String(now), String(windowMs), event.requestId],
        }),
      ];
      if (account) {
        requests.push(
          client.eval(slidingWindowLua, {
            keys: [key(event.tenantId, 'account', account, event.eventType)],
            arguments: [String(now), String(windowMs), event.requestId],
          }),
        );
      }
      if (event.outcome === 'failure') {
        requests.push(
          client.eval(slidingWindowLua, {
            keys: [key(event.tenantId, 'ip', ip, 'failed')],
            arguments: [String(now), String(windowMs), event.requestId],
          }),
        );
      }
      if (account) {
        const setKey = key(event.tenantId, 'ip-accounts', ip);
        requests.push(
          client.sAdd(setKey, account).then(async () => {
            await client.pExpire(setKey, windowMs);
            return client.sCard(setKey);
          }),
        );
      }
      if (visitor && account) {
        const setKey = key(event.tenantId, 'visitor-accounts', visitor);
        requests.push(
          client.sAdd(setKey, account).then(async () => {
            await client.pExpire(setKey, windowMs);
            return client.sCard(setKey);
          }),
        );
      }
      if (options.tokenBucket) {
        requests.push(
          client.eval(tokenBucketLua, {
            keys: [key(event.tenantId, 'bucket', ip)],
            arguments: [
              String(now),
              String(options.tokenBucket.capacity),
              String(options.tokenBucket.refillPerSecond),
            ],
          }),
        );
      }
      const results = await Promise.all(requests);
      const [ipVelocity, ...remaining] = results;
      const features: RiskFeatures = {
        [`ip.${event.eventType}.1m`]: Number(ipVelocity),
        replayed: replayResult === null,
      };
      let index = 0;
      if (account) features[`account.${event.eventType}.1m`] = Number(remaining[index++]);
      if (event.outcome === 'failure') features['ip.failures.1m'] = Number(remaining[index++]);
      if (account) features['ip.uniqueAccounts.1m'] = Number(remaining[index++]);
      if (visitor && account) features['visitor.uniqueAccounts.1m'] = Number(remaining[index++]);
      if (options.tokenBucket) features['ip.bucket.remaining'] = Number(remaining[index]);
      return features;
    },
  };
}
