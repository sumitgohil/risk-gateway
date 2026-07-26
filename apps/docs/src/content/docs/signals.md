---
title: Signals & Feature Store
description: Complete specification of real-time signals, Redis key schemas, Lua scripts, and storage resilience.
---

The `@risk-gateway/redis` package provides an atomic, low-latency Feature Store that collects behavioral signals in real time during live traffic evaluation.

---

## 📊 Automatic Signals Reference

When `featureStore.collect(event)` is invoked, Redis calculates the following signals in parallel:

| Signal Key                  |  Type   | Description                                                                                                      |
| :-------------------------- | :-----: | :--------------------------------------------------------------------------------------------------------------- |
| `ip.<eventType>.1m`         | number  | Count of requests from this IP for the event type in the last **1 minute** (Sliding Window).                     |
| `ip.<eventType>.1h`         | number  | Count of requests from this IP for the event type in the last **1 hour** (Sliding Window).                       |
| `ipPrefix.<eventType>.1h`   | number  | Count of requests from the IP's **subnet prefix** (`/24` for IPv4, `/56` for IPv6) in the last **1 hour**.       |
| `ip.<eventType>.fixed1m`    | number  | Count of requests in the current **fixed 1-minute bucket**.                                                      |
| `account.<eventType>.1m`    | number  | Count of requests targeting the same `accountId` in the last **1 minute** (populated if `accountId` is present). |
| `ip.failures.1m`            | number  | Count of failed requests (`outcome === "failure"`) from this IP in the last **1 minute**.                        |
| `ip.uniqueAccounts.1m`      | number  | Number of **distinct account IDs** targeted by this IP in the last **1 minute** (Set cardinality).               |
| `visitor.uniqueAccounts.1m` | number  | Number of **distinct account IDs** targeted by this `visitorId` token in the last **1 minute**.                  |
| `ip.bucket.remaining`       | number  | Remaining tokens in the IP's token bucket (populated if `tokenBucket` is configured).                            |
| `replayed`                  | boolean | `true` if `requestId` was seen within the replay TTL window (`SET ... NX PX`).                                   |

---

## 🔑 Redis Key Naming Schemas

All Redis keys are scoped by prefix (default `risk-gateway:v1`) and tenant hash to isolate tenant data:

```text
risk-gateway:v1:<tenantHash>:ip:<ipHash>:<eventType>:1m
risk-gateway:v1:<tenantHash>:ip:<ipHash>:<eventType>:1h
risk-gateway:v1:<tenantHash>:prefix:<prefixHash>:<eventType>:1h
risk-gateway:v1:<tenantHash>:fixed:<ipHash>:<eventType>:<bucketId>
risk-gateway:v1:<tenantHash>:account:<accountHash>:<eventType>
risk-gateway:v1:<tenantHash>:ip-accounts:<ipHash>
risk-gateway:v1:<tenantHash>:visitor-accounts:<visitorHash>
risk-gateway:v1:<tenantHash>:request:<requestHash>
risk-gateway:v1:<tenantHash>:bucket:<ipHash>
risk-gateway:v1:rate-limit:<tenantId>:<keyId>
```

---

## 🧮 Atomic Lua Script Mechanics

To guarantee race-condition-free counting under extreme concurrency, Risk Gateway executes atomic Lua scripts directly on the Redis engine:

### 1. Sliding Window (`slidingWindowLua`)

Uses Redis Sorted Sets (`ZSET`). Scores are epoch timestamps in milliseconds.

```lua
local key, now, window, member = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), ARGV[3]
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
redis.call('ZADD', key, now, member)
local count = redis.call('ZCARD', key)
redis.call('PEXPIRE', key, window)
return count
```

### 2. Token Bucket Rate Limiter (`tokenBucketLua`)

Refills tokens dynamically based on elapsed time:

```lua
local key, now, capacity, refill = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
local values = redis.call('HMGET', key, 'tokens', 'updatedAt')
local tokens = tonumber(values[1]) or capacity
local updatedAt = tonumber(values[2]) or now
tokens = math.min(capacity, tokens + ((now - updatedAt) / 1000) * refill)
if tokens >= 1 then tokens = tokens - 1 end
redis.call('HMSET', key, 'tokens', tokens, 'updatedAt', now)
redis.call('PEXPIRE', key, math.ceil((capacity / refill) * 2000))
return tokens
```

### 3. Fixed Window Counter (`fixedWindowLua`)

Simple atomic increment with expiration setting on initial creation:

```lua
local key, ttl = KEYS[1], tonumber(ARGV[1])
local count = redis.call('INCR', key)
if count == 1 then redis.call('PEXPIRE', key, ttl) end
return count
```

---

## 🌐 Subnet Prefix Normalization (`ipPrefix`)

To catch distributed credential stuffing attacks operating across IP blocks, raw IP addresses are mapped to subnet prefixes:

- **IPv4**: Aggregated into `/24` subnets (e.g. `203.0.113.45` ➔ `203.0.113.0/24`).
- **IPv6**: Aggregated into `/56` subnets (e.g. `2001:db8:85a3:8d3:1319:8a2e:370:7348` ➔ `2001:0db8:85a3:0800::/56`).

---

## 🛡️ Resilience & Circuit Breaker Options

When initializing `createRedisFeatureStore`, you can configure timeout budgets and circuit breakers to ensure Redis latency spikes never block application traffic:

```ts
import { createRedisFeatureStore } from '@risk-gateway/redis';

const featureStore = createRedisFeatureStore(redisClient, {
  prefix: 'risk-gateway:v1',
  windowMs: 60_000, // 1-minute window
  longWindowMs: 3_600_000, // 1-hour window
  fixedWindowMs: 60_000, // Fixed window size
  replayTtlMs: 300_000, // 5-minute request replay window
  timeoutMs: 75, // Max 75ms per Redis call
  retryBudget: 1, // Retry failed calls once
  circuitBreaker: {
    failureThreshold: 3, // Open circuit after 3 consecutive failures
    resetMs: 5_000, // Keep circuit open for 5 seconds
  },
});
```

### Circuit Breaker Behavior

- If Redis fails or times out 3 times consecutively, the circuit opens for 5 seconds.
- While open, `featureStore.collect()` throws a `RedisFeatureStoreError`.
- The core evaluation engine catches this error and triggers **Degraded Mode** (`fail_open` or `fail_closed`).
