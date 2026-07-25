import { createClient } from 'redis';
import { Pool } from 'pg';
import {
  createDecisionEvent,
  createClickHouseInvestigationStore,
  createClickHouseWriter,
} from '@risk-gateway/clickhouse';
import { PostgresConfigStore } from '@risk-gateway/config';
import { createApiKeyRateLimiter, createRedisFeatureStore } from '@risk-gateway/redis';
import { buildServer, hmacIdentifier } from './server.js';
import { initializeTelemetry } from './telemetry.js';
import { PostgresWebhookDeliveryStore, processWebhookDelivery } from './webhooks.js';
import { PostgresDecisionOutbox, processDecisionOutbox } from './outbox.js';

await initializeTelemetry();

const redis = createClient({ url: process.env.REDIS_URL });
await redis.connect();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const secret = process.env.IP_HASH_SECRET;
if (!secret) throw new Error('IP_HASH_SECRET must be set');
const rolloutHashSecret = process.env.ROLLOUT_HASH_SECRET;
if (!rolloutHashSecret) throw new Error('ROLLOUT_HASH_SECRET must be set');
const webhookSigningSecret = process.env.WEBHOOK_SIGNING_SECRET;
if (!webhookSigningSecret) throw new Error('WEBHOOK_SIGNING_SECRET must be set');
const analyticsWriter = createClickHouseWriter({
  url: process.env.CLICKHOUSE_URL ?? 'http://localhost:8123',
  ipHashSecret: secret,
  username: process.env.CLICKHOUSE_USER,
  password: process.env.CLICKHOUSE_PASSWORD,
});
const decisionOutbox = new PostgresDecisionOutbox(pool);
const app = buildServer({
  configStore: new PostgresConfigStore(pool),
  featureStore: createRedisFeatureStore(redis, {
    hashIdentifier: hmacIdentifier(secret),
    tokenBucket: { capacity: 30, refillPerSecond: 2 },
  }),
  analyticsOutbox: {
    write: async (event, decision) =>
      decisionOutbox.enqueue(createDecisionEvent(event, decision, secret)),
  },
  investigations: createClickHouseInvestigationStore({
    url: process.env.CLICKHOUSE_URL ?? 'http://localhost:8123',
    ipHashSecret: secret,
    username: process.env.CLICKHOUSE_USER,
    password: process.env.CLICKHOUSE_PASSWORD,
  }),
  identifierHash: hmacIdentifier(secret),
  rolloutHashSecret,
  webhookSigningSecret,
  rateLimiter: createApiKeyRateLimiter(redis),
  deliveries: new PostgresWebhookDeliveryStore(pool),
});
const deliveryStore = new PostgresWebhookDeliveryStore(pool);
let deliveryRunning = false;
const runDeliveryWorker = async () => {
  if (deliveryRunning) return;
  deliveryRunning = true;
  try {
    // Drain a bounded batch so an outage never starves the HTTP event loop.
    for (let i = 0; i < 25; i += 1) {
      if (!(await processWebhookDelivery(deliveryStore, globalThis.fetch, webhookSigningSecret)))
        break;
    }
  } catch (error) {
    app.log.warn({ error }, 'webhook_delivery_worker_failed');
  } finally {
    deliveryRunning = false;
  }
};
setInterval(() => void runDeliveryWorker(), 1_000).unref();
void runDeliveryWorker();
let analyticsRunning = false;
const runAnalyticsWorker = async () => {
  if (analyticsRunning) return;
  analyticsRunning = true;
  try {
    for (let i = 0; i < 25; i += 1) {
      if (!(await processDecisionOutbox(decisionOutbox, analyticsWriter))) break;
    }
  } catch (error) {
    app.log.warn({ error }, 'analytics_outbox_worker_failed');
  } finally {
    analyticsRunning = false;
  }
};
setInterval(() => void runAnalyticsWorker(), 1_000).unref();
void runAnalyticsWorker();
await app.listen({ port: Number(process.env.SERVER_PORT ?? 3000), host: '0.0.0.0' });
