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
import { readEnvironment } from './environment.js';

const environment = readEnvironment(process.env);
await initializeTelemetry();

const redis = createClient({ url: environment.REDIS_URL });
await redis.connect();
const pool = new Pool({ connectionString: environment.DATABASE_URL });
const secret = environment.IP_HASH_SECRET;
const rolloutHashSecret = environment.ROLLOUT_HASH_SECRET;
const webhookSigningSecret = environment.WEBHOOK_SIGNING_SECRET;
const analyticsWriter = createClickHouseWriter({
  url: environment.CLICKHOUSE_URL,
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
    url: environment.CLICKHOUSE_URL,
    ipHashSecret: secret,
    username: process.env.CLICKHOUSE_USER,
    password: process.env.CLICKHOUSE_PASSWORD,
  }),
  identifierHash: hmacIdentifier(secret),
  rolloutHashSecret,
  webhookSigningSecret,
  metrics: { exposure: environment.METRICS_EXPOSURE, token: environment.METRICS_AUTH_TOKEN },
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
const deliveryTimer = setInterval(() => void runDeliveryWorker(), 1_000);
deliveryTimer.unref();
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
const analyticsTimer = setInterval(() => void runAnalyticsWorker(), 1_000);
analyticsTimer.unref();
void runAnalyticsWorker();
await app.listen({ port: Number(process.env.SERVER_PORT ?? 3000), host: '0.0.0.0' });

let shuttingDown = false;
const shutdown = async (signal: string) => {
  if (shuttingDown) return;
  shuttingDown = true;
  app.log.info({ signal }, 'server_shutdown_started');
  clearInterval(deliveryTimer);
  clearInterval(analyticsTimer);
  try {
    await app.close();
    await redis.quit();
    await pool.end();
    app.log.info({ signal }, 'server_shutdown_completed');
    process.exitCode = 0;
  } catch (error) {
    app.log.error({ error, signal }, 'server_shutdown_failed');
    process.exitCode = 1;
  }
};
process.once('SIGTERM', () => void shutdown('SIGTERM'));
process.once('SIGINT', () => void shutdown('SIGINT'));
