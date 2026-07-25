import { createClient } from 'redis';
import { Pool } from 'pg';
import {
  createClickHouseInvestigationStore,
  createClickHouseWriter,
} from '@risk-gateway/clickhouse';
import { PostgresConfigStore } from '@risk-gateway/config';
import { createRedisFeatureStore } from '@risk-gateway/redis';
import { buildServer, hmacIdentifier } from './server.js';
import { initializeTelemetry } from './telemetry.js';
import { processWebhookDelivery } from './webhooks.js';

await initializeTelemetry();

const redis = createClient({ url: process.env.REDIS_URL });
await redis.connect();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const secret = process.env.IP_HASH_SECRET;
if (!secret) throw new Error('IP_HASH_SECRET must be set');
const app = buildServer({
  configStore: new PostgresConfigStore(pool),
  featureStore: createRedisFeatureStore(redis, {
    hashIdentifier: hmacIdentifier(secret),
    tokenBucket: { capacity: 30, refillPerSecond: 2 },
  }),
  analytics: createClickHouseWriter({
    url: process.env.CLICKHOUSE_URL ?? 'http://localhost:8123',
    ipHashSecret: secret,
    username: process.env.CLICKHOUSE_USER,
    password: process.env.CLICKHOUSE_PASSWORD,
  }),
  investigations: createClickHouseInvestigationStore({
    url: process.env.CLICKHOUSE_URL ?? 'http://localhost:8123',
    ipHashSecret: secret,
    username: process.env.CLICKHOUSE_USER,
    password: process.env.CLICKHOUSE_PASSWORD,
  }),
  identifierHash: hmacIdentifier(secret),
});
await app.listen({ port: Number(process.env.SERVER_PORT ?? 3000), host: '0.0.0.0' });
