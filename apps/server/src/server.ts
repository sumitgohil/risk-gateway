import { createHmac } from 'node:crypto';
import Fastify from 'fastify';
import {
  createDegradedDecision,
  createRiskEngine,
  riskEventSchema,
  type FeatureStore,
  type RiskDecision,
} from '@risk-gateway/core';
import type { PostgresConfigStore } from '@risk-gateway/config';
import { RedisFeatureStoreError } from '@risk-gateway/redis';
import { createMetrics } from './metrics.js';

export interface AnalyticsWriter {
  write(
    event: Parameters<FeatureStore['collect']>[0],
    decision: Awaited<ReturnType<ReturnType<typeof createRiskEngine>['evaluate']>>,
  ): Promise<void>;
}
export interface ServerDependencies {
  configStore: Pick<PostgresConfigStore, 'authenticate' | 'activeConfig'>;
  featureStore: FeatureStore;
  analytics?: AnalyticsWriter;
  failurePolicy?: 'fail_open' | 'fail_closed';
}

export function buildServer(dependencies: ServerDependencies) {
  const app = Fastify({ logger: true });
  const metrics = createMetrics();
  app.get('/health', async () => ({ status: 'ok' }));
  app.get('/ready', async () => ({ status: 'ready' }));
  app.get('/metrics', async (_request, reply) => {
    reply.header('content-type', metrics.registry.contentType);
    return metrics.registry.metrics();
  });
  app.post('/v1/risk/evaluate', async (request, reply) => {
    const apiKey = request.headers['x-api-key'];
    if (typeof apiKey !== 'string') return reply.code(401).send({ error: 'missing_api_key' });
    const authenticatedTenant = await dependencies.configStore.authenticate(apiKey);
    if (!authenticatedTenant) return reply.code(401).send({ error: 'invalid_api_key' });
    const parsed = riskEventSchema.safeParse(request.body);
    if (!parsed.success)
      return reply.code(400).send({ error: 'invalid_event', details: parsed.error.flatten() });
    if (parsed.data.tenantId !== authenticatedTenant)
      return reply.code(403).send({ error: 'tenant_mismatch' });
    const config = await dependencies.configStore.activeConfig(authenticatedTenant);
    if (!config) return reply.code(404).send({ error: 'tenant_configuration_not_found' });
    const engine = createRiskEngine({
      featureStore: dependencies.featureStore,
      rules: config.rules,
      ruleVersion: config.ruleVersion,
    });
    let decision: RiskDecision;
    try {
      decision = await engine.evaluate(parsed.data);
    } catch (error) {
      if (!(error instanceof RedisFeatureStoreError)) throw error;
      decision = createDegradedDecision(
        dependencies.failurePolicy ?? 'fail_open',
        'redis',
        config.ruleVersion,
      );
    }
    metrics.record(decision);
    if (dependencies.analytics)
      void dependencies.analytics
        .write(parsed.data, decision)
        .catch((error: unknown) => request.log.warn({ error }, 'analytics_write_failed'));
    return reply.send(decision);
  });
  return app;
}

export function hmacIdentifier(secret: string): (value: string) => string {
  return (value) => createHmac('sha256', secret).update(value).digest('hex');
}
