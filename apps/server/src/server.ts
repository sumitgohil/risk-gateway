import { createHmac } from 'node:crypto';
import Fastify from 'fastify';
import {
  createDegradedDecision,
  createRiskEngine,
  riskEventSchema,
  type FeatureStore,
  type RiskDecision,
} from '@risk-gateway/core';
import type { ApiKeyRole, PostgresConfigStore, Principal } from '@risk-gateway/config';
import type { RiskRule } from '@risk-gateway/core';
import { RedisFeatureStoreError } from '@risk-gateway/redis';
import { createMetrics } from './metrics.js';

export interface AnalyticsWriter {
  write(
    event: Parameters<FeatureStore['collect']>[0],
    decision: Awaited<ReturnType<ReturnType<typeof createRiskEngine>['evaluate']>>,
  ): Promise<void>;
}
export interface ServerDependencies {
  configStore: Pick<
    PostgresConfigStore,
    | 'authenticate'
    | 'activeConfig'
    | 'listRuleVersions'
    | 'createRuleVersion'
    | 'setShadowVersion'
    | 'activateRuleVersion'
  >;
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
  const authorize = async (
    request: { headers: { [key: string]: string | string[] | undefined } },
    tenantId: string,
    required: ApiKeyRole,
  ): Promise<Principal | undefined> => {
    const apiKey = request.headers['x-api-key'];
    if (typeof apiKey !== 'string') return undefined;
    const principal = await dependencies.configStore.authenticate(apiKey);
    if (!principal || principal.tenantId !== tenantId) return undefined;
    const ranks: Record<ApiKeyRole, number> = { viewer: 1, analyst: 2, admin: 3 };
    return ranks[principal.role] >= ranks[required] ? principal : undefined;
  };
  app.post('/v1/risk/evaluate', async (request, reply) => {
    const apiKey = request.headers['x-api-key'];
    if (typeof apiKey !== 'string') return reply.code(401).send({ error: 'missing_api_key' });
    const principal = await dependencies.configStore.authenticate(apiKey);
    if (!principal) return reply.code(401).send({ error: 'invalid_api_key' });
    const parsed = riskEventSchema.safeParse(request.body);
    if (!parsed.success)
      return reply.code(400).send({ error: 'invalid_event', details: parsed.error.flatten() });
    if (parsed.data.tenantId !== principal.tenantId)
      return reply.code(403).send({ error: 'tenant_mismatch' });
    const config = await dependencies.configStore.activeConfig(principal.tenantId);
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
  app.get('/v1/tenants/:tenantId/rule-versions', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listRuleVersions(tenantId);
  });
  app.post('/v1/tenants/:tenantId/rule-versions', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    const principal = await authorize(request, tenantId, 'analyst');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    const body = request.body as { version?: string; rules?: RiskRule[] };
    if (!body?.version || !Array.isArray(body.rules))
      return reply.code(400).send({ error: 'invalid_rule_version' });
    await dependencies.configStore.createRuleVersion(
      tenantId,
      body.version,
      body.rules,
      principal.role,
    );
    return reply.code(201).send({ version: body.version, state: 'draft' });
  });
  app.post('/v1/tenants/:tenantId/rule-versions/:version/shadow', async (request, reply) => {
    const params = request.params as { tenantId: string; version: string };
    const principal = await authorize(request, params.tenantId, 'analyst');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.setShadowVersion(
      params.tenantId,
      params.version,
      principal.role,
    );
    return { version: params.version, state: 'shadow' };
  });
  app.post('/v1/tenants/:tenantId/rule-versions/:version/activate', async (request, reply) => {
    const params = request.params as { tenantId: string; version: string };
    const principal = await authorize(request, params.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.activateRuleVersion(
      params.tenantId,
      params.version,
      principal.role,
    );
    return { version: params.version, state: 'active' };
  });
  app.post('/v1/tenants/:tenantId/rule-versions/:version/rollback', async (request, reply) => {
    const params = request.params as { tenantId: string; version: string };
    const principal = await authorize(request, params.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.activateRuleVersion(
      params.tenantId,
      params.version,
      principal.role,
      'rule_version_rolled_back',
    );
    return { version: params.version, state: 'active' };
  });
  return app;
}

export function hmacIdentifier(secret: string): (value: string) => string {
  return (value) => createHmac('sha256', secret).update(value).digest('hex');
}
