import { createHmac, randomUUID } from 'node:crypto';
import helmet from '@fastify/helmet';
import Fastify from 'fastify';
import { z } from 'zod';
import {
  createDegradedDecision,
  createOverrideDecision,
  createRiskEngine,
  isInRollout,
  riskEventSchema,
  type FeatureStore,
  type RiskDecision,
} from '@risk-gateway/core';
import type {
  ApiKeyRole,
  PostgresConfigStore,
  Principal,
  WebhookEvent,
} from '@risk-gateway/config';
import type { RiskRule } from '@risk-gateway/core';
import type { InvestigationStore } from '@risk-gateway/clickhouse';
import { RedisFeatureStoreError } from '@risk-gateway/redis';
import type { ApiKeyRateLimiter } from '@risk-gateway/redis';
import { deriveWebhookSecret, type DeliveryHistory } from './webhooks.js';
import { createMetrics } from './metrics.js';
import {
  apiKeyBodySchema,
  apiKeyPatchSchema,
  auditQuerySchema,
  decisionParamsSchema,
  decisionSearchSchema,
  idParamsSchema,
  limitSchema,
  parseInput,
  policyBodySchema,
  reviewBodySchema,
  reviewQueueQuerySchema,
  ruleVersionBodySchema,
  riskListBodySchema,
  riskListParamsSchema,
  riskListQuerySchema,
  rolloutBodySchema,
  summaryQuerySchema,
  tenantParamsSchema,
  versionParamsSchema,
  webhookBodySchema,
  webhookEnabledBodySchema,
} from './validation.js';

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
    | 'policy'
    | 'setPolicy'
    | 'addRiskListEntry'
    | 'matchRiskList'
    | 'addReview'
    | 'listReviews'
    | 'listAuditRecords'
    | 'listRiskListEntries'
    | 'removeRiskListEntry'
    | 'listApiKeys'
    | 'createApiKey'
    | 'revokeApiKey'
    | 'rollout'
    | 'ruleVersion'
    | 'setRollout'
    | 'clearRollout'
    | 'listWebhooks'
    | 'createWebhook'
    | 'setWebhookEnabled'
    | 'markApiKeyUsed'
  >;
  featureStore: FeatureStore;
  analytics?: AnalyticsWriter;
  analyticsOutbox?: AnalyticsWriter;
  investigations?: InvestigationStore;
  failurePolicy?: 'fail_open' | 'fail_closed';
  identifierHash?: (value: string) => string;
  rateLimiter?: ApiKeyRateLimiter;
  rolloutHashSecret?: string;
  webhookSigningSecret?: string;
  metrics?: {
    exposure: 'private' | 'token' | 'public' | 'disabled';
    token?: string;
  };
  rateLimits?: Partial<{
    evaluationTenantPerMinute: number;
    analyticsPerMinute: number;
    managementPerMinute: number;
    keyCreationPerMinute: number;
  }>;
  deliveries?: {
    enqueue(
      tenantId: string,
      eventType: WebhookEvent,
      eventId: string,
      payload: unknown,
    ): Promise<void>;
    list(tenantId: string, limit?: number): Promise<DeliveryHistory[]>;
    retryNow(tenantId: string, id: string): Promise<boolean>;
  };
}

export function buildServer(dependencies: ServerDependencies) {
  const app = Fastify({
    bodyLimit: 64 * 1024,
    trustProxy: false,
    logger: {
      redact: [
        'req.headers.x-api-key',
        'req.body.ip',
        'req.body.accountId',
        'req.body.visitorId',
        'req.body.requestId',
        'req.body.secret',
        'res.body.key',
      ],
    },
  });
  void app.register(helmet, { contentSecurityPolicy: false });
  const metrics = createMetrics();
  const rateLimits = {
    evaluationTenantPerMinute: dependencies.rateLimits?.evaluationTenantPerMinute ?? 6_000,
    analyticsPerMinute: dependencies.rateLimits?.analyticsPerMinute ?? 120,
    managementPerMinute: dependencies.rateLimits?.managementPerMinute ?? 60,
    keyCreationPerMinute: dependencies.rateLimits?.keyCreationPerMinute ?? 10,
  };
  const invalid = (reply: { code(status: number): { send(value: unknown): unknown } }) =>
    reply.code(400).send({ error: 'invalid_request' });
  app.addHook('onResponse', async (request, reply) => {
    if (request.url.startsWith('/v1/tenants/'))
      metrics.recordManagement(request.routeOptions.url ?? 'tenant_api', reply.statusCode);
  });
  const metricsAccess = dependencies.metrics ?? { exposure: 'private' as const };
  const live = async () => ({ status: 'ok' });
  const ready = async () => ({ status: 'ready' });
  app.get('/health', live);
  app.get('/ready', ready);
  app.get('/health/live', live);
  app.get('/health/ready', ready);
  app.get('/metrics', async (request, reply) => {
    if (metricsAccess.exposure === 'disabled') return reply.code(404).send({ error: 'not_found' });
    if (
      metricsAccess.exposure === 'token' &&
      request.headers.authorization !== `Bearer ${metricsAccess.token}`
    )
      return reply.code(401).send({ error: 'unauthorized' });
    if (metricsAccess.exposure === 'private' && !['127.0.0.1', '::1'].includes(request.ip))
      return reply.code(404).send({ error: 'not_found' });
    reply.header('content-type', metrics.registry.contentType);
    return metrics.registry.metrics();
  });
  class RateLimitError extends Error {
    constructor(
      readonly retryAfterSeconds: number,
      readonly dependencyUnavailable = false,
    ) {
      super(dependencyUnavailable ? 'rate_limit_dependency_unavailable' : 'rate_limited');
    }
  }
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof RateLimitError)
      return reply
        .header('retry-after', String(error.retryAfterSeconds))
        .code(error.dependencyUnavailable ? 503 : 429)
        .send({ error: error.message });
    return reply.code(500).send({ error: 'internal_error' });
  });
  const enforceRateLimit = async (
    principal: Principal,
    scope: 'evaluation' | 'analytics' | 'management' | 'key_creation',
  ) => {
    if (!dependencies.rateLimiter) return;
    const tenantLimit =
      scope === 'evaluation'
        ? rateLimits.evaluationTenantPerMinute
        : scope === 'analytics'
          ? rateLimits.analyticsPerMinute
          : scope === 'key_creation'
            ? rateLimits.keyCreationPerMinute
            : rateLimits.managementPerMinute;
    try {
      const tenant = await dependencies.rateLimiter.consume(
        principal.tenantId,
        'tenant',
        tenantLimit,
        scope,
      );
      if (!tenant.allowed) throw new RateLimitError(tenant.retryAfterSeconds);
      if (scope === 'evaluation' && principal.rateLimitPerMinute) {
        const key = await dependencies.rateLimiter.consume(
          principal.tenantId,
          principal.keyId,
          principal.rateLimitPerMinute,
          scope,
        );
        if (!key.allowed) throw new RateLimitError(key.retryAfterSeconds);
      }
    } catch (error) {
      if (error instanceof RateLimitError) throw error;
      if (scope === 'evaluation') return;
      throw new RateLimitError(1, true);
    }
  };
  const authorize = async (
    request: { headers: { [key: string]: string | string[] | undefined } },
    tenantId: string,
    required: ApiKeyRole,
    scope: 'analytics' | 'management' | 'key_creation' = 'management',
  ): Promise<Principal | undefined> => {
    const apiKey = request.headers['x-api-key'];
    if (typeof apiKey !== 'string') return undefined;
    const principal = await dependencies.configStore.authenticate(apiKey);
    if (!principal || principal.tenantId !== tenantId) return undefined;
    await enforceRateLimit(principal, scope);
    void dependencies.configStore.markApiKeyUsed(principal.keyId);
    const ranks: Record<ApiKeyRole, number> = { viewer: 1, analyst: 2, admin: 3 };
    return ranks[principal.role] >= ranks[required] ? principal : undefined;
  };
  app.post('/v1/risk/evaluate', async (request, reply) => {
    const apiKey = request.headers['x-api-key'];
    if (typeof apiKey !== 'string') return reply.code(401).send({ error: 'missing_api_key' });
    const principal = await dependencies.configStore.authenticate(apiKey);
    if (!principal) return reply.code(401).send({ error: 'invalid_api_key' });
    void dependencies.configStore.markApiKeyUsed(principal.keyId);
    await enforceRateLimit(principal, 'evaluation');
    const parsed = riskEventSchema.safeParse(request.body);
    if (!parsed.success)
      return reply.code(400).send({ error: 'invalid_event', details: parsed.error.flatten() });
    if (parsed.data.tenantId !== principal.tenantId)
      return reply.code(403).send({ error: 'tenant_mismatch' });
    const config = await dependencies.configStore.activeConfig(principal.tenantId);
    if (!config) return reply.code(404).send({ error: 'tenant_configuration_not_found' });
    const rollout = await dependencies.configStore.rollout(principal.tenantId);
    const candidate =
      rollout && (!rollout.startsAt || new Date(rollout.startsAt) <= new Date())
        ? await dependencies.configStore.ruleVersion(principal.tenantId, rollout.version)
        : undefined;
    const rolloutSubject = parsed.data.accountId ?? parsed.data.visitorId;
    const rolloutLive =
      candidate &&
      rollout &&
      rolloutSubject &&
      isInRollout(
        `${principal.tenantId}|${candidate.ruleVersion}|${rolloutSubject}`,
        rollout.percentage,
        dependencies.rolloutHashSecret ?? 'development-rollout-secret',
      );
    const engine = createRiskEngine({
      featureStore: dependencies.featureStore,
      rules: rolloutLive ? candidate.rules : config.rules,
      ruleVersion: rolloutLive ? candidate.ruleVersion : config.ruleVersion,
      shadowRules: candidate ? (rolloutLive ? config.rules : candidate.rules) : undefined,
    });
    const hash = dependencies.identifierHash ?? ((value: string) => value);
    const listMatch = await dependencies.configStore.matchRiskList(principal.tenantId, {
      ip: hash(parsed.data.ip),
      account: parsed.data.accountId && hash(parsed.data.accountId),
      visitor: parsed.data.visitorId && hash(parsed.data.visitorId),
      request: hash(parsed.data.requestId),
    });
    let decision: RiskDecision;
    if (listMatch)
      decision = createOverrideDecision(
        listMatch === 'block' ? 'block' : 'allow',
        `${listMatch}list_match`,
        config.ruleVersion,
      );
    else
      try {
        decision = await engine.evaluate(parsed.data);
      } catch (error) {
        if (!(error instanceof RedisFeatureStoreError)) throw error;
        const policy = await dependencies.configStore.policy(principal.tenantId);
        decision = createDegradedDecision(
          policy.redisFailurePolicy ?? dependencies.failurePolicy ?? 'fail_open',
          'redis',
          config.ruleVersion,
        );
      }
    metrics.record(decision);
    if (dependencies.analyticsOutbox)
      await dependencies.analyticsOutbox.write(parsed.data, decision);
    else if (dependencies.analytics)
      void dependencies.analytics
        .write(parsed.data, decision)
        .catch((error: unknown) => request.log.warn({ error }, 'analytics_write_failed'));
    const eventType: WebhookEvent | undefined =
      decision.decision === 'block'
        ? 'decision.blocked'
        : decision.degraded
          ? 'decision.degraded'
          : undefined;
    if (eventType && dependencies.deliveries)
      void dependencies.deliveries
        .enqueue(principal.tenantId, eventType, decision.decisionId, {
          id: decision.decisionId,
          type: eventType,
          tenantId: principal.tenantId,
          decision,
        })
        .catch((error: unknown) => request.log.warn({ error }, 'webhook_enqueue_failed'));
    return reply.send(decision);
  });
  app.get('/v1/tenants/:tenantId/decisions', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const query = parseInput(decisionSearchSchema, request.query);
    if ('error' in params || 'error' in query) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer', 'analytics')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.investigations)
      return reply.code(503).send({ error: 'analytics_unavailable' });
    const hash = dependencies.identifierHash ?? ((value: string) => value);
    return dependencies.investigations.search({
      tenantId,
      limit: query.value.limit,
      cursor: query.value.cursor,
      from: query.value.from,
      to: query.value.to,
      decision: query.value.decision,
      ruleVersion: query.value.ruleVersion,
      degraded: query.value.degraded === undefined ? undefined : query.value.degraded === 'true',
      identifierHashes: {
        ipHash: query.value.ip && hash(query.value.ip),
        accountIdHash: query.value.accountId && hash(query.value.accountId),
        visitorIdHash: query.value.visitorId && hash(query.value.visitorId),
        requestIdHash: query.value.requestId && hash(query.value.requestId),
      },
    });
  });
  app.get('/v1/tenants/:tenantId/analytics/summary', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const query = parseInput(summaryQuerySchema, request.query);
    if ('error' in params || 'error' in query) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer', 'analytics')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.investigations)
      return reply.code(503).send({ error: 'analytics_unavailable' });
    return dependencies.investigations.summary({
      tenantId,
      from: query.value.from,
      to: query.value.to,
      bucket: query.value.bucket,
    });
  });
  app.get('/v1/tenants/:tenantId/review-queue', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const query = parseInput(reviewQueueQuerySchema, request.query);
    if ('error' in params || 'error' in query) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer', 'analytics')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.investigations)
      return reply.code(503).send({ error: 'analytics_unavailable' });
    const [events, reviews] = await Promise.all([
      dependencies.investigations.search({
        tenantId,
        limit: query.value.limit,
      }),
      dependencies.configStore.listReviews(tenantId),
    ]);
    const reviewed = new Set(reviews.map((review) => review.decisionId));
    return events.items.filter(
      (event) =>
        !reviewed.has(event.decisionId) &&
        ['challenge', 'block'].includes(event.decision) &&
        event.riskScore >= query.value.minRiskScore,
    );
  });
  app.get('/v1/tenants/:tenantId/rule-versions', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listRuleVersions(tenantId);
  });
  app.get('/v1/tenants/:tenantId/rule-rollout', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return { rollout: await dependencies.configStore.rollout(tenantId) };
  });
  app.put('/v1/tenants/:tenantId/rule-rollout', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const body = parseInput(rolloutBodySchema, request.body);
    if ('error' in params || 'error' in body) return invalid(reply);
    const tenantId = params.value.tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    if (!(await dependencies.configStore.ruleVersion(tenantId, body.value.version)))
      return reply.code(404).send({ error: 'rule_version_not_found' });
    await dependencies.configStore.setRollout(tenantId, body.value, principal.role);
    return body.value;
  });
  app.delete('/v1/tenants/:tenantId/rule-rollout', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const tenantId = params.value.tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.clearRollout(tenantId, principal.role);
    return reply.code(204).send();
  });
  app.get('/v1/tenants/:tenantId/webhooks', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listWebhooks(tenantId);
  });
  app.post('/v1/tenants/:tenantId/webhooks', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const body = parseInput(webhookBodySchema, request.body);
    if ('error' in params || 'error' in body) return invalid(reply);
    const tenantId = params.value.tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    const supported = ['decision.blocked', 'decision.degraded', 'review.created'];
    try {
      const destination = new URL(body.value.url);
      if (
        !principal ||
        !destination ||
        destination.protocol !== 'https:' ||
        /(^localhost$|^127\.|^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[0-1])\.)/.test(
          destination.hostname,
        ) ||
        body.value.events.some((event) => !supported.includes(event))
      )
        return invalid(reply);
      const endpoint = await dependencies.configStore.createWebhook(
        tenantId,
        destination.toString(),
        'derived',
        body.value.events,
        principal.keyId,
      );
      return reply.code(201).send({
        ...endpoint,
        signingSecret: deriveWebhookSecret(
          endpoint.id,
          dependencies.webhookSigningSecret ?? 'development-webhook-signing-secret',
        ),
      });
    } catch {
      return reply.code(400).send({ error: 'invalid_webhook' });
    }
  });
  app.patch('/v1/tenants/:tenantId/webhooks/:id', async (request, reply) => {
    const params = parseInput(idParamsSchema, request.params);
    const body = parseInput(webhookEnabledBodySchema, request.body);
    if ('error' in params || 'error' in body) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    if (
      !(await dependencies.configStore.setWebhookEnabled(
        params.value.tenantId,
        params.value.id,
        body.value.enabled,
        principal.role,
      ))
    )
      return reply.code(404).send({ error: 'webhook_not_found' });
    return { id: params.value.id, enabled: body.value.enabled };
  });
  app.get('/v1/tenants/:tenantId/audit-records', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const query = parseInput(auditQuerySchema, request.query);
    if ('error' in params || 'error' in query) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listAuditRecords(
      tenantId,
      query.value.limit,
      query.value.before,
    );
  });
  app.post('/v1/tenants/:tenantId/rule-versions', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const body = parseInput(ruleVersionBodySchema, request.body);
    if ('error' in params || 'error' in body) return invalid(reply);
    const tenantId = params.value.tenantId;
    const principal = await authorize(request, tenantId, 'analyst');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.createRuleVersion(
      tenantId,
      body.value.version,
      body.value.rules as RiskRule[],
      principal.role,
    );
    return reply.code(201).send({ version: body.value.version, state: 'draft' });
  });
  app.post('/v1/tenants/:tenantId/rule-versions/:version/shadow', async (request, reply) => {
    const params = parseInput(versionParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'analyst');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.setShadowVersion(
      params.value.tenantId,
      params.value.version,
      principal.role,
    );
    return { version: params.value.version, state: 'shadow' };
  });
  app.post('/v1/tenants/:tenantId/rule-versions/:version/activate', async (request, reply) => {
    const params = parseInput(versionParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.activateRuleVersion(
      params.value.tenantId,
      params.value.version,
      principal.role,
    );
    return { version: params.value.version, state: 'active' };
  });
  app.post('/v1/tenants/:tenantId/rule-versions/:version/rollback', async (request, reply) => {
    const params = parseInput(versionParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.activateRuleVersion(
      params.value.tenantId,
      params.value.version,
      principal.role,
      'rule_version_rolled_back',
    );
    return { version: params.value.version, state: 'active' };
  });
  app.get('/v1/tenants/:tenantId/decision-policy', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.policy(tenantId);
  });
  app.put('/v1/tenants/:tenantId/decision-policy', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const policy = parseInput(policyBodySchema, request.body);
    if ('error' in params || 'error' in policy) return invalid(reply);
    const tenantId = params.value.tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.setPolicy(tenantId, policy.value, principal.role);
    return policy.value;
  });
  app.post('/v1/tenants/:tenantId/risk-lists/:kind', async (request, reply) => {
    const params = parseInput(riskListParamsSchema, request.params);
    const body = parseInput(riskListBodySchema, request.body);
    if ('error' in params || 'error' in body) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.addRiskListEntry(
      params.value.tenantId,
      params.value.kind,
      body.value.subjectType,
      (dependencies.identifierHash ?? ((value: string) => value))(body.value.value),
      principal.role,
    );
    return reply.code(201).send({ kind: params.value.kind, subjectType: body.value.subjectType });
  });
  app.get('/v1/tenants/:tenantId/risk-lists', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const query = parseInput(riskListQuerySchema, request.query);
    if ('error' in params || 'error' in query) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listRiskListEntries(tenantId, query.value.kind);
  });
  app.delete('/v1/tenants/:tenantId/risk-lists/:id', async (request, reply) => {
    const params = parseInput(idParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    if (
      !(await dependencies.configStore.removeRiskListEntry(
        params.value.tenantId,
        params.value.id,
        principal.role,
      ))
    )
      return reply.code(404).send({ error: 'risk_list_entry_not_found' });
    return reply.code(204).send();
  });
  app.get('/v1/tenants/:tenantId/api-keys', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'admin')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listApiKeys(tenantId);
  });
  app.post('/v1/tenants/:tenantId/api-keys', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const body = parseInput(apiKeyBodySchema, request.body);
    if ('error' in params || 'error' in body) return invalid(reply);
    const tenantId = params.value.tenantId;
    const principal = await authorize(request, tenantId, 'admin', 'key_creation');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    return reply
      .code(201)
      .send(
        await dependencies.configStore.createApiKey(
          tenantId,
          body.value.label,
          body.value.role,
          body.value.expiresAt,
          body.value.rateLimitPerMinute,
          principal.role,
        ),
      );
  });
  app.delete('/v1/tenants/:tenantId/api-keys/:id', async (request, reply) => {
    const params = parseInput(idParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    if (
      !(await dependencies.configStore.revokeApiKey(
        params.value.tenantId,
        params.value.id,
        principal.role,
      ))
    )
      return reply.code(404).send({ error: 'api_key_not_found' });
    return reply.code(204).send();
  });
  app.patch('/v1/tenants/:tenantId/api-keys/:id', async (request, reply) => {
    const params = parseInput(idParamsSchema, request.params);
    const body = parseInput(apiKeyPatchSchema, request.body);
    if ('error' in params || 'error' in body) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    const updater = dependencies.configStore as typeof dependencies.configStore & {
      updateApiKey?: (
        tenantId: string,
        id: string,
        changes: { expiresAt?: string | null; rateLimitPerMinute?: number | null },
        actor: string,
      ) => Promise<unknown>;
    };
    if (!updater.updateApiKey) return reply.code(503).send({ error: 'key_updates_unavailable' });
    const metadata = await updater.updateApiKey(
      params.value.tenantId,
      params.value.id,
      body.value,
      principal.role,
    );
    return metadata ? reply.send(metadata) : reply.code(404).send({ error: 'api_key_not_found' });
  });
  app.get('/v1/tenants/:tenantId/webhook-deliveries', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    const query = parseInput(z.object({ limit: limitSchema }).strict(), request.query);
    if ('error' in params || 'error' in query) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.deliveries) return reply.code(503).send({ error: 'delivery_unavailable' });
    return dependencies.deliveries.list(tenantId, query.value.limit);
  });
  app.post('/v1/tenants/:tenantId/webhook-deliveries/:id/retry', async (request, reply) => {
    const params = parseInput(idParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    if (!(await authorize(request, params.value.tenantId, 'admin')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.deliveries) return reply.code(503).send({ error: 'delivery_unavailable' });
    return (await dependencies.deliveries.retryNow(params.value.tenantId, params.value.id))
      ? { id: params.value.id, status: 'pending' }
      : reply.code(404).send({ error: 'delivery_not_found' });
  });
  app.get('/v1/tenants/:tenantId/reviews', async (request, reply) => {
    const params = parseInput(tenantParamsSchema, request.params);
    if ('error' in params) return invalid(reply);
    const tenantId = params.value.tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listReviews(tenantId);
  });
  app.post('/v1/tenants/:tenantId/decisions/:decisionId/reviews', async (request, reply) => {
    const params = parseInput(decisionParamsSchema, request.params);
    const body = parseInput(reviewBodySchema, request.body);
    if ('error' in params || 'error' in body) return invalid(reply);
    const principal = await authorize(request, params.value.tenantId, 'analyst');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.addReview(params.value.tenantId, {
      decisionId: params.value.decisionId,
      outcome: body.value.outcome,
      note: body.value.note,
      reviewer: principal.role,
    });
    if (dependencies.deliveries)
      void dependencies.deliveries
        .enqueue(params.value.tenantId, 'review.created', randomUUID(), {
          id: params.value.decisionId,
          type: 'review.created',
          tenantId: params.value.tenantId,
          review: {
            decisionId: params.value.decisionId,
            outcome: body.value.outcome,
            note: body.value.note,
          },
        })
        .catch((error: unknown) => request.log.warn({ error }, 'webhook_enqueue_failed'));
    return reply
      .code(201)
      .send({ decisionId: params.value.decisionId, outcome: body.value.outcome });
  });
  return app;
}

export function hmacIdentifier(secret: string): (value: string) => string {
  return (value) => createHmac('sha256', secret).update(value).digest('hex');
}
