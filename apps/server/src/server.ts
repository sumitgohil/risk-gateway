import { createHmac, randomUUID } from 'node:crypto';
import Fastify from 'fastify';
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
  RiskListKind,
  RiskSubjectType,
  ReviewOutcome,
  TenantDecisionPolicy,
  WebhookEvent,
} from '@risk-gateway/config';
import type { RiskRule } from '@risk-gateway/core';
import type { InvestigationStore } from '@risk-gateway/clickhouse';
import { RedisFeatureStoreError } from '@risk-gateway/redis';
import type { ApiKeyRateLimiter } from '@risk-gateway/redis';
import type { DeliveryHistory } from './webhooks.js';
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
  investigations?: InvestigationStore;
  failurePolicy?: 'fail_open' | 'fail_closed';
  identifierHash?: (value: string) => string;
  rateLimiter?: ApiKeyRateLimiter;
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
  const app = Fastify({ logger: true });
  const metrics = createMetrics();
  app.addHook('onResponse', async (request, reply) => {
    if (request.url.startsWith('/v1/tenants/'))
      metrics.recordManagement(request.routeOptions.url ?? 'tenant_api', reply.statusCode);
  });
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
    if (principal.rateLimitPerMinute && dependencies.rateLimiter) {
      const limit = await dependencies.rateLimiter.consume(
        principal.tenantId,
        principal.keyId,
        principal.rateLimitPerMinute,
      );
      if (!limit.allowed)
        return reply
          .header('retry-after', String(limit.retryAfterSeconds))
          .code(429)
          .send({ error: 'rate_limited' });
    }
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
    const rolloutLive =
      candidate &&
      rollout &&
      isInRollout(
        parsed.data.accountId ?? parsed.data.requestId,
        rollout.percentage,
        parsed.data.tenantId,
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
    if (dependencies.analytics)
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
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.investigations)
      return reply.code(503).send({ error: 'analytics_unavailable' });
    const query = request.query as Record<string, string | undefined>;
    const limit = Math.min(Math.max(Number(query.limit ?? 50), 1), 100);
    const hash = dependencies.identifierHash ?? ((value: string) => value);
    return dependencies.investigations.search({
      tenantId,
      limit,
      cursor: query.cursor,
      from: query.from,
      to: query.to,
      decision: query.decision,
      ruleVersion: query.ruleVersion,
      degraded: query.degraded === undefined ? undefined : query.degraded === 'true',
      identifierHashes: {
        ipHash: query.ip && hash(query.ip),
        accountIdHash: query.accountId && hash(query.accountId),
        visitorIdHash: query.visitorId && hash(query.visitorId),
        requestIdHash: query.requestId && hash(query.requestId),
      },
    });
  });
  app.get('/v1/tenants/:tenantId/analytics/summary', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.investigations)
      return reply.code(503).send({ error: 'analytics_unavailable' });
    const query = request.query as { from?: string; to?: string; bucket?: 'hour' | 'day' };
    if (query.bucket && !['hour', 'day'].includes(query.bucket))
      return reply.code(400).send({ error: 'invalid_bucket' });
    return dependencies.investigations.summary({
      tenantId,
      from: query.from,
      to: query.to,
      bucket: query.bucket ?? 'day',
    });
  });
  app.get('/v1/tenants/:tenantId/review-queue', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.investigations)
      return reply.code(503).send({ error: 'analytics_unavailable' });
    const query = request.query as { minRiskScore?: string; limit?: string };
    const minimum = Number(query.minRiskScore ?? 50);
    const [events, reviews] = await Promise.all([
      dependencies.investigations.search({
        tenantId,
        limit: Math.min(Number(query.limit ?? 50), 100),
      }),
      dependencies.configStore.listReviews(tenantId),
    ]);
    const reviewed = new Set(reviews.map((review) => review.decisionId));
    return events.items.filter(
      (event) =>
        !reviewed.has(event.decisionId) &&
        ['challenge', 'block'].includes(event.decision) &&
        event.riskScore >= minimum,
    );
  });
  app.get('/v1/tenants/:tenantId/rule-versions', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listRuleVersions(tenantId);
  });
  app.get('/v1/tenants/:tenantId/rule-rollout', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return { rollout: await dependencies.configStore.rollout(tenantId) };
  });
  app.put('/v1/tenants/:tenantId/rule-rollout', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    const body = request.body as { version?: string; percentage?: number; startsAt?: string };
    const percentage = body?.percentage;
    if (
      !principal ||
      !body?.version ||
      !Number.isInteger(percentage) ||
      !percentage ||
      percentage < 1 ||
      percentage > 100
    )
      return reply.code(400).send({ error: 'invalid_rollout' });
    if (!(await dependencies.configStore.ruleVersion(tenantId, body.version)))
      return reply.code(404).send({ error: 'rule_version_not_found' });
    await dependencies.configStore.setRollout(
      tenantId,
      { version: body.version, percentage, startsAt: body.startsAt },
      principal.role,
    );
    return { version: body.version, percentage, startsAt: body.startsAt };
  });
  app.delete('/v1/tenants/:tenantId/rule-rollout', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.clearRollout(tenantId, principal.role);
    return reply.code(204).send();
  });
  app.get('/v1/tenants/:tenantId/webhooks', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listWebhooks(tenantId);
  });
  app.post('/v1/tenants/:tenantId/webhooks', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    const body = request.body as { url?: string; secret?: string; events?: string[] };
    const supported = ['decision.blocked', 'decision.degraded', 'review.created'];
    try {
      const destination = body?.url && new URL(body.url);
      if (
        !principal ||
        !destination ||
        destination.protocol !== 'https:' ||
        /(^localhost$|^127\.|^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[0-1])\.)/.test(
          destination.hostname,
        ) ||
        !body.secret ||
        !body.events?.length ||
        body.events.some((event) => !supported.includes(event))
      )
        return reply.code(400).send({ error: 'invalid_webhook' });
      return reply
        .code(201)
        .send(
          await dependencies.configStore.createWebhook(
            tenantId,
            destination.toString(),
            body.secret,
            body.events as WebhookEvent[],
            principal.role,
          ),
        );
    } catch {
      return reply.code(400).send({ error: 'invalid_webhook' });
    }
  });
  app.patch('/v1/tenants/:tenantId/webhooks/:id', async (request, reply) => {
    const params = request.params as { tenantId: string; id: string };
    const principal = await authorize(request, params.tenantId, 'admin');
    const enabled = (request.body as { enabled?: boolean })?.enabled;
    if (!principal || typeof enabled !== 'boolean')
      return reply.code(400).send({ error: 'invalid_webhook' });
    if (
      !(await dependencies.configStore.setWebhookEnabled(
        params.tenantId,
        params.id,
        enabled,
        principal.role,
      ))
    )
      return reply.code(404).send({ error: 'webhook_not_found' });
    return { id: params.id, enabled };
  });
  app.get('/v1/tenants/:tenantId/audit-records', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    const query = request.query as { limit?: string; before?: string };
    return dependencies.configStore.listAuditRecords(
      tenantId,
      Math.min(Number(query.limit ?? 50), 100),
      query.before,
    );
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
  app.get('/v1/tenants/:tenantId/decision-policy', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.policy(tenantId);
  });
  app.put('/v1/tenants/:tenantId/decision-policy', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    const policy = request.body as TenantDecisionPolicy;
    if (!principal || !['fail_open', 'fail_closed'].includes(policy?.redisFailurePolicy))
      return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.setPolicy(tenantId, policy, principal.role);
    return policy;
  });
  app.post('/v1/tenants/:tenantId/risk-lists/:kind', async (request, reply) => {
    const params = request.params as { tenantId: string; kind: RiskListKind };
    const principal = await authorize(request, params.tenantId, 'admin');
    const body = request.body as { subjectType?: RiskSubjectType; value?: string };
    if (
      !principal ||
      !['allow', 'block'].includes(params.kind) ||
      !body?.subjectType ||
      !body.value
    )
      return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.addRiskListEntry(
      params.tenantId,
      params.kind,
      body.subjectType,
      (dependencies.identifierHash ?? ((value: string) => value))(body.value),
      principal.role,
    );
    return reply.code(201).send({ kind: params.kind, subjectType: body.subjectType });
  });
  app.get('/v1/tenants/:tenantId/risk-lists', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    const kind = (request.query as { kind?: RiskListKind }).kind;
    if (kind && !['allow', 'block'].includes(kind))
      return reply.code(400).send({ error: 'invalid_kind' });
    return dependencies.configStore.listRiskListEntries(tenantId, kind);
  });
  app.delete('/v1/tenants/:tenantId/risk-lists/:id', async (request, reply) => {
    const params = request.params as { tenantId: string; id: string };
    const principal = await authorize(request, params.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    if (
      !(await dependencies.configStore.removeRiskListEntry(
        params.tenantId,
        params.id,
        principal.role,
      ))
    )
      return reply.code(404).send({ error: 'risk_list_entry_not_found' });
    return reply.code(204).send();
  });
  app.get('/v1/tenants/:tenantId/api-keys', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'admin')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listApiKeys(tenantId);
  });
  app.post('/v1/tenants/:tenantId/api-keys', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    const principal = await authorize(request, tenantId, 'admin');
    const body = request.body as {
      label?: string;
      role?: ApiKeyRole;
      expiresAt?: string;
      rateLimitPerMinute?: number;
    };
    if (
      !principal ||
      !body?.label ||
      !body.role ||
      !['viewer', 'analyst', 'admin'].includes(body.role)
    )
      return reply.code(400).send({ error: 'invalid_api_key' });
    return reply
      .code(201)
      .send(
        await dependencies.configStore.createApiKey(
          tenantId,
          body.label,
          body.role,
          body.expiresAt,
          body.rateLimitPerMinute,
          principal.role,
        ),
      );
  });
  app.delete('/v1/tenants/:tenantId/api-keys/:id', async (request, reply) => {
    const params = request.params as { tenantId: string; id: string };
    const principal = await authorize(request, params.tenantId, 'admin');
    if (!principal) return reply.code(403).send({ error: 'forbidden' });
    if (!(await dependencies.configStore.revokeApiKey(params.tenantId, params.id, principal.role)))
      return reply.code(404).send({ error: 'api_key_not_found' });
    return reply.code(204).send();
  });
  app.patch('/v1/tenants/:tenantId/api-keys/:id', async (request, reply) => {
    const params = request.params as { tenantId: string; id: string };
    const principal = await authorize(request, params.tenantId, 'admin');
    const body = request.body as { expiresAt?: string | null; rateLimitPerMinute?: number | null };
    if (
      !principal ||
      !body ||
      (body.rateLimitPerMinute !== undefined &&
        body.rateLimitPerMinute !== null &&
        (!Number.isInteger(body.rateLimitPerMinute) || body.rateLimitPerMinute < 1))
    )
      return reply.code(400).send({ error: 'invalid_api_key' });
    const updater = dependencies.configStore as typeof dependencies.configStore & {
      updateApiKey?: (
        tenantId: string,
        id: string,
        changes: typeof body,
        actor: string,
      ) => Promise<unknown>;
    };
    if (!updater.updateApiKey) return reply.code(503).send({ error: 'key_updates_unavailable' });
    const metadata = await updater.updateApiKey(params.tenantId, params.id, body, principal.role);
    return metadata ? reply.send(metadata) : reply.code(404).send({ error: 'api_key_not_found' });
  });
  app.get('/v1/tenants/:tenantId/webhook-deliveries', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.deliveries) return reply.code(503).send({ error: 'delivery_unavailable' });
    const limit = Math.min(
      Math.max(Number((request.query as { limit?: string }).limit ?? 50), 1),
      100,
    );
    return dependencies.deliveries.list(tenantId, limit);
  });
  app.post('/v1/tenants/:tenantId/webhook-deliveries/:id/retry', async (request, reply) => {
    const params = request.params as { tenantId: string; id: string };
    if (!(await authorize(request, params.tenantId, 'admin')))
      return reply.code(403).send({ error: 'forbidden' });
    if (!dependencies.deliveries) return reply.code(503).send({ error: 'delivery_unavailable' });
    return (await dependencies.deliveries.retryNow(params.tenantId, params.id))
      ? { id: params.id, status: 'pending' }
      : reply.code(404).send({ error: 'delivery_not_found' });
  });
  app.get('/v1/tenants/:tenantId/reviews', async (request, reply) => {
    const tenantId = (request.params as { tenantId: string }).tenantId;
    if (!(await authorize(request, tenantId, 'viewer')))
      return reply.code(403).send({ error: 'forbidden' });
    return dependencies.configStore.listReviews(tenantId);
  });
  app.post('/v1/tenants/:tenantId/decisions/:decisionId/reviews', async (request, reply) => {
    const params = request.params as { tenantId: string; decisionId: string };
    const principal = await authorize(request, params.tenantId, 'analyst');
    const body = request.body as { outcome?: ReviewOutcome; note?: string };
    if (
      !principal ||
      !body?.outcome ||
      !['confirmed_fraud', 'false_positive', 'inconclusive'].includes(body.outcome)
    )
      return reply.code(403).send({ error: 'forbidden' });
    await dependencies.configStore.addReview(params.tenantId, {
      decisionId: params.decisionId,
      outcome: body.outcome,
      note: body.note,
      reviewer: principal.role,
    });
    if (dependencies.deliveries)
      void dependencies.deliveries
        .enqueue(params.tenantId, 'review.created', randomUUID(), {
          id: params.decisionId,
          type: 'review.created',
          tenantId: params.tenantId,
          review: { decisionId: params.decisionId, outcome: body.outcome, note: body.note },
        })
        .catch((error: unknown) => request.log.warn({ error }, 'webhook_enqueue_failed'));
    return reply.code(201).send({ decisionId: params.decisionId, outcome: body.outcome });
  });
  return app;
}

export function hmacIdentifier(secret: string): (value: string) => string {
  return (value) => createHmac('sha256', secret).update(value).digest('hex');
}
