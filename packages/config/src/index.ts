import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { validateRiskRules, type RiskRule } from '@risk-gateway/core';

export interface QueryResult<Row> {
  rows: Row[];
}
export interface SqlClient {
  query<Row>(sql: string, values?: unknown[]): Promise<QueryResult<Row>>;
}
interface TransactionClient extends SqlClient {
  release?(): void;
}
interface TransactionalSqlClient extends SqlClient {
  connect?(): Promise<TransactionClient>;
}

export interface TenantConfig {
  tenantId: string;
  ruleVersion: string;
  rules: RiskRule[];
}
export type ApiKeyRole = 'viewer' | 'analyst' | 'admin';
export interface Principal {
  keyId: string;
  tenantId: string;
  role: ApiKeyRole;
  rateLimitPerMinute?: number;
}
export interface RuleVersion {
  version: string;
  rules: RiskRule[];
  active: boolean;
  shadow: boolean;
  createdAt?: string;
}
export interface TenantDecisionPolicy {
  redisFailurePolicy: 'fail_open' | 'fail_closed';
  shadowVersion?: string;
}
export interface RuleRollout {
  version: string;
  percentage: number;
  startsAt?: string;
}
export type RiskListKind = 'allow' | 'block';
export type RiskSubjectType = 'ip' | 'account' | 'visitor' | 'request';
export type ReviewOutcome = 'confirmed_fraud' | 'false_positive' | 'inconclusive';
export interface DecisionReview {
  decisionId: string;
  outcome: ReviewOutcome;
  note?: string;
  reviewer: string;
  createdAt?: string;
}
export interface ApiKeyMetadata {
  id: string;
  label?: string;
  role: ApiKeyRole;
  createdAt: string;
  expiresAt?: string;
  revokedAt?: string;
  lastUsedAt?: string;
  rateLimitPerMinute?: number;
  rotationDue: boolean;
}
export interface AuditRecord {
  id: string;
  action: string;
  payload: unknown;
  createdAt: string;
}
export interface RiskListEntry {
  id: string;
  kind: RiskListKind;
  subjectType: RiskSubjectType;
  createdAt: string;
}
export type WebhookEvent = 'decision.blocked' | 'decision.degraded' | 'review.created';
export interface WebhookEndpoint {
  id: string;
  url: string;
  events: WebhookEvent[];
  enabled: boolean;
  createdAt: string;
}

type ConfigRow = { tenant_id: string; version: string; rules: RiskRule[] };
type ApiKeyRow = {
  id: string;
  key_hash: string;
  tenant_id: string;
  role: ApiKeyRole;
  rate_limit_per_minute: number | null;
};
type ApiKeyMetadataRow = {
  id: string;
  label: string | null;
  role: ApiKeyRole;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  rate_limit_per_minute: number | null;
};
type RiskListEntryRow = {
  id: string;
  kind: RiskListKind;
  subject_type: RiskSubjectType;
  created_at: string;
};
type AuditRecordRow = { id: string; action: string; payload: unknown; created_at: string };

export const defaultRules: RiskRule[] = [
  {
    id: 'ip-login-velocity',
    when: 'ip.login_attempt.1m > 10',
    score: 55,
    reason: 'high_request_velocity',
  },
  {
    id: 'request-replay',
    when: 'replayed == 1',
    score: 95,
    reason: 'replayed_request',
    action: 'block',
  },
  {
    id: 'ip-account-enumeration',
    when: 'ip.uniqueAccounts.1m > 8',
    score: 45,
    reason: 'account_enumeration',
  },
  {
    id: 'visitor-account-reuse',
    when: 'visitor.uniqueAccounts.1m > 5',
    score: 50,
    reason: 'identifier_reuse',
  },
  {
    id: 'failed-login-concentration',
    when: 'ip.failures.1m > 6',
    score: 40,
    reason: 'failed_login_concentration',
  },
];

export function hashApiKey(apiKey: string): string {
  return createHash('sha256').update(apiKey).digest('hex');
}

export class PostgresConfigStore {
  constructor(private readonly db: TransactionalSqlClient) {}

  private async transaction<T>(operation: (client: SqlClient) => Promise<T>): Promise<T> {
    if (!this.db.connect) return operation(this.db);
    const client = await this.db.connect();
    try {
      await client.query('BEGIN');
      const result = await operation(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release?.();
    }
  }

  async authenticate(apiKey: string): Promise<Principal | undefined> {
    const hash = hashApiKey(apiKey);
    const { rows } = await this.db.query<ApiKeyRow>(
      'SELECT id, key_hash, tenant_id, role, rate_limit_per_minute FROM api_keys WHERE key_hash = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())',
      [hash],
    );
    const record = rows[0];
    if (!record) return undefined;
    const expected = Buffer.from(record.key_hash, 'hex');
    const supplied = Buffer.from(hash, 'hex');
    return expected.length === supplied.length && timingSafeEqual(expected, supplied)
      ? {
          keyId: record.id,
          tenantId: record.tenant_id,
          role: record.role,
          rateLimitPerMinute: record.rate_limit_per_minute ?? undefined,
        }
      : undefined;
  }

  async listApiKeys(tenantId: string): Promise<ApiKeyMetadata[]> {
    const { rows } = await this.db.query<ApiKeyMetadataRow>(
      'SELECT id, label, role, created_at, expires_at, revoked_at, last_used_at, rate_limit_per_minute FROM api_keys WHERE tenant_id = $1 ORDER BY created_at DESC',
      [tenantId],
    );
    return rows.map((row) => ({
      id: row.id,
      label: row.label ?? undefined,
      role: row.role,
      createdAt: row.created_at,
      expiresAt: row.expires_at ?? undefined,
      revokedAt: row.revoked_at ?? undefined,
      lastUsedAt: row.last_used_at ?? undefined,
      rateLimitPerMinute: row.rate_limit_per_minute ?? undefined,
      rotationDue: Date.now() - new Date(row.created_at).getTime() >= 90 * 24 * 60 * 60 * 1000,
    }));
  }

  async createApiKey(
    tenantId: string,
    label: string,
    role: ApiKeyRole,
    expiresAt: string | undefined,
    rateLimitPerMinute: number | undefined,
    actor: string,
  ): Promise<{ key: string; metadata: ApiKeyMetadata }> {
    const key = `rg_live_${randomBytes(24).toString('base64url')}`;
    const { rows } = await this.db.query<ApiKeyMetadataRow>(
      'INSERT INTO api_keys (tenant_id, key_hash, role, label, expires_at, rate_limit_per_minute) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, label, role, created_at, expires_at, revoked_at, last_used_at, rate_limit_per_minute',
      [tenantId, hashApiKey(key), role, label, expiresAt ?? null, rateLimitPerMinute ?? null],
    );
    const row = rows[0];
    if (!row) throw new Error('API key creation did not return metadata');
    const metadata = {
      id: row.id,
      label: row.label ?? undefined,
      role: row.role,
      createdAt: row.created_at,
      expiresAt: row.expires_at ?? undefined,
      revokedAt: row.revoked_at ?? undefined,
      lastUsedAt: row.last_used_at ?? undefined,
      rateLimitPerMinute: row.rate_limit_per_minute ?? undefined,
      rotationDue: false,
    };
    await this.audit(tenantId, actor, 'api_key_created', {
      id: metadata.id,
      label,
      role,
      expiresAt,
    });
    return { key, metadata };
  }

  async markApiKeyUsed(id: string): Promise<void> {
    await this.db.query(
      "UPDATE api_keys SET last_used_at = NOW() WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '1 hour')",
      [id],
    );
  }

  async revokeApiKey(tenantId: string, id: string, actor: string): Promise<boolean> {
    const { rows } = await this.db.query<{ id: string }>(
      'UPDATE api_keys SET revoked_at = NOW() WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING id',
      [tenantId, id],
    );
    if (rows[0]) await this.audit(tenantId, actor, 'api_key_revoked', { id });
    return Boolean(rows[0]);
  }

  async updateApiKey(
    tenantId: string,
    id: string,
    changes: { expiresAt?: string | null; rateLimitPerMinute?: number | null },
    actor: string,
  ): Promise<ApiKeyMetadata | undefined> {
    const { rows } = await this.db.query<ApiKeyMetadataRow>(
      `UPDATE api_keys SET expires_at = CASE WHEN $3 THEN $4 ELSE expires_at END,
       rate_limit_per_minute = CASE WHEN $5 THEN $6 ELSE rate_limit_per_minute END
       WHERE tenant_id = $1 AND id = $2
       RETURNING id, label, role, created_at, expires_at, revoked_at, last_used_at, rate_limit_per_minute`,
      [
        tenantId,
        id,
        changes.expiresAt !== undefined,
        changes.expiresAt ?? null,
        changes.rateLimitPerMinute !== undefined,
        changes.rateLimitPerMinute ?? null,
      ],
    );
    const row = rows[0];
    if (!row) return undefined;
    const metadata: ApiKeyMetadata = {
      id: row.id,
      label: row.label ?? undefined,
      role: row.role,
      createdAt: row.created_at,
      expiresAt: row.expires_at ?? undefined,
      revokedAt: row.revoked_at ?? undefined,
      lastUsedAt: row.last_used_at ?? undefined,
      rateLimitPerMinute: row.rate_limit_per_minute ?? undefined,
      rotationDue: Date.now() - new Date(row.created_at).getTime() >= 90 * 24 * 60 * 60 * 1000,
    };
    await this.audit(tenantId, actor, 'api_key_updated', {
      id,
      expiresAt: changes.expiresAt,
      rateLimitPerMinute: changes.rateLimitPerMinute,
    });
    return metadata;
  }

  async activeConfig(tenantId: string): Promise<TenantConfig | undefined> {
    const { rows } = await this.db.query<ConfigRow>(
      `SELECT t.id AS tenant_id, rv.version, rv.rules
       FROM tenants t JOIN rule_versions rv ON rv.tenant_id = t.id
       WHERE t.id = $1 AND rv.active = true`,
      [tenantId],
    );
    const row = rows[0];
    return row && { tenantId: row.tenant_id, ruleVersion: row.version, rules: row.rules };
  }

  async listRuleVersions(tenantId: string): Promise<RuleVersion[]> {
    const { rows } = await this.db.query<RuleVersion & { created_at: string }>(
      'SELECT version, rules, active, shadow, created_at FROM rule_versions WHERE tenant_id = $1 ORDER BY created_at DESC',
      [tenantId],
    );
    return rows.map(({ created_at: createdAt, ...version }) => ({ ...version, createdAt }));
  }

  async createRuleVersion(
    tenantId: string,
    version: string,
    rules: RiskRule[],
    actor: string,
  ): Promise<void> {
    validateRiskRules(rules);
    await this.db.query(
      'INSERT INTO rule_versions (tenant_id, version, rules, active, shadow, created_by) VALUES ($1, $2, $3, false, false, $4)',
      [tenantId, version, JSON.stringify(rules), actor],
    );
    await this.audit(tenantId, actor, 'rule_version_created', { version });
  }

  async setShadowVersion(tenantId: string, version: string, actor: string): Promise<void> {
    await this.transaction(async (db) => {
      await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [tenantId]);
      await db.query('UPDATE rule_versions SET shadow = false WHERE tenant_id = $1', [tenantId]);
      const result = await db.query<{ version: string }>(
        'UPDATE rule_versions SET shadow = true WHERE tenant_id = $1 AND version = $2 RETURNING version',
        [tenantId, version],
      );
      if (!result.rows[0]) throw new Error('Rule version not found');
      await this.audit(tenantId, actor, 'rule_version_shadowed', { version }, db);
    });
  }

  async activateRuleVersion(
    tenantId: string,
    version: string,
    actor: string,
    action = 'rule_version_activated',
  ): Promise<void> {
    await this.transaction(async (db) => {
      await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [tenantId]);
      await db.query('UPDATE rule_versions SET active = false WHERE tenant_id = $1', [tenantId]);
      const result = await db.query<{ version: string }>(
        'UPDATE rule_versions SET active = true WHERE tenant_id = $1 AND version = $2 RETURNING version',
        [tenantId, version],
      );
      if (!result.rows[0]) throw new Error('Rule version not found');
      await this.audit(tenantId, actor, action, { version }, db);
    });
  }

  async audit(
    tenantId: string,
    actor: string,
    action: string,
    payload: unknown,
    db = this.db,
  ): Promise<void> {
    await db.query('INSERT INTO audit_records (tenant_id, action, payload) VALUES ($1, $2, $3)', [
      tenantId,
      `${actor}:${action}`,
      JSON.stringify(payload),
    ]);
  }

  async policy(tenantId: string): Promise<TenantDecisionPolicy> {
    const { rows } = await this.db.query<{
      redis_failure_policy: TenantDecisionPolicy['redisFailurePolicy'];
      shadow_version: string | null;
    }>(
      'SELECT redis_failure_policy, shadow_version FROM tenant_decision_settings WHERE tenant_id = $1',
      [tenantId],
    );
    const row = rows[0];
    return row
      ? {
          redisFailurePolicy: row.redis_failure_policy,
          shadowVersion: row.shadow_version ?? undefined,
        }
      : { redisFailurePolicy: 'fail_open' };
  }

  async setPolicy(tenantId: string, policy: TenantDecisionPolicy, actor: string): Promise<void> {
    await this.db.query(
      `INSERT INTO tenant_decision_settings (tenant_id, redis_failure_policy, shadow_version)
       VALUES ($1, $2, $3) ON CONFLICT (tenant_id) DO UPDATE SET redis_failure_policy = EXCLUDED.redis_failure_policy, shadow_version = EXCLUDED.shadow_version`,
      [tenantId, policy.redisFailurePolicy, policy.shadowVersion ?? null],
    );
    await this.audit(tenantId, actor, 'decision_policy_updated', policy);
  }

  async rollout(tenantId: string): Promise<RuleRollout | undefined> {
    const { rows } = await this.db.query<{
      rollout_version: string | null;
      rollout_percentage: number | null;
      rollout_starts_at: string | null;
    }>(
      'SELECT rollout_version, rollout_percentage, rollout_starts_at FROM tenant_decision_settings WHERE tenant_id = $1',
      [tenantId],
    );
    const row = rows[0];
    return row?.rollout_version && row.rollout_percentage
      ? {
          version: row.rollout_version,
          percentage: row.rollout_percentage,
          startsAt: row.rollout_starts_at ?? undefined,
        }
      : undefined;
  }

  async ruleVersion(tenantId: string, version: string): Promise<TenantConfig | undefined> {
    const { rows } = await this.db.query<ConfigRow>(
      'SELECT tenant_id, version, rules FROM rule_versions WHERE tenant_id = $1 AND version = $2',
      [tenantId, version],
    );
    const row = rows[0];
    return row && { tenantId: row.tenant_id, ruleVersion: row.version, rules: row.rules };
  }

  async setRollout(tenantId: string, rollout: RuleRollout, actor: string): Promise<void> {
    await this.db.query(
      `INSERT INTO tenant_decision_settings (tenant_id, rollout_version, rollout_percentage, rollout_starts_at) VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id) DO UPDATE SET rollout_version = EXCLUDED.rollout_version, rollout_percentage = EXCLUDED.rollout_percentage, rollout_starts_at = EXCLUDED.rollout_starts_at`,
      [tenantId, rollout.version, rollout.percentage, rollout.startsAt ?? null],
    );
    await this.audit(tenantId, actor, 'rule_rollout_configured', rollout);
  }

  async clearRollout(tenantId: string, actor: string): Promise<void> {
    await this.db.query(
      'UPDATE tenant_decision_settings SET rollout_version = NULL, rollout_percentage = NULL, rollout_starts_at = NULL WHERE tenant_id = $1',
      [tenantId],
    );
    await this.audit(tenantId, actor, 'rule_rollout_cleared', {});
  }

  async addRiskListEntry(
    tenantId: string,
    kind: RiskListKind,
    subjectType: RiskSubjectType,
    valueHash: string,
    actor: string,
  ): Promise<void> {
    await this.db.query(
      'INSERT INTO risk_list_entries (tenant_id, kind, subject_type, value_hash, created_by) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING',
      [tenantId, kind, subjectType, valueHash, actor],
    );
    await this.audit(tenantId, actor, 'risk_list_entry_added', { kind, subjectType });
  }

  async listRiskListEntries(tenantId: string, kind?: RiskListKind): Promise<RiskListEntry[]> {
    const { rows } = await this.db.query<RiskListEntryRow>(
      `SELECT id, kind, subject_type, created_at FROM risk_list_entries WHERE tenant_id = $1${kind ? ' AND kind = $2' : ''} ORDER BY created_at DESC`,
      kind ? [tenantId, kind] : [tenantId],
    );
    return rows.map((row) => ({
      id: row.id,
      kind: row.kind,
      subjectType: row.subject_type,
      createdAt: row.created_at,
    }));
  }

  async removeRiskListEntry(tenantId: string, id: string, actor: string): Promise<boolean> {
    const { rows } = await this.db.query<{ id: string }>(
      'DELETE FROM risk_list_entries WHERE tenant_id = $1 AND id = $2 RETURNING id',
      [tenantId, id],
    );
    if (rows[0]) await this.audit(tenantId, actor, 'risk_list_entry_removed', { id });
    return Boolean(rows[0]);
  }

  async listAuditRecords(tenantId: string, limit: number, before?: string): Promise<AuditRecord[]> {
    const { rows } = await this.db.query<AuditRecordRow>(
      `SELECT id, action, payload, created_at FROM audit_records WHERE tenant_id = $1${before ? ' AND created_at < $2' : ''} ORDER BY created_at DESC LIMIT ${limit}`,
      before ? [tenantId, before] : [tenantId],
    );
    return rows.map((row) => ({
      id: row.id,
      action: row.action,
      payload: row.payload,
      createdAt: row.created_at,
    }));
  }

  async listWebhooks(tenantId: string): Promise<WebhookEndpoint[]> {
    const { rows } = await this.db.query<{
      id: string;
      url: string;
      events: WebhookEvent[];
      enabled: boolean;
      created_at: string;
    }>(
      'SELECT id, url, events, enabled, created_at FROM webhook_endpoints WHERE tenant_id = $1 ORDER BY created_at DESC',
      [tenantId],
    );
    return rows.map((row) => ({
      id: row.id,
      url: row.url,
      events: row.events,
      enabled: row.enabled,
      createdAt: row.created_at,
    }));
  }

  async createWebhook(
    tenantId: string,
    url: string,
    secret: string,
    events: WebhookEvent[],
    actor: string,
  ): Promise<WebhookEndpoint> {
    const { rows } = await this.db.query<{
      id: string;
      url: string;
      events: WebhookEvent[];
      enabled: boolean;
      created_at: string;
    }>(
      'INSERT INTO webhook_endpoints (tenant_id, url, secret, events) VALUES ($1, $2, $3, $4) RETURNING id, url, events, enabled, created_at',
      [tenantId, url, secret, JSON.stringify(events)],
    );
    const row = rows[0];
    if (!row) throw new Error('Webhook creation did not return metadata');
    const result = {
      id: row.id,
      url: row.url,
      events: row.events,
      enabled: row.enabled,
      createdAt: row.created_at,
    };
    await this.audit(tenantId, actor, 'webhook_created', { id: row.id, events });
    return result;
  }

  async setWebhookEnabled(
    tenantId: string,
    id: string,
    enabled: boolean,
    actor: string,
  ): Promise<boolean> {
    const { rows } = await this.db.query<{ id: string }>(
      'UPDATE webhook_endpoints SET enabled = $3 WHERE tenant_id = $1 AND id = $2 RETURNING id',
      [tenantId, id, enabled],
    );
    if (rows[0])
      await this.audit(tenantId, actor, enabled ? 'webhook_enabled' : 'webhook_disabled', { id });
    return Boolean(rows[0]);
  }

  async matchRiskList(
    tenantId: string,
    values: Partial<Record<RiskSubjectType, string>>,
  ): Promise<RiskListKind | undefined> {
    const entries = Object.entries(values).filter((entry): entry is [RiskSubjectType, string] =>
      Boolean(entry[1]),
    );
    if (!entries.length) return undefined;
    const placeholders = entries
      .map((_, index) => `($${index * 2 + 2}, $${index * 2 + 3})`)
      .join(', ');
    const { rows } = await this.db.query<{ kind: RiskListKind }>(
      `SELECT kind FROM risk_list_entries WHERE tenant_id = $1 AND (subject_type, value_hash) IN (${placeholders}) ORDER BY CASE kind WHEN 'block' THEN 0 ELSE 1 END LIMIT 1`,
      [tenantId, ...entries.flatMap(([type, value]) => [type, value])],
    );
    return rows[0]?.kind;
  }

  async addReview(tenantId: string, review: DecisionReview): Promise<void> {
    await this.db.query(
      'INSERT INTO decision_reviews (tenant_id, decision_id, outcome, note, reviewer) VALUES ($1, $2, $3, $4, $5)',
      [tenantId, review.decisionId, review.outcome, review.note ?? null, review.reviewer],
    );
    await this.audit(tenantId, review.reviewer, 'decision_reviewed', {
      decisionId: review.decisionId,
      outcome: review.outcome,
    });
  }

  async listReviews(tenantId: string): Promise<DecisionReview[]> {
    const { rows } = await this.db.query<{
      decision_id: string;
      outcome: ReviewOutcome;
      note: string | null;
      reviewer: string;
      created_at: string;
    }>(
      'SELECT decision_id, outcome, note, reviewer, created_at FROM decision_reviews WHERE tenant_id = $1 ORDER BY created_at DESC',
      [tenantId],
    );
    return rows.map((row) => ({
      decisionId: row.decision_id,
      outcome: row.outcome,
      note: row.note ?? undefined,
      reviewer: row.reviewer,
      createdAt: row.created_at,
    }));
  }
}
