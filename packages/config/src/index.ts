import { createHash, timingSafeEqual } from 'node:crypto';
import { validateRiskRules, type RiskRule } from '@risk-gateway/core';

export interface QueryResult<Row> {
  rows: Row[];
}
export interface SqlClient {
  query<Row>(sql: string, values?: unknown[]): Promise<QueryResult<Row>>;
}

export interface TenantConfig {
  tenantId: string;
  ruleVersion: string;
  rules: RiskRule[];
}
export type ApiKeyRole = 'viewer' | 'analyst' | 'admin';
export interface Principal {
  tenantId: string;
  role: ApiKeyRole;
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

type ConfigRow = { tenant_id: string; version: string; rules: RiskRule[] };
type ApiKeyRow = { key_hash: string; tenant_id: string; role: ApiKeyRole };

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
  constructor(private readonly db: SqlClient) {}

  async authenticate(apiKey: string): Promise<Principal | undefined> {
    const hash = hashApiKey(apiKey);
    const { rows } = await this.db.query<ApiKeyRow>(
      'SELECT key_hash, tenant_id, role FROM api_keys WHERE key_hash = $1 AND revoked_at IS NULL',
      [hash],
    );
    const record = rows[0];
    if (!record) return undefined;
    const expected = Buffer.from(record.key_hash, 'hex');
    const supplied = Buffer.from(hash, 'hex');
    return expected.length === supplied.length && timingSafeEqual(expected, supplied)
      ? { tenantId: record.tenant_id, role: record.role }
      : undefined;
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
    await this.db.query('UPDATE rule_versions SET shadow = false WHERE tenant_id = $1', [tenantId]);
    await this.db.query(
      'UPDATE rule_versions SET shadow = true WHERE tenant_id = $1 AND version = $2',
      [tenantId, version],
    );
    await this.audit(tenantId, actor, 'rule_version_shadowed', { version });
  }

  async activateRuleVersion(
    tenantId: string,
    version: string,
    actor: string,
    action = 'rule_version_activated',
  ): Promise<void> {
    await this.db.query('UPDATE rule_versions SET active = false WHERE tenant_id = $1', [tenantId]);
    await this.db.query(
      'UPDATE rule_versions SET active = true WHERE tenant_id = $1 AND version = $2',
      [tenantId, version],
    );
    await this.audit(tenantId, actor, action, { version });
  }

  async audit(tenantId: string, actor: string, action: string, payload: unknown): Promise<void> {
    await this.db.query(
      'INSERT INTO audit_records (tenant_id, action, payload) VALUES ($1, $2, $3)',
      [tenantId, `${actor}:${action}`, JSON.stringify(payload)],
    );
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
