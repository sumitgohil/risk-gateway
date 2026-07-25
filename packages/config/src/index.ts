import { createHash, timingSafeEqual } from 'node:crypto';
import type { RiskRule } from '@risk-gateway/core';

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

type ConfigRow = { tenant_id: string; version: string; rules: RiskRule[] };
type ApiKeyRow = { key_hash: string; tenant_id: string };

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

  async authenticate(apiKey: string): Promise<string | undefined> {
    const hash = hashApiKey(apiKey);
    const { rows } = await this.db.query<ApiKeyRow>(
      'SELECT key_hash, tenant_id FROM api_keys WHERE key_hash = $1 AND revoked_at IS NULL',
      [hash],
    );
    const record = rows[0];
    if (!record) return undefined;
    const expected = Buffer.from(record.key_hash, 'hex');
    const supplied = Buffer.from(hash, 'hex');
    return expected.length === supplied.length && timingSafeEqual(expected, supplied)
      ? record.tenant_id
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
}
