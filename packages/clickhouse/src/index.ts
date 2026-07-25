import { createHmac } from 'node:crypto';
import type { RiskDecision, RiskEvent } from '@risk-gateway/core';

export interface DecisionEvent {
  decisionId: string;
  occurredAt: string;
  tenantId: string;
  eventType: string;
  requestIdHash: string;
  ipHash: string;
  accountIdHash?: string;
  visitorIdHash?: string;
  decision: string;
  riskScore: number;
  reasons: string[];
  ruleVersion: string;
  evaluationMs: number;
  degraded: boolean;
  dependencyFailures: string[];
  shadowDecision?: string;
  shadowRiskScore?: number;
  shadowRuleVersion?: string;
}

export interface ClickHouseWriterOptions {
  url: string;
  ipHashSecret: string;
  username?: string;
  password?: string;
  fetch?: typeof globalThis.fetch;
}

export function hashIp(ip: string, secret: string): string {
  return createHmac('sha256', secret).update(ip).digest('hex');
}
export const hashIdentifier = hashIp;

export function createDecisionEvent(
  event: RiskEvent,
  decision: RiskDecision,
  secret: string,
): DecisionEvent {
  return {
    decisionId: decision.decisionId,
    occurredAt: new Date().toISOString(),
    tenantId: event.tenantId,
    eventType: event.eventType,
    requestIdHash: hashIdentifier(event.requestId, secret),
    ipHash: hashIp(event.ip, secret),
    accountIdHash: event.accountId && hashIdentifier(event.accountId, secret),
    visitorIdHash: event.visitorId && hashIdentifier(event.visitorId, secret),
    decision: decision.decision,
    riskScore: decision.riskScore,
    reasons: decision.reasons,
    ruleVersion: decision.ruleVersion,
    evaluationMs: decision.evaluationMs,
    degraded: decision.degraded,
    dependencyFailures: decision.dependencyFailures,
    shadowDecision: decision.shadow?.decision,
    shadowRiskScore: decision.shadow?.riskScore,
    shadowRuleVersion: decision.shadow?.ruleVersion,
  };
}

export function createClickHouseWriter(options: ClickHouseWriterOptions) {
  const fetcher = options.fetch ?? globalThis.fetch;
  const writeEvent = async (payload: DecisionEvent): Promise<void> => {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (options.username)
      headers.authorization = `Basic ${Buffer.from(`${options.username}:${options.password ?? ''}`).toString('base64')}`;
    const response = await fetcher(
      `${options.url}/?query=INSERT%20INTO%20risk_decision_events%20FORMAT%20JSONEachRow`,
      { method: 'POST', headers, body: `${JSON.stringify(payload)}\n` },
    );
    if (!response.ok) throw new Error(`ClickHouse write failed with ${response.status}`);
  };
  return {
    writeEvent,
    async write(event: RiskEvent, decision: RiskDecision): Promise<void> {
      const payload = createDecisionEvent(event, decision, options.ipHashSecret);
      await writeEvent(payload);
    },
  };
}

export interface DecisionSearch {
  tenantId: string;
  from?: string;
  to?: string;
  decision?: string;
  ruleVersion?: string;
  degraded?: boolean;
  identifierHashes?: Partial<
    Record<'ipHash' | 'accountIdHash' | 'visitorIdHash' | 'requestIdHash', string>
  >;
  limit: number;
  cursor?: string;
}

export interface InvestigationStore {
  search(input: DecisionSearch): Promise<{ items: DecisionEvent[]; nextCursor?: string }>;
  summary(
    input: Pick<DecisionSearch, 'tenantId' | 'from' | 'to'> & { bucket: 'hour' | 'day' },
  ): Promise<unknown[]>;
}

type QueryParameters = Record<string, string | number | boolean | undefined>;

export function createClickHouseInvestigationStore(
  options: ClickHouseWriterOptions,
): InvestigationStore {
  const fetcher = options.fetch ?? globalThis.fetch;
  const headers: Record<string, string> = { 'content-type': 'text/plain' };
  if (options.username)
    headers.authorization = `Basic ${Buffer.from(`${options.username}:${options.password ?? ''}`).toString('base64')}`;
  const query = async <T>(sql: string, parameters: QueryParameters): Promise<T[]> => {
    const url = new URL(options.url);
    url.searchParams.set('default_format', 'JSON');
    for (const [name, value] of Object.entries(parameters))
      if (value !== undefined) url.searchParams.set(`param_${name}`, String(value));
    const response = await fetcher(url.toString(), { method: 'POST', headers, body: sql });
    if (!response.ok) throw new Error(`ClickHouse query failed with ${response.status}`);
    return ((await response.json()) as { data?: T[] }).data ?? [];
  };
  return {
    async search(input) {
      const clauses = ['tenantId = {tenantId:String}'];
      const parameters: QueryParameters = { tenantId: input.tenantId, limit: input.limit + 1 };
      if (input.from) {
        clauses.push('occurredAt >= parseDateTime64BestEffort({from:String})');
        parameters.from = input.from;
      }
      if (input.to) {
        clauses.push('occurredAt <= parseDateTime64BestEffort({to:String})');
        parameters.to = input.to;
      }
      if (input.decision) {
        clauses.push('decision = {decision:String}');
        parameters.decision = input.decision;
      }
      if (input.ruleVersion) {
        clauses.push('ruleVersion = {ruleVersion:String}');
        parameters.ruleVersion = input.ruleVersion;
      }
      if (input.degraded !== undefined) {
        clauses.push('degraded = {degraded:Bool}');
        parameters.degraded = input.degraded;
      }
      for (const [field, value] of Object.entries(input.identifierHashes ?? {})) {
        if (!value) continue;
        if (!/^[a-f0-9]{64}$/.test(value)) throw new Error('Invalid identifier hash');
        const parameter = `${field}Value`;
        clauses.push(`${field} = {${parameter}:String}`);
        parameters[parameter] = value;
      }
      if (input.cursor) {
        const [occurredAt, decisionId, ...extra] = input.cursor.split('|');
        if (!occurredAt || !decisionId || extra.length || !/^[0-9a-f-]{36}$/i.test(decisionId))
          throw new Error('Invalid cursor');
        clauses.push(
          '(occurredAt, decisionId) < (parseDateTime64BestEffort({cursorOccurredAt:String}), toUUID({cursorDecisionId:String}))',
        );
        parameters.cursorOccurredAt = occurredAt;
        parameters.cursorDecisionId = decisionId;
      }
      const rows = await query<DecisionEvent>(
        `SELECT * FROM risk_decision_events WHERE ${clauses.join(' AND ')} ORDER BY occurredAt DESC, decisionId DESC LIMIT {limit:UInt16}`,
        parameters,
      );
      const items = rows.slice(0, input.limit);
      const last = items.at(-1);
      return {
        items,
        nextCursor:
          rows.length > input.limit && last ? `${last.occurredAt}|${last.decisionId}` : undefined,
      };
    },
    async summary(input) {
      const bucket =
        input.bucket === 'hour' ? 'toStartOfHour(occurredAt)' : 'toStartOfDay(occurredAt)';
      const clauses = ['tenantId = {tenantId:String}'];
      const parameters: QueryParameters = { tenantId: input.tenantId };
      if (input.from) {
        clauses.push('occurredAt >= parseDateTime64BestEffort({from:String})');
        parameters.from = input.from;
      }
      if (input.to) {
        clauses.push('occurredAt <= parseDateTime64BestEffort({to:String})');
        parameters.to = input.to;
      }
      return query(
        `SELECT ${bucket} AS bucket, decision, ruleVersion, shadowRuleVersion, degraded, count() AS count,
          countIf(shadowDecision != '' AND shadowDecision != decision) AS shadowDivergence
         FROM risk_decision_events WHERE ${clauses.join(' AND ')}
         GROUP BY bucket, decision, ruleVersion, shadowRuleVersion, degraded ORDER BY bucket DESC`,
        parameters,
      );
    },
  };
}
