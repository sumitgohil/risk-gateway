import { createHmac } from 'node:crypto';
import type { RiskDecision, RiskEvent } from '@risk-gateway/core';

export interface DecisionEvent {
  occurredAt: string;
  tenantId: string;
  eventType: string;
  requestId: string;
  ipHash: string;
  accountId?: string;
  visitorId?: string;
  decision: string;
  riskScore: number;
  reasons: string[];
  ruleVersion: string;
  evaluationMs: number;
}

export interface ClickHouseWriterOptions {
  url: string;
  ipHashSecret: string;
  fetch?: typeof globalThis.fetch;
}

export function hashIp(ip: string, secret: string): string {
  return createHmac('sha256', secret).update(ip).digest('hex');
}

export function createDecisionEvent(
  event: RiskEvent,
  decision: RiskDecision,
  secret: string,
): DecisionEvent {
  return {
    occurredAt: new Date().toISOString(),
    tenantId: event.tenantId,
    eventType: event.eventType,
    requestId: event.requestId,
    ipHash: hashIp(event.ip, secret),
    accountId: event.accountId,
    visitorId: event.visitorId,
    decision: decision.decision,
    riskScore: decision.riskScore,
    reasons: decision.reasons,
    ruleVersion: decision.ruleVersion,
    evaluationMs: decision.evaluationMs,
  };
}

export function createClickHouseWriter(options: ClickHouseWriterOptions) {
  const fetcher = options.fetch ?? globalThis.fetch;
  return {
    async write(event: RiskEvent, decision: RiskDecision): Promise<void> {
      const payload = createDecisionEvent(event, decision, options.ipHashSecret);
      const response = await fetcher(
        `${options.url}/?query=INSERT%20INTO%20risk_decisions%20FORMAT%20JSONEachRow`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: `${JSON.stringify(payload)}\n`,
        },
      );
      if (!response.ok) throw new Error(`ClickHouse write failed with ${response.status}`);
    },
  };
}
