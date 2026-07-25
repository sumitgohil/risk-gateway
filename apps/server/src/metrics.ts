import { Counter, Gauge, Histogram, Registry, collectDefaultMetrics } from 'prom-client';
import type { RiskDecision } from '@risk-gateway/core';

export function createMetrics() {
  const registry = new Registry();
  collectDefaultMetrics({ register: registry, prefix: 'risk_gateway_' });
  const decisions = new Counter({
    name: 'risk_gateway_decisions_total',
    help: 'Risk decisions by outcome',
    labelNames: ['decision', 'degraded'] as const,
    registers: [registry],
  });
  const failures = new Counter({
    name: 'risk_gateway_dependency_failures_total',
    help: 'Dependency failures by dependency',
    labelNames: ['dependency'] as const,
    registers: [registry],
  });
  const duration = new Histogram({
    name: 'risk_gateway_evaluation_duration_ms',
    help: 'Risk evaluation duration in milliseconds',
    buckets: [1, 2, 5, 10, 25, 50, 100],
    registers: [registry],
  });
  const ruleMatches = new Counter({
    name: 'risk_gateway_rule_matches_total',
    help: 'Matched risk rules',
    labelNames: ['rule_id'] as const,
    registers: [registry],
  });
  const management = new Counter({
    name: 'risk_gateway_management_requests_total',
    help: 'Management endpoint outcomes',
    labelNames: ['route', 'status'] as const,
    registers: [registry],
  });
  const circuit = new Gauge({
    name: 'risk_gateway_redis_circuit_open',
    help: 'Redis circuit state inferred from degraded decisions',
    registers: [registry],
  });
  return {
    registry,
    record(decision: RiskDecision) {
      decisions.inc({ decision: decision.decision, degraded: String(decision.degraded ?? false) });
      duration.observe(decision.evaluationMs);
      for (const rule of decision.matchedRules ?? []) ruleMatches.inc({ rule_id: rule.ruleId });
      for (const dependency of decision.dependencyFailures ?? []) failures.inc({ dependency });
      if (decision.dependencyFailures?.includes('redis')) circuit.set(1);
    },
    recordManagement(route: string, status: number) {
      management.inc({ route, status: String(status) });
    },
  };
}
