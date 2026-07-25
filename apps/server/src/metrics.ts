import { Counter, Histogram, Registry, collectDefaultMetrics } from 'prom-client';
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
  return {
    registry,
    record(decision: RiskDecision) {
      decisions.inc({ decision: decision.decision, degraded: String(decision.degraded ?? false) });
      duration.observe(decision.evaluationMs);
      for (const dependency of decision.dependencyFailures ?? []) failures.inc({ dependency });
    },
  };
}
