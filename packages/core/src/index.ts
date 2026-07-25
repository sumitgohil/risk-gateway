import { createHmac, randomUUID } from 'node:crypto';
import { z } from 'zod';

export const riskEventSchema = z
  .object({
    tenantId: z
      .string()
      .min(1)
      .max(128)
      .regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/),
    eventType: z
      .string()
      .min(1)
      .max(128)
      .regex(/^[A-Za-z][A-Za-z0-9._-]*$/),
    requestId: z.string().min(1).max(128),
    ip: z.string().ip(),
    accountId: z.string().min(1).max(128).optional(),
    visitorId: z.string().min(1).max(128).optional(),
    outcome: z.enum(['success', 'failure']).optional(),
  })
  .strict();

export type RiskEvent = z.infer<typeof riskEventSchema>;
export type RiskAction = 'allow' | 'monitor' | 'challenge' | 'block';
export type RiskFeatures = Record<string, number | boolean>;

export interface FeatureStore {
  collect(event: RiskEvent): Promise<RiskFeatures>;
}

export interface RiskRule {
  id: string;
  when: string;
  score: number;
  reason?: string;
  action?: Exclude<RiskAction, 'allow'>;
  enabled?: boolean;
}

export interface RuleMatch {
  ruleId: string;
  reason: string;
  score: number;
  feature: string;
  observed: number | boolean | undefined;
}

export interface RiskDecision {
  decisionId: string;
  decision: RiskAction;
  riskScore: number;
  reasons: string[];
  matchedRules: RuleMatch[];
  features: RiskFeatures;
  evaluationMs: number;
  ruleVersion: string;
  degraded: boolean;
  dependencyFailures: string[];
  shadow?: Omit<RiskDecision, 'shadow'>;
}

export interface RiskEngineOptions {
  featureStore: FeatureStore;
  rules: RiskRule[];
  ruleVersion?: string;
  shadowRules?: RiskRule[];
  thresholds?: { challenge: number; block: number };
}

export function isInRollout(identifier: string, percentage: number, secret: string): boolean {
  const digest = createHmac('sha256', secret).update(identifier).digest();
  return digest.readUInt32BE(0) % 100 < percentage;
}

const expression = /^([a-zA-Z][\w.]*)\s*(>=|<=|>|<|==)\s*(\d+(?:\.\d+)?)$/;

function matchesRule(rule: RiskRule, features: RiskFeatures): RuleMatch | undefined {
  const parsed = expression.exec(rule.when);
  if (!parsed) throw new Error(`Invalid rule expression for ${rule.id}: ${rule.when}`);

  const feature = parsed[1];
  const operator = parsed[2];
  const rawExpected = parsed[3];
  if (!feature || !operator || !rawExpected)
    throw new Error(`Invalid rule expression for ${rule.id}: ${rule.when}`);
  const observed = features[feature];
  const expected = Number(rawExpected);
  const actual = typeof observed === 'boolean' ? Number(observed) : observed;
  if (typeof actual !== 'number') return undefined;

  const matched =
    (operator === '>' && actual > expected) ||
    (operator === '>=' && actual >= expected) ||
    (operator === '<' && actual < expected) ||
    (operator === '<=' && actual <= expected) ||
    (operator === '==' && actual === expected);

  return matched
    ? { ruleId: rule.id, reason: rule.reason ?? rule.id, score: rule.score, feature, observed }
    : undefined;
}

export function validateRiskRules(rules: RiskRule[]): void {
  const ids = new Set<string>();
  for (const rule of rules) {
    if (ids.has(rule.id)) throw new Error(`Duplicate rule id: ${rule.id}`);
    ids.add(rule.id);
    if (!Number.isFinite(rule.score) || rule.score < 0)
      throw new Error(`Invalid rule score for ${rule.id}`);
    matchesRule(rule, {});
  }
}

function evaluateRules(
  rules: RiskRule[],
  features: RiskFeatures,
  ruleVersion: string,
  evaluationMs: number,
  thresholds: Required<NonNullable<RiskEngineOptions['thresholds']>>,
): Omit<RiskDecision, 'shadow'> {
  const matchedRules = rules
    .filter((rule) => rule.enabled !== false)
    .map((rule) => matchesRule(rule, features))
    .filter((match): match is RuleMatch => Boolean(match));
  const riskScore = Math.min(
    100,
    matchedRules.reduce((total, match) => total + match.score, 0),
  );
  const forcedAction = rules.find(
    (rule) => matchedRules.some((match) => match.ruleId === rule.id) && rule.action,
  )?.action;
  const decision =
    forcedAction ??
    (riskScore >= thresholds.block
      ? 'block'
      : riskScore >= thresholds.challenge
        ? 'challenge'
        : 'allow');

  return {
    decisionId: randomUUID(),
    decision,
    riskScore,
    reasons: matchedRules.map((match) => match.reason),
    matchedRules,
    features,
    evaluationMs,
    ruleVersion,
    degraded: false,
    dependencyFailures: [],
  };
}

export function createDegradedDecision(
  policy: 'fail_open' | 'fail_closed',
  dependency: string,
  ruleVersion = 'unavailable',
): Omit<RiskDecision, 'shadow'> {
  return {
    decisionId: randomUUID(),
    decision: policy === 'fail_closed' ? 'block' : 'monitor',
    riskScore: policy === 'fail_closed' ? 100 : 0,
    reasons: ['dependency_unavailable'],
    matchedRules: [],
    features: {},
    evaluationMs: 0,
    ruleVersion,
    degraded: true,
    dependencyFailures: [dependency],
  };
}

export function createOverrideDecision(
  decision: Exclude<RiskAction, 'monitor'>,
  reason: string,
  ruleVersion = 'list-override',
): Omit<RiskDecision, 'shadow'> {
  return {
    decisionId: randomUUID(),
    decision,
    riskScore: decision === 'block' ? 100 : 0,
    reasons: [reason],
    matchedRules: [],
    features: {},
    evaluationMs: 0,
    ruleVersion,
    degraded: false,
    dependencyFailures: [],
  };
}

export function createRiskEngine(options: RiskEngineOptions) {
  const thresholds = { challenge: 50, block: 80, ...options.thresholds };
  if (thresholds.challenge >= thresholds.block)
    throw new Error('challenge threshold must be lower than block threshold');
  validateRiskRules([...options.rules, ...(options.shadowRules ?? [])]);

  return {
    async evaluate(input: RiskEvent): Promise<RiskDecision> {
      const event = riskEventSchema.parse(input);
      const startedAt = performance.now();
      const features = await options.featureStore.collect(event);
      const evaluationMs = Number((performance.now() - startedAt).toFixed(3));
      const decision = evaluateRules(
        options.rules,
        features,
        options.ruleVersion ?? 'seed-v1',
        evaluationMs,
        thresholds,
      );
      if (!options.shadowRules) return decision;
      return {
        ...decision,
        shadow: evaluateRules(
          options.shadowRules,
          features,
          `${options.ruleVersion ?? 'seed-v1'}-shadow`,
          evaluationMs,
          thresholds,
        ),
      };
    },
  };
}
