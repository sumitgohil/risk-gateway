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
    payload: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

export type RiskEvent = z.infer<typeof riskEventSchema>;
export type RiskAction = 'allow' | 'monitor' | 'challenge' | 'block';
export type RiskFeatures = Record<string, number | boolean | string | string[]>;
export interface ExpressionContext {
  features: RiskFeatures;
  payload?: Record<string, unknown>;
}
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
  observed: unknown;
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

type Literal = string | number | boolean | null;
type ComparisonOperator =
  '==' | '!=' | '>' | '>=' | '<' | '<=' | 'IN' | 'NOT IN' | 'CONTAINS' | 'REGEX';
export type ExpressionNode =
  | {
      kind: 'comparison';
      operator: ComparisonOperator;
      left: ValueNode;
      right: ValueNode | Literal[];
    }
  | { kind: 'logical'; operator: 'AND' | 'OR'; left: ExpressionNode; right: ExpressionNode }
  | { kind: 'not'; value: ExpressionNode };
type ValueNode = { kind: 'path'; value: string } | { kind: 'literal'; value: Literal };
type Token = { value: string; offset: number };

function tokenize(source: string): Token[] {
  if (source.length > 2_048) throw new Error('Rule expression exceeds 2048 characters');
  const tokens: Token[] = [];
  let index = 0;
  while (index < source.length) {
    if (/\s/.test(source[index] ?? '')) {
      index += 1;
      continue;
    }
    const offset = index;
    const character = source[index] ?? '';
    if ('()[],'.includes(character)) {
      tokens.push({ value: character, offset });
      index += 1;
      continue;
    }
    if (character === "'") {
      index += 1;
      let value = '';
      while (index < source.length && source[index] !== "'") {
        if (source[index] === '\\' && index + 1 < source.length) index += 1;
        value += source[index] ?? '';
        index += 1;
      }
      if (source[index] !== "'") throw new Error(`Unterminated string at ${offset}`);
      tokens.push({ value: `'${value}'`, offset });
      index += 1;
      continue;
    }
    const match = /^(>=|<=|!=|==|>|<|[A-Za-z_][A-Za-z0-9_.]*|-?\d+(?:\.\d+)?)/.exec(
      source.slice(index),
    );
    if (!match?.[0]) throw new Error(`Unexpected token at ${offset}`);
    tokens.push({ value: match[0], offset });
    index += match[0].length;
  }
  return tokens;
}

class ExpressionParser {
  private cursor = 0;
  constructor(private readonly tokens: Token[]) {}
  parse(): ExpressionNode {
    const result = this.or();
    if (this.peek()) throw this.error('Unexpected token');
    return result;
  }
  private or(): ExpressionNode {
    let result = this.and();
    while (this.consumeWord('OR'))
      result = { kind: 'logical', operator: 'OR', left: result, right: this.and() };
    return result;
  }
  private and(): ExpressionNode {
    let result = this.unary();
    while (this.consumeWord('AND'))
      result = { kind: 'logical', operator: 'AND', left: result, right: this.unary() };
    return result;
  }
  private unary(): ExpressionNode {
    if (this.consumeWord('NOT')) return { kind: 'not', value: this.unary() };
    if (this.consume('(')) {
      const result = this.or();
      this.expect(')');
      return result;
    }
    return this.comparison();
  }
  private comparison(): ExpressionNode {
    const left = this.value();
    let operator = this.next()?.value;
    if (operator?.toUpperCase() === 'NOT' && this.consumeWord('IN')) operator = 'NOT IN';
    else if (operator) operator = operator.toUpperCase();
    if (
      !operator ||
      !['==', '!=', '>', '>=', '<', '<=', 'IN', 'NOT IN', 'CONTAINS', 'REGEX'].includes(operator)
    )
      throw this.error('Expected comparison operator');
    const right = operator === 'IN' || operator === 'NOT IN' ? this.list() : this.value();
    if (
      operator === 'REGEX' &&
      (Array.isArray(right) ||
        right.kind !== 'literal' ||
        typeof right.value !== 'string' ||
        right.value.length > 256)
    )
      throw this.error('REGEX requires a string pattern up to 256 characters');
    return { kind: 'comparison', operator: operator as ComparisonOperator, left, right };
  }
  private list(): Literal[] {
    const open = this.next()?.value;
    const close = open === '[' ? ']' : open === '(' ? ')' : undefined;
    if (!close) throw this.error('Expected list');
    const values: Literal[] = [];
    if (this.peek()?.value === close) {
      this.next();
      return values;
    }
    do {
      const value = this.value();
      if (value.kind !== 'literal') throw this.error('List values must be literals');
      values.push(value.value);
    } while (this.consume(','));
    this.expect(close);
    return values;
  }
  private value(): ValueNode {
    const token = this.next();
    if (!token) throw this.error('Expected value');
    if (token.value.startsWith("'")) return { kind: 'literal', value: token.value.slice(1, -1) };
    if (/^-?\d/.test(token.value)) return { kind: 'literal', value: Number(token.value) };
    if (token.value === 'true' || token.value === 'false')
      return { kind: 'literal', value: token.value === 'true' };
    if (token.value === 'null') return { kind: 'literal', value: null };
    return { kind: 'path', value: token.value };
  }
  private peek() {
    return this.tokens[this.cursor];
  }
  private next() {
    const token = this.peek();
    this.cursor += 1;
    return token;
  }
  private consume(value: string) {
    if (this.peek()?.value === value) {
      this.cursor += 1;
      return true;
    }
    return false;
  }
  private consumeWord(value: string) {
    if (this.peek()?.value.toUpperCase() === value) {
      this.cursor += 1;
      return true;
    }
    return false;
  }
  private expect(value: string) {
    if (!this.consume(value)) throw this.error(`Expected ${value}`);
  }
  private error(message: string) {
    return new Error(`${message} at ${this.peek()?.offset ?? 'end'}`);
  }
}

export function parseRiskExpression(source: string): ExpressionNode {
  return new ExpressionParser(tokenize(source)).parse();
}
function resolveValue(node: ValueNode, context: ExpressionContext): Literal | string[] | undefined {
  if (node.kind === 'literal') return node.value;
  if (node.value.startsWith('payload.')) {
    let current: unknown = context.payload;
    for (const segment of node.value.slice('payload.'.length).split('.')) {
      if (!current || typeof current !== 'object' || Array.isArray(current)) return undefined;
      current = (current as Record<string, unknown>)[segment];
    }
    return typeof current === 'number' ||
      typeof current === 'string' ||
      typeof current === 'boolean' ||
      current === null ||
      (Array.isArray(current) && current.every((item) => typeof item === 'string'))
      ? current
      : undefined;
  }
  return context.features[node.value];
}
function compare(operator: ComparisonOperator, left: unknown, right: unknown): boolean {
  if (left === undefined || right === undefined) return false;
  if (operator === 'IN' || operator === 'NOT IN') {
    const contained = Array.isArray(right) && right.some((value) => value === left);
    return operator === 'IN' ? contained : !contained;
  }
  if (operator === 'CONTAINS')
    return (
      (typeof left === 'string' && typeof right === 'string' && left.includes(right)) ||
      (Array.isArray(left) && left.includes(right as string))
    );
  if (operator === 'REGEX') {
    try {
      return (
        typeof left === 'string' && typeof right === 'string' && new RegExp(right, 'u').test(left)
      );
    } catch {
      return false;
    }
  }
  if (operator === '==') return left === right;
  if (operator === '!=') return left !== right;
  if (typeof left !== 'number' || typeof right !== 'number') return false;
  return (
    (operator === '>' && left > right) ||
    (operator === '>=' && left >= right) ||
    (operator === '<' && left < right) ||
    (operator === '<=' && left <= right)
  );
}
function evaluateExpression(node: ExpressionNode, context: ExpressionContext): boolean {
  if (node.kind === 'logical')
    return node.operator === 'AND'
      ? evaluateExpression(node.left, context) && evaluateExpression(node.right, context)
      : evaluateExpression(node.left, context) || evaluateExpression(node.right, context);
  if (node.kind === 'not') return !evaluateExpression(node.value, context);
  return compare(
    node.operator,
    resolveValue(node.left, context),
    Array.isArray(node.right) ? node.right : resolveValue(node.right, context),
  );
}
export function evaluateRiskExpression(
  source: string,
  context: ExpressionContext,
): { ast: ExpressionNode; matched: boolean } {
  const ast = parseRiskExpression(source);
  return { ast, matched: evaluateExpression(ast, context) };
}
function firstPath(node: ExpressionNode): string {
  if (node.kind === 'comparison') return node.left.kind === 'path' ? node.left.value : 'literal';
  if (node.kind === 'not') return firstPath(node.value);
  return firstPath(node.left);
}
function matchesRule(
  rule: RiskRule,
  event: RiskEvent,
  features: RiskFeatures,
): RuleMatch | undefined {
  const { ast: expression, matched } = evaluateRiskExpression(rule.when, {
    features,
    payload: event.payload,
  });
  if (!matched) return undefined;
  const feature = firstPath(expression);
  return {
    ruleId: rule.id,
    reason: rule.reason ?? rule.id,
    score: rule.score,
    feature,
    observed: feature.startsWith('payload.')
      ? resolveValue({ kind: 'path', value: feature }, { features, payload: event.payload })
      : features[feature],
  };
}
export function validateRiskRules(rules: RiskRule[]): void {
  const ids = new Set<string>();
  for (const rule of rules) {
    if (ids.has(rule.id)) throw new Error(`Duplicate rule id: ${rule.id}`);
    ids.add(rule.id);
    if (!Number.isFinite(rule.score) || rule.score < 0)
      throw new Error(`Invalid rule score for ${rule.id}`);
    try {
      parseRiskExpression(rule.when);
    } catch (error) {
      throw new Error(
        `Invalid rule expression for ${rule.id}: ${error instanceof Error ? error.message : 'parse failure'}`,
      );
    }
  }
}
export function isInRollout(identifier: string, percentage: number, secret: string): boolean {
  const digest = createHmac('sha256', secret).update(identifier).digest();
  return digest.readUInt32BE(0) % 100 < percentage;
}
function evaluateRules(
  rules: RiskRule[],
  event: RiskEvent,
  features: RiskFeatures,
  ruleVersion: string,
  evaluationMs: number,
  thresholds: Required<NonNullable<RiskEngineOptions['thresholds']>>,
): Omit<RiskDecision, 'shadow'> {
  const matchedRules = rules
    .filter((rule) => rule.enabled !== false)
    .map((rule) => matchesRule(rule, event, features))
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
        event,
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
          event,
          features,
          `${options.ruleVersion ?? 'seed-v1'}-shadow`,
          evaluationMs,
          thresholds,
        ),
      };
    },
  };
}
