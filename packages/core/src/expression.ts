export type ExpressionValue = string | number | boolean | null | string[];
export type ExpressionFeatures = Record<string, number | boolean | string | string[]>;
export interface ExpressionContext {
  features: ExpressionFeatures;
  payload?: Record<string, unknown>;
}
type Literal = Exclude<ExpressionValue, string[]>;
export type ComparisonOperator =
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

/** A comparison observed while inspecting a rule expression. */
export interface ExpressionTraceStep {
  path: string;
  operator: ComparisonOperator;
  observed: ExpressionValue | undefined;
  expected: ExpressionValue | Literal[] | undefined;
  matched: boolean;
}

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

class Parser {
  private cursor = 0;
  constructor(private readonly tokens: Token[]) {}
  parse(): ExpressionNode {
    const result = this.or();
    if (this.peek()) throw this.error('Unexpected token');
    return result;
  }
  private or(): ExpressionNode {
    let result = this.and();
    while (this.word('OR'))
      result = { kind: 'logical', operator: 'OR', left: result, right: this.and() };
    return result;
  }
  private and(): ExpressionNode {
    let result = this.unary();
    while (this.word('AND'))
      result = { kind: 'logical', operator: 'AND', left: result, right: this.unary() };
    return result;
  }
  private unary(): ExpressionNode {
    if (this.word('NOT')) return { kind: 'not', value: this.unary() };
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
    if (operator?.toUpperCase() === 'NOT' && this.word('IN')) operator = 'NOT IN';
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
  private word(value: string) {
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
  return new Parser(tokenize(source)).parse();
}

function resolve(node: ValueNode, context: ExpressionContext): ExpressionValue | undefined {
  if (node.kind === 'literal') return node.value;
  if (!node.value.startsWith('payload.')) return context.features[node.value];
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
function compare(
  operator: ComparisonOperator,
  left: ExpressionValue | undefined,
  right: ExpressionValue | Literal[] | undefined,
): boolean {
  if (left === undefined || right === undefined) return false;
  if (operator === 'IN' || operator === 'NOT IN') {
    const contained = Array.isArray(right) && right.some((value) => value === left);
    return operator === 'IN' ? contained : !contained;
  }
  if (operator === 'CONTAINS')
    return (
      (typeof left === 'string' && typeof right === 'string' && left.includes(right)) ||
      (Array.isArray(left) && typeof right === 'string' && left.includes(right))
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
function evaluate(node: ExpressionNode, context: ExpressionContext): boolean {
  if (node.kind === 'logical')
    return node.operator === 'AND'
      ? evaluate(node.left, context) && evaluate(node.right, context)
      : evaluate(node.left, context) || evaluate(node.right, context);
  if (node.kind === 'not') return !evaluate(node.value, context);
  return compare(
    node.operator,
    resolve(node.left, context),
    Array.isArray(node.right) ? node.right : resolve(node.right, context),
  );
}

function collectTrace(
  node: ExpressionNode,
  context: ExpressionContext,
  trace: ExpressionTraceStep[],
): void {
  if (node.kind === 'logical') {
    collectTrace(node.left, context, trace);
    collectTrace(node.right, context, trace);
    return;
  }
  if (node.kind === 'not') {
    collectTrace(node.value, context, trace);
    return;
  }

  const observed = resolve(node.left, context);
  const expected = Array.isArray(node.right) ? node.right : resolve(node.right, context);
  trace.push({
    path: node.left.kind === 'path' ? node.left.value : 'literal',
    operator: node.operator,
    observed,
    expected,
    matched: compare(node.operator, observed, expected),
  });
}
export function evaluateRiskExpression(
  source: string,
  context: ExpressionContext,
): { ast: ExpressionNode; matched: boolean } {
  const ast = parseRiskExpression(source);
  return { ast, matched: evaluate(ast, context) };
}

/**
 * Evaluates a rule with the same semantics as the engine and returns a
 * comparison-level explanation suitable for a user interface.
 */
export function inspectRiskExpression(
  source: string,
  context: ExpressionContext,
): { ast: ExpressionNode; matched: boolean; trace: ExpressionTraceStep[] } {
  const ast = parseRiskExpression(source);
  const trace: ExpressionTraceStep[] = [];
  collectTrace(ast, context, trace);
  return { ast, matched: evaluate(ast, context), trace };
}
