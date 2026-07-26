import React, { useMemo, useState } from 'react';
import {
  inspectRiskExpression,
  type ExpressionFeatures,
  type ExpressionTraceStep,
} from '@risk-gateway/core/expression';
import { PlaygroundAstTree } from './PlaygroundAstTree';

type SimulatedAction = 'challenge' | 'block';
type ResultTab = 'trace' | 'ast';

interface Preset {
  id: string;
  label: string;
  description: string;
  expression: string;
  event: Record<string, unknown>;
  score: number;
  action?: SimulatedAction;
}

const presets: Preset[] = [
  {
    id: 'credential-stuffing',
    label: 'Credential stuffing',
    description: 'High login velocity from a command-line client.',
    expression: "ip.login_attempt.1m > 10 AND payload.userAgent CONTAINS 'curl'",
    event: {
      'ip.login_attempt.1m': 14,
      payload: { userAgent: 'curl/8.0.1', country: 'RU' },
    },
    score: 85,
    action: 'block',
  },
  {
    id: 'cross-border',
    label: 'Cross-border payment',
    description: 'A high-value payment with mismatched country data.',
    expression: 'payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry',
    event: {
      payload: {
        transaction: { amount: 1850, currency: 'USD' },
        cardCountry: 'RU',
        ipCountry: 'US',
      },
    },
    score: 65,
    action: 'challenge',
  },
  {
    id: 'replay',
    label: 'Request replay',
    description: 'A request ID seen again inside the replay window.',
    expression: 'replayed == true',
    event: { replayed: true },
    score: 100,
    action: 'block',
  },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function toFeatures(event: Record<string, unknown>): ExpressionFeatures {
  const features: ExpressionFeatures = {};
  for (const [key, value] of Object.entries(event)) {
    if (
      key !== 'payload' &&
      (typeof value === 'string' ||
        typeof value === 'number' ||
        typeof value === 'boolean' ||
        (Array.isArray(value) && value.every((item) => typeof item === 'string')))
    ) {
      features[key] = value;
    }
  }
  return features;
}

function formatValue(value: unknown): string {
  return value === undefined ? 'undefined' : JSON.stringify(value);
}

function DecisionBadge({ decision }: { decision: 'allow' | SimulatedAction }) {
  const colors = {
    allow: { background: '#d1fae5', color: '#065f46', label: 'Allow' },
    challenge: { background: '#fef3c7', color: '#92400e', label: 'Challenge' },
    block: { background: '#fee2e2', color: '#991b1b', label: 'Block' },
  };
  const style = colors[decision];
  return (
    <span style={{ ...style, borderRadius: 999, padding: '0.35rem 0.7rem', fontWeight: 700 }}>
      {style.label}
    </span>
  );
}

function TraceTable({ trace }: { trace: ExpressionTraceStep[] }) {
  if (trace.length === 0)
    return (
      <p className="lab-muted">Enter a valid expression and event object to inspect comparisons.</p>
    );
  return (
    <div className="lab-scroll">
      <table className="lab-table">
        <thead>
          <tr>
            <th>Signal</th>
            <th>Observed</th>
            <th>Operator</th>
            <th>Expected</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody>
          {trace.map((step, index) => (
            <tr key={`${step.path}-${index}`}>
              <td>
                <code>{step.path}</code>
              </td>
              <td>
                <code>{formatValue(step.observed)}</code>
              </td>
              <td>{step.operator}</td>
              <td>
                <code>{formatValue(step.expected)}</code>
              </td>
              <td>
                <span className={step.matched ? 'lab-true' : 'lab-false'}>
                  {step.matched ? 'Matched' : 'No match'}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Playground() {
  const initial = presets[0]!;
  const [selectedPreset, setSelectedPreset] = useState(initial.id);
  const [expression, setExpression] = useState(initial.expression);
  const [eventJson, setEventJson] = useState(JSON.stringify(initial.event, null, 2));
  const [score, setScore] = useState(initial.score);
  const [action, setAction] = useState<SimulatedAction | 'score'>(initial.action ?? 'score');
  const [tab, setTab] = useState<ResultTab>('trace');

  const result = useMemo(() => {
    let event: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(eventJson);
      if (!isRecord(parsed)) throw new Error('The event must be a JSON object.');
      event = parsed;
    } catch (error) {
      return {
        error: error instanceof Error ? error.message : 'Invalid JSON event.',
        trace: [],
        matched: false,
        ast: null,
      };
    }

    try {
      const inspected = inspectRiskExpression(expression, {
        features: toFeatures(event),
        payload: isRecord(event.payload) ? event.payload : undefined,
      });
      return { ...inspected, error: null };
    } catch (error) {
      return {
        error: error instanceof Error ? error.message : 'Invalid expression.',
        trace: [],
        matched: false,
        ast: null,
      };
    }
  }, [eventJson, expression]);

  const riskScore = result.matched ? score : 0;
  const decision: 'allow' | SimulatedAction = !result.matched
    ? 'allow'
    : action === 'score'
      ? riskScore >= 80
        ? 'block'
        : riskScore >= 50
          ? 'challenge'
          : 'allow'
      : action;

  const loadPreset = (preset: Preset) => {
    setSelectedPreset(preset.id);
    setExpression(preset.expression);
    setEventJson(JSON.stringify(preset.event, null, 2));
    setScore(preset.score);
    setAction(preset.action ?? 'score');
  };

  return (
    <section className="risk-lab">
      <style>{`
        .risk-lab { color: #172033; margin: 1.5rem auto 3rem; max-width: 1400px; }
        .risk-lab *, .risk-lab *::before, .risk-lab *::after { box-sizing: border-box; }
        .lab-hero { display: flex; justify-content: space-between; gap: 2rem; align-items: end; margin-bottom: 1.5rem; }
        .lab-eyebrow { color: #4f46e5; font-size: .75rem; font-weight: 800; letter-spacing: .1em; text-transform: uppercase; }
        .lab-title { color: #111827; font-size: clamp(2rem, 5vw, 3.5rem); letter-spacing: -.05em; line-height: 1; margin: .5rem 0 .75rem; }
        .lab-copy, .lab-muted { color: #64748b; line-height: 1.6; margin: 0; }
        .lab-link { color: #3730a3; font-weight: 700; text-decoration: none; white-space: nowrap; }
        .lab-grid { display: grid; grid-template-columns: minmax(250px, .75fr) minmax(0, 1.35fr) minmax(310px, .9fr); gap: 1rem; align-items: start; }
        .lab-panel { background: #fff; border: 1px solid #e2e8f0; border-radius: 18px; box-shadow: 0 10px 30px rgba(15, 23, 42, .06); padding: 1.15rem; }
        .lab-panel h2, .lab-panel h3 { color: #172033; font-size: .95rem; letter-spacing: -.01em; margin: 0 0 .85rem; }
        .lab-preset { background: transparent; border: 1px solid transparent; border-radius: 12px; cursor: pointer; display: block; margin: 0 0 .35rem; padding: .75rem; text-align: left; width: 100%; }
        .lab-preset:hover, .lab-preset[data-active='true'] { background: #eef2ff; border-color: #c7d2fe; }
        .lab-preset strong { color: #1e293b; display: block; margin-bottom: .2rem; }
        .lab-preset small { color: #64748b; line-height: 1.4; }
        .lab-label { color: #475569; display: block; font-size: .78rem; font-weight: 800; letter-spacing: .04em; margin-bottom: .5rem; text-transform: uppercase; }
        .lab-input { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 10px; color: #172033; font: .84rem/1.55 ui-monospace, SFMono-Regular, Menlo, monospace; min-height: 150px; padding: .8rem; resize: vertical; width: 100%; }
        .lab-input:focus { border-color: #6366f1; box-shadow: 0 0 0 3px rgba(99, 102, 241, .15); outline: none; }
        .lab-field + .lab-field { margin-top: 1rem; }
        .lab-result { background: linear-gradient(145deg, #f8fafc, #eef2ff); border: 1px solid #dbeafe; border-radius: 14px; padding: 1rem; }
        .lab-result-row { align-items: center; display: flex; justify-content: space-between; gap: 1rem; }
        .lab-metric { color: #64748b; font-size: .8rem; margin: 0 0 .15rem; }
        .lab-number { color: #172033; font-size: 1.7rem; font-weight: 800; letter-spacing: -.05em; margin: 0; }
        .lab-controls { border-top: 1px solid #e2e8f0; margin-top: 1rem; padding-top: 1rem; }
        .lab-controls input, .lab-controls select { accent-color: #4f46e5; width: 100%; }
        .lab-controls select { background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; color: #172033; margin-top: .35rem; padding: .45rem; }
        .lab-tabs { border-bottom: 1px solid #e2e8f0; display: flex; gap: .25rem; margin: 1rem 0; }
        .lab-tab { background: transparent; border: 0; border-bottom: 2px solid transparent; color: #64748b; cursor: pointer; font-weight: 700; padding: .55rem .75rem; }
        .lab-tab[data-active='true'] { border-color: #4f46e5; color: #3730a3; }
        .lab-scroll { overflow-x: auto; }
        .lab-table { border-collapse: collapse; font-size: .8rem; min-width: 590px; width: 100%; }
        .lab-table th { color: #64748b; font-size: .68rem; letter-spacing: .05em; padding: .5rem; text-align: left; text-transform: uppercase; }
        .lab-table td { border-top: 1px solid #e2e8f0; padding: .65rem .5rem; vertical-align: top; }
        .lab-table code { color: #334155; font-size: .76rem; white-space: nowrap; }
        .lab-true { color: #047857; font-weight: 700; } .lab-false { color: #b91c1c; font-weight: 700; }
        .lab-error { background: #fef2f2; border: 1px solid #fecaca; border-radius: 10px; color: #b91c1c; font-size: .86rem; padding: .75rem; }
        .lab-ast { background: #0f172a; border-radius: 12px; max-height: 390px; overflow: auto; padding: .7rem; }
        @media (max-width: 1040px) { .lab-grid { grid-template-columns: minmax(220px, .75fr) minmax(0, 1.25fr); } .lab-output { grid-column: 1 / -1; } }
        @media (max-width: 720px) { .lab-hero, .lab-grid { display: block; } .lab-hero { margin-bottom: 1.25rem; } .lab-link { display: inline-block; margin-top: 1rem; } .lab-panel { margin-bottom: .85rem; padding: 1rem; } }
      `}</style>
      <header className="lab-hero">
        <div>
          <div className="lab-eyebrow">Interactive lab</div>
          <h1 className="lab-title">Rule playground</h1>
          <p className="lab-copy">
            Write an expression, provide an event context, and inspect the exact comparison trace
            used by the browser-safe core evaluator.
          </p>
        </div>
        <a className="lab-link" href="../scenario-tester/">
          Try the scenario tester →
        </a>
      </header>

      <div className="lab-grid">
        <aside className="lab-panel">
          <h2>Start with a scenario</h2>
          {presets.map((preset) => (
            <button
              className="lab-preset"
              data-active={preset.id === selectedPreset}
              key={preset.id}
              onClick={() => loadPreset(preset)}
              type="button"
            >
              <strong>{preset.label}</strong>
              <small>{preset.description}</small>
            </button>
          ))}
        </aside>

        <div className="lab-panel">
          <div className="lab-field">
            <label className="lab-label" htmlFor="rule-expression">
              Rule expression
            </label>
            <textarea
              className="lab-input"
              id="rule-expression"
              onChange={(event) => setExpression(event.target.value)}
              value={expression}
            />
          </div>
          <div className="lab-field">
            <label className="lab-label" htmlFor="event-context">
              Event context
            </label>
            <textarea
              className="lab-input"
              id="event-context"
              onChange={(event) => setEventJson(event.target.value)}
              value={eventJson}
            />
          </div>
        </div>

        <aside className="lab-panel lab-output">
          <h2>Evaluation result</h2>
          {result.error ? (
            <p className="lab-error">{result.error}</p>
          ) : (
            <>
              <div className="lab-result">
                <div className="lab-result-row">
                  <div>
                    <p className="lab-metric">Decision</p>
                    <DecisionBadge decision={decision} />
                  </div>
                  <div style={{ textAlign: 'right' }}>
                    <p className="lab-metric">Risk score</p>
                    <p className="lab-number">
                      {riskScore}
                      <span style={{ color: '#94a3b8', fontSize: '.85rem' }}>/100</span>
                    </p>
                  </div>
                </div>
                <p className="lab-muted" style={{ fontSize: '.8rem', marginTop: '.85rem' }}>
                  {result.matched
                    ? 'The expression matched this event.'
                    : 'No rule matched; the simulated score is not applied.'}
                </p>
              </div>
              <div className="lab-controls">
                <label className="lab-label" htmlFor="score">
                  Rule score: {score}
                </label>
                <input
                  id="score"
                  max="100"
                  min="0"
                  onChange={(event) => setScore(Number(event.target.value))}
                  type="range"
                  value={score}
                />
                <label className="lab-label" htmlFor="action" style={{ marginTop: '.9rem' }}>
                  Action
                </label>
                <select
                  id="action"
                  onChange={(event) => {
                    const value = event.target.value;
                    if (value === 'score' || value === 'challenge' || value === 'block')
                      setAction(value);
                  }}
                  value={action}
                >
                  <option value="score">Use score thresholds</option>
                  <option value="challenge">Force challenge</option>
                  <option value="block">Force block</option>
                </select>
              </div>
            </>
          )}
        </aside>
      </div>

      <div className="lab-panel" style={{ marginTop: '1rem' }}>
        <div className="lab-tabs">
          <button
            className="lab-tab"
            data-active={tab === 'trace'}
            onClick={() => setTab('trace')}
            type="button"
          >
            Comparison trace
          </button>
          <button
            className="lab-tab"
            data-active={tab === 'ast'}
            onClick={() => setTab('ast')}
            type="button"
          >
            Parsed rule tree
          </button>
        </div>
        {tab === 'trace' ? (
          <TraceTable trace={result.trace} />
        ) : result.ast ? (
          <div className="lab-ast">
            <PlaygroundAstTree node={result.ast} />
          </div>
        ) : (
          <p className="lab-muted">Fix the expression to view its parsed tree.</p>
        )}
      </div>
    </section>
  );
}
