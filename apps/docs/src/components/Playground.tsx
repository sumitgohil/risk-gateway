import React, { useState, useMemo } from 'react';
import {
  inspectRiskExpression,
  type ExpressionFeatures,
  type ExpressionNode,
  type ExpressionTraceStep,
} from '@risk-gateway/core/expression';
import { PlaygroundAstTree } from './PlaygroundAstTree';

type SimulatedAction = 'challenge' | 'block';

interface ScenarioPreset {
  id: string;
  name: string;
  badge: string;
  description: string;
  expression: string;
  payloadJson: string;
  score: number;
  reason: string;
  action?: SimulatedAction;
}

const PRESETS: ScenarioPreset[] = [
  {
    id: 'bot',
    name: 'Credential Stuffing & Bot',
    badge: 'Security',
    description: 'Detects high login velocity paired with curl user-agent or high-risk countries.',
    expression:
      "(ip.login_attempt.1m > 10 AND payload.userAgent CONTAINS 'curl') OR payload.country IN ('RU', 'CN')",
    payloadJson: JSON.stringify(
      {
        'ip.login_attempt.1m': 14,
        payload: {
          userAgent: 'curl/8.0.1 (x86_64-apple-darwin22.0)',
          country: 'RU',
        },
      },
      null,
      2,
    ),
    score: 85,
    reason: 'bot_credential_stuffing_detected',
    action: 'block',
  },
  {
    id: 'cross-border',
    name: 'High-Value Cross-Border',
    badge: 'Fraud',
    description:
      'Flags transaction amounts >= $1,000 where card issuance country differs from IP country.',
    expression: 'payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry',
    payloadJson: JSON.stringify(
      {
        payload: {
          transaction: { amount: 1850, currency: 'USD' },
          cardCountry: 'RU',
          ipCountry: 'US',
        },
      },
      null,
      2,
    ),
    score: 65,
    reason: 'high_value_country_mismatch',
    action: 'challenge',
  },
  {
    id: 'subnet',
    name: 'Subnet Velocity & Failures',
    badge: 'Abuse',
    description:
      'Catches distributed attacks across /24 IPv4 subnets with elevated login failure rates.',
    expression: 'ipPrefix.login_attempt.1h > 100 AND ip.failures.1m >= 5',
    payloadJson: JSON.stringify(
      {
        'ipPrefix.login_attempt.1h': 142,
        'ip.failures.1m': 6,
      },
      null,
      2,
    ),
    score: 75,
    reason: 'subnet_velocity_and_failures',
  },
  {
    id: 'replay',
    name: 'Replay Attack Safeguard',
    badge: 'Replay',
    description: 'Immediate block when a duplicate request ID is replayed within 5 minutes.',
    expression: 'replayed == true',
    payloadJson: JSON.stringify(
      {
        replayed: true,
      },
      null,
      2,
    ),
    score: 100,
    action: 'block',
    reason: 'replayed_request_detected',
  },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function toExpressionFeatures(payload: Record<string, unknown>): ExpressionFeatures {
  const features: ExpressionFeatures = {};
  for (const [key, value] of Object.entries(payload)) {
    if (
      key !== 'payload' &&
      (typeof value === 'number' ||
        typeof value === 'string' ||
        typeof value === 'boolean' ||
        (Array.isArray(value) && value.every((item) => typeof item === 'string')))
    ) {
      features[key] = value;
    }
  }
  return features;
}

export function Playground() {
  const [selectedPresetId, setSelectedPresetId] = useState(PRESETS[0]!.id);
  const [expression, setExpression] = useState(PRESETS[0]!.expression);
  const [payloadJson, setPayloadJson] = useState(PRESETS[0]!.payloadJson);
  const [ruleScore, setRuleScore] = useState(PRESETS[0]!.score);
  const [forcedAction, setForcedAction] = useState<SimulatedAction | 'none'>(
    PRESETS[0]!.action ?? 'none',
  );
  const [activeTab, setActiveTab] = useState<'trace' | 'ast' | 'simulator'>('trace');

  const evaluation = useMemo(() => {
    const start = performance.now();
    let ast: ExpressionNode | null = null;
    let parseError: string | null = null;
    let jsonError: string | null = null;
    let isMatched = false;
    let traceList: ExpressionTraceStep[] = [];

    let parsedPayload: Record<string, unknown> = {};
    try {
      const parsedValue: unknown = JSON.parse(payloadJson);
      if (!isRecord(parsedValue)) throw new Error('JSON payload must be an object');
      parsedPayload = parsedValue;
    } catch {
      jsonError = 'Provide a valid JSON object for the event context';
    }

    if (!jsonError) {
      try {
        const inspected = inspectRiskExpression(expression, {
          features: toExpressionFeatures(parsedPayload),
          payload: isRecord(parsedPayload.payload) ? parsedPayload.payload : undefined,
        });
        ast = inspected.ast;
        isMatched = inspected.matched;
        traceList = inspected.trace;
      } catch (err) {
        parseError = err instanceof Error ? err.message : 'Evaluation execution error';
      }
    }

    const elapsedMs = (performance.now() - start).toFixed(2);
    const riskScore = isMatched ? Math.min(100, ruleScore) : 0;
    const calculatedDecision = !isMatched
      ? 'allow'
      : forcedAction !== 'none'
        ? forcedAction
        : riskScore >= 80
          ? 'block'
          : riskScore >= 50
            ? 'challenge'
            : 'allow';

    return {
      ast,
      parseError,
      jsonError,
      isMatched,
      traceList,
      elapsedMs,
      riskScore,
      calculatedDecision,
    };
  }, [expression, payloadJson, ruleScore, forcedAction]);

  return (
    <div
      className="risk-playground"
      style={{
        fontFamily: 'Inter, system-ui, -apple-system, sans-serif',
        borderRadius: '12px',
        border: '1px solid rgba(255, 255, 255, 0.12)',
        background: 'linear-gradient(180deg, #0f172a 0%, #020617 100%)',
        boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.5), 0 8px 10px -6px rgba(0, 0, 0, 0.3)',
        padding: '1.75rem',
        color: '#f8fafc',
        margin: '2rem 0',
      }}
    >
      <style>{`
        .risk-playground__input-grid,
        .risk-playground__simulator-grid {
          display: grid;
          grid-template-columns: repeat(2, minmax(0, 1fr));
          gap: 1.25rem;
        }
        @media (max-width: 720px) {
          .risk-playground { padding: 1rem !important; }
          .risk-playground__input-grid,
          .risk-playground__simulator-grid { grid-template-columns: 1fr; }
          .risk-playground__header { align-items: flex-start !important; gap: 0.75rem; }
          .risk-playground__result { align-items: flex-start !important; gap: 1rem; flex-direction: column; }
        }
      `}</style>
      {/* Header Bar */}
      <div
        className="risk-playground__header"
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          borderBottom: '1px solid #1e293b',
          paddingBottom: '1rem',
          marginBottom: '1.5rem',
          flexWrap: 'wrap',
          gap: '0.75rem',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <span style={{ fontSize: '1.4rem' }}>⚡</span>
            <h3 style={{ margin: 0, fontSize: '1.35rem', fontWeight: 700, color: '#38bdf8' }}>
              Interactive Rule Engine Playground
            </h3>
          </div>
          <p style={{ margin: '0.25rem 0 0 2rem', fontSize: '0.85rem', color: '#94a3b8' }}>
            Real-time client-side AST parser & boolean evaluator powered by{' '}
            <code>@risk-gateway/core</code>
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <span
            style={{
              background: '#0284c7',
              color: '#fff',
              padding: '0.25rem 0.65rem',
              borderRadius: '20px',
              fontSize: '0.75rem',
              fontWeight: 600,
            }}
          >
            v0.4.0 Live AST Engine
          </span>
        </div>
      </div>

      {/* Preset Scenarios Selector */}
      <div style={{ marginBottom: '1.5rem' }}>
        <div
          style={{
            fontSize: '0.85rem',
            fontWeight: 600,
            color: '#94a3b8',
            marginBottom: '0.6rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem',
          }}
        >
          <span>🎯 Select Real-World Preset Scenario:</span>
        </div>
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
            gap: '0.75rem',
          }}
        >
          {PRESETS.map((preset) => {
            const isSelected = selectedPresetId === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  setSelectedPresetId(preset.id);
                  setExpression(preset.expression);
                  setPayloadJson(preset.payloadJson);
                  setRuleScore(preset.score);
                  setForcedAction(preset.action ?? 'none');
                }}
                style={{
                  textAlign: 'left',
                  background: isSelected
                    ? 'linear-gradient(135deg, #1e293b 0%, #0f172a 100%)'
                    : '#0f172a',
                  border: isSelected ? '2px solid #38bdf8' : '1px solid #1e293b',
                  borderRadius: '8px',
                  padding: '0.75rem',
                  cursor: 'pointer',
                  transition: 'all 0.2s ease',
                  boxShadow: isSelected ? '0 0 12px rgba(56, 189, 248, 0.25)' : 'none',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    marginBottom: '0.35rem',
                  }}
                >
                  <span
                    style={{
                      fontSize: '0.85rem',
                      fontWeight: 700,
                      color: isSelected ? '#38bdf8' : '#f1f5f9',
                    }}
                  >
                    {preset.name}
                  </span>
                  <span
                    style={{
                      fontSize: '0.65rem',
                      background: '#334155',
                      color: '#cbd5e1',
                      padding: '0.1rem 0.4rem',
                      borderRadius: '4px',
                      fontWeight: 600,
                    }}
                  >
                    {preset.badge}
                  </span>
                </div>
                <div style={{ fontSize: '0.75rem', color: '#64748b', lineHeight: 1.35 }}>
                  {preset.description}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Code Input Panels */}
      <div
        className="risk-playground__input-grid"
        style={{
          marginBottom: '1.5rem',
        }}
      >
        {/* Expression Editor */}
        <div
          style={{
            background: '#0f172a',
            border: '1px solid #1e293b',
            borderRadius: '8px',
            padding: '1rem',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: '0.5rem',
            }}
          >
            <label style={{ fontSize: '0.85rem', fontWeight: 600, color: '#38bdf8' }}>
              Rule{' '}
              <code
                style={{
                  color: '#f43f5e',
                  background: '#331523',
                  padding: '0.1rem 0.4rem',
                  borderRadius: '4px',
                }}
              >
                when
              </code>{' '}
              Expression DSL:
            </label>
            <button
              type="button"
              onClick={() => setExpression('')}
              style={{
                background: 'transparent',
                border: 'none',
                color: '#64748b',
                fontSize: '0.75rem',
                cursor: 'pointer',
              }}
            >
              Clear
            </button>
          </div>
          <textarea
            value={expression}
            onChange={(e) => setExpression(e.target.value)}
            rows={7}
            placeholder="Type expression e.g. ip.login_attempt.1m > 10 AND payload.userAgent CONTAINS 'curl'"
            style={{
              width: '100%',
              fontFamily: 'JetBrains Mono, Fira Code, monospace',
              fontSize: '0.85rem',
              lineHeight: 1.5,
              background: '#020617',
              color: '#f8fafc',
              border: evaluation.parseError ? '1.5px solid #f43f5e' : '1px solid #334155',
              borderRadius: '6px',
              padding: '0.75rem',
              boxSizing: 'border-box',
              resize: 'vertical',
              outline: 'none',
            }}
          />
          <div
            style={{
              fontSize: '0.75rem',
              color: '#64748b',
              marginTop: '0.35rem',
              textAlign: 'right',
            }}
          >
            Length: {expression.length} / 2048 chars
          </div>
        </div>

        {/* JSON Payload Editor */}
        <div
          style={{
            background: '#0f172a',
            border: '1px solid #1e293b',
            borderRadius: '8px',
            padding: '1rem',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: '0.5rem',
            }}
          >
            <label style={{ fontSize: '0.85rem', fontWeight: 600, color: '#a855f7' }}>
              Event Signals & Payload Context (JSON):
            </label>
            <button
              type="button"
              onClick={() => {
                try {
                  setPayloadJson(JSON.stringify(JSON.parse(payloadJson), null, 2));
                } catch {
                  // ignore format failure
                }
              }}
              style={{
                background: 'transparent',
                border: 'none',
                color: '#64748b',
                fontSize: '0.75rem',
                cursor: 'pointer',
              }}
            >
              Format JSON
            </button>
          </div>
          <textarea
            value={payloadJson}
            onChange={(e) => setPayloadJson(e.target.value)}
            rows={7}
            placeholder='{\n  "ip.login_attempt.1m": 12,\n  "payload": { "country": "RU" }\n}'
            style={{
              width: '100%',
              fontFamily: 'JetBrains Mono, Fira Code, monospace',
              fontSize: '0.85rem',
              lineHeight: 1.5,
              background: '#020617',
              color: '#f8fafc',
              border: evaluation.jsonError ? '1.5px solid #f43f5e' : '1px solid #334155',
              borderRadius: '6px',
              padding: '0.75rem',
              boxSizing: 'border-box',
              resize: 'vertical',
              outline: 'none',
            }}
          />
          <div
            style={{
              fontSize: '0.75rem',
              color: '#64748b',
              marginTop: '0.35rem',
              textAlign: 'right',
            }}
          >
            JSON Context Scope
          </div>
        </div>
      </div>

      {/* Error Alert Box */}
      {(evaluation.parseError || evaluation.jsonError) && (
        <div
          style={{
            background: 'linear-gradient(90deg, #450a0a 0%, #2d0607 100%)',
            border: '1px solid #f43f5e',
            color: '#fca5a5',
            padding: '0.85rem 1.25rem',
            borderRadius: '8px',
            marginBottom: '1.5rem',
            fontSize: '0.85rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.75rem',
          }}
        >
          <span style={{ fontSize: '1.2rem' }}>⚠️</span>
          <div>
            <strong style={{ color: '#fff' }}>Parse / Evaluation Warning:</strong>
            <div style={{ marginTop: '0.2rem', fontFamily: 'monospace' }}>
              {evaluation.parseError || evaluation.jsonError}
            </div>
          </div>
        </div>
      )}

      {/* Live Result Status Card */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '1.25rem 1.5rem',
          background:
            evaluation.parseError || evaluation.jsonError
              ? '#1e293b'
              : evaluation.isMatched
                ? 'linear-gradient(90deg, #064e3b 0%, #022c22 100%)'
                : 'linear-gradient(90deg, #1e1b4b 0%, #0f172a 100%)',
          borderRadius: '10px',
          border: evaluation.isMatched ? '1.5px solid #10b981' : '1px solid #334155',
          boxShadow: evaluation.isMatched ? '0 0 20px rgba(16, 185, 129, 0.25)' : 'none',
          marginBottom: '1.5rem',
          flexWrap: 'wrap',
          gap: '1rem',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
          <span style={{ fontSize: '0.9rem', color: '#cbd5e1', fontWeight: 600 }}>
            Engine Evaluation Outcome:
          </span>
          {evaluation.parseError || evaluation.jsonError ? (
            <span
              style={{
                padding: '0.4rem 1rem',
                borderRadius: '30px',
                background: '#475569',
                color: '#fff',
                fontWeight: 700,
                fontSize: '0.95rem',
              }}
            >
              ⚠️ INVALID SYNTAX
            </span>
          ) : evaluation.isMatched ? (
            <span
              style={{
                padding: '0.4rem 1rem',
                borderRadius: '30px',
                background: '#10b981',
                color: '#022c22',
                fontWeight: 800,
                fontSize: '0.95rem',
                letterSpacing: '0.02em',
                boxShadow: '0 0 10px rgba(16, 185, 129, 0.4)',
              }}
            >
              ✅ MATCHED (true)
            </span>
          ) : (
            <span
              style={{
                padding: '0.4rem 1rem',
                borderRadius: '30px',
                background: '#334155',
                color: '#94a3b8',
                fontWeight: 700,
                fontSize: '0.95rem',
              }}
            >
              ❌ NOT MATCHED (false)
            </span>
          )}
        </div>
        <div
          style={{
            fontSize: '0.8rem',
            color: '#94a3b8',
            display: 'flex',
            alignItems: 'center',
            gap: '1.25rem',
          }}
        >
          <span>
            Execution Time: <strong style={{ color: '#38bdf8' }}>{evaluation.elapsedMs}ms</strong>
          </span>
          <span>
            Matched Rules:{' '}
            <strong style={{ color: '#10b981' }}>{evaluation.isMatched ? '1 / 1' : '0 / 1'}</strong>
          </span>
        </div>
      </div>

      {/* Tabbed Inspector Section */}
      <div
        style={{
          background: '#0f172a',
          border: '1px solid #1e293b',
          borderRadius: '8px',
          overflow: 'hidden',
        }}
      >
        <div style={{ display: 'flex', borderBottom: '1px solid #1e293b', background: '#020617' }}>
          <button
            type="button"
            onClick={() => setActiveTab('trace')}
            style={{
              padding: '0.75rem 1.25rem',
              background: activeTab === 'trace' ? '#0f172a' : 'transparent',
              color: activeTab === 'trace' ? '#38bdf8' : '#64748b',
              border: 'none',
              borderBottom: activeTab === 'trace' ? '2px solid #38bdf8' : '2px solid transparent',
              fontWeight: 600,
              fontSize: '0.85rem',
              cursor: 'pointer',
            }}
          >
            🔍 Variable Trace Matrix ({evaluation.traceList.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('ast')}
            style={{
              padding: '0.75rem 1.25rem',
              background: activeTab === 'ast' ? '#0f172a' : 'transparent',
              color: activeTab === 'ast' ? '#38bdf8' : '#64748b',
              border: 'none',
              borderBottom: activeTab === 'ast' ? '2px solid #38bdf8' : '2px solid transparent',
              fontWeight: 600,
              fontSize: '0.85rem',
              cursor: 'pointer',
            }}
          >
            🌳 AST Tree Visualizer
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('simulator')}
            style={{
              padding: '0.75rem 1.25rem',
              background: activeTab === 'simulator' ? '#0f172a' : 'transparent',
              color: activeTab === 'simulator' ? '#38bdf8' : '#64748b',
              border: 'none',
              borderBottom:
                activeTab === 'simulator' ? '2px solid #38bdf8' : '2px solid transparent',
              fontWeight: 600,
              fontSize: '0.85rem',
              cursor: 'pointer',
            }}
          >
            🎛️ Score & Action Simulator
          </button>
        </div>

        <div style={{ padding: '1.25rem' }}>
          {activeTab === 'trace' && (
            <div>
              <div style={{ fontSize: '0.8rem', color: '#94a3b8', marginBottom: '0.75rem' }}>
                Extracted variable resolution trace showing observed values from context vs
                comparison operands:
              </div>
              {evaluation.traceList.length === 0 ? (
                <div
                  style={{
                    color: '#64748b',
                    fontSize: '0.85rem',
                    fontStyle: 'italic',
                    padding: '1rem',
                    textAlign: 'center',
                  }}
                >
                  No comparison steps executed yet or syntax error in rule.
                </div>
              ) : (
                <div style={{ overflowX: 'auto' }}>
                  <table
                    style={{
                      width: '100%',
                      borderCollapse: 'collapse',
                      fontSize: '0.85rem',
                      textAlign: 'left',
                    }}
                  >
                    <thead>
                      <tr style={{ borderBottom: '1px solid #334155', color: '#94a3b8' }}>
                        <th style={{ padding: '0.5rem' }}>Target Variable / Path</th>
                        <th style={{ padding: '0.5rem' }}>Operator</th>
                        <th style={{ padding: '0.5rem' }}>Observed Context Value</th>
                        <th style={{ padding: '0.5rem' }}>Expected Value</th>
                        <th style={{ padding: '0.5rem' }}>Condition Result</th>
                      </tr>
                    </thead>
                    <tbody>
                      {evaluation.traceList.map((step, idx) => (
                        <tr
                          key={idx}
                          style={{ borderBottom: '1px solid #1e293b', fontFamily: 'monospace' }}
                        >
                          <td
                            style={{ padding: '0.6rem 0.5rem', color: '#38bdf8', fontWeight: 600 }}
                          >
                            {step.path}
                          </td>
                          <td
                            style={{ padding: '0.6rem 0.5rem', color: '#f43f5e', fontWeight: 700 }}
                          >
                            {step.operator}
                          </td>
                          <td style={{ padding: '0.6rem 0.5rem', color: '#f8fafc' }}>
                            {JSON.stringify(step.observed) ?? 'undefined'}
                          </td>
                          <td style={{ padding: '0.6rem 0.5rem', color: '#a855f7' }}>
                            {JSON.stringify(step.expected)}
                          </td>
                          <td style={{ padding: '0.6rem 0.5rem' }}>
                            {step.matched ? (
                              <span style={{ color: '#10b981', fontWeight: 700 }}>✅ TRUE</span>
                            ) : (
                              <span style={{ color: '#f43f5e', fontWeight: 700 }}>❌ FALSE</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {activeTab === 'ast' && (
            <div>
              <div style={{ fontSize: '0.8rem', color: '#94a3b8', marginBottom: '0.75rem' }}>
                Abstract Syntax Tree representation compiled by <code>parseRiskExpression()</code>:
              </div>
              {evaluation.ast ? (
                <div
                  style={{
                    background: '#020617',
                    border: '1px solid #1e293b',
                    borderRadius: '6px',
                    padding: '1rem',
                    maxHeight: '350px',
                    overflowY: 'auto',
                  }}
                >
                  <PlaygroundAstTree node={evaluation.ast} />
                </div>
              ) : (
                <div style={{ color: '#f43f5e', fontSize: '0.85rem', fontStyle: 'italic' }}>
                  Unable to display AST due to parse failure.
                </div>
              )}
            </div>
          )}

          {activeTab === 'simulator' && (
            <div>
              <div style={{ fontSize: '0.8rem', color: '#94a3b8', marginBottom: '1rem' }}>
                Simulate how this rule matching impacts final risk decisions (0-100 threshold
                scale):
              </div>
              <div
                className="risk-playground__simulator-grid"
                style={{
                  marginBottom: '1.25rem',
                }}
              >
                <div>
                  <label
                    style={{
                      display: 'block',
                      fontSize: '0.85rem',
                      color: '#cbd5e1',
                      marginBottom: '0.4rem',
                    }}
                  >
                    Rule Score Weight: <strong style={{ color: '#38bdf8' }}>+{ruleScore}</strong>
                  </label>
                  <input
                    type="range"
                    min="0"
                    max="100"
                    value={ruleScore}
                    onChange={(e) => setRuleScore(Number(e.target.value))}
                    style={{ width: '100%', cursor: 'pointer' }}
                  />
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: '0.75rem',
                      color: '#64748b',
                      marginTop: '0.25rem',
                    }}
                  >
                    <span>0 (Allow)</span>
                    <span>50 (Challenge)</span>
                    <span>80 (Block)</span>
                    <span>100</span>
                  </div>
                </div>

                <div>
                  <label
                    style={{
                      display: 'block',
                      fontSize: '0.85rem',
                      color: '#cbd5e1',
                      marginBottom: '0.4rem',
                    }}
                  >
                    Forced Action Override:
                  </label>
                  <select
                    value={forcedAction}
                    onChange={(e) => {
                      const action = e.target.value;
                      if (action === 'none' || action === 'challenge' || action === 'block') {
                        setForcedAction(action);
                      }
                    }}
                    style={{
                      width: '100%',
                      background: '#020617',
                      color: '#f8fafc',
                      border: '1px solid #334155',
                      borderRadius: '6px',
                      padding: '0.5rem',
                      fontSize: '0.85rem',
                    }}
                  >
                    <option value="none">None (Score Accumulation Mode)</option>
                    <option value="challenge">Force Challenge (action: "challenge")</option>
                    <option value="block">Force Block (action: "block")</option>
                  </select>
                </div>
              </div>

              <div
                className="risk-playground__result"
                style={{
                  background: '#020617',
                  border: '1px solid #1e293b',
                  borderRadius: '8px',
                  padding: '1rem',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                }}
              >
                <div>
                  <div style={{ fontSize: '0.8rem', color: '#64748b' }}>
                    Simulated Final Risk Action:
                  </div>
                  <div
                    style={{
                      fontSize: '1.2rem',
                      fontWeight: 800,
                      color:
                        evaluation.calculatedDecision === 'block'
                          ? '#f43f5e'
                          : evaluation.calculatedDecision === 'challenge'
                            ? '#f59e0b'
                            : '#10b981',
                      textTransform: 'uppercase',
                      marginTop: '0.2rem',
                    }}
                  >
                    {evaluation.calculatedDecision}
                    {!evaluation.isMatched && ' (No Rule Match)'}
                  </div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: '0.8rem', color: '#64748b' }}>Cumulative Risk Score:</div>
                  <div
                    style={{
                      fontSize: '1.2rem',
                      fontWeight: 800,
                      color: '#38bdf8',
                      marginTop: '0.2rem',
                    }}
                  >
                    {evaluation.riskScore} / 100
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
