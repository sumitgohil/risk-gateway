import React, { useMemo, useState } from 'react';
import {
  evaluateRiskExpression,
  type ExpressionFeatures as RiskFeatures,
} from '@risk-gateway/core/expression';

interface ScenarioPreset {
  name: string;
  expression: string;
  payloadJson: string;
}

const PRESETS: ScenarioPreset[] = [
  {
    name: 'Credential Stuffing & Bot',
    expression:
      "(ip.login_attempt.1m > 10 AND payload.userAgent CONTAINS 'curl') OR payload.country IN ('RU', 'CN')",
    payloadJson: JSON.stringify(
      {
        'ip.login_attempt.1m': 12,
        payload: {
          userAgent: 'curl/8.0.1',
          country: 'RU',
        },
      },
      null,
      2,
    ),
  },
  {
    name: 'High-Value Cross-Border Mismatch',
    expression: 'payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry',
    payloadJson: JSON.stringify(
      {
        payload: {
          transaction: { amount: 1500, currency: 'USD' },
          cardCountry: 'RU',
          ipCountry: 'US',
        },
      },
      null,
      2,
    ),
  },
  {
    name: 'Subnet Velocity & Failures',
    expression: 'ipPrefix.login_attempt.1h > 100 AND ip.failures.1m >= 5',
    payloadJson: JSON.stringify(
      {
        'ipPrefix.login_attempt.1h': 125,
        'ip.failures.1m': 6,
      },
      null,
      2,
    ),
  },
  {
    name: 'Request Replay Attack',
    expression: 'replayed == true',
    payloadJson: JSON.stringify(
      {
        replayed: true,
      },
      null,
      2,
    ),
  },
];

export function Playground() {
  const [expression, setExpression] = useState(PRESETS[0]!.expression);
  const [payloadJson, setPayloadJson] = useState(PRESETS[0]!.payloadJson);

  const evaluation = useMemo(() => {
    const start = performance.now();
    let ast: ReturnType<typeof evaluateRiskExpression>['ast'] | null = null;
    let parseError: string | null = null;
    let jsonError: string | null = null;
    let isMatched = false;

    let parsedPayload: Record<string, unknown> = {};
    try {
      parsedPayload = JSON.parse(payloadJson) as Record<string, unknown>;
    } catch {
      jsonError = 'Invalid JSON payload format';
    }

    if (!jsonError) {
      try {
        const { payload, ...features } = parsedPayload;
        const result = evaluateRiskExpression(expression, {
          features: toRiskFeatures(features),
          payload: isRecord(payload) ? payload : undefined,
        });
        ast = result.ast;
        isMatched = result.matched;
      } catch (err) {
        parseError = err instanceof Error ? err.message : 'Evaluation error';
      }
    }

    const elapsedMs = (performance.now() - start).toFixed(2);
    return { ast, parseError, jsonError, isMatched, elapsedMs };
  }, [expression, payloadJson]);

  return (
    <div
      style={{
        fontFamily: 'sans-serif',
        border: '1px solid #30363d',
        borderRadius: '8px',
        padding: '1.5rem',
        background: '#0d1117',
        color: '#c9d1d9',
        margin: '2rem 0',
      }}
    >
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '1rem',
          flexWrap: 'wrap',
          gap: '0.5rem',
        }}
      >
        <h3 style={{ margin: 0, fontSize: '1.25rem', color: '#58a6ff' }}>
          ⚡ Live Rule Expression Playground
        </h3>
        <span style={{ fontSize: '0.85rem', color: '#8b949e' }}>
          Powered by @risk-gateway/core AST Engine
        </span>
      </div>

      <div style={{ marginBottom: '1.25rem' }}>
        <label
          style={{
            display: 'block',
            fontSize: '0.85rem',
            fontWeight: 600,
            color: '#8b949e',
            marginBottom: '0.5rem',
          }}
        >
          Quick Presets:
        </label>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          {PRESETS.map((preset) => (
            <button
              key={preset.name}
              type="button"
              onClick={() => {
                setExpression(preset.expression);
                setPayloadJson(preset.payloadJson);
              }}
              style={{
                background: '#21262d',
                color: '#c9d1d9',
                border: '1px solid #30363d',
                borderRadius: '6px',
                padding: '0.35rem 0.75rem',
                fontSize: '0.8rem',
                cursor: 'pointer',
                transition: 'border-color 0.2s',
              }}
            >
              {preset.name}
            </button>
          ))}
        </div>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: '1fr 1fr',
          gap: '1.25rem',
          marginBottom: '1.25rem',
        }}
      >
        <div>
          <label
            style={{
              display: 'block',
              fontSize: '0.85rem',
              fontWeight: 600,
              color: '#8b949e',
              marginBottom: '0.5rem',
            }}
          >
            Rule <code style={{ color: '#ec5e69' }}>when</code> Expression:
          </label>
          <textarea
            value={expression}
            onChange={(e) => setExpression(e.target.value)}
            rows={6}
            style={{
              width: '100%',
              fontFamily: 'monospace',
              fontSize: '0.9rem',
              background: '#161b22',
              color: '#f0f6fc',
              border: evaluation.parseError ? '1px solid #f85149' : '1px solid #30363d',
              borderRadius: '6px',
              padding: '0.75rem',
              boxSizing: 'border-box',
              resize: 'vertical',
            }}
          />
        </div>

        <div>
          <label
            style={{
              display: 'block',
              fontSize: '0.85rem',
              fontWeight: 600,
              color: '#8b949e',
              marginBottom: '0.5rem',
            }}
          >
            Event Signals & Payload Context (JSON):
          </label>
          <textarea
            value={payloadJson}
            onChange={(e) => setPayloadJson(e.target.value)}
            rows={6}
            style={{
              width: '100%',
              fontFamily: 'monospace',
              fontSize: '0.9rem',
              background: '#161b22',
              color: '#f0f6fc',
              border: evaluation.jsonError ? '1px solid #f85149' : '1px solid #30363d',
              borderRadius: '6px',
              padding: '0.75rem',
              boxSizing: 'border-box',
              resize: 'vertical',
            }}
          />
        </div>
      </div>

      {(evaluation.parseError || evaluation.jsonError) && (
        <div
          style={{
            background: '#2d1517',
            border: '1px solid #f85149',
            color: '#ff7b72',
            padding: '0.75rem 1rem',
            borderRadius: '6px',
            marginBottom: '1.25rem',
            fontSize: '0.9rem',
          }}
        >
          <strong>Error:</strong> {evaluation.parseError || evaluation.jsonError}
        </div>
      )}

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '1rem',
          background: '#161b22',
          borderRadius: '6px',
          border: '1px solid #30363d',
          marginBottom: '1.25rem',
        }}
      >
        <div>
          <span style={{ fontSize: '0.9rem', color: '#8b949e', marginRight: '0.75rem' }}>
            Evaluation Result:
          </span>
          {evaluation.parseError || evaluation.jsonError ? (
            <span
              style={{
                padding: '0.35rem 0.85rem',
                borderRadius: '20px',
                background: '#484f58',
                color: '#f0f6fc',
                fontWeight: 700,
                fontSize: '0.9rem',
              }}
            >
              INVALID INPUT
            </span>
          ) : evaluation.isMatched ? (
            <span
              style={{
                padding: '0.35rem 0.85rem',
                borderRadius: '20px',
                background: '#238636',
                color: '#ffffff',
                fontWeight: 700,
                fontSize: '0.9rem',
              }}
            >
              ✅ MATCHED (true)
            </span>
          ) : (
            <span
              style={{
                padding: '0.35rem 0.85rem',
                borderRadius: '20px',
                background: '#21262d',
                border: '1px solid #30363d',
                color: '#8b949e',
                fontWeight: 700,
                fontSize: '0.9rem',
              }}
            >
              ❌ NOT MATCHED (false)
            </span>
          )}
        </div>
        <span style={{ fontSize: '0.8rem', color: '#8b949e' }}>
          Evaluated in {evaluation.elapsedMs}ms
        </span>
      </div>

      <details style={{ marginTop: '1rem' }}>
        <summary
          style={{ cursor: 'pointer', color: '#58a6ff', fontSize: '0.9rem', fontWeight: 600 }}
        >
          View Generated Abstract Syntax Tree (AST)
        </summary>
        <pre
          style={{
            marginTop: '0.75rem',
            background: '#161b22',
            padding: '1rem',
            borderRadius: '6px',
            overflowX: 'auto',
            fontSize: '0.85rem',
            color: '#79c0ff',
            border: '1px solid #30363d',
            maxHeight: '300px',
          }}
        >
          {evaluation.ast ? JSON.stringify(evaluation.ast, null, 2) : 'No valid AST generated'}
        </pre>
      </details>
    </div>
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function toRiskFeatures(input: Record<string, unknown>): RiskFeatures {
  const features: RiskFeatures = {};
  for (const [name, value] of Object.entries(input)) {
    if (
      typeof value === 'number' ||
      typeof value === 'boolean' ||
      typeof value === 'string' ||
      (Array.isArray(value) && value.every((item) => typeof item === 'string'))
    )
      features[name] = value;
  }
  return features;
}
