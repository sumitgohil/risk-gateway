import React from 'react';
import type { ExpressionNode } from '@risk-gateway/core/expression';

export function PlaygroundAstTree({ node }: { node: ExpressionNode }) {
  if (node.kind === 'logical') {
    return (
      <div
        style={{
          margin: '0.35rem 0',
          marginLeft: '1rem',
          borderLeft: '2px solid #38bdf8',
          paddingLeft: '0.75rem',
        }}
      >
        <span
          style={{
            background: '#0284c7',
            color: '#fff',
            padding: '0.15rem 0.5rem',
            borderRadius: '4px',
            fontSize: '0.75rem',
            fontWeight: 700,
          }}
        >
          {node.operator}
        </span>
        <div>
          <PlaygroundAstTree node={node.left} />
          <PlaygroundAstTree node={node.right} />
        </div>
      </div>
    );
  }

  if (node.kind === 'not') {
    return (
      <div
        style={{
          margin: '0.35rem 0',
          marginLeft: '1rem',
          borderLeft: '2px solid #f43f5e',
          paddingLeft: '0.75rem',
        }}
      >
        <span
          style={{
            background: '#e11d48',
            color: '#fff',
            padding: '0.15rem 0.5rem',
            borderRadius: '4px',
            fontSize: '0.75rem',
            fontWeight: 700,
          }}
        >
          NOT
        </span>
        <PlaygroundAstTree node={node.value} />
      </div>
    );
  }

  return (
    <div
      style={{
        background: '#1e293b',
        border: '1px solid #334155',
        padding: '0.4rem 0.75rem',
        borderRadius: '6px',
        margin: '0.35rem 0',
        fontFamily: 'monospace',
        fontSize: '0.85rem',
        color: '#e2e8f0',
      }}
    >
      <span style={{ color: '#38bdf8', fontWeight: 600 }}>
        {node.left.kind === 'path' ? node.left.value : String(node.left.value)}
      </span>
      <span style={{ color: '#f43f5e', margin: '0 0.5rem', fontWeight: 700 }}>{node.operator}</span>
      <span style={{ color: '#a855f7' }}>
        {JSON.stringify(Array.isArray(node.right) ? node.right : node.right.value)}
      </span>
    </div>
  );
}
