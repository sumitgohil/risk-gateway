# ADR 0001: pnpm monorepo and Node.js runtime

## Decision

Use a pnpm workspace with Node.js 20+ and strict TypeScript. Publishable code lives in small packages; the self-hosted API and examples consume those packages.

## Rationale

This keeps the SDK independently consumable while allowing end-to-end testing of the same code used by the server and examples.
