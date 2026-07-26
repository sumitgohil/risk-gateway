---
title: Risk Gateway Documentation
description: A practical introduction to Risk Gateway explainable API abuse decisions.
---

import { Card, CardGrid, LinkCard } from '@astrojs/starlight/components';

Risk Gateway is a self-hosted TypeScript service and SDK for making explainable API-abuse and fraud decisions. It combines atomic Redis signals with deterministic rules, then returns a decision your application can act on.

It is designed for teams that need to answer two questions for every request: **what should happen now?** and **why did that happen?** Every result includes a score, action, matched rules, observed signals, a rule version, and a decision ID.

---

## ⚡ Try the Interactive Playground

Test rule expression syntax, AST parsing, and JSON context payloads live in your browser:

<CardGrid>
  <LinkCard
    title="⚡ Interactive Rule Playground"
    description="Type custom rules like (ip.login_attempt.1m > 10 AND userAgent CONTAINS 'curl') and test live evaluation in your browser."
    href="/playground"
  />
  <LinkCard
    title="🚀 5-Minute Quickstart"
    description="Learn how to install @risk-gateway/core or deploy the full Docker Compose stack."
    href="/getting-started/quickstart"
  />
</CardGrid>

---

## 💡 Core Design Goals

- **Predictable decisions.** The rule evaluator parses a small expression language; it never evaluates generated JavaScript.
- **Low-latency signals.** Redis Lua scripts collect counters, replay state, identifier reuse, and token-bucket values atomically.
- **Failure-aware operation.** A tenant chooses whether a Redis outage degrades to `monitor` or fails closed to `block`.
- **Privacy by default.** Persisted analytics identifiers are HMAC hashes. Raw IP addresses remain in the live evaluation path.
- **Controlled change.** Draft rules can be shadowed, rolled out gradually, promoted, or rolled back with an audit trail.

---

## 🎯 Decision Actions

| Action      | Default Score Range | Meaning                                               |
| :---------- | :-----------------: | :---------------------------------------------------- |
| `allow`     |      `0 – 49`       | Continue request processing normally.                 |
| `challenge` |      `50 – 79`      | Require additional verification step (CAPTCHA / 2FA). |
| `block`     |     `80 – 100`      | Reject request with `403 Forbidden`.                  |
| `monitor`   | Degraded operation  | Continue processing while logging degraded status.    |

A rule can also force `challenge` or `block`, regardless of the accumulated score.
