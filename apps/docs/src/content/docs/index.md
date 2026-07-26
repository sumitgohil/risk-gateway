---
title: Overview
description: A practical introduction to Risk Gateway.
---

Risk Gateway is a self-hosted TypeScript service and SDK for making explainable API-abuse and fraud decisions. It combines atomic Redis signals with deterministic rules, then returns a decision your application can act on.

It is designed for teams that need to answer two questions for every request: **what should happen now?** and **why did that happen?** Every result includes a score, action, matched rules, observed signals, a rule version, and a decision ID.

## Core design goals

- **Predictable decisions.** The rule evaluator parses a small expression language; it never evaluates generated JavaScript.
- **Low-latency signals.** Redis Lua scripts collect counters, replay state, identifier reuse, and token-bucket values atomically.
- **Failure-aware operation.** A tenant chooses whether a Redis outage degrades to `monitor` or fails closed to `block`.
- **Privacy by default.** Persisted analytics identifiers are HMAC hashes. Raw IP addresses remain in the live evaluation path.
- **Controlled change.** Draft rules can be shadowed, rolled out gradually, promoted, or rolled back with an audit trail.

## Decision actions

| Action      | Default score range | Meaning                                          |
| ----------- | ------------------- | ------------------------------------------------ |
| `allow`     | 0–49                | Continue normally.                               |
| `challenge` | 50–79               | Ask for an additional verification step.         |
| `block`     | 80–100              | Reject the request.                              |
| `monitor`   | Degraded operation  | Continue while marking the decision as degraded. |

A rule can also force `challenge` or `block`, regardless of the accumulated score. Start with the [quickstart](./getting-started/quickstart/) or read the [architecture](./architecture/) before connecting a production application.
