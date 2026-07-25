# Threat model

## Assets

Tenant API keys, request metadata, rule configurations, decisions, and identifier-derived risk signals.

## Primary threats and controls

- **Request replay:** Redis `SET NX PX` makes request IDs single-use inside the configured replay window.
- **Brute force and enumeration:** atomic Redis windows and distinct-account signals feed scored rules.
- **Cross-tenant access:** API-key authentication binds each evaluation to one tenant and rejects a mismatched body tenant.
- **Analytics data exposure:** ClickHouse receives an HMAC IP hash, not a raw address; rows have a 30-day TTL.
- **Dependency failure:** decision code is testable with isolated dependencies; analytics writes run asynchronously and cannot delay a live decision.

## Non-goals

This is not a device-fingerprinting system or a replacement for identity verification. Deployment owners remain responsible for TLS, network isolation, secret rotation, and data-retention compliance.
