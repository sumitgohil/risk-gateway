# Threat model

## Analytics privacy and operational access

Decision analytics persist HMAC identifiers only; raw IP, account, visitor, and request values remain in the live evaluation path. Events expire after 90 days. Tenant API keys are stored as hashes, returned only once on creation, and may be revoked or allowed to expire. OTLP is disabled unless `OTEL_EXPORTER_OTLP_ENDPOINT` is configured.

Webhook secrets are accepted only when creating an endpoint, are never selected by management APIs, and must not be included in logs. Delivery workers use short HTTPS requests and stable event IDs; recipients must deduplicate because retries are at-least-once. API-key limits are bucketed by both tenant and authenticated key ID. The admin UI retains credentials in sessionStorage only and has no server-side session.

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
