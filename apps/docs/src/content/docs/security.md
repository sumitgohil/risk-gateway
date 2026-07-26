---
title: Threat Model & Security Controls
description: Security architecture, threat mitigation, data privacy, and compliance guidelines.
---

Risk Gateway is built around a zero-trust, privacy-first security model designed for self-hosted execution in high-concurrency production environments.

---

## 🛡️ Primary Threats & Architectural Controls

| Threat Vector                          | Mitigation Strategy in Risk Gateway                                                                                                          |
| :------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| **Request Replay Attacks**             | Redis `SET ... NX PX` enforces single-use `requestId` tokens within a 5-minute window (`replayed == true`).                                  |
| **Credential Stuffing & Brute Force**  | Atomic Redis sliding windows (`ip.login_attempt.1m`, `ipPrefix.login_attempt.1h`) track IP and `/24` subnet velocity.                        |
| **Account Enumeration / Scraping**     | Redis Sets track unique targeted account IDs per IP (`ip.uniqueAccounts.1m`) and per visitor token (`visitor.uniqueAccounts.1m`).            |
| **Cross-Tenant Data Tampering**        | Strict API-key tenant isolation. Evaluation calls reject mismatched `tenantId` parameters with `403 Forbidden`.                              |
| **Analytics Data Leakage**             | Raw IP addresses and identifiers are never written to ClickHouse. All fields are HMAC SHA-256 hashed using `IP_HASH_SECRET`.                 |
| **Server-Side Request Forgery (SSRF)** | Webhook destinations undergo DNS resolution and IP validation; private IP subnets (`127.0.0.1`, `10.0.0.0/8`, `192.168.0.0/16`) are blocked. |
| **Dependency Failures (Redis Down)**   | Circuit breakers open after 3 consecutive failures. Degraded Mode enforces tenant policy (`fail_open` or `fail_closed`).                     |

---

## 🔒 Data Privacy & GDPR Compliance

- **No Raw IP Storage**: Live IP addresses are processed in memory during evaluation and discarded immediately after.
- **HMAC Anonymization**: ClickHouse log rows store `ipHash` and `accountIdHash`. Without `IP_HASH_SECRET`, historical log tables cannot be reversed back into raw PII.
- **30-Day TTL Data Lifecycle**: ClickHouse partitions auto-purge after 30 days.

---

## 🔐 Credentials & Admin Console Security

- **Session-Only Credentials**: The Admin UI (`apps/admin`) stores entered API credentials strictly inside browser `sessionStorage`. No server-side session cookies or credentials are saved.
- **Write-Only Secrets**: Webhook signing secrets and API keys are returned **only once** upon creation. They are never selectable via management APIs.
