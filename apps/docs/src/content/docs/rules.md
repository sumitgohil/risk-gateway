---
title: Rule language
description: Write deterministic, explainable conditions for risk decisions.
---

Rules are JSON objects with a stable identifier, an expression, and a score.

```json
{
  "id": "high-value-country-mismatch",
  "when": "payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry",
  "score": 70,
  "reason": "high_value_country_mismatch"
}
```

Scores add together and are capped at 100. `action: "challenge"` or `action: "block"` forces that action when the rule matches. Set `enabled: false` to keep a rule in a version without evaluating it.

## Values and paths

Expressions read feature-store signals such as `ip.login_attempt.1m`, `ip.failures.1m`, `ip.uniqueAccounts.1m`, `visitor.uniqueAccounts.1m`, and `replayed`. Application-defined context belongs under `payload.*`.

```json
{
  "payload": {
    "transaction": { "amount": 1500 },
    "cardCountry": "RU",
    "ipCountry": "US",
    "userAgent": "curl/8.0"
  }
}
```

`payload.transaction.amount` reads the nested `amount` field. A missing value does not match a comparison and is never silently treated as zero. Do not send passwords, card numbers, or other secrets in `payload`.

## Operators

| Operator             | Example                                       | Meaning                             |
| -------------------- | --------------------------------------------- | ----------------------------------- |
| `==`, `!=`           | `replayed == true`                            | Strict equality or inequality.      |
| `>`, `>=`, `<`, `<=` | `ip.failures.1m >= 3`                         | Numeric comparison.                 |
| `IN`, `NOT IN`       | `payload.country IN ('RU', 'CN')`             | Membership in a literal list.       |
| `CONTAINS`           | `payload.userAgent CONTAINS 'curl'`           | Case-sensitive text or array match. |
| `REGEX`              | `payload.email REGEX '^[^@]+@example\\.com$'` | Pattern match.                      |
| `AND`, `OR`, `NOT`   | `A AND (B OR NOT C)`                          | Boolean composition.                |

Strings use single quotes. Use parentheses when mixing `AND` and `OR`.

## Validation

Rules are parsed before they are persisted. Expressions are limited to 2,048 characters and regex patterns to 256 characters. Invalid syntax, duplicate IDs, invalid scores, and unsupported values are rejected. The repository also includes `docs/RULES.md`, a beginner-oriented authoring guide.
