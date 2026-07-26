# Writing risk rules

Rules tell the gateway which signals should increase risk. A rule has a stable ID, a human-readable reason, a score, and a `when` expression.

```json
{
  "id": "high-login-velocity",
  "when": "ip.login_attempt.1m > 10",
  "score": 55,
  "reason": "too_many_login_attempts"
}
```

This example means: when more than ten login attempts are seen from an IP address in one minute, add 55 points to the decision. Scores from every matching rule are added together, up to 100. By default, a score of 50 produces `challenge` and 80 produces `block`.

## The rule object

| Field     | Required | Purpose                                                                             |
| --------- | -------- | ----------------------------------------------------------------------------------- |
| `id`      | Yes      | Unique, stable machine identifier. Use lowercase words separated by hyphens.        |
| `when`    | Yes      | The condition to evaluate. It is a string written in the expression language below. |
| `score`   | Yes      | Non-negative number added when the condition matches.                               |
| `reason`  | No       | Explanation returned in the decision trace. Defaults to `id`.                       |
| `action`  | No       | Force `challenge` or `block` whenever this rule matches.                            |
| `enabled` | No       | Set to `false` to retain the rule without evaluating it.                            |

Rules are JSON objects because they are easy to store in a database, send through an API, and version in a Git repository. The `when` value is still ordinary text: it is the part that contains the condition.

```json
{
  "id": "known-automation-client",
  "when": "payload.userAgent CONTAINS 'curl'",
  "score": 30,
  "reason": "automation_user_agent",
  "action": "challenge"
}
```

## Where values come from

An expression can read two kinds of values.

### Risk features

Features are values calculated by the feature store. Common examples include velocity, replay, and account-reuse signals.

```text
ip.login_attempt.1m > 10
ip.failures.1m >= 3
replayed == true
ip.uniqueAccounts.1m > 8
```

The exact available feature names depend on the configured feature store. A missing feature does not match a comparison; it never becomes zero automatically.

### Custom event payload

Your application can send additional business context under `payload`. This is useful for fields that the gateway should evaluate but does not calculate itself.

```json
{
  "tenantId": "acme",
  "eventType": "payment_attempt",
  "requestId": "req_123",
  "ip": "203.0.113.10",
  "payload": {
    "transaction": { "amount": 1500, "currency": "USD" },
    "cardCountry": "RU",
    "ipCountry": "US",
    "userAgent": "curl/8.0"
  }
}
```

Nested values use dot notation. The following rule reads the `amount` inside the `transaction` object shown above.

```json
{
  "id": "high-value-country-mismatch",
  "when": "payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry",
  "score": 70,
  "reason": "high_value_country_mismatch"
}
```

Only use `payload.*` for custom attributes. Do not place raw secrets, passwords, payment card numbers, or other values that should not reach risk processing in the payload.

## Operators

| Category           | Operators                       | Example                                             |
| ------------------ | ------------------------------- | --------------------------------------------------- |
| Numeric comparison | `>`, `>=`, `<`, `<=`            | `payload.transaction.amount >= 1000`                |
| Equality           | `==`, `!=`                      | `payload.cardCountry != payload.ipCountry`          |
| Logic              | `AND`, `OR`, `NOT`, parentheses | `(ip.login_attempt.1m > 10 AND ip.failures.1m > 3)` |
| Membership         | `IN`, `NOT IN`                  | `payload.country IN ('RU', 'CN')`                   |
| Text or arrays     | `CONTAINS`                      | `payload.userAgent CONTAINS 'curl'`                 |
| Pattern matching   | `REGEX`                         | `payload.email REGEX '^[^@]+@example\\.com$'`       |

Strings must use single quotes. Numbers and boolean values do not use quotes.

```text
payload.country == 'US'
payload.transaction.amount > 5
replayed == true
```

## Combining conditions

Use parentheses whenever a rule mixes `AND` and `OR`. This makes the intent unambiguous for the next person reading it.

```text
(ip.login_attempt.1m > 10 AND ip.failures.1m > 3)
OR payload.userAgent CONTAINS 'curl'
```

`AND` requires both conditions to match. `OR` requires either condition to match. `NOT` reverses the result of one condition.

```text
NOT payload.environment == 'sandbox'
```

## Copy-paste examples

### Block a repeated request

```json
{
  "id": "request-replay",
  "when": "replayed == true",
  "score": 95,
  "reason": "replayed_request",
  "action": "block"
}
```

### Challenge rapid failed logins

```json
{
  "id": "failed-login-burst",
  "when": "ip.login_attempt.1m > 10 AND ip.failures.1m >= 3",
  "score": 55,
  "reason": "failed_login_burst"
}
```

### Increase risk for selected countries

```json
{
  "id": "country-watchlist",
  "when": "payload.country IN ('RU', 'CN')",
  "score": 25,
  "reason": "country_watchlist"
}
```

### Detect a high-value cross-border payment

```json
{
  "id": "high-value-country-mismatch",
  "when": "payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry",
  "score": 70,
  "reason": "high_value_country_mismatch"
}
```

## Validation and safety limits

Rules are parsed and validated before they are stored. Invalid syntax, duplicate IDs, invalid scores, unsupported values, expressions longer than 2,048 characters, and regular expressions longer than 256 characters are rejected.

The engine never evaluates generated JavaScript. Missing values do not match comparisons, and values are not silently coerced between strings, numbers, and booleans.

## Understanding a decision

Each matched rule appears in `matchedRules` with its `id`, `reason`, `score`, primary referenced field, and observed value. This lets an operator understand why the decision was made without re-running the evaluation.
