# Rule expressions

Rules use a small, deterministic expression language. Expressions are parsed into an AST during rule validation; the engine never evaluates generated JavaScript.

```ts
{
  id: 'high-value-country-mismatch',
  when: "payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry",
  score: 70,
  reason: 'high_value_country_mismatch'
}
```

## Operators

| Category    | Operators                        |
| ----------- | -------------------------------- |
| Logical     | `AND`, `OR`, `NOT`, parentheses  |
| Comparison  | `==`, `!=`, `>`, `>=`, `<`, `<=` |
| Collections | `IN`, `NOT IN`, `CONTAINS`       |
| Strings     | `CONTAINS`, `REGEX`              |

Use single quotes for string literals and square brackets or parentheses for membership lists.

```text
(ip.login_attempt.1m > 10 AND ip.failures.1m > 3)
country IN ('RU', 'CN')
userAgent CONTAINS 'curl'
NOT payload.environment == 'sandbox'
payload.cardCountry != payload.ipCountry
```

Feature names resolve from the feature store. Custom values resolve only through `payload.*`; nested objects are supported, for example `payload.transaction.amount`. Values may be numbers, booleans, strings, or string arrays. Missing values do not match comparisons.

`REGEX` accepts a string pattern up to 256 characters. Expressions are limited to 2,048 characters. Rules with invalid syntax, duplicate IDs, or invalid scores are rejected before persistence.

## Evaluation trace

Every matched rule includes its ID, reason, score, primary referenced field, and observed value in `matchedRules`. This makes compound rules explainable without exposing raw custom payloads outside the decision path.
