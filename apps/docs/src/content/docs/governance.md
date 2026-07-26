---
title: Lists and decision policies
description: Override normal evaluation with tenant-scoped risk lists.
---

Allowlists and blocklists are tenant-scoped overrides evaluated before normal rules.

| List      | Result                                      |
| --------- | ------------------------------------------- |
| Allowlist | Bypasses rule evaluation with score `0`.    |
| Blocklist | Forces a `block` decision with score `100`. |

Entries can target an IP prefix, account ID, visitor ID, or request ID. Values are HMAC-hashed before PostgreSQL persistence. The decision trace records the override source so an operator can distinguish it from a normal rule match.

Create an entry with an administrator API key:

```bash
curl -X POST "$API/v1/tenants/acme/risk-lists/block" \
  -H "x-api-key: $ADMIN_KEY" -H 'content-type: application/json' \
  -d '{"subjectType":"account","subjectValue":"user_123","reason":"confirmed abuse"}'
```

Administrators can list and delete entries by persisted UUID. Policy changes and list mutations are audit records; read them through `GET /v1/tenants/:tenantId/audit-records` with a viewer-or-higher key.
