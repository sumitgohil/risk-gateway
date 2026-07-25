# Migration guide

## 0.4.0

Apply PostgreSQL migrations in lexical order through `010_delivery_worker.sql`; it adds durable webhook delivery state and endpoint/event idempotency. Apply ClickHouse `003_rollout_shadow.sql` after the decision table migration to enable rollout/shadow divergence summaries.

## 0.3.0

Apply PostgreSQL migration `006_key_lifecycle.sql` before deploying the server. It adds API-key labels, expiry, and last-used metadata.

ClickHouse now writes to `risk_decision_events`. This table stores HMAC hashes for every request identifier and retains rows for 90 days. Remove the legacy `risk_decisions` table after stopping writers that target it; its raw identifier data must not be retained.

Set `IP_HASH_SECRET` to a stable, tenant-independent secret before migration. Changing it invalidates identifier search matching for historical events.
