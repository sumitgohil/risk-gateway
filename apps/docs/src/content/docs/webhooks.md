---
title: Webhook Engine & Notifications
description: Real-time event notifications, HMAC signature verification, SSRF protection, delivery queues, and retries.
---

Risk Gateway includes a reliable, asynchronous Webhook Engine for notifying external systems when high-risk events, degraded operations, or analyst reviews occur.

---

## 🔔 Supported Event Types

| Event Name          | Triggering Condition                                                                                   |
| :------------------ | :----------------------------------------------------------------------------------------------------- |
| `decision.blocked`  | Emitted when an inline request evaluation results in a `block` decision.                               |
| `decision.degraded` | Emitted when a request evaluation runs in Degraded Mode due to dependency outage.                      |
| `review.created`    | Emitted when a security analyst submits a manual review outcome (`confirmed_fraud`, `false_positive`). |

---

## 🔒 Security & SSRF Protection

To protect internal infrastructure against Server-Side Request Forgery (SSRF), all webhook endpoint URLs undergo validation via `validateWebhookDestination()`:

1. Must use `https://` protocol on port **443**.
2. Destination hostname DNS is resolved; requests are **blocked** if the destination IP resolves to:
   - Loopback addresses (`127.0.0.1`, `::1`, `localhost`).
   - Private RFC-1918 networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
   - Carrier-grade NAT / Link-local ranges (`100.64.0.0/10`, `169.254.0.0/16`).

---

## 🔑 HMAC-SHA256 Signature Verification

Every outbound webhook HTTP request contains security signature headers:

| Header Name                  | Description                                                     |
| :--------------------------- | :-------------------------------------------------------------- |
| `x-risk-gateway-event-id`    | Unique UUID for the event (used for receiver deduplication).    |
| `x-risk-gateway-delivery-id` | Unique UUID for the specific delivery attempt.                  |
| `x-risk-gateway-timestamp`   | ISO-8601 timestamp string.                                      |
| `x-risk-gateway-signature`   | HMAC-SHA256 hex digest of `${timestamp}.${eventId}.${rawBody}`. |

### Node.js Verification Example

```ts
import { createHmac, timingSafeEqual } from 'node:crypto';

function verifyWebhook(
  rawBody: string,
  timestamp: string,
  eventId: string,
  signature: string,
  secret: string,
): boolean {
  const expected = createHmac('sha256', secret)
    .update(`${timestamp}.${eventId}.${rawBody}`)
    .digest('hex');
  const bufExpected = Buffer.from(expected, 'hex');
  const bufSupplied = Buffer.from(signature, 'hex');
  return bufExpected.length === bufSupplied.length && timingSafeEqual(bufExpected, bufSupplied);
}
```

---

## ⚙️ Queue Worker & Retry Schedule

- **PostgreSQL Queue Worker**: Webhook deliveries are enqueued into PostgreSQL and claimed by worker processes using `FOR UPDATE SKIP LOCKED`, making queue processing horizontally scalable and safe across multiple app nodes.
- **Exponential Backoff Delays**:
  - Attempt 1: Immediate
  - Attempt 2: 1 minute delay
  - Attempt 3: 5 minutes delay
  - Attempt 4: 30 minutes delay
  - Attempt 5: 2 hours delay
  - Attempt 6: 12 hours delay (Max 6 attempts before marking as `failed`)

---

## 🛠️ Inspecting & Triggering Retries

### Query Delivery History

```bash
GET /v1/tenants/acme/webhook-deliveries?limit=50
```

### Force Manual Immediate Retry

```bash
POST /v1/tenants/acme/webhook-deliveries/:deliveryId/retry
```

- Resets delivery status to `pending` and sets `next_attempt_at = NOW()`.
