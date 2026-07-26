---
title: Webhooks
description: Receive signed notifications for important risk events.
---

Administrators create HTTPS webhook endpoints and subscribe them to one or more events:

- `decision.blocked`
- `decision.degraded`
- `review.created`

The create response returns a signing secret once. Later reads expose only endpoint metadata. Delivery jobs are immutable PostgreSQL records, claimed by workers with row locking and delivered at least once. Receivers must deduplicate using the event ID.

## Verify a request

Requests include `x-risk-gateway-event-id`, `x-risk-gateway-delivery-id`, `x-risk-gateway-timestamp`, and `x-risk-gateway-signature`. The signature is HMAC-SHA256 over:

```text
${timestamp}.${eventId}.${rawBody}
```

```ts
import { createHmac, timingSafeEqual } from 'node:crypto';

const signed = `${timestamp}.${eventId}.${rawBody}`;
const expected = createHmac('sha256', webhookSecret).update(signed).digest('hex');
if (!timingSafeEqual(Buffer.from(expected), Buffer.from(signature)))
  throw new Error('invalid signature');
```

Keep the raw request bytes for verification; do not verify a re-serialized JSON object. Also reject timestamps outside a short replay window and persist received event IDs.

## Retries and operations

Failed jobs retry with jitter around 1 minute, 5 minutes, 30 minutes, 2 hours, and 12 hours. The sixth failure moves a job to the failed/DLQ state. View delivery history with a viewer key; an administrator can manually retry a failed job or disable an endpoint. Delivery secrets are redacted from responses and logs.
