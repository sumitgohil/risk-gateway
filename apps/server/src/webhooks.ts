import { createHmac, randomUUID } from 'node:crypto';

export const webhookRetryDelaysMs = [60_000, 300_000, 1_800_000, 7_200_000, 43_200_000];

export interface WebhookDelivery {
  id: string;
  eventId: string;
  url: string;
  secret: string;
  eventType: string;
  payload: unknown;
  attempts: number;
}
export interface WebhookDeliveryStore {
  claimDue(): Promise<WebhookDelivery | undefined>;
  complete(id: string): Promise<void>;
  retry(id: string, attempts: number, error: string, nextAttemptAt?: Date): Promise<void>;
}

export function signWebhookPayload(payload: unknown, secret: string): string {
  return createHmac('sha256', secret).update(JSON.stringify(payload)).digest('hex');
}

export async function processWebhookDelivery(
  store: WebhookDeliveryStore,
  fetcher = globalThis.fetch,
): Promise<boolean> {
  const job = await store.claimDue();
  if (!job) return false;
  try {
    const response = await fetcher(job.url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-risk-gateway-event-id': job.eventId || randomUUID(),
        'x-risk-gateway-signature': signWebhookPayload(job.payload, job.secret),
      },
      body: JSON.stringify(job.payload),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new Error(`Webhook returned ${response.status}`);
    await store.complete(job.id);
  } catch (error) {
    const delay = webhookRetryDelaysMs[job.attempts];
    await store.retry(
      job.id,
      job.attempts + 1,
      error instanceof Error ? error.message : 'delivery failed',
      delay ? new Date(Date.now() + delay) : undefined,
    );
  }
  return true;
}
