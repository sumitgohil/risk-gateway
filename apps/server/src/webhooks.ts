import { createHmac, randomUUID } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export const webhookRetryDelaysMs = [60_000, 300_000, 1_800_000, 7_200_000, 43_200_000];

export interface WebhookDelivery {
  id: string;
  endpointId: string;
  eventId: string;
  url: string;
  eventType: string;
  payload: unknown;
  attempts: number;
}
export interface WebhookDeliveryStore {
  claimDue(): Promise<WebhookDelivery | undefined>;
  complete(id: string): Promise<void>;
  retry(id: string, attempts: number, error: string, nextAttemptAt?: Date): Promise<void>;
}

export interface DeliveryHistory {
  id: string;
  endpointId: string;
  eventId: string;
  eventType: string;
  status: string;
  attempts: number;
  nextAttemptAt?: string;
  lastError?: string;
  createdAt: string;
}

interface SqlClient {
  query<T>(sql: string, values?: unknown[]): Promise<{ rows: T[] }>;
}

/** PostgreSQL queue using SKIP LOCKED, safe for multiple server processes. */
export class PostgresWebhookDeliveryStore implements WebhookDeliveryStore {
  constructor(
    private readonly db: SqlClient,
    private readonly signingSecret = 'development-webhook-signing-secret',
  ) {}
  async enqueue(
    tenantId: string,
    eventType: string,
    eventId: string,
    payload: unknown,
  ): Promise<void> {
    await this.db.query(
      `INSERT INTO webhook_deliveries (endpoint_id, event_id, event_type, payload)
       SELECT id, $3::uuid, $2, $4::jsonb FROM webhook_endpoints
       WHERE tenant_id = $1 AND enabled = true AND events ? $2
       ON CONFLICT (endpoint_id, event_id) DO NOTHING`,
      [tenantId, eventType, eventId, JSON.stringify(payload)],
    );
  }
  async claimDue(): Promise<WebhookDelivery | undefined> {
    const { rows } = await this.db.query<WebhookDelivery>(
      `WITH claimed AS (
        SELECT id FROM webhook_deliveries WHERE status = 'pending' AND next_attempt_at <= NOW()
        ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT 1
       ) UPDATE webhook_deliveries d SET status = 'processing'
       FROM claimed, webhook_endpoints e
       WHERE d.id = claimed.id AND e.id = d.endpoint_id
       RETURNING d.id, d.endpoint_id AS "endpointId", d.event_id AS "eventId", e.url, event_type AS "eventType", payload, attempts`,
    );
    return rows[0];
  }
  async complete(id: string): Promise<void> {
    await this.db.query(
      "UPDATE webhook_deliveries SET status = 'delivered', delivered_at = NOW(), last_error = NULL WHERE id = $1",
      [id],
    );
  }
  async retry(id: string, attempts: number, error: string, nextAttemptAt?: Date): Promise<void> {
    await this.db.query(
      `UPDATE webhook_deliveries SET attempts = $2, last_error = $3,
       status = CASE WHEN $2 >= 6 THEN 'failed' ELSE 'pending' END,
       next_attempt_at = COALESCE($4, next_attempt_at) WHERE id = $1`,
      [id, attempts, error.slice(0, 1000), nextAttemptAt?.toISOString() ?? null],
    );
  }
  async list(tenantId: string, limit = 100): Promise<DeliveryHistory[]> {
    const { rows } = await this.db.query<DeliveryHistory>(
      `SELECT d.id, d.endpoint_id AS "endpointId", d.event_id AS "eventId", d.event_type AS "eventType", d.status, d.attempts,
       d.next_attempt_at AS "nextAttemptAt", d.last_error AS "lastError", d.created_at AS "createdAt"
       FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id = d.endpoint_id
       WHERE e.tenant_id = $1 ORDER BY d.created_at DESC LIMIT $2`,
      [tenantId, limit],
    );
    return rows;
  }
  async retryNow(tenantId: string, id: string): Promise<boolean> {
    const { rows } = await this.db.query<{ id: string }>(
      `UPDATE webhook_deliveries d SET status = 'pending', next_attempt_at = NOW(), last_error = NULL
       FROM webhook_endpoints e WHERE d.endpoint_id = e.id AND e.tenant_id = $1 AND d.id = $2 RETURNING d.id`,
      [tenantId, id],
    );
    return Boolean(rows[0]);
  }
}

export function deriveWebhookSecret(endpointId: string, signingSecret: string): string {
  return createHmac('sha256', signingSecret).update(`webhook:${endpointId}`).digest('hex');
}

export function signWebhookPayload(
  rawBody: string,
  eventId: string,
  timestamp: string,
  secret: string,
): string {
  return createHmac('sha256', secret).update(`${timestamp}.${eventId}.${rawBody}`).digest('hex');
}

export function isPublicIpAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) {
    const [a, b] = address.split('.').map(Number);
    if (a === undefined || b === undefined) return false;
    return !(
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 0 || b === 168)) ||
      (a === 198 && (b === 18 || b === 19))
    );
  }
  if (family === 6) {
    const normalized = address.toLowerCase();
    if (normalized === '::' || normalized === '::1') return false;
    if (
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('fe80:')
    )
      return false;
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(normalized);
    return mapped?.[1] ? isPublicIpAddress(mapped[1]) : true;
  }
  return false;
}

export async function validateWebhookDestination(value: string): Promise<URL> {
  const destination = new URL(value);
  if (destination.protocol !== 'https:' || (destination.port && destination.port !== '443'))
    throw new Error('Webhook destinations must use HTTPS port 443');
  const addresses = await lookup(destination.hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(({ address }) => !isPublicIpAddress(address)))
    throw new Error('Webhook destination resolves to a private address');
  return destination;
}

export async function processWebhookDelivery(
  store: WebhookDeliveryStore,
  fetcher = globalThis.fetch,
  signingSecret = 'development-webhook-signing-secret',
): Promise<boolean> {
  const job = await store.claimDue();
  if (!job) return false;
  try {
    const rawBody = JSON.stringify(job.payload);
    const timestamp = new Date().toISOString();
    const secret = deriveWebhookSecret(job.endpointId, signingSecret);
    await validateWebhookDestination(job.url);
    const response = await fetcher(job.url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-risk-gateway-event-id': job.eventId || randomUUID(),
        'x-risk-gateway-delivery-id': job.id,
        'x-risk-gateway-timestamp': timestamp,
        'x-risk-gateway-signature': signWebhookPayload(rawBody, job.eventId, timestamp, secret),
      },
      body: rawBody,
      signal: AbortSignal.timeout(10_000),
      redirect: 'error',
    });
    if (!response.ok) throw new Error(`Webhook returned ${response.status}`);
    const length = Number(response.headers.get('content-length') ?? '0');
    if (Number.isFinite(length) && length > 1_048_576)
      throw new Error('Webhook response too large');
    response.body?.cancel();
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
