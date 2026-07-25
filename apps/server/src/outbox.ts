import type { DecisionEvent } from '@risk-gateway/clickhouse';

const retryDelaysMs = [1_000, 5_000, 30_000, 300_000, 1_800_000];

interface SqlClient {
  query<T>(sql: string, values?: unknown[]): Promise<{ rows: T[] }>;
}

export interface DecisionOutboxWriter {
  writeEvent(event: DecisionEvent): Promise<void>;
}

interface OutboxRecord {
  decisionId: string;
  payload: DecisionEvent;
  attempts: number;
}

export class PostgresDecisionOutbox {
  constructor(private readonly db: SqlClient) {}

  async enqueue(event: DecisionEvent): Promise<void> {
    await this.db.query(
      `INSERT INTO decision_outbox (decision_id, tenant_id, payload)
       VALUES ($1, $2, $3::jsonb) ON CONFLICT (decision_id) DO NOTHING`,
      [event.decisionId, event.tenantId, JSON.stringify(event)],
    );
  }

  async claimDue(): Promise<OutboxRecord | undefined> {
    const { rows } = await this.db.query<OutboxRecord>(
      `WITH claimed AS (
        SELECT decision_id FROM decision_outbox WHERE status = 'pending' AND next_attempt_at <= NOW()
        ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT 1
      ) UPDATE decision_outbox o SET status = 'processing'
      FROM claimed WHERE o.decision_id = claimed.decision_id
      RETURNING o.decision_id AS "decisionId", o.payload, o.attempts`,
    );
    return rows[0];
  }

  async complete(decisionId: string): Promise<void> {
    await this.db.query(
      "UPDATE decision_outbox SET status = 'delivered', delivered_at = NOW(), last_error = NULL WHERE decision_id = $1",
      [decisionId],
    );
  }

  async retry(record: OutboxRecord, error: unknown): Promise<void> {
    const attempts = record.attempts + 1;
    const delay = retryDelaysMs[record.attempts];
    await this.db.query(
      `UPDATE decision_outbox SET attempts = $2, last_error = $3,
       status = CASE WHEN $2 >= 6 THEN 'failed' ELSE 'pending' END,
       next_attempt_at = COALESCE($4, next_attempt_at) WHERE decision_id = $1`,
      [
        record.decisionId,
        attempts,
        error instanceof Error ? error.message.slice(0, 1_000) : 'analytics delivery failed',
        delay ? new Date(Date.now() + delay).toISOString() : null,
      ],
    );
  }
}

export async function processDecisionOutbox(
  outbox: PostgresDecisionOutbox,
  writer: DecisionOutboxWriter,
): Promise<boolean> {
  const record = await outbox.claimDue();
  if (!record) return false;
  try {
    await writer.writeEvent(record.payload);
    await outbox.complete(record.decisionId);
  } catch (error) {
    await outbox.retry(record, error);
  }
  return true;
}
