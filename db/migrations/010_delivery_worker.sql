ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;
ALTER TABLE webhook_deliveries ADD CONSTRAINT webhook_deliveries_endpoint_event_unique UNIQUE (endpoint_id, event_id);
ALTER TABLE webhook_deliveries ADD CONSTRAINT webhook_deliveries_status_check CHECK (status IN ('pending', 'processing', 'delivered', 'failed'));
CREATE INDEX IF NOT EXISTS webhook_deliveries_endpoint_created ON webhook_deliveries (endpoint_id, created_at DESC);
