-- MSYSTEM upgrade migration (safe for existing data)
-- Run once against the existing msystem-db database.
ALTER TABLE orders ADD COLUMN points_used INTEGER NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN payment_qr_key TEXT;
ALTER TABLE orders ADD COLUMN payment_qr_payload TEXT;
ALTER TABLE orders ADD COLUMN payment_expires_at TEXT;
ALTER TABLE orders ADD COLUMN paid_at TEXT;
ALTER TABLE orders ADD COLUMN fulfilled_at TEXT;
ALTER TABLE orders ADD COLUMN fulfillment_note TEXT;

ALTER TABLE deliveries ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE deliveries ADD COLUMN max_downloads INTEGER NOT NULL DEFAULT 5;

ALTER TABLE reviews ADD COLUMN is_verified_purchase INTEGER NOT NULL DEFAULT 1;
ALTER TABLE reviews ADD COLUMN reply TEXT;

ALTER TABLE products ADD COLUMN custom_fields_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS refund_events (
  id TEXT PRIMARY KEY,
  claim_id TEXT NOT NULL REFERENCES refund_claims(id) ON DELETE CASCADE,
  actor_id TEXT REFERENCES users(id),
  status TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_orders_user_created ON orders(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);
CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON notifications(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_activity_logs_created ON activity_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tickets_user_updated ON tickets(user_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_refund_events_claim ON refund_events(claim_id, created_at);
