-- MSYSTEM extended admin, finance and content tools
ALTER TABLE orders ADD COLUMN assigned_to TEXT REFERENCES users(id);

CREATE TABLE IF NOT EXISTS expenses (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK(amount >= 0),
  expense_date TEXT NOT NULL DEFAULT (date('now')),
  reference TEXT,
  created_by TEXT REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS site_content (
  id TEXT PRIMARY KEY,
  content_type TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  content TEXT NOT NULL DEFAULT '',
  image_key TEXT,
  is_active INTEGER NOT NULL DEFAULT 1,
  sort_order INTEGER NOT NULL DEFAULT 0,
  starts_at TEXT,
  ends_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_expenses_date ON expenses(expense_date DESC);
CREATE INDEX IF NOT EXISTS idx_site_content_type ON site_content(content_type,is_active,sort_order);
CREATE INDEX IF NOT EXISTS idx_orders_assigned ON orders(assigned_to,status);

INSERT OR IGNORE INTO settings(key,value) VALUES
('withdraw_minimum','300'),
('default_sla_minutes','1440'),
('terms_url',''),
('privacy_url',''),
('contact_line',''),
('contact_facebook',''),
('business_hours','ทุกวัน'),
('order_note',''),
('points_expiry_months','12');
