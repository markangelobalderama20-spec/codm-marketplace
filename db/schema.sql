-- KYLEHAX Vault — CODM Digital Marketplace PostgreSQL Schema

CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  google_id VARCHAR(128) UNIQUE,
  email VARCHAR(255) UNIQUE NOT NULL,
  name VARCHAR(160) NOT NULL,
  avatar_url TEXT,
  password_hash TEXT,
  role VARCHAR(20) NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'reseller', 'seller', 'owner')),
  reseller_discount_pct NUMERIC(5, 2) NOT NULL DEFAULT 0 CHECK (reseller_discount_pct >= 0 AND reseller_discount_pct <= 50),
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS products (
  id SERIAL PRIMARY KEY,
  name VARCHAR(180) NOT NULL,
  category VARCHAR(80) NOT NULL DEFAULT 'CP Bundles',
  description TEXT NOT NULL,
  price NUMERIC(10, 2) NOT NULL CHECK (price >= 0),
  original_price NUMERIC(10, 2),
  thumbnail_url TEXT NOT NULL,
  thumbnail_public_id VARCHAR(255),
  availability VARCHAR(30) NOT NULL DEFAULT 'in_stock' CHECK (availability IN ('in_stock', 'low_stock', 'maintenance', 'out_of_stock')),
  badge VARCHAR(40),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS orders (
  id SERIAL PRIMARY KEY,
  order_code VARCHAR(32) UNIQUE NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  total_amount NUMERIC(10, 2) NOT NULL CHECK (total_amount >= 0),
  player_uid VARCHAR(64) NOT NULL,
  player_ign VARCHAR(80),
  payment_method VARCHAR(20) NOT NULL CHECK (payment_method IN ('GCash', 'Maya')),
  reference_number VARCHAR(120) NOT NULL,
  proof_url TEXT NOT NULL,
  proof_public_id VARCHAR(255),
  payment_status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (payment_status IN ('pending', 'approved', 'rejected')),
  order_status VARCHAR(30) NOT NULL DEFAULT 'pending_verification' CHECK (order_status IN ('pending_verification', 'processing', 'completed', 'cancelled')),
  handled_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  admin_note TEXT,
  delivery_code TEXT,
  delivered_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS order_items (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
  product_name VARCHAR(180) NOT NULL,
  unit_price NUMERIC(10, 2) NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity > 0)
);

CREATE TABLE IF NOT EXISTS user_sessions (
  sid VARCHAR NOT NULL COLLATE "default" PRIMARY KEY,
  sess JSON NOT NULL,
  expire TIMESTAMP(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expire ON user_sessions (expire);
CREATE INDEX IF NOT EXISTS idx_orders_user_id ON orders (user_id);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders (order_status, payment_status);

CREATE TABLE IF NOT EXISTS store_settings (
  key VARCHAR(64) PRIMARY KEY,
  value JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
