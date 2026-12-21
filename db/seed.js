require('dotenv').config();
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const db = require('../src/config/db');

async function runSeed() {
  if (!process.env.DATABASE_URL) {
    console.error('DATABASE_URL is not set. Skipping seed.');
    return;
  }

  // 1. Ensure schema exists
  const schemaPath = path.join(__dirname, 'schema.sql');
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  await db.query(schemaSql);

  // 2. Safe migration for existing databases that still have role='admin'
  await db.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS reseller_discount_pct NUMERIC(5,2) NOT NULL DEFAULT 0`);
  await db.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS created_by INTEGER REFERENCES users(id) ON DELETE SET NULL`);
  await db.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS handled_by INTEGER REFERENCES users(id) ON DELETE SET NULL`);
  await db.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_code TEXT`);
  await db.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ`);
  await db.query(`ALTER TABLE products DROP CONSTRAINT IF EXISTS products_availability_check`);
  await db.query(`ALTER TABLE products ADD CONSTRAINT products_availability_check CHECK (availability IN ('in_stock', 'low_stock', 'maintenance', 'out_of_stock'))`);
  await db.query(`CREATE TABLE IF NOT EXISTS store_settings (key VARCHAR(64) PRIMARY KEY, value JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await db.query(`INSERT INTO store_settings (key, value) VALUES ('maintenance', $1::jsonb) ON CONFLICT (key) DO NOTHING`, [JSON.stringify({ enabled: false, message: 'We are currently performing scheduled updates. Please check back shortly or message @Kylehax on Telegram.' })]);

  // Drop old CHECK constraint if present, convert 'admin' -> 'owner', re-add new constraint
  await db.query(`ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check`);
  await db.query(`UPDATE users SET role = 'owner' WHERE role = 'admin'`);
  await db.query(`ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('customer', 'reseller', 'seller', 'owner'))`);
  console.log('Database schema & owner/team migration verified.');

  // 3. Seed or verify Owner account (supports OWNER_EMAIL/OWNER_PASSWORD or legacy ADMIN_EMAIL/ADMIN_PASSWORD)
  const ownerEmail = (process.env.OWNER_EMAIL || process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const ownerPassword = process.env.OWNER_PASSWORD || process.env.ADMIN_PASSWORD || '';
  const ownerName = process.env.OWNER_NAME || process.env.ADMIN_NAME || 'KYLEHAX Owner';

  if (ownerEmail && ownerPassword) {
    const existing = await db.query('SELECT id FROM users WHERE email = $1', [ownerEmail]);
    const passwordHash = await bcrypt.hash(ownerPassword, 12);
    if (existing.rows.length === 0) {
      await db.query(
        `INSERT INTO users (email, name, password_hash, role) VALUES ($1, $2, $3, 'owner')`,
        [ownerEmail, ownerName, passwordHash]
      );
      console.log(`Seeded owner account: ${ownerEmail}`);
    } else {
      await db.query(
        `UPDATE users SET role = 'owner', password_hash = $1 WHERE email = $2`,
        [passwordHash, ownerEmail]
      );
      console.log(`Verified owner account: ${ownerEmail}`);
    }
  } else {
    console.warn('OWNER_EMAIL/ADMIN_EMAIL or password not set. Owner account was not seeded.');
  }

  console.log('Catalog starts empty. Owner can add products, resellers, and sellers from the Owner Portal.');
}

runSeed()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error('Seed error:', err);
    process.exit(1);
  });
