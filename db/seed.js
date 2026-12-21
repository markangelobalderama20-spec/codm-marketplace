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
  console.log('Database schema verified.');

  // 2. Seed initial admin user from environment variables
  const adminEmail = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const adminPassword = process.env.ADMIN_PASSWORD || '';
  const adminName = process.env.ADMIN_NAME || 'KYLEHAX Admin';

  if (adminEmail && adminPassword) {
    const existingAdmin = await db.query('SELECT id FROM users WHERE email = $1', [adminEmail]);
    const passwordHash = await bcrypt.hash(adminPassword, 12);
    if (existingAdmin.rows.length === 0) {
      await db.query(
        `INSERT INTO users (email, name, password_hash, role) VALUES ($1, $2, $3, 'admin')`,
        [adminEmail, adminName, passwordHash]
      );
      console.log(`Seeded admin account: ${adminEmail}`);
    } else {
      await db.query(
        `UPDATE users SET role = 'admin', password_hash = $1 WHERE email = $2`,
        [passwordHash, adminEmail]
      );
      console.log(`Verified admin account: ${adminEmail}`);
    }
  } else {
    console.warn('ADMIN_EMAIL or ADMIN_PASSWORD not set. Admin account was not seeded.');
  }

  console.log('Catalog left empty by default. Add your own products from the Admin Dashboard.');
}

runSeed()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error('Seed error:', err);
    process.exit(1);
  });
