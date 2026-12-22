require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const multer = require('multer');

const db = require('./src/config/db');
const { uploadBufferToCloudinary, deleteFromCloudinary } = require('./src/config/cloudinary');
const { requireAuth, requireOwner, requireStaff } = require('./src/middleware/auth');

const app = express();
const PORT = process.env.PORT || 3000;
const isProd = process.env.NODE_ENV === 'production';

app.set('trust proxy', 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.APP_URL || true, credentials: true }));
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please wait 15 minutes.' }
});

app.use(
  session({
    store: new pgSession({
      pool: db.pool,
      tableName: 'user_sessions',
      createTableIfMissing: true
    }),
    name: 'kylehax.sid',
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: isProd,
      maxAge: 1000 * 60 * 60 * 24 * 7
    }
  })
);

const googleConfigured = Boolean(
  process.env.GOOGLE_CLIENT_ID &&
  process.env.GOOGLE_CLIENT_SECRET &&
  process.env.GOOGLE_CALLBACK_URL
);

app.use(passport.initialize());
if (googleConfigured) {
  passport.use(
    new GoogleStrategy(
      {
        clientID: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        callbackURL: process.env.GOOGLE_CALLBACK_URL
      },
      async (_accessToken, _refreshToken, profile, done) => {
        try {
          const email = ((profile.emails && profile.emails[0] && profile.emails[0].value) || '').toLowerCase();
          if (!email) return done(new Error('Google account did not return an email address.'));
          const name = profile.displayName || email.split('@')[0];
          const avatarUrl = profile.photos && profile.photos[0] ? profile.photos[0].value : null;

          const existing = await db.query('SELECT * FROM users WHERE email = $1', [email]);
          if (existing.rows.length > 0) {
            const updated = await db.query(
              `UPDATE users SET google_id = COALESCE(google_id, $1), name = $2, avatar_url = COALESCE($3, avatar_url)
               WHERE id = $4
               RETURNING id, email, name, avatar_url, role, reseller_discount_pct, created_at`,
              [profile.id, name, avatarUrl, existing.rows[0].id]
            );
            return done(null, updated.rows[0]);
          }
          const inserted = await db.query(
            `INSERT INTO users (google_id, email, name, avatar_url, role)
             VALUES ($1, $2, $3, $4, 'customer')
             RETURNING id, email, name, avatar_url, role, reseller_discount_pct, created_at`,
            [profile.id, email, name, avatarUrl]
          );
          return done(null, inserted.rows[0]);
        } catch (err) {
          return done(err);
        }
      }
    )
  );
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 }, // 15 MB max for phone gallery photos
  fileFilter: (_req, file, cb) => {
    if (!file.mimetype || !file.mimetype.startsWith('image/')) {
      return cb(new Error('Please select a valid image file from your gallery.'));
    }
    cb(null, true);
  }
});

// ---------- Public Config & Health ----------
app.get('/api/health', async (_req, res) => {
  try {
    await db.query('SELECT 1');
    res.json({ status: 'ok', database: 'connected', googleOAuth: googleConfigured });
  } catch (err) {
    res.status(500).json({ status: 'error', database: 'disconnected' });
  }
});

async function getMaintenanceSetting() {
  try {
    const r = await db.query(`SELECT value FROM store_settings WHERE key = 'maintenance'`);
    if (r.rows.length > 0 && r.rows[0].value) return r.rows[0].value;
  } catch (_e) {}
  return { enabled: false, message: 'We are currently performing scheduled updates. Please check back shortly or message @Kylehax on Telegram.' };
}


const DURATION_MULTIPLIERS = {
  '1 Day': 1,
  '2 Days': 2,
  '3 Days': 3,
  '7 Days': 7,
  '15 Days': 15,
  '30 Days': 30,
  '60 Days': 60,
  '90 Days': 90,
  'Unlimited Days': 100
};

async function sendTelegramChannelNotice(order, itemsList) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chatId = process.env.TELEGRAM_CHANNEL_ID;
  if (!token || !chatId) return;
  try {
    const itemLines = (itemsList || []).map(i => `• ${i.quantity}× ${i.product_name}`).join('\n');
    const text = [
      '✅ BUY SUCCESSFUL — KYLEHAX Vault',
      `Order: ${order.order_code}`,
      `Buyer: ${order.player_uid}${order.player_ign ? ` (${order.player_ign})` : ''}`,
      `Amount: ₱${Number(order.total_amount).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
      `Payment: ${order.payment_method}`,
      itemLines ? `Items:\n${itemLines}` : ''
    ].filter(Boolean).join('\n');

    await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text, disable_web_page_preview: true })
    });
  } catch (err) {
    console.warn('Telegram notification failed:', err.message);
  }
}

async function getPaymentQrSetting() {
  try {
    const r = await db.query(`SELECT value FROM store_settings WHERE key = 'payment_qr' LIMIT 1`);
    const v = r.rows.length ? (r.rows[0].value || {}) : {};
    return { GCash: String(v.GCash || ''), Maya: String(v.Maya || '') };
  } catch {
    return { GCash: '', Maya: '' };
  }
}

app.get('/api/config', async (_req, res) => {
  const [maintenance, qr] = await Promise.all([getMaintenanceSetting(), getPaymentQrSetting()]);
  res.json({
    maintenance,
    googleOAuthEnabled: googleConfigured,
    telegramHandle: (process.env.TELEGRAM_HANDLE || 'Kylehax').replace(/^@/, ''),
    payments: {
      GCash: {
        accountName: process.env.GCASH_ACCOUNT_NAME || 'KYLEHAX Vault',
        accountNumber: process.env.GCASH_ACCOUNT_NUMBER || 'Configure GCASH_ACCOUNT_NUMBER',
        qrUrl: qr.GCash || ''
      },
      Maya: {
        accountName: process.env.MAYA_ACCOUNT_NAME || 'KYLEHAX Vault',
        accountNumber: process.env.MAYA_ACCOUNT_NUMBER || 'Configure MAYA_ACCOUNT_NUMBER',
        qrUrl: qr.Maya || ''
      }
    }
  });
});

// ---------- Auth Routes ----------
app.get('/auth/google', (req, res, next) => {
  if (!googleConfigured) {
    return res.status(503).send('Google OAuth is not configured on this server.');
  }
  passport.authenticate('google', { scope: ['profile', 'email'], session: false })(req, res, next);
});

app.get('/auth/google/callback', (req, res, next) => {
  if (!googleConfigured) return res.redirect('/?auth=unconfigured');
  passport.authenticate('google', { session: false, failureRedirect: '/?auth=failed' }, (err, user) => {
    if (err || !user) return res.redirect('/?auth=failed');
    req.session.regenerate((regenErr) => {
      if (regenErr) return res.redirect('/?auth=failed');
      req.session.userId = user.id;
      req.session.role = user.role;
      req.session.save(() => res.redirect('/?auth=success'));
    });
  })(req, res, next);
});

app.get('/api/auth/me', async (req, res) => {
  if (!req.session || !req.session.userId) return res.json({ user: null });
  const result = await db.query(
    'SELECT id, email, name, avatar_url, role, reseller_discount_pct, created_at FROM users WHERE id = $1',
    [req.session.userId]
  );
  if (result.rows.length === 0) return res.json({ user: null });
  res.json({ user: result.rows[0] });
});

app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (name.length < 2 || !email.includes('@') || password.length < 8) {
      return res.status(400).json({ error: 'Provide a valid name, email, and password (min 8 chars).' });
    }

    const exists = await db.query('SELECT id FROM users WHERE email = $1', [email]);
    if (exists.rows.length > 0) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const created = await db.query(
      `INSERT INTO users (name, email, password_hash, role) VALUES ($1, $2, $3, 'customer')
       RETURNING id, email, name, avatar_url, role, reseller_discount_pct, created_at`,
      [name, email, passwordHash]
    );
    const user = created.rows[0];
    req.session.regenerate(() => {
      req.session.userId = user.id;
      req.session.role = user.role;
      res.status(201).json({ user });
    });
  } catch (err) {
    res.status(500).json({ error: 'Could not complete registration.' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const result = await db.query('SELECT * FROM users WHERE email = $1', [email]);
    const user = result.rows[0];
    if (!user || !user.password_hash) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid email or password.' });

    req.session.regenerate(() => {
      req.session.userId = user.id;
      req.session.role = user.role;
      res.json({
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          avatar_url: user.avatar_url,
          role: user.role,
          reseller_discount_pct: Number(user.reseller_discount_pct || 0),
          created_at: user.created_at
        }
      });
    });
  } catch (err) {
    res.status(500).json({ error: 'Login failed.' });
  }
});

// Portal login for Owner & Sellers
app.post('/api/auth/owner-login', authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const result = await db.query(
      `SELECT * FROM users WHERE email = $1 AND role IN ('owner', 'seller')`,
      [email]
    );
    const staff = result.rows[0];
    if (!staff || !staff.password_hash) {
      return res.status(401).json({ error: 'Invalid Owner or Seller credentials.' });
    }
    const valid = await bcrypt.compare(password, staff.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid Owner or Seller credentials.' });

    req.session.regenerate(() => {
      req.session.userId = staff.id;
      req.session.role = staff.role;
      res.json({
        user: {
          id: staff.id,
          email: staff.email,
          name: staff.name,
          role: staff.role,
          reseller_discount_pct: Number(staff.reseller_discount_pct || 0)
        }
      });
    });
  } catch (err) {
    res.status(500).json({ error: 'Portal login failed.' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('kylehax.sid');
    res.json({ ok: true });
  });
});

// ---------- Public Product Catalog ----------
app.get('/api/products', async (_req, res) => {
  try {
    const result = await db.query(
      `SELECT id, name, category, description, price, original_price, thumbnail_url, availability, badge, created_at
       FROM products ORDER BY created_at DESC`
    );
    res.json({ products: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load products.' });
  }
});

// ---------- Customer & Reseller Orders ----------
app.post('/api/orders', requireAuth, upload.single('proof'), async (req, res) => {
  if (req.session.role !== 'owner') {
    const maint = await getMaintenanceSetting();
    if (maint && maint.enabled) {
      return res.status(503).json({ error: 'Store is currently under maintenance. Please try again later.' });
    }
  }
  const client = await db.pool.connect();
  try {
    const { playerUid, playerIgn, paymentMethod, referenceNumber, items } = req.body;
    const parsedItems = typeof items === 'string' ? JSON.parse(items) : items;

    if (!Array.isArray(parsedItems) || parsedItems.length === 0) {
      return res.status(400).json({ error: 'Your cart is empty.' });
    }
    if (!playerUid || String(playerUid).trim().length < 2) {
      return res.status(400).json({ error: 'Enter your Telegram username.' });
    }
    if (!['GCash', 'Maya'].includes(paymentMethod)) {
      return res.status(400).json({ error: 'Payment method must be GCash or Maya.' });
    }
    if (!referenceNumber || String(referenceNumber).trim().length < 6) {
      return res.status(400).json({ error: 'Enter a valid payment reference number.' });
    }
    if (!req.file) {
      return res.status(400).json({ error: 'Please upload your proof of payment screenshot.' });
    }

    await client.query('BEGIN');

    // Look up reseller discount from PostgreSQL (never trust frontend price!)
    const userRes = await client.query('SELECT role, reseller_discount_pct FROM users WHERE id = $1', [req.session.userId]);
    const userRow = userRes.rows[0];
    const discountPct = userRow && userRow.role === 'reseller' ? Number(userRow.reseller_discount_pct || 0) : 0;

    let serverTotal = 0;
    const verifiedItems = [];
    for (const item of parsedItems) {
      const pid = Number(item.productId);
      const qty = Math.max(1, Math.min(50, Number(item.quantity) || 1));
      const duration = DURATION_MULTIPLIERS[item.duration] ? item.duration : '1 Day';
      const durMult = DURATION_MULTIPLIERS[duration];
      const devices = Math.max(1, Math.min(20, Number(item.devices) || 1));
      const pRes = await client.query('SELECT * FROM products WHERE id = $1 FOR SHARE', [pid]);
      if (pRes.rows.length === 0) throw new Error('One of the items in your cart no longer exists.');
      const product = pRes.rows[0];
      if (product.availability === 'out_of_stock') throw new Error(`${product.name} is currently out of stock.`);
      if (product.availability === 'maintenance') throw new Error(`${product.name} is currently under maintenance.`);

      const rawPrice = Number(product.price) * durMult * devices;
      const unitPrice = Number((rawPrice * (1 - discountPct / 100)).toFixed(2));
      const itemLabel = `${product.name} (${duration} · ${devices} ${devices === 1 ? 'Device' : 'Devices'})`;
      serverTotal += unitPrice * qty;
      verifiedItems.push({ productId: product.id, name: itemLabel, unitPrice, quantity: qty });
    }

    const uploadResult = await uploadBufferToCloudinary(req.file.buffer, 'codm-marketplace/proofs');
    const orderCode = 'KHX-' + crypto.randomBytes(3).toString('hex').toUpperCase();

    const orderInsert = await client.query(
      `INSERT INTO orders (order_code, user_id, total_amount, player_uid, player_ign, payment_method, reference_number, proof_url, proof_public_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`,
      [
        orderCode,
        req.session.userId,
        serverTotal.toFixed(2),
        String(playerUid).trim(),
        String(playerIgn || '').trim() || null,
        paymentMethod,
        String(referenceNumber).trim(),
        uploadResult.secure_url,
        uploadResult.public_id
      ]
    );
    const order = orderInsert.rows[0];

    for (const vi of verifiedItems) {
      await client.query(
        `INSERT INTO order_items (order_id, product_id, product_name, unit_price, quantity)
         VALUES ($1, $2, $3, $4, $5)`,
        [order.id, vi.productId, vi.name, vi.unitPrice, vi.quantity]
      );
    }

    await client.query('COMMIT');
    res.status(201).json({ order: { ...order, items: verifiedItems } });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: err.message || 'Could not place order.' });
  } finally {
    client.release();
  }
});

app.get('/api/orders/my', requireAuth, async (req, res) => {
  try {
    const ordersRes = await db.query(
      `SELECT id, order_code, total_amount, player_uid, player_ign, payment_method, reference_number,
              proof_url, payment_status, order_status, admin_note, delivery_code, delivered_at, created_at
       FROM orders WHERE user_id = $1 ORDER BY created_at DESC`,
      [req.session.userId]
    );
    const orders = [];
    for (const o of ordersRes.rows) {
      const [itemsRes, fbRes] = await Promise.all([
        db.query('SELECT product_name, unit_price, quantity FROM order_items WHERE order_id = $1', [o.id]),
        db.query('SELECT id, rating, comment, created_at FROM order_feedback WHERE order_id = $1 LIMIT 1', [o.id])
      ]);
      orders.push({ ...o, items: itemsRes.rows, feedback: fbRes.rows[0] || null });
    }
    res.json({ orders });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load orders.' });
  }
});

// ---------- OWNER & STAFF PORTAL API ----------
app.get('/api/owner/stats', requireOwner, async (_req, res) => {
  try {
    const [revRes, ordRes, custRes, prodRes, pendRes, teamRes] = await Promise.all([
      db.query(`SELECT COALESCE(SUM(total_amount), 0)::numeric(12,2) AS total FROM orders WHERE payment_status = 'approved'`),
      db.query(`SELECT COUNT(*)::int AS count FROM orders`),
      db.query(`SELECT COUNT(*)::int AS count FROM users WHERE role = 'customer'`),
      db.query(`SELECT COUNT(*)::int AS count FROM products`),
      db.query(`SELECT COUNT(*)::int AS count FROM orders WHERE payment_status = 'pending'`),
      db.query(`SELECT COUNT(*)::int AS count FROM users WHERE role IN ('reseller', 'seller')`)
    ]);
    res.json({
      stats: {
        totalRevenue: Number(revRes.rows[0].total),
        totalOrders: ordRes.rows[0].count,
        pendingPayments: pendRes.rows[0].count,
        totalCustomers: custRes.rows[0].count,
        totalProducts: prodRes.rows[0].count,
        totalTeam: teamRes.rows[0].count
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load stats.' });
  }
});

// Maintenance Mode Toggle (OWNER ONLY)
app.patch('/api/owner/maintenance', requireOwner, async (req, res) => {
  try {
    const enabled = Boolean(req.body.enabled);
    const message = String(req.body.message || 'We are currently performing scheduled updates. Please check back shortly or message @Kylehax on Telegram.').trim();
    const val = { enabled, message };
    await db.query(
      `INSERT INTO store_settings (key, value, updated_at)
       VALUES ('maintenance', $1::jsonb, NOW())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
      [JSON.stringify(val)]
    );
    res.json({ maintenance: val });
  } catch (err) {
    console.error('Maintenance update error:', err);
    res.status(500).json({ error: err.message || 'Failed to update maintenance mode.' });
  }
});


// Payment QR Code Upload / Remove (OWNER ONLY)
app.post('/api/owner/payment-qr', requireOwner, upload.single('qrImage'), async (req, res) => {
  try {
    const method = req.body.method === 'Maya' ? 'Maya' : 'GCash';
    const remove = req.body.remove === 'true' || req.body.remove === true;
    const current = await getPaymentQrSetting();

    if (remove) {
      current[method] = '';
    } else if (req.file) {
      const uploaded = await uploadBufferToCloudinary(req.file.buffer, 'kylehax-vault/payment-qr');
      current[method] = uploaded.secure_url;
    } else if (req.body.qrUrl) {
      current[method] = String(req.body.qrUrl).trim();
    } else {
      return res.status(400).json({ error: 'Please select a QR code image to upload.' });
    }

    await db.query(
      `INSERT INTO store_settings (key, value, updated_at)
       VALUES ('payment_qr', $1::jsonb, NOW())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
      [JSON.stringify(current)]
    );
    res.json({ paymentQr: current });
  } catch (err) {
    console.error('Payment QR upload error:', err);
    res.status(500).json({ error: err.message || 'Failed to save QR code.' });
  }
});

// Products CRUD (OWNER ONLY)
app.post('/api/owner/products', requireOwner, upload.single('thumbnail'), async (req, res) => {
  try {
    const { name, category, description, price, originalPrice, availability, badge, thumbnailUrl } = req.body;
    if (!name || !description || Number(price) < 0) {
      return res.status(400).json({ error: 'Name, description, and valid price are required.' });
    }
    let finalThumb = thumbnailUrl || 'https://placehold.co/640x420/141417/f97316?text=KYLEHAX';
    let publicId = null;

    if (req.file) {
      const up = await uploadBufferToCloudinary(req.file.buffer, 'codm-marketplace/products');
      finalThumb = up.secure_url;
      publicId = up.public_id;
    }

    const result = await db.query(
      `INSERT INTO products (name, category, description, price, original_price, thumbnail_url, thumbnail_public_id, availability, badge)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`,
      [
        String(name).trim(),
        String(category || 'CP Bundles').trim(),
        String(description).trim(),
        Number(price),
        originalPrice ? Number(originalPrice) : null,
        finalThumb,
        publicId,
        ['in_stock', 'low_stock', 'maintenance', 'out_of_stock'].includes(availability) ? availability : 'in_stock',
        badge ? String(badge).trim().toUpperCase() : null
      ]
    );
    res.status(201).json({ product: result.rows[0] });
  } catch (err) {
    console.error('Create product error:', err);
    res.status(500).json({ error: err.message || 'Failed to create product.' });
  }
});

app.put('/api/owner/products/:id', requireOwner, upload.single('thumbnail'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const existingRes = await db.query('SELECT * FROM products WHERE id = $1', [id]);
    if (existingRes.rows.length === 0) return res.status(404).json({ error: 'Product not found.' });
    const current = existingRes.rows[0];

    let finalThumb = current.thumbnail_url;
    let publicId = current.thumbnail_public_id;
    if (req.file) {
      const up = await uploadBufferToCloudinary(req.file.buffer, 'codm-marketplace/products');
      if (current.thumbnail_public_id) await deleteFromCloudinary(current.thumbnail_public_id);
      finalThumb = up.secure_url;
      publicId = up.public_id;
    }

    const result = await db.query(
      `UPDATE products
       SET name = $1, category = $2, description = $3, price = $4, original_price = $5,
           thumbnail_url = $6, thumbnail_public_id = $7, availability = $8, badge = $9, updated_at = NOW()
       WHERE id = $10 RETURNING *`,
      [
        req.body.name !== undefined ? String(req.body.name).trim() : current.name,
        req.body.category !== undefined ? String(req.body.category).trim() : current.category,
        req.body.description !== undefined ? String(req.body.description).trim() : current.description,
        req.body.price !== undefined ? Number(req.body.price) : current.price,
        req.body.originalPrice !== undefined ? (req.body.originalPrice ? Number(req.body.originalPrice) : null) : current.original_price,
        finalThumb,
        publicId,
        ['in_stock', 'low_stock', 'maintenance', 'out_of_stock'].includes(req.body.availability) ? req.body.availability : current.availability,
        req.body.badge !== undefined ? (req.body.badge ? String(req.body.badge).trim().toUpperCase() : null) : current.badge,
        id
      ]
    );
    res.json({ product: result.rows[0] });
  } catch (err) {
    console.error('Update product error:', err);
    res.status(500).json({ error: err.message || 'Failed to update product.' });
  }
});

app.delete('/api/owner/products/:id', requireOwner, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const deleted = await db.query('DELETE FROM products WHERE id = $1 RETURNING thumbnail_public_id', [id]);
    if (deleted.rows.length === 0) return res.status(404).json({ error: 'Product not found.' });
    if (deleted.rows[0].thumbnail_public_id) await deleteFromCloudinary(deleted.rows[0].thumbnail_public_id);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete product.' });
  }
});

// Orders (OWNER + SELLERS / TAGA BENTA)
app.get('/api/owner/orders', requireStaff, async (_req, res) => {
  try {
    const result = await db.query(
      `SELECT o.*, u.name AS customer_name, u.email AS customer_email, u.role AS buyer_role
       FROM orders o JOIN users u ON u.id = o.user_id
       ORDER BY o.created_at DESC`
    );
    const orders = [];
    for (const o of result.rows) {
      const itemsRes = await db.query('SELECT product_name, unit_price, quantity FROM order_items WHERE order_id = $1', [o.id]);
      orders.push({ ...o, items: itemsRes.rows });
    }
    res.json({ orders });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load orders.' });
  }
});

app.patch('/api/owner/orders/:id', requireStaff, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { paymentStatus, orderStatus, adminNote, deliveryCode } = req.body;
    const existing = await db.query('SELECT * FROM orders WHERE id = $1', [id]);
    if (existing.rows.length === 0) return res.status(404).json({ error: 'Order not found.' });
    const curr = existing.rows[0];

    const nextCode = deliveryCode !== undefined ? (String(deliveryCode).trim() || null) : curr.delivery_code;
    const codeJustSent = Boolean(deliveryCode && String(deliveryCode).trim());

    let nextPayment = ['pending', 'approved', 'rejected'].includes(paymentStatus) ? paymentStatus : curr.payment_status;
    let nextOrder = ['pending_verification', 'processing', 'completed', 'cancelled'].includes(orderStatus) ? orderStatus : curr.order_status;
    if (codeJustSent) {
      nextPayment = 'approved';
      nextOrder = 'completed';
    } else {
      if (paymentStatus === 'approved' && !orderStatus && curr.order_status === 'pending_verification') nextOrder = 'processing';
      if (paymentStatus === 'rejected' && !orderStatus) nextOrder = 'cancelled';
    }

    const updated = await db.query(
      `UPDATE orders
       SET payment_status = $1, order_status = $2, admin_note = $3, handled_by = $4,
           delivery_code = $5,
           delivered_at = CASE WHEN $6::boolean THEN NOW() ELSE delivered_at END,
           updated_at = NOW()
       WHERE id = $7 RETURNING *`,
      [
        nextPayment,
        nextOrder,
        adminNote !== undefined ? String(adminNote).trim() : curr.admin_note,
        req.session.userId,
        nextCode,
        codeJustSent,
        id
      ]
    );
    const updatedOrder = updated.rows[0];
    if ((codeJustSent || paymentStatus === 'approved') && curr.payment_status !== 'approved') {
      const itemsForTg = await db.query('SELECT product_name, quantity FROM order_items WHERE order_id = $1', [id]);
      sendTelegramChannelNotice(updatedOrder, itemsForTg.rows);
    }
    res.json({ order: updatedOrder });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update order.' });
  }
});

// Customers (OWNER ONLY)
app.get('/api/owner/customers', requireOwner, async (_req, res) => {
  try {
    const result = await db.query(
      `SELECT u.id, u.name, u.email, u.avatar_url, u.created_at,
              COUNT(o.id)::int AS order_count,
              COALESCE(SUM(CASE WHEN o.payment_status = 'approved' THEN o.total_amount ELSE 0 END), 0)::numeric(12,2) AS total_spent
       FROM users u
       LEFT JOIN orders o ON o.user_id = u.id
       WHERE u.role = 'customer'
       GROUP BY u.id
       ORDER BY u.created_at DESC`
    );
    res.json({ customers: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load customers.' });
  }
});

// Team Management: Resellers & Sellers (OWNER ONLY)
app.get('/api/owner/team', requireOwner, async (_req, res) => {
  try {
    const result = await db.query(
      `SELECT id, name, email, role, reseller_discount_pct, created_at
       FROM users WHERE role IN ('reseller', 'seller')
       ORDER BY role ASC, created_at DESC`
    );
    res.json({ team: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load team.' });
  }
});

app.post('/api/owner/team', requireOwner, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const role = req.body.role === 'seller' ? 'seller' : 'reseller';
    const discount = role === 'reseller' ? Math.max(0, Math.min(50, Number(req.body.resellerDiscountPct) || 0)) : 0;

    if (name.length < 2 || !email.includes('@') || password.length < 8) {
      return res.status(400).json({ error: 'Enter name, valid email, and password (min 8 chars).' });
    }

    const exists = await db.query('SELECT id, role FROM users WHERE email = $1', [email]);
    const passwordHash = await bcrypt.hash(password, 12);

    if (exists.rows.length > 0) {
      if (exists.rows[0].role === 'owner') {
        return res.status(400).json({ error: 'Cannot modify the Owner account role.' });
      }
      const upgraded = await db.query(
        `UPDATE users SET name = $1, role = $2, reseller_discount_pct = $3, password_hash = $4
         WHERE id = $5 RETURNING id, name, email, role, reseller_discount_pct, created_at`,
        [name, role, discount, passwordHash, exists.rows[0].id]
      );
      return res.json({ member: upgraded.rows[0] });
    }

    const created = await db.query(
      `INSERT INTO users (name, email, password_hash, role, reseller_discount_pct, created_by)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, name, email, role, reseller_discount_pct, created_at`,
      [name, email, passwordHash, role, discount, req.session.userId]
    );
    res.status(201).json({ member: created.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'Failed to save team member.' });
  }
});

app.patch('/api/owner/team/:id', requireOwner, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const existing = await db.query('SELECT * FROM users WHERE id = $1', [id]);
    if (existing.rows.length === 0) return res.status(404).json({ error: 'Account not found.' });
    if (existing.rows[0].role === 'owner') return res.status(403).json({ error: 'Cannot modify Owner account.' });

    const nextRole = ['reseller', 'seller', 'customer'].includes(req.body.role) ? req.body.role : existing.rows[0].role;
    const nextDisc = nextRole === 'reseller' ? Math.max(0, Math.min(50, Number(req.body.resellerDiscountPct ?? existing.rows[0].reseller_discount_pct) || 0)) : 0;

    const updated = await db.query(
      `UPDATE users SET role = $1, reseller_discount_pct = $2
       WHERE id = $3 RETURNING id, name, email, role, reseller_discount_pct, created_at`,
      [nextRole, nextDisc, id]
    );
    res.json({ member: updated.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update team member.' });
  }
});

app.delete('/api/owner/team/:id', requireOwner, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const deleted = await db.query(
      `DELETE FROM users WHERE id = $1 AND role IN ('reseller', 'seller') RETURNING id`,
      [id]
    );
    if (deleted.rows.length === 0) return res.status(404).json({ error: 'Team member not found.' });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to remove team member.' });
  }
});


// ---------- Buyer Feedback API ----------
async function ensureFeedbackTable() {
  try {
    await db.query(`
      CREATE TABLE IF NOT EXISTS order_feedback (
        id SERIAL PRIMARY KEY,
        order_id INTEGER UNIQUE NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        display_name VARCHAR(100) NOT NULL,
        rating INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
        comment TEXT NOT NULL,
        item_summary TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS idx_order_feedback_created_at ON order_feedback (created_at DESC);
    `);
  } catch (err) {
    console.warn('Could not verify order_feedback table:', err.message);
  }
}
ensureFeedbackTable();

app.get('/api/feedback', async (_req, res) => {
  try {
    const [sumRes, listRes] = await Promise.all([
      db.query(`SELECT COUNT(*)::int AS count, COALESCE(ROUND(AVG(rating)::numeric, 1), 0) AS average FROM order_feedback`),
      db.query(`SELECT id, display_name, rating, comment, item_summary, created_at FROM order_feedback ORDER BY created_at DESC LIMIT 30`)
    ]);
    res.json({
      summary: {
        count: sumRes.rows[0].count,
        average: Number(sumRes.rows[0].average)
      },
      feedback: listRes.rows
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load feedback.' });
  }
});

app.post('/api/orders/:id/feedback', requireAuth, async (req, res) => {
  try {
    const orderId = Number(req.params.id);
    const rating = Math.round(Number(req.body.rating));
    const comment = String(req.body.comment || '').trim().slice(0, 400);

    if (!Number.isInteger(orderId) || orderId <= 0) {
      return res.status(400).json({ error: 'Invalid order.' });
    }
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({ error: 'Please select a star rating from 1 to 5.' });
    }
    if (comment.length < 3) {
      return res.status(400).json({ error: 'Please write a short feedback comment (at least 3 characters).' });
    }

    const orderRes = await db.query(
      `SELECT id, user_id, player_uid, player_ign, payment_status, order_status
       FROM orders WHERE id = $1 AND user_id = $2`,
      [orderId, req.session.userId]
    );
    if (orderRes.rows.length === 0) {
      return res.status(404).json({ error: 'Order not found.' });
    }
    const order = orderRes.rows[0];
    if (order.payment_status !== 'approved' && order.order_status !== 'completed') {
      return res.status(400).json({ error: 'You can leave feedback once your order is confirmed.' });
    }

    const itemsRes = await db.query('SELECT product_name, quantity FROM order_items WHERE order_id = $1', [order.id]);
    const itemSummary = itemsRes.rows.map((i) => `${i.quantity}x ${i.product_name}`).join(', ').slice(0, 220);

    const rawName = (order.player_ign || order.player_uid || 'Verified Buyer').trim();
    const displayName = rawName.slice(0, 100);

    const saved = await db.query(
      `INSERT INTO order_feedback (order_id, user_id, display_name, rating, comment, item_summary)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (order_id) DO UPDATE SET
         rating = EXCLUDED.rating,
         comment = EXCLUDED.comment,
         display_name = EXCLUDED.display_name,
         item_summary = EXCLUDED.item_summary
       RETURNING id, order_id, display_name, rating, comment, item_summary, created_at`,
      [order.id, req.session.userId, displayName, rating, comment, itemSummary]
    );
    res.status(201).json({ feedback: saved.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'Failed to submit feedback.' });
  }
});

app.delete('/api/owner/feedback/:id', requireOwner, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const del = await db.query('DELETE FROM order_feedback WHERE id = $1 RETURNING id', [id]);
    if (del.rows.length === 0) return res.status(404).json({ error: 'Feedback not found.' });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete feedback.' });
  }
});

// ---------- Static Frontend ----------
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, _req, res, _next) => {
  console.error('Server error:', err.message);
  res.status(400).json({ error: err.message || 'Unexpected server error.' });
});

app.listen(PORT, () => {
  console.log(`KYLEHAX Vault running on port ${PORT}`);
});
