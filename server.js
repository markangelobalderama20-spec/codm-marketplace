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
const { requireAuth, requireAdmin } = require('./src/middleware/auth');

const app = express();
const PORT = process.env.PORT || 3000;
const isProd = process.env.NODE_ENV === 'production';

// Trust Render's reverse proxy for secure cookies & rate limiting
app.set('trust proxy', 1);

// ---------- Security Middleware ----------
app.use(
  helmet({
    contentSecurityPolicy: false // Allow Tailwind CDN, fonts, and Cloudinary images cleanly
  })
);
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

// ---------- Persistent Sessions (PostgreSQL) ----------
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
      maxAge: 1000 * 60 * 60 * 24 * 7 // 7 days
    }
  })
);

// ---------- Google OAuth 2.0 (Passport) ----------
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
          const email = (profile.emails && profile.emails[0] && profile.emails[0].value || '').toLowerCase();
          if (!email) return done(new Error('Google account did not return an email address.'));
          const name = profile.displayName || email.split('@')[0];
          const avatarUrl = profile.photos && profile.photos[0] ? profile.photos[0].value : null;

          // Upsert customer record (never auto-elevates to admin from Google sign-in)
          const existing = await db.query('SELECT * FROM users WHERE email = $1', [email]);
          if (existing.rows.length > 0) {
            const updated = await db.query(
              `UPDATE users SET google_id = COALESCE(google_id, $1), name = $2, avatar_url = COALESCE($3, avatar_url)
               WHERE id = $4 RETURNING id, email, name, avatar_url, role, created_at`,
              [profile.id, name, avatarUrl, existing.rows[0].id]
            );
            return done(null, updated.rows[0]);
          }
          const inserted = await db.query(
            `INSERT INTO users (google_id, email, name, avatar_url, role)
             VALUES ($1, $2, $3, $4, 'customer')
             RETURNING id, email, name, avatar_url, role, created_at`,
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

// ---------- File Uploads (Multer Memory Storage -> Cloudinary) ----------
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }, // 5 MB max
  fileFilter: (_req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
    if (!allowed.includes(file.mimetype)) {
      return cb(new Error('Only JPG, PNG, WebP, or GIF images are allowed.'));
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

app.get('/api/config', (_req, res) => {
  // Never expose secrets here — only safe public payment labels and feature flags
  res.json({
    googleOAuthEnabled: googleConfigured,
    telegramHandle: (process.env.TELEGRAM_HANDLE || 'Kylehax').replace(/^@/, ''),
    payments: {
      GCash: {
        accountName: process.env.GCASH_ACCOUNT_NAME || 'KYLEHAX Vault',
        accountNumber: process.env.GCASH_ACCOUNT_NUMBER || 'Configure GCASH_ACCOUNT_NUMBER'
      },
      Maya: {
        accountName: process.env.MAYA_ACCOUNT_NAME || 'KYLEHAX Vault',
        accountNumber: process.env.MAYA_ACCOUNT_NUMBER || 'Configure MAYA_ACCOUNT_NUMBER'
      }
    }
  });
});

// ---------- Auth Routes ----------
app.get('/auth/google', (req, res, next) => {
  if (!googleConfigured) {
    return res.status(503).send('Google OAuth is not configured on this server. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and GOOGLE_CALLBACK_URL.');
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
    'SELECT id, email, name, avatar_url, role, created_at FROM users WHERE id = $1',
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
       RETURNING id, email, name, avatar_url, role, created_at`,
      [name, email, passwordHash]
    );
    const user = created.rows[0];
    req.session.regenerate(() => {
      req.session.userId = user.id;
      req.session.role = user.role;
      res.status(201).json({ user });
    });
  } catch (err) {
    console.error('Register error:', err);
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
    if (!valid) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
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
          created_at: user.created_at
        }
      });
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Login failed.' });
  }
});

app.post('/api/auth/admin-login', authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const result = await db.query('SELECT * FROM users WHERE email = $1 AND role = $2', [email, 'admin']);
    const admin = result.rows[0];
    if (!admin || !admin.password_hash) {
      return res.status(401).json({ error: 'Invalid admin credentials.' });
    }
    const valid = await bcrypt.compare(password, admin.password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid admin credentials.' });
    }
    req.session.regenerate(() => {
      req.session.userId = admin.id;
      req.session.role = 'admin';
      res.json({
        user: {
          id: admin.id,
          email: admin.email,
          name: admin.name,
          role: 'admin'
        }
      });
    });
  } catch (err) {
    console.error('Admin login error:', err);
    res.status(500).json({ error: 'Admin login failed.' });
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

app.get('/api/products/:id', async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid product ID.' });
    const result = await db.query(
      `SELECT id, name, category, description, price, original_price, thumbnail_url, availability, badge, created_at
       FROM products WHERE id = $1`,
      [id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Product not found.' });
    res.json({ product: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load product.' });
  }
});

// ---------- Customer Orders & GCash/Maya Manual Checkout ----------
app.post('/api/orders', requireAuth, upload.single('proof'), async (req, res) => {
  const client = await db.pool.connect();
  try {
    const { playerUid, playerIgn, paymentMethod, referenceNumber, items } = req.body;
    const parsedItems = typeof items === 'string' ? JSON.parse(items) : items;

    if (!Array.isArray(parsedItems) || parsedItems.length === 0) {
      return res.status(400).json({ error: 'Your cart is empty.' });
    }
    if (!playerUid || String(playerUid).trim().length < 5) {
      return res.status(400).json({ error: 'Enter a valid CODM Player UID.' });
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

    // Recompute authoritative totals server-side from PostgreSQL
    await client.query('BEGIN');
    let serverTotal = 0;
    const verifiedItems = [];

    for (const item of parsedItems) {
      const pid = Number(item.productId);
      const qty = Math.max(1, Math.min(20, Number(item.quantity) || 1));
      const pRes = await client.query('SELECT * FROM products WHERE id = $1 FOR SHARE', [pid]);
      if (pRes.rows.length === 0) {
        throw new Error('One of the items in your cart no longer exists.');
      }
      const product = pRes.rows[0];
      if (product.availability === 'out_of_stock') {
        throw new Error(`${product.name} is currently out of stock.`);
      }
      const unitPrice = Number(product.price);
      serverTotal += unitPrice * qty;
      verifiedItems.push({ productId: product.id, name: product.name, unitPrice, quantity: qty });
    }

    // Persist proof of payment in Cloudinary
    const uploadResult = await uploadBufferToCloudinary(req.file.buffer, 'codm-marketplace/proofs');
    const orderCode = 'KHX-' + crypto.randomBytes(3).toString('hex').toUpperCase();

    const orderInsert = await client.query(
      `INSERT INTO orders (order_code, user_id, total_amount, player_uid, player_ign, payment_method, reference_number, proof_url, proof_public_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING *`,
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
    console.error('Order creation failed:', err.message);
    res.status(400).json({ error: err.message || 'Could not place order.' });
  } finally {
    client.release();
  }
});

app.get('/api/orders/my', requireAuth, async (req, res) => {
  try {
    const ordersRes = await db.query(
      `SELECT id, order_code, total_amount, player_uid, player_ign, payment_method, reference_number,
              proof_url, payment_status, order_status, admin_note, created_at
       FROM orders WHERE user_id = $1 ORDER BY created_at DESC`,
      [req.session.userId]
    );
    const orders = [];
    for (const o of ordersRes.rows) {
      const itemsRes = await db.query(
        'SELECT product_name, unit_price, quantity FROM order_items WHERE order_id = $1',
        [o.id]
      );
      orders.push({ ...o, items: itemsRes.rows });
    }
    res.json({ orders });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load orders.' });
  }
});

// ---------- ADMIN DASHBOARD API (STRICTLY PROTECTED) ----------
app.get('/api/admin/stats', requireAdmin, async (_req, res) => {
  try {
    const [revRes, ordRes, custRes, prodRes, pendRes] = await Promise.all([
      db.query(`SELECT COALESCE(SUM(total_amount), 0)::numeric(12,2) AS total FROM orders WHERE payment_status = 'approved'`),
      db.query(`SELECT COUNT(*)::int AS count FROM orders`),
      db.query(`SELECT COUNT(*)::int AS count FROM users WHERE role = 'customer'`),
      db.query(`SELECT COUNT(*)::int AS count FROM products`),
      db.query(`SELECT COUNT(*)::int AS count FROM orders WHERE payment_status = 'pending'`)
    ]);
    res.json({
      stats: {
        totalRevenue: Number(revRes.rows[0].total),
        totalOrders: ordRes.rows[0].count,
        pendingPayments: pendRes.rows[0].count,
        totalCustomers: custRes.rows[0].count,
        totalProducts: prodRes.rows[0].count
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load dashboard stats.' });
  }
});

app.post('/api/admin/products', requireAdmin, upload.single('thumbnail'), async (req, res) => {
  try {
    const { name, category, description, price, originalPrice, availability, badge, thumbnailUrl } = req.body;
    if (!name || !description || Number(price) < 0) {
      return res.status(400).json({ error: 'Name, description, and valid price are required.' });
    }
    let finalThumb = thumbnailUrl || 'https://placehold.co/640x420/141417/f97316?text=CODM+ITEM';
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
        ['in_stock', 'low_stock', 'out_of_stock'].includes(availability) ? availability : 'in_stock',
        badge ? String(badge).trim().toUpperCase() : null
      ]
    );
    res.status(201).json({ product: result.rows[0] });
  } catch (err) {
    console.error('Create product error:', err);
    res.status(500).json({ error: 'Failed to create product.' });
  }
});

app.put('/api/admin/products/:id', requireAdmin, upload.single('thumbnail'), async (req, res) => {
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
        ['in_stock', 'low_stock', 'out_of_stock'].includes(req.body.availability) ? req.body.availability : current.availability,
        req.body.badge !== undefined ? (req.body.badge ? String(req.body.badge).trim().toUpperCase() : null) : current.badge,
        id
      ]
    );
    res.json({ product: result.rows[0] });
  } catch (err) {
    console.error('Update product error:', err);
    res.status(500).json({ error: 'Failed to update product.' });
  }
});

app.delete('/api/admin/products/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const deleted = await db.query('DELETE FROM products WHERE id = $1 RETURNING thumbnail_public_id', [id]);
    if (deleted.rows.length === 0) return res.status(404).json({ error: 'Product not found.' });
    if (deleted.rows[0].thumbnail_public_id) {
      await deleteFromCloudinary(deleted.rows[0].thumbnail_public_id);
    }
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete product.' });
  }
});

app.get('/api/admin/orders', requireAdmin, async (_req, res) => {
  try {
    const result = await db.query(
      `SELECT o.*, u.name AS customer_name, u.email AS customer_email
       FROM orders o JOIN users u ON u.id = o.user_id
       ORDER BY o.created_at DESC`
    );
    const orders = [];
    for (const o of result.rows) {
      const itemsRes = await db.query(
        'SELECT product_name, unit_price, quantity FROM order_items WHERE order_id = $1',
        [o.id]
      );
      orders.push({ ...o, items: itemsRes.rows });
    }
    res.json({ orders });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load orders.' });
  }
});

app.patch('/api/admin/orders/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { paymentStatus, orderStatus, adminNote } = req.body;
    const existing = await db.query('SELECT * FROM orders WHERE id = $1', [id]);
    if (existing.rows.length === 0) return res.status(404).json({ error: 'Order not found.' });
    const curr = existing.rows[0];

    const nextPayment = ['pending', 'approved', 'rejected'].includes(paymentStatus) ? paymentStatus : curr.payment_status;
    let nextOrder = ['pending_verification', 'processing', 'completed', 'cancelled'].includes(orderStatus) ? orderStatus : curr.order_status;
    if (paymentStatus === 'approved' && !orderStatus && curr.order_status === 'pending_verification') {
      nextOrder = 'processing';
    }
    if (paymentStatus === 'rejected' && !orderStatus) {
      nextOrder = 'cancelled';
    }

    const updated = await db.query(
      `UPDATE orders SET payment_status = $1, order_status = $2, admin_note = $3, updated_at = NOW()
       WHERE id = $4 RETURNING *`,
      [nextPayment, nextOrder, adminNote !== undefined ? String(adminNote).trim() : curr.admin_note, id]
    );
    res.json({ order: updated.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update order.' });
  }
});

app.get('/api/admin/customers', requireAdmin, async (_req, res) => {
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

// ---------- Static Frontend & SPA Fallback ----------
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Global error handler (handles Multer size/type errors cleanly)
app.use((err, _req, res, _next) => {
  console.error('Server error:', err.message);
  res.status(400).json({ error: err.message || 'Unexpected server error.' });
});

app.listen(PORT, () => {
  console.log(`KYLEHAX Vault running on port ${PORT}`);
});
