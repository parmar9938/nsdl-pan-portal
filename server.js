'use strict';
require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const Razorpay = require('razorpay');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 40, standardHeaders: 'draft-7', legacyHeaders: false }));
const kycRoutes = require("./kyc-routes");
app.use("/api/kyc", kycRoutes);
const plans = Object.freeze({ Retailer: 99, Distributor: 199, 'Super Distributor': 299 });
const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
}) : null;
const razorpay = process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET
  ? new Razorpay({ key_id: process.env.RAZORPAY_KEY_ID, key_secret: process.env.RAZORPAY_KEY_SECRET })
  : null;

async function initDb() {
  if (!pool) return;
  await pool.query(`CREATE TABLE IF NOT EXISTS registrations (
    id UUID PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    mobile VARCHAR(10) NOT NULL UNIQUE,
    email VARCHAR(254) NOT NULL UNIQUE,
    plan VARCHAR(30) NOT NULL,
    amount_paise INTEGER NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACTIVE')),
    payment_order_id VARCHAR(80) UNIQUE,
    payment_id VARCHAR(80) UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    activated_at TIMESTAMPTZ
  )`);  await pool.query(`
    ALTER TABLE registrations
    ADD COLUMN IF NOT EXISTS password_hash TEXT
  `);
}

function validRegistration(body) {
  return body &&
    typeof body.fullName === 'string' &&
    body.fullName.trim().length >= 2 &&
    typeof body.mobile === 'string' &&
    /^[6-9]\d{9}$/.test(body.mobile) &&
    typeof body.email === 'string' &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email) &&
    typeof body.password === 'string' &&
    body.password.length >= 8 &&
    Object.prototype.hasOwnProperty.call(plans, body.plan);
}
// Razorpay webhook requires the exact raw request body for signature verification.
app.post('/api/razorpay-webhook', express.raw({ type: 'application/json', limit: '100kb' }), async (req, res) => {
  try {
    const secret = process.env.RAZORPAY_WEBHOOK_SECRET;
    if (!secret) return res.status(503).send('Webhook is not configured');
    const signature = req.get('x-razorpay-signature') || '';
    const expected = crypto.createHmac('sha256', secret).update(req.body).digest('hex');
    const a = Buffer.from(expected, 'utf8');
    const b = Buffer.from(signature, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(400).send('Invalid webhook signature');
    const event = JSON.parse(req.body.toString('utf8'));
    if (event.event === 'payment.captured') {
      const payment = event.payload && event.payload.payment && event.payload.payment.entity;
      if (payment && payment.status === 'captured' && payment.order_id && payment.id && Number.isInteger(payment.amount)) {
        await pool.query(`UPDATE registrations SET status='ACTIVE', payment_id=$1, activated_at=COALESCE(activated_at,NOW())
          WHERE payment_order_id=$2 AND amount_paise=$3 AND status='PENDING'`, [payment.id, payment.order_id, payment.amount]);
      }
    }
    return res.json({ received: true });
  } catch (err) {
    console.error('Webhook processing failed:', err.message);
    return res.status(400).send('Webhook processing failed');
  }
});
app.use(express.json({ limit: '20kb' }));
app.use(express.static(__dirname, { index: 'index.html', dotfiles: 'ignore' }));

app.get('/api/health', async (_req, res) => {
  try {
    if (!pool) return res.status(503).json({ ok: false, database: 'not_configured' });
    await pool.query('SELECT 1');
    res.json({ ok: true, database: 'connected' });
  } catch (_err) { res.status(503).json({ ok: false, database: 'unavailable' }); }
});

app.post('/api/register', async (req, res) => {
  try {
    if (!pool) return res.status(503).json({ error: 'Database is not configured yet.' });
    if (!validRegistration(req.body)) return res.status(400).json({ error: 'Please check your name, mobile, email and selected plan.' });
    const id = crypto.randomUUID();
    const { fullName, mobile, email, plan, password } = req.body;
const passwordHash = await bcrypt.hash(password, 12);
    await pool.query(
  `INSERT INTO registrations
   (id, full_name, mobile, email, plan, amount_paise, password_hash)
   VALUES ($1,$2,$3,$4,$5,$6,$7)`,
  [
    id,
    fullName.trim(),
    mobile,
    email.trim().toLowerCase(),
    plan,
    plans[plan] * 100,
    passwordHash
  ]
);
    res.status(201).json({ registrationId: id, status: 'PENDING', amount: plans[plan] });

  } catch (err) {
    if (err.code === '23505') {
      const constraint = String(err.constraint || '').toLowerCase();

      if (constraint.includes('mobile')) {
        return res.status(409).json({
          error: 'This mobile number is already registered. Please use another number.'
        });
      }

      if (constraint.includes('email')) {
        return res.status(409).json({
          error: 'This email is already registered. Please use another email.'
        });
      }

      return res.status(409).json({
        error: 'This mobile number or email is already registered.'
      });
    }

    console.error('Registration failed:', err);
    return res.status(500).json({
      error: 'Registration could not be saved. Please try again.'
    });
  }
  
  
});

app.post('/api/create-order', async (req, res) => {
  try {
    if (!pool || !razorpay) return res.status(503).json({ error: 'Database or payment gateway is not configured.' });
    const { registrationId } = req.body || {};
    if (typeof registrationId !== 'string') return res.status(400).json({ error: 'Invalid registration.' });
    const result = await pool.query('SELECT id,plan,amount_paise,status FROM registrations WHERE id=$1', [registrationId]);
    const user = result.rows[0];
    if (!user || user.status !== 'PENDING') return res.status(400).json({ error: 'Registration not found or already active.' });
    const order = await razorpay.orders.create({
      amount: user.amount_paise,
      currency: 'INR',
      receipt: registrationId.replace(/-/g, '').slice(0, 24),
      notes: { registrationId, plan: user.plan }
    });
    await pool.query('UPDATE registrations SET payment_order_id=$1 WHERE id=$2', [order.id, registrationId]);
    res.json({ orderId: order.id, amount: order.amount, currency: order.currency, keyId: process.env.RAZORPAY_KEY_ID, name: user.plan });
  } catch (err) {
    console.error('Order creation failed:', err.message);
    res.status(500).json({ error: 'Could not create payment order.' });
  }
});

app.post('/api/verify-payment', async (req, res) => {
  try {
    if (!pool || !razorpay) return res.status(503).json({ activated: false, error: 'Payment service is not configured.' });
    const { razorpay_order_id: orderId, razorpay_payment_id: paymentId, razorpay_signature: signature, registrationId } = req.body || {};
    if (![orderId, paymentId, signature, registrationId].every(v => typeof v === 'string')) return res.status(400).json({ activated: false });
    const found = await pool.query('SELECT id,amount_paise,status,payment_order_id FROM registrations WHERE id=$1', [registrationId]);
    const user = found.rows[0];
    if (!user || user.payment_order_id !== orderId) return res.status(400).json({ activated: false });
    const expected = crypto.createHmac('sha256', process.env.RAZORPAY_KEY_SECRET).update(`${orderId}|${paymentId}`).digest('hex');
    const a = Buffer.from(expected, 'utf8'); const b = Buffer.from(signature, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(400).json({ activated: false, error: 'Payment signature did not match.' });
    const payment = await razorpay.payments.fetch(paymentId);
    if (payment.status !== 'captured' || payment.order_id !== orderId || payment.amount !== user.amount_paise || payment.currency !== 'INR') {
      return res.status(202).json({ activated: false, status: 'PENDING', message: 'Payment is not captured yet. Account remains pending.' });
    }
    await pool.query(`UPDATE registrations SET status='ACTIVE',payment_id=$1,activated_at=COALESCE(activated_at,NOW()) WHERE id=$2 AND payment_order_id=$3 AND amount_paise=$4`, [paymentId, registrationId, orderId, payment.amount]);
    res.json({ activated: true, status: 'ACTIVE', message: 'Payment verified. Registration activated.' });
  } catch (err) {
    console.error('Payment verification failed:', err.message);
    res.status(500).json({ activated: false, error: 'Could not verify payment. Account remains pending.' });
  }
});

app.get('/api/registration-status/:id', async (req, res) => {
  try {
    if (!pool) return res.status(503).json({ error: 'Database is not configured.' });
    const result = await pool.query('SELECT status,plan FROM registrations WHERE id=$1', [req.params.id]);
    if (!result.rows[0]) return res.status(404).json({ error: 'Registration not found.' });
    res.json(result.rows[0]);
  } catch (_err) { res.status(500).json({ error: 'Could not read registration status.' }); }
});

// PARTNER LOGIN API
app.post('/api/login', async (req, res) => {
  try {
    if (!pool) {
      return res.status(503).json({ error: 'Database not configured.' });
    }

    const { identity, password } = req.body || {};

    if (
      typeof identity !== 'string' ||
      typeof password !== 'string' ||
      !identity.trim() ||
      !password
    ) {
      return res.status(400).json({
        error: 'Mobile/email and password are required.'
      });
    }

    if (!process.env.JWT_SECRET) {
      return res.status(503).json({
        error: 'Login security is not configured.'
      });
    }

    const loginId = identity.trim();

    const result = await pool.query(
      `SELECT id, full_name, mobile, email, status, password_hash
       FROM registrations
       WHERE mobile = $1 OR LOWER(email) = LOWER($1)
       LIMIT 1`,
      [loginId]
    );

    const user = result.rows[0];

    if (
      !user ||
      !user.password_hash ||
      !(await bcrypt.compare(password, user.password_hash))
    ) {
      return res.status(401).json({
        error: 'Mobile/email or password is incorrect.'
      });
    }

    if (user.status !== 'ACTIVE') {
      return res.status(403).json({
        error: 'Your account is pending. Complete payment first.'
      });
    }

    const token = jwt.sign(
      { sub: user.id },
      process.env.JWT_SECRET,
      { expiresIn: '12h' }
    );

    return res.json({
      success: true,
      token,
      user: {
        id: user.id,
        fullName: user.full_name,
        mobile: user.mobile,
        email: user.email,
        status: user.status
      }
    });
  } catch (err) {
    console.error('Login error:', err.message);
    return res.status(500).json({ error: 'Login failed.' });
  }
});

// LOGGED-IN PARTNER PROFILE API
app.get('/api/me', async (req, res) => {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ')
      ? auth.slice(7)
      : '';

    if (!token || !process.env.JWT_SECRET) {
      return res.status(401).json({ error: 'Please login first.' });
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const result = await pool.query(
      `SELECT id, full_name, mobile, email, status
       FROM registrations WHERE id = $1 LIMIT 1`,
      [decoded.sub]
    );

    if (!result.rows.length) {
      return res.status(401).json({ error: 'Account not found.' });
    }

    return res.json({ user: result.rows[0] });
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired login.' });
  }
});

const port = Number(process.env.PORT) || 10000;
initDb().then(() => {
  app.listen(port, '0.0.0.0', () => console.log(`Independent portal listening on ${port}`));
}).catch(err => {
  console.error('Database initialization failed:', err.message);
  process.exit(1);
});
