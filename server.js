'use strict';

require('dotenv').config();

const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const Razorpay = require('razorpay');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = Number(process.env.PORT) || 10000;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

app.disable('x-powered-by');
app.set('trust proxy', 1);

const PLANS = Object.freeze({
  Retailer: 99,
  Distributor: 199,
  'Super Distributor': 299
});

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: IS_PRODUCTION ? { rejectUnauthorized: false } : false,
      max: 5,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000
    })
  : null;

const razorpay = process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET
  ? new Razorpay({
      key_id: process.env.RAZORPAY_KEY_ID,
      key_secret: process.env.RAZORPAY_KEY_SECRET
    })
  : null;

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 60,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' }
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again after 15 minutes.' }
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use('/api', apiLimiter);

// Webhook must be registered before express.json(), because signature validation
// requires the exact raw request bytes sent by Razorpay.
app.post(
  '/api/razorpay-webhook',
  express.raw({ type: 'application/json', limit: '100kb' }),
  async (req, res) => {
    try {
      if (!pool) return res.status(503).send('Database is not configured.');

      const webhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET;
      if (!webhookSecret) return res.status(503).send('Webhook is not configured.');

      const signature = req.get('x-razorpay-signature') || '';
      const expected = crypto
        .createHmac('sha256', webhookSecret)
        .update(req.body)
        .digest('hex');

      const expectedBuffer = Buffer.from(expected, 'utf8');
      const signatureBuffer = Buffer.from(signature, 'utf8');

      if (
        expectedBuffer.length !== signatureBuffer.length ||
        !crypto.timingSafeEqual(expectedBuffer, signatureBuffer)
      ) {
        return res.status(400).send('Invalid webhook signature.');
      }

      const event = JSON.parse(req.body.toString('utf8'));

      if (event.event === 'payment.captured') {
        const payment = event.payload?.payment?.entity;

        if (
          payment &&
          payment.status === 'captured' &&
          typeof payment.order_id === 'string' &&
          typeof payment.id === 'string' &&
          Number.isInteger(payment.amount) &&
          payment.currency === 'INR'
        ) {
          await pool.query(
            `UPDATE registrations
             SET status = 'ACTIVE',
                 payment_id = $1,
                 activated_at = COALESCE(activated_at, NOW())
             WHERE payment_order_id = $2
               AND amount_paise = $3
               AND status = 'PENDING'`,
            [payment.id, payment.order_id, payment.amount]
          );
        }
      }

      return res.json({ received: true });
    } catch (error) {
      console.error('Razorpay webhook error:', error.message);
      return res.status(400).send('Webhook processing failed.');
    }
  }
);

app.use(express.json({ limit: '20kb' }));

// Do not expose server-side source/configuration files through express.static.
app.use((req, res, next) => {
  const blocked = new Set([
    '/server.js',
    '/package.json',
    '/package-lock.json',
    '/yarn.lock',
    '/.env',
    '/.git'
  ]);

  if (blocked.has(req.path) || req.path.startsWith('/.git/')) {
    return res.sendStatus(404);
  }
  next();
});

app.use(express.static(__dirname, {
  index: 'index.html',
  dotfiles: 'ignore',
  setHeaders(res, filePath) {
    if (path.basename(filePath) === 'index.html') {
      res.setHeader('Cache-Control', 'no-cache');
    }
  }
}));

async function initDb() {
  if (!pool) {
    throw new Error('DATABASE_URL is not configured.');
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS registrations (
      id UUID PRIMARY KEY,
      full_name VARCHAR(120) NOT NULL,
      mobile VARCHAR(10) NOT NULL UNIQUE,
      email VARCHAR(254) NOT NULL UNIQUE,
      plan VARCHAR(30) NOT NULL,
      amount_paise INTEGER NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'ACTIVE')),
      payment_order_id VARCHAR(80) UNIQUE,
      payment_id VARCHAR(80) UNIQUE,
      password_hash TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      activated_at TIMESTAMPTZ
    )
  `);

  // Safe migrations for databases created by the earlier version of this portal.
  await pool.query(`
    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS password_hash TEXT,
      ADD COLUMN IF NOT EXISTS payment_order_id VARCHAR(80),
      ADD COLUMN IF NOT EXISTS payment_id VARCHAR(80),
      ADD COLUMN IF NOT EXISTS activated_at TIMESTAMPTZ
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS registrations_payment_order_id_uidx
      ON registrations(payment_order_id)
      WHERE payment_order_id IS NOT NULL
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS registrations_payment_id_uidx
      ON registrations(payment_id)
      WHERE payment_id IS NOT NULL
  `);
}

function isValidRegistration(body) {
  if (!body || typeof body !== 'object') return false;

  const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
  const mobile = typeof body.mobile === 'string' ? body.mobile.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = body.password;

  return (
    fullName.length >= 2 &&
    fullName.length <= 120 &&
    /^[6-9]\d{9}$/.test(mobile) &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) &&
    typeof password === 'string' &&
    password.length >= 8 &&
    password.length <= 72 &&
    Object.prototype.hasOwnProperty.call(PLANS, body.plan)
  );
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (!/^[a-f0-9]+$/i.test(a) || !/^[a-f0-9]+$/i.test(b)) return false;

  const first = Buffer.from(a, 'hex');
  const second = Buffer.from(b, 'hex');

  return first.length === second.length && crypto.timingSafeEqual(first, second);
}

function createLoginToken(userId) {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error('JWT_SECRET must be configured with at least 32 characters.');
  }

  return jwt.sign({ sub: userId }, secret, { expiresIn: '12h' });
}

app.get('/api/health', async (_req, res) => {
  try {
    if (!pool) {
      return res.status(503).json({ ok: false, database: 'not_configured' });
    }

    await pool.query('SELECT 1');
    return res.json({
      ok: true,
      database: 'connected',
      paymentGateway: razorpay ? 'configured' : 'not_configured'
    });
  } catch (_error) {
    return res.status(503).json({ ok: false, database: 'unavailable' });
  }
});

app.post('/api/register', async (req, res) => {
  try {
    if (!pool) {
      return res.status(503).json({ error: 'Database is not configured.' });
    }

    if (!isValidRegistration(req.body)) {
      return res.status(400).json({
        error: 'Please check your name, 10-digit mobile, email, password and selected plan.'
      });
    }

    const fullName = req.body.fullName.trim();
    const mobile = req.body.mobile.trim();
    const email = req.body.email.trim().toLowerCase();
    const { plan, password } = req.body;

    const registrationId = crypto.randomUUID();
    const passwordHash = await bcrypt.hash(password, 12);

    await pool.query(
      `INSERT INTO registrations
        (id, full_name, mobile, email, plan, amount_paise, password_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        registrationId,
        fullName,
        mobile,
        email,
        plan,
        PLANS[plan] * 100,
        passwordHash
      ]
    );

    return res.status(201).json({
      registrationId,
      status: 'PENDING',
      amount: PLANS[plan]
    });
  } catch (error) {
    if (error.code === '23505') {
      const constraint = String(error.constraint || '').toLowerCase();

      if (constraint.includes('mobile')) {
        return res.status(409).json({
          error: 'This mobile number is already registered.'
        });
      }

      if (constraint.includes('email')) {
        return res.status(409).json({
          error: 'This email is already registered.'
        });
      }

      return res.status(409).json({
        error: 'This mobile number or email is already registered.'
      });
    }

    console.error('Registration error:', error.message);
    return res.status(500).json({ error: 'Registration could not be saved. Please try again.' });
  }
});

app.post('/api/create-order', async (req, res) => {
  try {
    if (!pool || !razorpay) {
      return res.status(503).json({
        error: 'Database or Razorpay payment gateway is not configured.'
      });
    }

    const registrationId = req.body?.registrationId;
    if (typeof registrationId !== 'string' || !/^[0-9a-f-]{36}$/i.test(registrationId)) {
      return res.status(400).json({ error: 'Invalid registration.' });
    }

    const result = await pool.query(
      `SELECT id, plan, amount_paise, status
       FROM registrations
       WHERE id = $1
       LIMIT 1`,
      [registrationId]
    );

    const registration = result.rows[0];

    if (!registration || registration.status !== 'PENDING') {
      return res.status(400).json({
        error: 'Registration not found or already active.'
      });
    }

    const order = await razorpay.orders.create({
      amount: registration.amount_paise,
      currency: 'INR',
      receipt: registrationId.replace(/-/g, '').slice(0, 24),
      notes: {
        registrationId,
        plan: registration.plan
      }
    });

    await pool.query(
      `UPDATE registrations
       SET payment_order_id = $1
       WHERE id = $2 AND status = 'PENDING'`,
      [order.id, registrationId]
    );

    return res.json({
      orderId: order.id,
      amount: order.amount,
      currency: order.currency,
      keyId: process.env.RAZORPAY_KEY_ID,
      name: registration.plan
    });
  } catch (error) {
    console.error('Razorpay order creation error:', error.message);
    return res.status(500).json({ error: 'Could not create payment order.' });
  }
});

app.post('/api/verify-payment', async (req, res) => {
  try {
    if (!pool || !razorpay) {
      return res.status(503).json({
        activated: false,
        error: 'Payment service is not configured.'
      });
    }

    const {
      registrationId,
      razorpay_order_id: orderId,
      razorpay_payment_id: paymentId,
      razorpay_signature: signature
    } = req.body || {};

    if (
      typeof registrationId !== 'string' ||
      typeof orderId !== 'string' ||
      typeof paymentId !== 'string' ||
      typeof signature !== 'string'
    ) {
      return res.status(400).json({
        activated: false,
        error: 'Payment verification details are incomplete.'
      });
    }

    const found = await pool.query(
      `SELECT id, amount_paise, status, payment_order_id
       FROM registrations
       WHERE id = $1
       LIMIT 1`,
      [registrationId]
    );

    const registration = found.rows[0];

    if (!registration || registration.payment_order_id !== orderId) {
      return res.status(400).json({
        activated: false,
        error: 'Payment order does not match this registration.'
      });
    }

    const expectedSignature = crypto
      .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
      .update(`${orderId}|${paymentId}`)
      .digest('hex');

    if (!safeEqualHex(expectedSignature, signature)) {
      return res.status(400).json({
        activated: false,
        error: 'Payment signature did not match.'
      });
    }

    // Never trust the browser's success callback alone. Fetch payment from Razorpay.
    const payment = await razorpay.payments.fetch(paymentId);

    if (
      payment.status !== 'captured' ||
      payment.order_id !== orderId ||
      payment.amount !== registration.amount_paise ||
      payment.currency !== 'INR'
    ) {
      return res.status(202).json({
        activated: false,
        status: 'PENDING',
        message: 'Payment is not captured yet. Your account remains pending.'
      });
    }

    const updated = await pool.query(
      `UPDATE registrations
       SET status = 'ACTIVE',
           payment_id = $1,
           activated_at = COALESCE(activated_at, NOW())
       WHERE id = $2
         AND payment_order_id = $3
         AND amount_paise = $4
       RETURNING id`,
      [paymentId, registrationId, orderId, payment.amount]
    );

    if (!updated.rowCount) {
      const check = await pool.query(
        `SELECT status, payment_id
         FROM registrations
         WHERE id = $1`,
        [registrationId]
      );

      if (check.rows[0]?.status !== 'ACTIVE' || check.rows[0]?.payment_id !== paymentId) {
        return res.status(409).json({
          activated: false,
          error: 'Registration could not be activated. Please contact support.'
        });
      }
    }

    return res.json({
      activated: true,
      status: 'ACTIVE',
      message: 'Payment verified. Registration activated.'
    });
  } catch (error) {
    console.error('Payment verification error:', error.message);
    return res.status(500).json({
      activated: false,
      error: 'Could not verify payment. Account remains pending.'
    });
  }
});

app.post('/api/login', loginLimiter, async (req, res) => {
  try {
    if (!pool) {
      return res.status(503).json({ error: 'Database is not configured.' });
    }

    const { identity, password } = req.body || {};

    if (
      typeof identity !== 'string' ||
      typeof password !== 'string' ||
      !identity.trim() ||
      !password ||
      password.length > 72
    ) {
      return res.status(400).json({
        error: 'Mobile/email and password are required.'
      });
    }

    const loginId = identity.trim();
    const result = await pool.query(
      `SELECT id, full_name, mobile, email, status, password_hash, plan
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

    const token = createLoginToken(user.id);

    return res.json({
      success: true,
      token,
      user: {
        id: user.id,
        fullName: user.full_name,
        mobile: user.mobile,
        email: user.email,
        status: user.status,
        plan: user.plan
      }
    });
  } catch (error) {
    console.error('Login error:', error.message);
    return res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

app.get('/api/me', async (req, res) => {
  try {
    const authorization = req.get('authorization') || '';
    const token = authorization.startsWith('Bearer ')
      ? authorization.slice(7).trim()
      : '';

    if (!pool || !token) {
      return res.status(401).json({ error: 'Please login first.' });
    }

    if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
      return res.status(503).json({ error: 'Login security is not configured.' });
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const result = await pool.query(
      `SELECT id, full_name, mobile, email, status, plan
       FROM registrations
       WHERE id = $1
       LIMIT 1`,
      [decoded.sub]
    );

    const user = result.rows[0];

    if (!user || user.status !== 'ACTIVE') {
      return res.status(401).json({ error: 'Account not found or inactive.' });
    }

    return res.json({
      user: {
        id: user.id,
        fullName: user.full_name,
        mobile: user.mobile,
        email: user.email,
        status: user.status,
        plan: user.plan
      }
    });
  } catch (_error) {
    return res.status(401).json({ error: 'Invalid or expired login.' });
  }
});

app.use((error, _req, res, _next) => {
  if (error instanceof SyntaxError && Object.prototype.hasOwnProperty.call(error, 'body')) {
    return res.status(400).json({ error: 'Invalid JSON request.' });
  }

  console.error('Unhandled server error:', error.message);
  return res.status(500).json({ error: 'Internal server error.' });
});

async function start() {
  await initDb();

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Independent PAN Service Portal listening on port ${PORT}`);
  });
}

start().catch((error) => {
  console.error('Server startup failed:', error.message);
  process.exit(1);
});

process.on('SIGTERM', async () => {
  try {
    if (pool) await pool.end();
  } finally {
    process.exit(0);
  }
});
