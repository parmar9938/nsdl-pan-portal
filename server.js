'use strict';

require('dotenv').config();

const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');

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
app.use(express.json({ limit: '20kb' }));

function getJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error('JWT_SECRET must be configured with at least 32 characters.');
  }
  return secret;
}

function signToken(payload, expiresIn = '12h') {
  return jwt.sign(payload, getJwtSecret(), { expiresIn });
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function safeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const aa = Buffer.from(a);
  const bb = Buffer.from(b);
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function getMailer() {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, EMAIL_FROM } = process.env;
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS || !EMAIL_FROM) return null;

  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT) || 587,
    secure: Number(SMTP_PORT) === 465,
    auth: { user: SMTP_USER, pass: SMTP_PASS }
  });
}

async function sendActivationEmail({ email, fullName, loginId, setupUrl }) {
  const transporter = getMailer();
  if (!transporter) {
    console.warn('SMTP is not configured; activation email was not sent.');
    return false;
  }

  await transporter.sendMail({
    from: process.env.EMAIL_FROM,
    to: email,
    subject: 'NSDL Pan Service Portal – Account Activated',
    text: `नमस्ते ${fullName}!

आपकी ID सफलतापूर्वक Activate हो गई है।

Login ID: ${loginId}
Password: सुरक्षित तरीके से सेट करने का लिंक: ${setupUrl}
Status: ACTIVE

अब आप पोर्टल पर Login कर सकते हैं।

धन्यवाद!
NSDL Pan Service Portal`,
    html: `
      <div style="font-family:Arial,sans-serif;line-height:1.7;color:#202938;max-width:600px">
        <h2 style="color:#123b83">NSDL Pan Service Portal – Account Activated</h2>
        <p>नमस्ते ${escapeHtml(fullName)}!</p>
        <p>आपकी ID सफलतापूर्वक Activate हो गई है।</p>
        <p><b>Login ID:</b> ${escapeHtml(loginId)}<br>
        <b>Password:</b> सुरक्षित तरीके से सेट करने के लिए नीचे दिए गए लिंक पर क्लिक करें।<br>
        <b>Status:</b> ACTIVE</p>
        <p><a href="${escapeHtml(setupUrl)}" style="display:inline-block;background:#1769d2;color:#fff;padding:12px 18px;border-radius:8px;text-decoration:none">Set Password</a></p>
        <p>यह लिंक 24 घंटे तक मान्य है।</p>
        <p>अब आप पोर्टल पर Login कर सकते हैं।</p>
        <p>धन्यवाद!<br>NSDL Pan Service Portal</p>
      </div>`
  });

  return true;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[ch]);
}

function requireAdmin(req, res, next) {
  try {
    const auth = req.get('authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!token) return res.status(401).json({ error: 'Admin login required.' });

    const decoded = jwt.verify(token, getJwtSecret());
    if (decoded.role !== 'admin') return res.status(403).json({ error: 'Admin access required.' });

    req.admin = decoded;
    next();
  } catch (_error) {
    return res.status(401).json({ error: 'Admin login expired. Please login again.' });
  }
}

function requireUser(req, res, next) {
  try {
    const auth = req.get('authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!token) return res.status(401).json({ error: 'Please login first.' });

    const decoded = jwt.verify(token, getJwtSecret());
    if (decoded.role !== 'user' || !decoded.sub) {
      return res.status(401).json({ error: 'Invalid user login.' });
    }
    req.userId = decoded.sub;
    next();
  } catch (_error) {
    return res.status(401).json({ error: 'Login expired. Please login again.' });
  }
}

async function initDb() {
  if (!pool) throw new Error('DATABASE_URL is not configured.');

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
      payment_status VARCHAR(20) NOT NULL DEFAULT 'NOT_SUBMITTED',
      utr VARCHAR(40) UNIQUE,
      payment_submitted_at TIMESTAMPTZ,
      reviewed_at TIMESTAMPTZ,
      reviewed_by VARCHAR(10),
      password_hash TEXT,
      setup_token_hash VARCHAR(64),
      setup_token_expires TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      activated_at TIMESTAMPTZ
    )
  `);

  await pool.query(`
    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS payment_status VARCHAR(20) NOT NULL DEFAULT 'NOT_SUBMITTED',
      ADD COLUMN IF NOT EXISTS utr VARCHAR(40),
      ADD COLUMN IF NOT EXISTS payment_submitted_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS reviewed_by VARCHAR(10),
      ADD COLUMN IF NOT EXISTS setup_token_hash VARCHAR(64),
      ADD COLUMN IF NOT EXISTS setup_token_expires TIMESTAMPTZ
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS registrations_utr_uidx
    ON registrations(utr) WHERE utr IS NOT NULL
  `);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS registrations_setup_token_hash_uidx
    ON registrations(setup_token_hash) WHERE setup_token_hash IS NOT NULL
  `);
}

function validRegistration(body) {
  if (!body || typeof body !== 'object') return false;
  const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
  const mobile = typeof body.mobile === 'string' ? body.mobile.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  return fullName.length >= 2 &&
    fullName.length <= 120 &&
    /^[6-9]\d{9}$/.test(mobile) &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) &&
    Object.prototype.hasOwnProperty.call(PLANS, body.plan);
}

app.get('/api/health', async (_req, res) => {
  try {
    if (!pool) return res.status(503).json({ ok: false, database: 'not_configured' });
    await pool.query('SELECT 1');
    return res.json({
      ok: true,
      database: 'connected',
      paymentMethod: 'PhonePe QR - manual verification',
      emailConfigured: Boolean(getMailer())
    });
  } catch (_error) {
    return res.status(503).json({ ok: false, database: 'unavailable' });
  }
});

app.post('/api/register', async (req, res) => {
  try {
    if (!pool) return res.status(503).json({ error: 'Database is not configured.' });
    if (!validRegistration(req.body)) {
      return res.status(400).json({ error: 'कृपया नाम, मोबाइल, Gmail और सही प्लान जाँचें।' });
    }

    const fullName = req.body.fullName.trim();
    const mobile = req.body.mobile.trim();
    const email = req.body.email.trim().toLowerCase();
    const plan = req.body.plan;
    const id = crypto.randomUUID();

    await pool.query(
      `INSERT INTO registrations
       (id, full_name, mobile, email, plan, amount_paise)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [id, fullName, mobile, email, plan, PLANS[plan] * 100]
    );

    return res.status(201).json({
      registrationId: id,
      loginId: `ES${mobile}`,
      status: 'PENDING',
      paymentStatus: 'NOT_SUBMITTED',
      amount: PLANS[plan]
    });
  } catch (error) {
    if (error.code === '23505') {
      const constraint = String(error.constraint || '').toLowerCase();
      if (constraint.includes('mobile')) return res.status(409).json({ error: 'यह मोबाइल नंबर पहले से रजिस्टर है।' });
      if (constraint.includes('email')) return res.status(409).json({ error: 'यह Gmail पहले से रजिस्टर है।' });
      return res.status(409).json({ error: 'मोबाइल नंबर या Gmail पहले से रजिस्टर है।' });
    }
    console.error('Registration error:', error.message);
    return res.status(500).json({ error: 'Registration save नहीं हो पाया। फिर कोशिश करें।' });
  }
});

app.post('/api/payment/submit', async (req, res) => {
  try {
    if (!pool) return res.status(503).json({ error: 'Database is not configured.' });
    const { registrationId, utr } = req.body || {};
    if (typeof registrationId !== 'string' || !/^[0-9a-f-]{36}$/i.test(registrationId)) {
      return res.status(400).json({ error: 'Registration सही नहीं है।' });
    }
    if (typeof utr !== 'string' || !/^[a-zA-Z0-9]{6,40}$/.test(utr.trim())) {
      return res.status(400).json({ error: 'कृपया सही UTR / Transaction ID डालें (6 से 40 अक्षर/अंक)।' });
    }

    const result = await pool.query(
      `UPDATE registrations
       SET utr = $1, payment_status = 'SUBMITTED', payment_submitted_at = NOW()
       WHERE id = $2 AND status = 'PENDING' AND payment_status IN ('NOT_SUBMITTED','REJECTED')
       RETURNING id`,
      [utr.trim(), registrationId]
    );
    if (!result.rowCount) {
      return res.status(409).json({ error: 'Payment submit नहीं हुआ। Registration जाँचें या Admin से संपर्क करें।' });
    }
    return res.json({ success: true, status: 'PENDING', paymentStatus: 'SUBMITTED', message: 'UTR जमा हो गया है। Admin भुगतान जाँचकर ID Activate करेगा।' });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'यह UTR पहले जमा किया जा चुका है।' });
    console.error('Payment submit error:', error.message);
    return res.status(500).json({ error: 'UTR जमा नहीं हो पाया।' });
  }
});

app.post('/api/admin/login', loginLimiter, (req, res) => {
  const { phone, password } = req.body || {};
  const adminPhone = process.env.ADMIN_PHONE;
  const adminPassword = process.env.ADMIN_PASSWORD;

  if (!adminPhone || !adminPassword || !phone || !password) {
    return res.status(503).json({ error: 'Admin login environment variables configure नहीं हैं।' });
  }
  if (!safeStringEqual(String(phone).trim(), adminPhone) ||
      !safeStringEqual(String(password), adminPassword)) {
    return res.status(401).json({ error: 'Admin mobile या password गलत है।' });
  }

  try {
    const token = signToken({ sub: 'admin', role: 'admin', phone: adminPhone }, '8h');
    return res.json({ success: true, token });
  } catch (error) {
    console.error('Admin token error:', error.message);
    return res.status(503).json({ error: 'JWT_SECRET configure करें।' });
  }
});

app.get('/api/admin/payments', requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, full_name, mobile, email, plan, amount_paise,
              status, payment_status, utr, payment_submitted_at, created_at
       FROM registrations
       WHERE payment_status = 'SUBMITTED'
       ORDER BY payment_submitted_at ASC
       LIMIT 200`
    );
    return res.json({
      payments: result.rows.map(row => ({
        id: row.id,
        fullName: row.full_name,
        mobile: row.mobile,
        loginId: `ES${row.mobile}`,
        email: row.email,
        plan: row.plan,
        amount: row.amount_paise / 100,
        status: row.status,
        paymentStatus: row.payment_status,
        utr: row.utr,
        submittedAt: row.payment_submitted_at
      }))
    });
  } catch (error) {
    console.error('Admin list error:', error.message);
    return res.status(500).json({ error: 'Payments list नहीं खुल सकी।' });
  }
});

app.post('/api/admin/approve/:id', requireAdmin, async (req, res) => {
  const client = await pool.connect();
  let emailDetails = null;
  try {
    await client.query('BEGIN');
    const found = await client.query(
      `SELECT id, full_name, mobile, email, status, payment_status
       FROM registrations WHERE id = $1 FOR UPDATE`,
      [req.params.id]
    );
    const user = found.rows[0];

    if (!user || user.status !== 'PENDING' || user.payment_status !== 'SUBMITTED') {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'यह registration approval के लिए उपलब्ध नहीं है।' });
    }

    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashToken(rawToken);
    await client.query(
      `UPDATE registrations
       SET status = 'ACTIVE',
           payment_status = 'APPROVED',
           reviewed_at = NOW(),
           reviewed_by = $2,
           activated_at = NOW(),
           setup_token_hash = $3,
           setup_token_expires = NOW() + INTERVAL '24 hours'
       WHERE id = $1`,
      [user.id, process.env.ADMIN_PHONE || null, tokenHash]
    );
    await client.query('COMMIT');

    const baseUrl = (process.env.APP_BASE_URL || '').replace(/\/+$/, '');
    if (!baseUrl.startsWith('https://') && IS_PRODUCTION) {
      console.warn('APP_BASE_URL should be an https:// URL.');
    }
    const setupUrl = `${baseUrl || 'http://localhost:10000'}/?setup=${rawToken}`;
    emailDetails = {
      email: user.email,
      fullName: user.full_name,
      loginId: `ES${user.mobile}`,
      setupUrl
    };

    let emailSent = false;
    try {
      emailSent = await sendActivationEmail(emailDetails);
    } catch (mailError) {
      console.error('Activation email error:', mailError.message);
    }

    return res.json({
      success: true,
      status: 'ACTIVE',
      loginId: emailDetails.loginId,
      emailSent,
      message: emailSent
        ? 'Payment approved, account activated and email sent.'
        : 'Account activated. Email was not sent; check SMTP settings and use resend setup link.'
    });
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch (_e) {}
    console.error('Approval error:', error.message);
    return res.status(500).json({ error: 'Approval पूरा नहीं हो पाया।' });
  } finally {
    client.release();
  }
});

app.post('/api/admin/resend-setup/:id', requireAdmin, async (req, res) => {
  try {
    const rawToken = crypto.randomBytes(32).toString('hex');
    const result = await pool.query(
      `UPDATE registrations
       SET setup_token_hash = $1, setup_token_expires = NOW() + INTERVAL '24 hours'
       WHERE id = $2 AND status = 'ACTIVE' AND password_hash IS NULL
       RETURNING full_name, mobile, email`,
      [hashToken(rawToken), req.params.id]
    );
    const user = result.rows[0];
    if (!user) return res.status(404).json({ error: 'Password setup pending account नहीं मिला।' });

    const baseUrl = (process.env.APP_BASE_URL || '').replace(/\/+$/, '');
    const setupUrl = `${baseUrl || 'http://localhost:10000'}/?setup=${rawToken}`;
    const emailSent = await sendActivationEmail({
      email: user.email,
      fullName: user.full_name,
      loginId: `ES${user.mobile}`,
      setupUrl
    });
    return res.json({ success: true, emailSent });
  } catch (error) {
    console.error('Resend setup error:', error.message);
    return res.status(500).json({ error: 'Setup email दोबारा नहीं भेजा जा सका।' });
  }
});

app.post('/api/password/set', async (req, res) => {
  try {
    const { token, password } = req.body || {};
    if (typeof token !== 'string' || !/^[a-f0-9]{64}$/i.test(token) ||
        typeof password !== 'string' || password.length < 8 || password.length > 72) {
      return res.status(400).json({ error: 'Valid setup link और कम से कम 8 अक्षर का password डालें।' });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `UPDATE registrations
       SET password_hash = $1, setup_token_hash = NULL, setup_token_expires = NULL
       WHERE setup_token_hash = $2
         AND setup_token_expires > NOW()
         AND status = 'ACTIVE'
       RETURNING mobile`,
      [passwordHash, hashToken(token)]
    );
    if (!result.rowCount) return res.status(400).json({ error: 'Password link गलत या expire हो चुका है। Admin से नया link मँगाएँ।' });
    return res.json({ success: true, loginId: `ES${result.rows[0].mobile}`, message: 'Password set हो गया। अब Login करें।' });
  } catch (error) {
    console.error('Set password error:', error.message);
    return res.status(500).json({ error: 'Password set नहीं हो पाया।' });
  }
});

app.post('/api/login', loginLimiter, async (req, res) => {
  try {
    const { identity, password } = req.body || {};
    if (typeof identity !== 'string' || typeof password !== 'string' ||
        !identity.trim() || !password || password.length > 72) {
      return res.status(400).json({ error: 'Login ID / mobile / email और password डालें।' });
    }

    const rawIdentity = identity.trim();
    const mobileIdentity = rawIdentity.startsWith('ES') ? rawIdentity.slice(2) : rawIdentity;
    const result = await pool.query(
      `SELECT id, full_name, mobile, email, status, password_hash, plan
       FROM registrations
       WHERE mobile = $1 OR LOWER(email) = LOWER($1)
       LIMIT 1`,
      [mobileIdentity]
    );
    const user = result.rows[0];

    if (!user || !user.password_hash || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Login ID / password गलत है।' });
    }
    if (user.status !== 'ACTIVE') {
      return res.status(403).json({ error: 'आपका account अभी Pending है। Admin approval का इंतजार करें।' });
    }

    const token = signToken({ sub: user.id, role: 'user' });
    return res.json({
      success: true,
      token,
      user: {
        id: user.id,
        fullName: user.full_name,
        mobile: user.mobile,
        loginId: `ES${user.mobile}`,
        email: user.email,
        status: user.status,
        plan: user.plan
      }
    });
  } catch (error) {
    console.error('Login error:', error.message);
    return res.status(500).json({ error: 'Login failed. फिर कोशिश करें।' });
  }
});

app.get('/api/me', requireUser, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, full_name, mobile, email, status, plan
       FROM registrations WHERE id = $1 LIMIT 1`,
      [req.userId]
    );
    const user = result.rows[0];
    if (!user || user.status !== 'ACTIVE') return res.status(401).json({ error: 'Account inactive है।' });
    return res.json({
      user: {
        id: user.id,
        fullName: user.full_name,
        mobile: user.mobile,
        loginId: `ES${user.mobile}`,
        email: user.email,
        status: user.status,
        plan: user.plan
      }
    });
  } catch (error) {
    console.error('Profile error:', error.message);
    return res.status(500).json({ error: 'Profile load नहीं हो पाई।' });
  }
});

// Never expose source files, environment files, or repository metadata.
app.use((req, res, next) => {
  const blocked = ['/server.js', '/package.json', '/package-lock.json',
