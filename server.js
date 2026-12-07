'use strict';
require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
const ADMIN_PHONE = process.env.ADMIN_PHONE || '9893672364';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SITE_URL = (process.env.SITE_URL || '').replace(/\/+$/, '');

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('FATAL: Set JWT_SECRET in Render (at least 32 characters).');
  process.exit(1);
}
if (!DATABASE_URL) {
  console.error('FATAL: Set DATABASE_URL to your Render PostgreSQL Internal Database URL.');
  process.exit(1);
}
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) {
  console.error('FATAL: Set a strong ADMIN_PASSWORD (at least 12 characters) in Render.');
  process.exit(1);
}

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '30kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 100, standardHeaders: 'draft-7', legacyHeaders: false });
app.use('/api', limiter);
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false }));

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'disable' ? false : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const PLANS = Object.freeze({
  RETAILER: { title: 'Retailer', amount: 99 },
  DISTRIBUTOR: { title: 'Distributor', amount: 199 },
  SUPER_DISTRIBUTOR: { title: 'Super Distributor', amount: 299 }
});

let mailer = null;
if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
  mailer = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE || 'false') === 'true',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS registrations (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      mobile VARCHAR(10) NOT NULL UNIQUE,
      email VARCHAR(254) NOT NULL,
      plan VARCHAR(30) NOT NULL,
      amount INTEGER NOT NULL,
      utr VARCHAR(40) NOT NULL UNIQUE,
      payment_status VARCHAR(12) NOT NULL DEFAULT 'PENDING'
        CHECK (payment_status IN ('PENDING','APPROVED','REJECTED')),
      status VARCHAR(12) NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING','ACTIVE','REJECTED')),
      password_hash TEXT,
      setup_token_hash TEXT,
      setup_token_expires TIMESTAMPTZ,
      activated_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ
    );
    ALTER TABLE registrations ADD COLUMN IF NOT EXISTS utr VARCHAR(40);
    ALTER TABLE registrations ADD COLUMN IF NOT EXISTS payment_status VARCHAR(12) NOT NULL DEFAULT 'PENDING';
    ALTER TABLE registrations ADD COLUMN IF NOT EXISTS setup_token_hash TEXT;
    ALTER TABLE registrations ADD COLUMN IF NOT EXISTS setup_token_expires TIMESTAMPTZ;
    ALTER TABLE registrations ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;
    ALTER TABLE registrations DROP CONSTRAINT IF EXISTS registrations_status_check;
    ALTER TABLE registrations ADD CONSTRAINT registrations_status_check
      CHECK (status IN ('PENDING','ACTIVE','REJECTED'));
    ALTER TABLE registrations DROP CONSTRAINT IF EXISTS registrations_payment_status_check;
    ALTER TABLE registrations ADD CONSTRAINT registrations_payment_status_check
      CHECK (payment_status IN ('PENDING','APPROVED','REJECTED'));
    CREATE UNIQUE INDEX IF NOT EXISTS registrations_utr_unique_idx
      ON registrations(utr) WHERE utr IS NOT NULL;
    CREATE INDEX IF NOT EXISTS registrations_status_created_idx
      ON registrations(status, created_at DESC);
  `);
}

function signToken(payload, expiresIn = '12h') {
  return jwt.sign(payload, JWT_SECRET, { expiresIn, issuer: 'independent-pan-service-portal' });
}
function auth(requiredRole) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (!token) return res.status(401).json({ error: 'Login required.' });
    try {
      const data = jwt.verify(token, JWT_SECRET, { issuer: 'independent-pan-service-portal' });
      if (requiredRole && data.role !== requiredRole) return res.status(403).json({ error: 'Not allowed.' });
      req.user = data;
      next();
    } catch {
      return res.status(401).json({ error: 'Session expired. Please login again.' });
    }
  };
}
function cleanString(value, max) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}
function makeLoginId(mobile) { return `ES${mobile}`; }
function tokenHash(token) { return crypto.createHash('sha256').update(token).digest('hex'); }

async function sendActivationEmail(reg) {
  if (!mailer || !SITE_URL) {
    console.warn('SMTP not configured or SITE_URL missing; activation email not sent for', reg.mobile);
    return false;
  }
  const rawToken = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + 60 * 60 * 1000);
  await pool.query(
    'UPDATE registrations SET setup_token_hash=$1, setup_token_expires=$2 WHERE id=$3',
    [tokenHash(rawToken), expires, reg.id]
  );
  const link = `${SITE_URL}/?setup=${encodeURIComponent(rawToken)}`;
  await mailer.sendMail({
    from: process.env.MAIL_FROM || process.env.SMTP_USER,
    to: reg.email,
    subject: 'NSDL Pan Service Portal – Account Activated',
    text: `नमस्ते!\nआपकी ID सफलतापूर्वक Activate हो गई है।\nLogin ID: ${makeLoginId(reg.mobile)}\nPassword: सुरक्षित तरीके से सेट करने का लिंक\nStatus: ACTIVE\nअब आप पोर्टल पर Login कर सकते हैं।\n\nअपना पासवर्ड सुरक्षित रूप से सेट करने के लिए यह लिंक खोलें (1 घंटे तक मान्य):\n${link}\n\nयह स्वतंत्र सेवा पोर्टल है; यह NSDL/Protean या किसी सरकारी प्राधिकरण से संबद्ध नहीं है।`,
    html: `<p>नमस्ते!</p><p>आपकी ID सफलतापूर्वक Activate हो गई है।</p><p>Login ID: <b>${makeLoginId(reg.mobile)}</b><br>Password: सुरक्षित तरीके से सेट करने का लिंक<br>Status: ACTIVE</p><p>अब आप पोर्टल पर Login कर सकते हैं।</p><p><a href="${link}">पासवर्ड सेट करें</a> (यह लिंक 1 घंटे तक मान्य है)।</p><p>यह स्वतंत्र सेवा पोर्टल है; NSDL/Protean या किसी सरकारी प्राधिकरण से संबद्ध नहीं है।</p>`
  });
  return true;
}

app.get('/api/health', async (_req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true, database: 'connected' }); }
  catch { res.status(503).json({ ok: false, database: 'disconnected' }); }
});

app.post('/api/register', async (req, res) => {
  try {
    const name = cleanString(req.body.name, 100);
    const mobile = cleanString(req.body.mobile, 10);
    const email = cleanString(req.body.email, 254).toLowerCase();
    const plan = cleanString(req.body.plan, 30).toUpperCase();
    const utr = cleanString(req.body.utr, 40).replace(/\s+/g, '').toUpperCase();
    if (name.length < 2) return res.status(400).json({ error: 'पूरा नाम दर्ज करें।' });
    if (!/^[6-9]\d{9}$/.test(mobile)) return res.status(400).json({ error: 'सही 10 अंकों का मोबाइल नंबर दर्ज करें।' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'सही ईमेल दर्ज करें।' });
    if (!PLANS[plan]) return res.status(400).json({ error: 'सही प्लान चुनें।' });
    if (!/^[A-Z0-9-]{8,40}$/.test(utr)) return res.status(400).json({ error: 'सही UTR / Transaction ID दर्ज करें (कम से कम 8 अक्षर)।' });
    const amount = PLANS[plan].amount;
    const result = await pool.query(
      `INSERT INTO registrations(name,mobile,email,plan,amount,utr)
       VALUES($1,$2,$3,$4,$5,$6)
       RETURNING id,name,mobile,email,plan,amount,utr,status,payment_status,created_at`,
      [name, mobile, email, plan, amount, utr]
    );
    res.status(201).json({
      message: 'रजिस्ट्रेशन जमा हो गया है। पेमेंट सत्यापन के बाद Admin आपकी ID Activate करेगा।',
      registration: result.rows[0],
      loginId: makeLoginId(mobile)
    });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'यह मोबाइल नंबर या UTR पहले से दर्ज है। Admin से संपर्क करें।' });
    console.error('register error:', err.message);
    res.status(500).json({ error: 'रजिस्ट्रेशन अभी पूरा नहीं हो पाया। कृपया बाद में प्रयास करें।' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const loginId = cleanString(req.body.loginId, 20).toUpperCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const mobile = loginId.startsWith('ES') ? loginId.slice(2) : '';
  if (!/^[6-9]\d{9}$/.test(mobile) || !password) return res.status(400).json({ error: 'Login ID और password जाँचें।' });
  try {
    const result = await pool.query('SELECT id,name,mobile,email,plan,status,password_hash FROM registrations WHERE mobile=$1', [mobile]);
    const user = result.rows[0];
    if (!user || user.status !== 'ACTIVE' || !user.password_hash) return res.status(401).json({ error: 'ID अभी Active नहीं है या password सेट नहीं है।' });
    if (!(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'Login ID या password गलत है।' });
    const token = signToken({ sub: String(user.id), role: 'user', mobile: user.mobile });
    res.json({ token, user: { name: user.name, loginId: makeLoginId(user.mobile), email: user.email, plan: PLANS[user.plan]?.title || user.plan, status: user.status } });
  } catch (err) {
    console.error('login error:', err.message);
    res.status(500).json({ error: 'Login अभी उपलब्ध नहीं है।' });
  }
});

app.post('/api/auth/set-password', async (req, res) => {
  const token = cleanString(req.body.token, 128);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!/^[a-f0-9]{64}$/i.test(token)) return res.status(400).json({ error: 'Password setup link गलत है।' });
  if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Password कम से कम 8 और अधिकतम 72 अक्षरों का होना चाहिए।' });
  try {
    const result = await pool.query(
      'SELECT id FROM registrations WHERE setup_token_hash=$1 AND setup_token_expires > NOW() AND status=$2',
      [tokenHash(token), 'ACTIVE']
    );
    if (!result.rowCount) return res.status(400).json({ error: 'यह लिंक expire हो गया है या इस्तेमाल हो चुका है। Admin से नया link भेजने को कहें।' });
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      'UPDATE registrations SET password_hash=$1, setup_token_hash=NULL, setup_token_expires=NULL WHERE id=$2',
      [hash, result.rows[0].id]
    );
    res.json({ message: 'Password सेट हो गया। अब ES + मोबाइल नंबर से Login करें।' });
  } catch (err) {
    console.error('set password error:', err.message);
    res.status(500).json({ error: 'Password सेट नहीं हो पाया।' });
  }
});

app.post('/api/admin/login', async (req, res) => {
  const phone = cleanString(req.body.phone, 20);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (phone !== ADMIN_PHONE || !password || password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: 'Admin mobile या password गलत है।' });
  }
  res.json({ token: signToken({ sub: 'admin', role: 'admin' }, '4h') });
});

app.get('/api/admin/registrations', auth('admin'), async (_req, res) => {
  try {
    const result = await pool.query(
      `SELECT id,name,mobile,email,plan,amount,utr,payment_status,status,created_at
       FROM registrations ORDER BY created_at DESC LIMIT 200`
    );
    res.json({ registrations: result.rows });
  } catch (err) {
    console.error('admin list error:', err.message);
    res.status(500).json({ error: 'रिकॉर्ड लोड नहीं हुए।' });
  }
});

app.post('/api/admin/registrations/:id/review', auth('admin'), async (req, res) => {
  const id = Number(req.params.id);
  const decision = cleanString(req.body.decision, 10).toUpperCase();
  if (!Number.isSafeInteger(id) || id <= 0 || !['APPROVE','REJECT'].includes(decision)) {
    return res.status(400).json({ error: 'Invalid review request.' });
  }
  try {
    const found = await pool.query('SELECT * FROM registrations WHERE id=$1', [id]);
    const reg = found.rows[0];
    if (!reg) return res.status(404).json({ error: 'Registration नहीं मिला।' });
    if (reg.status !== 'PENDING') return res.status(409).json({ error: 'इस आवेदन पर पहले ही कार्रवाई हो चुकी है।' });
    if (decision === 'REJECT') {
      await pool.query(
        `UPDATE registrations SET status='REJECTED',payment_status='REJECTED',reviewed_at=NOW() WHERE id=$1`,
        [id]
      );
      return res.json({ message: 'आवेदन Reject कर दिया गया।' });
    }
    // IMPORTANT: Admin must first verify the UTR in the actual PhonePe/bank merchant record.
    await pool.query(
      `UPDATE registrations SET status='ACTIVE',payment_status='APPROVED',activated_at=NOW(),reviewed_at=NOW() WHERE id=$1`,
      [id]
    );
    let emailSent = false;
    try { emailSent = await sendActivationEmail(reg); }
    catch (mailErr) { console.error('activation email error:', mailErr.message); }
    res.json({
      message: emailSent ? 'ID Active हो गई और activation email भेज दिया गया।' : 'ID Active हो गई, लेकिन email नहीं भेजा गया। Render में SMTP settings जाँचें।',
      emailSent
    });
  } catch (err) {
    console.error('review error:', err.message);
    res.status(500).json({ error: 'Review पूरा नहीं हो पाया।' });
  }
});

app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

initDb().then(() => {
  app.listen(PORT, () => console.log(`PAN service portal running on port ${PORT}`));
}).catch(err => {
  console.error('Database initialization failed:', err.message);
  process.exit(1);
});

process.on('SIGTERM', async () => {
  await pool.end();
  process.exit(0);
});
