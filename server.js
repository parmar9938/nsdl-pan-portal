JavaScript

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

const JWT_SECRET = process.env.JWT_SECRET || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
const ADMIN_PHONE = process.env.ADMIN_PHONE || '9893672364';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SITE_URL = (process.env.SITE_URL || '').replace(/\/+$/, '');

if (
  JWT_SECRET.length < 32 ||
  !DATABASE_URL ||
  ADMIN_PASSWORD.length < 12
) {
  console.error(
    'FATAL: Render में JWT_SECRET (32+), DATABASE_URL और ADMIN_PASSWORD (12+) सेट करें।'
  );
  process.exit(1);
}

app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.json({ limit: '30kb' }));
app.use(express.urlencoded({
  extended: false,
  limit: '10kb'
}));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: 'draft-7',
  legacyHeaders: false
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false
});

app.use('/api', apiLimiter);
app.use('/api/auth/login', loginLimiter);
app.use('/api/auth/set-password', loginLimiter);
app.use('/api/admin/login', loginLimiter);

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'disable'
    ? false
    : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

pool.on('error', err => {
  console.error('Database pool error:', err.message);
});

const PLANS = {
  RETAILER: {
    title: 'Retailer',
    amount: 99
  },
  DISTRIBUTOR: {
    title: 'Distributor',
    amount: 199
  },
  SUPER_DISTRIBUTOR: {
    title: 'Super Distributor',
    amount: 299
  }
};

const MAIL_USER =
  process.env.SMTP_USER ||
  process.env.EMAIL_USER ||
  '';

const MAIL_PASS = (
  process.env.SMTP_PASS ||
  process.env.EMAIL_APP_PASSWORD ||
  ''
).replace(/\s/g, '');

const MAIL_HOST =
  process.env.SMTP_HOST ||
  (MAIL_USER.endsWith('@gmail.com')
    ? 'smtp.gmail.com'
    : '');

const MAIL_PORT = Number(process.env.SMTP_PORT || 465);

const mailer =
  MAIL_USER && MAIL_PASS && MAIL_HOST
    ? nodemailer.createTransport({
        host: MAIL_HOST,
        port: MAIL_PORT,
        secure: process.env.SMTP_SECURE
          ? process.env.SMTP_SECURE === 'true'
          : MAIL_PORT === 465,
        auth: {
          user: MAIL_USER,
          pass: MAIL_PASS
        }
      })
    : null;


// DATABASE SETUP

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS registrations (
      id BIGSERIAL PRIMARY KEY
    );

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS name VARCHAR(100);

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS mobile VARCHAR(10);

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS email VARCHAR(254);

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS plan VARCHAR(30);

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS amount INTEGER;

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS utr VARCHAR(40);

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS payment_status VARCHAR(12)
      DEFAULT 'PENDING';

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS status VARCHAR(12)
      DEFAULT 'PENDING';

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS password_hash TEXT;

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS setup_token_hash TEXT;

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS setup_token_expires TIMESTAMPTZ;

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS activated_at TIMESTAMPTZ;

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ
      DEFAULT NOW();

    ALTER TABLE registrations
      ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;

    UPDATE registrations
      SET payment_status = 'PENDING'
      WHERE payment_status IS NULL;

    UPDATE registrations
      SET status = 'PENDING'
      WHERE status IS NULL;

    UPDATE registrations
      SET created_at = NOW()
      WHERE created_at IS NULL;

    ALTER TABLE registrations
      ALTER COLUMN payment_status SET DEFAULT 'PENDING';

    ALTER TABLE registrations
      ALTER COLUMN status SET DEFAULT 'PENDING';

    ALTER TABLE registrations
      ALTER COLUMN created_at SET DEFAULT NOW();

    ALTER TABLE registrations
      DROP CONSTRAINT IF EXISTS registrations_status_check;

    ALTER TABLE registrations
      DROP CONSTRAINT IF EXISTS registrations_payment_status_check;

    ALTER TABLE registrations
      ADD CONSTRAINT registrations_status_check
      CHECK (status IN ('PENDING', 'ACTIVE', 'REJECTED'));

    ALTER TABLE registrations
      ADD CONSTRAINT registrations_payment_status_check
      CHECK (payment_status IN ('PENDING', 'APPROVED', 'REJECTED'));

    CREATE INDEX IF NOT EXISTS registrations_status_created_idx
      ON registrations(status, created_at DESC);
  `);

  // Unique indexes are created separately.
  // Existing duplicate records must be resolved before these can succeed.

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS registrations_mobile_unique_idx
      ON registrations(mobile)
      WHERE mobile IS NOT NULL;
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS registrations_utr_unique_idx
      ON registrations(utr)
      WHERE utr IS NOT NULL;
  `);

  console.log('Database tables and columns are ready.');
}


// COMMON HELPERS

function clean(value, maxLength = 200) {
  return typeof value === 'string'
    ? value.trim().slice(0, maxLength)
    : '';
}

function loginId(mobile) {
  return 'ES' + mobile;
}

function hashToken(token) {
  return crypto
    .createHash('sha256')
    .update(token)
    .digest('hex');
}

function signToken(payload, expiresIn = '12h') {
  return jwt.sign(payload, JWT_SECRET, {
    expiresIn,
    issuer: 'independent-pan-service-portal'
  });
}

function escapeHtml(value) {
  return String(value || '').replace(/[&<>"']/g, char => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  })[char]);
}

function auth(requiredRole) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';

    const token = header.startsWith('Bearer ')
      ? header.slice(7)
      : '';

    if (!token) {
      return res.status(401).json({
        error: 'Login required.'
      });
    }

    try {
      const decoded = jwt.verify(token, JWT_SECRET, {
        issuer: 'independent-pan-service-portal'
      });

      if (
        requiredRole &&
        decoded.role !== requiredRole
      ) {
        return res.status(403).json({
          error: 'Not allowed.'
        });
      }

      req.user = decoded;
      next();

    } catch {
      return res.status(401).json({
        error: 'Session expired. Please login again.'
      });
    }
  };
}


// EMAIL CONFIGURATION

async function sendActivationEmail(registration) {
  if (!mailer || !SITE_URL) {
    throw new Error(
      'Gmail SMTP या SITE_URL Render में configured नहीं है।'
    );
  }

  const rawToken = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + 60 * 60 * 1000);

  await pool.query(
    `UPDATE registrations
     SET setup_token_hash = $1,
         setup_token_expires = $2
     WHERE id = $3`,
    [
      hashToken(rawToken),
      expires,
      registration.id
    ]
  );

  const setupLink =
    SITE_URL + '/?setup=' + encodeURIComponent(rawToken);

  const safeLoginId = escapeHtml(
    loginId(registration.mobile)
  );

  await mailer.sendMail({
    from: process.env.MAIL_FROM || MAIL_USER,
    to: registration.email,
    subject: 'NSDL Pan Service Portal – Account Activated',

    text: `नमस्ते!

आपकी ID सफलतापूर्वक Activate हो गई है।

Login ID: ${loginId(registration.mobile)}
Password: सुरक्षित तरीके से सेट करने का लिंक
Status: ACTIVE

अब आप पोर्टल पर Login कर सकते हैं।

पासवर्ड सेट करें (1 घंटे तक मान्य):
${setupLink}

यह स्वतंत्र सेवा पोर्टल है और NSDL/Protean या किसी सरकारी प्राधिकरण से संबद्ध नहीं है।`,

    html: `
      <p>नमस्ते!</p>
      <p>आपकी ID सफलतापूर्वक Activate हो गई है।</p>
      <p>
        Login ID: <b>${safeLoginId}</b><br>
        Password: सुरक्षित तरीके से सेट करने का लिंक<br>
        Status: ACTIVE
      </p>
      <p>अब आप पोर्टल पर Login कर सकते हैं।</p>
      <p>
        <a href="${escapeHtml(setupLink)}">
          पासवर्ड सेट करें
        </a>
        (1 घंटे तक मान्य)।
      </p>
      <p>
        यह स्वतंत्र सेवा पोर्टल है और NSDL/Protean या किसी सरकारी
        प्राधिकरण से संबद्ध नहीं है।
      </p>
    `
  });
}


// HEALTH CHECK

app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');

    res.json({
      ok: true,
      database: 'connected',
      emailConfigured: Boolean(mailer && SITE_URL)
    });

  } catch (error) {
    console.error('Health check:', error.message);

    res.status(503).json({
      ok: false,
      database: 'disconnected'
    });
  }
});


// PARTNER REGISTRATION

app.post('/api/register', async (req, res) => {
  try {
    const name = clean(req.body.name, 100);
    const mobile = clean(req.body.mobile, 10);
    const email = clean(req.body.email, 254).toLowerCase();
    const plan = clean(req.body.plan, 30).toUpperCase();

    const utr = clean(req.body.utr, 40)
      .replace(/\s/g, '')
      .toUpperCase();

    if (name.length < 2) {
      return res.status(400).json({
        error: 'पूरा नाम दर्ज करें।'
      });
    }

    if (!/^[6-9]\d{9}$/.test(mobile)) {
      return res.status(400).json({
        error: 'सही 10 अंकों का मोबाइल नंबर दर्ज करें।'
      });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        error: 'सही ईमेल दर्ज करें।'
      });
    }

    if (!PLANS[plan]) {
      return res.status(400).json({
        error: 'सही प्लान चुनें।'
      });
    }

    if (!/^[A-Z0-9-]{8,40}$/.test(utr)) {
      return res.status(400).json({
        error: 'सही UTR / Transaction ID दर्ज करें।'
      });
    }

    const result = await pool.query(
      `INSERT INTO registrations
       (name, mobile, email, plan, amount, utr,
        status, payment_status)
       VALUES ($1, $2, $3, $4, $5, $6, 'PENDING', 'PENDING')
       RETURNING id, name, mobile, email, plan,
                 amount, utr, status, payment_status, created_at`,
      [
        name,
        mobile,
        email,
        plan,
        PLANS[plan].amount,
        utr
      ]
    );

    return res.status(201).json({
      message:
        'रजिस्ट्रेशन जमा हो गया है। पेमेंट सत्यापन के बाद Admin आपकी ID Activate करेगा।',
      registration: result.rows[0],
      loginId: loginId(mobile)
    });

  } catch (error) {
    if (error.code === '23505') {
      return res.status(409).json({
        error: 'यह मोबाइल नंबर या UTR पहले से दर्ज है।'
      });
    }

    console.error('Register error:', error.message);

    return res.status(500).json({
      error: 'रजिस्ट्रेशन पूरा नहीं हो पाया। कृपया बाद में प्रयास करें।'
    });
  }
});


// PARTNER LOGIN

app.post('/api/auth/login', async (req, res) => {
  const id = clean(req.body.loginId, 20).toUpperCase();

  const password =
    typeof req.body.password === 'string'
      ? req.body.password
      : '';

  const mobile = id.startsWith('ES')
    ? id.slice(2)
    : '';

  if (!/^[6-9]\d{9}$/.test(mobile) || !password) {
    return res.status(400).json({
      error: 'Login ID और password जाँचें।'
    });
  }

  try {
    const result = await pool.query(
      `SELECT id, name, mobile, email, plan,
              status, password_hash
       FROM registrations
       WHERE mobile = $1`,
      [mobile]
    );

    const user = result.rows[0];

    if (
      !user ||
      user.status !== 'ACTIVE' ||
      !user.password_hash
    ) {
      return res.status(401).json({
        error: 'ID अभी Active नहीं है या password सेट नहीं है।'
      });
    }

    const valid = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!valid) {
      return res.status(401).json({
        error: 'Login ID या password गलत है।'
      });
    }

    return res.json({
      token: signToken({
        sub: String(user.id),
        role: 'user',
        mobile: user.mobile
      }),

      user: {
        name: user.name,
        loginId: loginId(user.mobile),
        email: user.email,
        plan: PLANS[user.plan]?.title || user.plan,
        status: user.status
      }
    });

  } catch (error) {
    console.error('Login error:', error.message);

    return res.status(500).json({
      error: 'Login अभी उपलब्ध नहीं है।'
    });
  }
});


// PARTNER DASHBOARD PROFILE

app.get('/api/me', auth('user'), async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, name, mobile, email, plan,
              amount, status, payment_status, created_at
       FROM registrations
       WHERE id = $1`,
      [Number(req.user.sub)]
    );

    const user = result.rows[0];

    if (!user || user.status !== 'ACTIVE') {
      return res.status(401).json({
        error: 'Account उपलब्ध नहीं है।'
      });
    }

    return res.json({
      user: {
        name: user.name,
        loginId: loginId(user.mobile),
        mobile: user.mobile,
        email: user.email,
        plan: PLANS[user.plan]?.title || user.plan,
        amount: user.amount,
        status: user.status,
        paymentStatus: user.payment_status,
        createdAt: user.created_at
      }
    });

  } catch (error) {
    console.error('Profile error:', error.message);

    return res.status(500).json({
      error: 'Profile लोड नहीं हो पाई।'
    });
  }
});


// SET PASSWORD USING EMAIL LINK

app.post('/api/auth/set-password', async (req, res) => {
  const token = clean(req.body.token, 128);

  const password =
    typeof req.body.password === 'string'
      ? req.body.password
      : '';

  if (!/^[a-f0-9]{64}$/i.test(token)) {
    return res.status(400).json({
      error: 'Password setup link गलत है।'
    });
  }

  if (
    password.length < 8 ||
    Buffer.byteLength(password, 'utf8') > 72
  ) {
    return res.status(400).json({
      error: 'Password कम से कम 8 अक्षरों का और अधिकतम 72 bytes का होना चाहिए।'
    });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `UPDATE registrations
       SET password_hash = $1,
           setup_token_hash = NULL,
           setup_token_expires = NULL
       WHERE setup_token_hash = $2
         AND setup_token_expires > NOW()
         AND status = 'ACTIVE'
       RETURNING mobile`,
      [
        passwordHash,
        hashToken(token)
      ]
    );

    if (!result.rowCount) {
      return res.status(400).json({
        error: 'यह लिंक expire हो गया है या इस्तेमाल हो चुका है।'
      });
    }

    return res.json({
      message:
        'Password सेट हो गया। अब ES + मोबाइल नंबर से Login करें।',
      loginId: loginId(result.rows[0].mobile)
    });

  } catch (error) {
    console.error('Set password error:', error.message);

    return res.status(500).json({
      error: 'Password सेट नहीं हो पाया।'
    });
  }
});


// ADMIN LOGIN

app.post('/api/admin/login', async (req, res) => {
  const phone = clean(req.body.phone, 20);

  const password =
    typeof req.body.password === 'string'
      ? req.body.password
      : '';

  if (
    phone !== ADMIN_PHONE ||
    !password ||
    password !== ADMIN_PASSWORD
  ) {
    return res.status(401).json({
      error: 'Admin mobile या password गलत है।'
    });
  }

  return res.json({
    token: signToken({
      sub: 'admin',
      role: 'admin'
    }, '4h')
  });
});


// ADMIN REGISTRATION LIST

app.get(
  '/api/admin/registrations',
  auth('admin'),
  async (_req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, name, mobile, email, plan, amount,
                utr, payment_status, status, created_at
         FROM registrations
         ORDER BY created_at DESC
         LIMIT 200`
      );

      return res.json({
        registrations: result.rows
      });

    } catch (error) {
      console.error('Admin list error:', error.message);

      return res.status(500).json({
        error: 'रिकॉर्ड लोड नहीं हुए।'
      });
    }
  }
);


// ADMIN APPROVE OR REJECT

app.post(
  '/api/admin/registrations/:id/review',
  auth('admin'),
  async (req, res) => {
    const id = Number(req.params.id);

    const decision = clean(
      req.body.decision,
      10
    ).toUpperCase();

    if (
      !Number.isSafeInteger(id) ||
      id <= 0 ||
      !['APPROVE', 'REJECT'].includes(decision)
    ) {
      return res.status(400).json({
        error: 'Invalid review request.'
      });
    }

    try {
      const found = await pool.query(
        `SELECT id, name, mobile, email, plan,
                amount, utr, status
         FROM registrations
         WHERE id = $1`,
        [id]
      );

      const registration = found.rows[0];

      if (!registration) {
        return res.status(404).json({
          error: 'Registration नहीं मिला।'
        });
      }

      if (registration.status !== 'PENDING') {
        return res.status(409).json({
          error: 'इस आवेदन पर पहले ही कार्रवाई हो चुकी है।'
        });
      }

      // REJECT

      if (decision === 'REJECT') {
        const rejected = await pool.query(
          `UPDATE registrations
           SET status = 'REJECTED',
               payment_status = 'REJECTED',
               reviewed_at = NOW()
           WHERE id = $1
             AND status = 'PENDING'`,
          [id]
        );

        if (!rejected.rowCount) {
          return res.status(409).json({
            error: 'इस आवेदन पर पहले ही कार्रवाई हो चुकी है।'
          });
        }

        return res.json({
          message: 'आवेदन Reject कर दिया गया।'
        });
      }

      // APPROVE
      // Admin must manually verify the payment in PhonePe/bank records.

      if (!mailer || !SITE_URL) {
        return res.status(503).json({
          error:
            'Activation email की Gmail SMTP/SITE_URL सेटिंग अधूरी है। पहले Render Environment ठीक करें।'
        });
      }

      const updated = await pool.query(
        `UPDATE registrations
         SET status = 'ACTIVE',
             payment_status = 'APPROVED',
             activated_at = NOW(),
             reviewed_at = NOW()
         WHERE id = $1
           AND status = 'PENDING'
         RETURNING id, name, mobile, email, plan, amount, utr`,
        [id]
      );

      if (!updated.rowCount) {
        return res.status(409).json({
          error: 'इस आवेदन पर पहले ही कार्रवाई हो चुकी है।'
        });
      }

      try {
        await sendActivationEmail(updated.rows[0]);

      } catch (mailError) {
        await pool.query(
          `UPDATE registrations
           SET status = 'PENDING',
               payment_status = 'PENDING',
               activated_at = NULL,
               reviewed_at = NULL,
               setup_token_hash = NULL,
               setup_token_expires = NULL
           WHERE id = $1`,
          [id]
        );

        console.error(
          'Activation email error:',
          mailError.message
        );

        return res.status(503).json({
          error:
            'Gmail से ईमेल नहीं गया। SMTP settings जाँचकर फिर Approve करें।'
        });
      }

      return res.json({
        message:
          'ID Active हो गई और ग्राहक के Gmail पर password setup link भेज दिया गया।',
        emailSent: true
      });

    } catch (error) {
      console.error
