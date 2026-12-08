PAN PORTAL - FIXED DEPLOYMENT

GitHub file layout:
server.js
package.json
public/index.html
public/phonepe-qr.png  <-- upload YOUR REAL PhonePe QR image here

Render Environment:
DATABASE_URL = Render PostgreSQL Internal Database URL
JWT_SECRET = random secret with at least 32 characters
ADMIN_PHONE = 9893672364
ADMIN_PASSWORD = your strong password, at least 12 characters
SITE_URL = https://nsdl-pan-portal.onrender.com
EMAIL_USER = your Gmail address
EMAIL_APP_PASSWORD = Google 16-character App Password
Optional SMTP settings:
SMTP_HOST = smtp.gmail.com
SMTP_PORT = 465
SMTP_SECURE = true
MAIL_FROM = your Gmail address

The server supports EMAIL_USER / EMAIL_APP_PASSWORD as well as SMTP_USER / SMTP_PASS.
Do not share passwords, App Password, JWT_SECRET or DATABASE_URL.

IMPORTANT:
- Database migration adds missing columns; it does not intentionally delete old records.
- If the old database contains duplicate mobile numbers or UTRs, unique index creation may fail. Check Render Logs.
- Admin must check actual PhonePe/bank record and exact plan amount before Approve.
- A static QR cannot automatically verify a payment.
- The QR placeholder is not usable. Replace with your real PhonePe QR.
- Do not collect Aadhaar/PAN numbers, OTPs or identity documents on this site.
- This portal is independent and must not claim government/NSDL/Protean affiliation without valid authorization.
