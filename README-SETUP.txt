# Independent PAN Service Portal

## Files
- `server.js`: Express API, PostgreSQL setup, user login, admin review, activation email.
- `package.json`: Node dependencies and Render start command.
- `public/index.html`: registration, QR payment instructions, user login, admin dashboard.
- `public/phonepe-qr.png`: **PLACEHOLDER ONLY**. Replace it with your real PhonePe QR image before accepting payments.
- `.env.example`: environment variable names. Do not upload real secrets.

## GitHub upload structure
Upload the files preserving these paths:
```
server.js
package.json
public/index.html
public/phonepe-qr.png
```
Do not upload `.env` or passwords/secrets to GitHub.

## Render setup
1. Create/use a Render Web Service connected to this GitHub repository.
2. Runtime: Node. Build command: `npm install`. Start command: `npm start`.
3. Attach a Render PostgreSQL database and set `DATABASE_URL` to its Internal Database URL.
4. Add all required variables from `.env.example` in Render Environment. Generate a random JWT_SECRET with at least 32 characters. Set your own strong ADMIN_PASSWORD (12+ chars). Do not share it in chat.
5. Set SITE_URL to the exact deployed service URL, e.g. `https://your-service.onrender.com`.
6. For activation email, configure Gmail SMTP with a Google App Password. Never use your normal Gmail password.
7. Replace `public/phonepe-qr.png` with your actual PhonePe QR image, using exactly the same filename.

## Payment workflow
The customer pays the displayed plan amount using the real QR, then submits the UTR. The registration remains PENDING. Admin must independently verify the UTR in the PhonePe merchant/bank record before pressing Approve. A static QR cannot automatically verify payment. Never approve based only on a screenshot or a customer-provided claim.

## Important compliance and security
This is an independent partner portal and is not affiliated with NSDL/Protean, UTIITSL or any government body. Only provide PAN/Aadhaar-related services through a properly authorized provider. Do not collect Aadhaar/PAN numbers, OTPs or identity documents through this site. Do not commit credentials, `.env`, SMTP app passwords, database passwords, or JWT secrets to GitHub.

## Health check
After deployment, open `/api/health`; expected JSON: `{"ok":true,"database":"connected"}`.
