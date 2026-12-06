# NSDL PAN PORTAL — independent starter (v1.1)

This is an independent service-portal starter, not an official NSDL/Protean, UTIITSL, or government website.

## Render configuration
- Runtime: Node
- Branch: main
- Root Directory: leave blank
- Build Command: `npm install`
- Start Command: `npm start`
- Node: 20+

## Required services and environment variables
Create a PostgreSQL database in Render in the same region as the Web Service. Copy its **Internal Database URL** into the Web Service environment variable `DATABASE_URL`.
Set these in Render -> Web Service -> Environment (never commit real values):
- `NODE_ENV` = `production`
- `DATABASE_URL` = Render PostgreSQL Internal Database URL
- `RAZORPAY_KEY_ID` = Razorpay TEST key ID initially
- `RAZORPAY_KEY_SECRET` = matching Razorpay TEST secret
- `RAZORPAY_WEBHOOK_SECRET` = a long random secret configured identically in Razorpay webhook settings

Configure a Razorpay webhook URL as `https://YOUR-RENDER-SERVICE.onrender.com/api/razorpay-webhook` and subscribe to `payment.captured`. The webhook secret must match `RAZORPAY_WEBHOOK_SECRET`.

## Payment and activation
- Amount is selected on the server from the plan; browser-supplied amount is ignored.
- A registration stays PENDING until a captured Razorpay payment is verified by server-side signature and payment fetch, or a valid signed `payment.captured` webhook arrives.
- Static UPI QR images are not used as payment proof.
- Test with Razorpay TEST keys and test payments only before any live launch.

## Privacy and production limits
- This version does not collect full Aadhaar or PAN numbers. Add KYC only through a lawful, approved provider workflow with appropriate consent, security, and compliance review. Do not ask customers to submit Aadhaar/PAN in plain web forms.
- Service tiles are informational placeholders. PAN/UTI/insurance/wallet services are not operational until provider contracts, credentials, and APIs are integrated.
- A secure login, admin panel, role-based access, retailer/distributor hierarchy, wallet ledger, refund workflow, privacy/terms/refund pages, audit logging, monitoring, and security review are still required before accepting real customers or real payments.
- The database schema is initialized automatically. Use a persistent Render PostgreSQL database; do not rely on in-memory storage or a free web-service filesystem for account records.
