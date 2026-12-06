# NSDL PAN PORTAL — independent starter project

## Included
- `index.html`: responsive plan cards, registration UI, dashboard tiles, UPI QR preview.
- `server.js`: Express starter with registration endpoint, Razorpay order creation, payment signature verification, and activation only after a captured payment is verified.
- `.env.example`: payment configuration template.

## Run locally
1. Install Node.js 18+.
2. Extract this folder and open a terminal inside it.
3. Run `npm install`.
4. Copy `.env.example` to `.env` and add your Razorpay TEST key ID and secret.
5. Run `npm start`.
6. Open `http://localhost:3000`.

## Important production work still required
- This is a starter, not a live PAN application service. PAN/UTI/insurance services need authorized provider agreements, API credentials, and provider-specific integrations.
- The UPI QR is a demonstration QR using `YOUR_UPI_ID@bank`. A static QR scan is not payment verification and cannot activate an account. Replace with a gateway-generated dynamic QR/payment flow and verify the provider webhook/signature server-side.
- The backend currently uses in-memory Maps for demonstration. Add a persistent database, encrypted backups, access controls, audit logs, CSRF protection, monitoring, and proper account/login/session management before deployment.
- Raw Aadhaar/PAN values are intentionally not sent to or stored by this sample. It stores only Aadhaar last four digits and a masked PAN. Do not collect identity documents/numbers until you have a lawful basis, consent, approved KYC provider, and compliant security controls.
- Configure Razorpay webhook verification and idempotency for production. Do not rely only on the browser callback.
- Add privacy policy, terms, refund policy, grievance contact, business identity, and applicable legal/compliance review.
- The portal name is a user-requested display label; this independent project is not affiliated with NSDL/Protean or the Government of India. Do not use official logos or imply endorsement.
- Service tiles are UI placeholders until real provider APIs are connected.
