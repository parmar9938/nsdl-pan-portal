SECURE KYC STARTER - INTEGRATION NOTES

WHAT THIS DOES
- Adds a consent-based KYC request flow.
- Does not collect Aadhaar numbers, PAN numbers, OTPs, or ID document images.
- Keeps the request at KYC_PENDING.
- Does not fake Aadhaar/PAN verification or activate an account.

1) BACK UP YOUR EXISTING PROJECT FIRST.
2) Copy kyc-routes.js and kyc-provider.js into the same folder as server.js.
3) In server.js, after `const app = express();`, add:

   const kycRoutes = require("./kyc-routes");
   app.use("/api/kyc", kycRoutes);

4) Add the contents of kyc-widget.html inside the existing index.html registration
   page where you want the KYC section to appear. Do not replace the whole index.html.
5) Commit and deploy to Render.
6) Test:
   GET https://YOUR-SERVICE.onrender.com/api/kyc/provider-status
   It should say configured:false until an authorized provider is connected.
7) The current in-memory application store is DEMO ONLY. Before production, use
   your existing PostgreSQL database, authenticated sessions, access controls,
   rate limiting, audit logs, retention/deletion rules, and CSRF protection.

TO ENABLE REAL VERIFICATION
- First obtain a lawful business/provider arrangement with an authorized KYC provider.
- Follow that provider's current official API documentation and permitted use case.
- Implement the exact provider flow in kyc-provider.js (Aadhaar OTP and PAN checks).
- Store provider credentials only in Render -> Service -> Environment.
- Verify provider callbacks/signatures server-side.
- Do not expose API secrets in index.html or browser JavaScript.
- Do not collect Aadhaar/PAN/OTP through this portal unless the provider's approved
  workflow and applicable law explicitly permit it.
- Do not mark KYC_VERIFIED based only on a browser response.
- Do not activate a retailer/distributor account until payment is independently
  verified server-side AND KYC provider verification succeeds.

IMPORTANT
This starter is not an Aadhaar/PAN verification service. Without an authorized
provider/API, actual identity verification cannot be performed. The UI deliberately
says verification is unavailable and keeps the account pending.
