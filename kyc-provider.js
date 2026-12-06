// Provider adapter contract.
// Obtain an authorized KYC provider and implement its documented API here.
// Never guess API URLs, send Aadhaar/PAN to an unapproved service, or log OTPs.

function assertProviderConfigured() {
  const required = [
    "KYC_PROVIDER_NAME",
    "KYC_PROVIDER_API_URL",
    "KYC_PROVIDER_API_KEY"
  ];
  const missing = required.filter((key) => !process.env[key]);
  if (missing.length) {
    throw new Error("KYC provider is not configured. Missing: " + missing.join(", "));
  }
}

// Replace these methods only with the selected provider's official documentation.
// Keep credentials server-side in Render Environment Variables.
async function startAadhaarOtp(_verifiedUserContext) {
  assertProviderConfigured();
  throw new Error("Not implemented: integrate the authorized provider's Aadhaar OTP flow.");
}

async function verifyAadhaarOtp(_providerTransactionId, _otp) {
  assertProviderConfigured();
  throw new Error("Not implemented: integrate the authorized provider's OTP verification.");
}

async function verifyPan(_pan, _verifiedUserContext) {
  assertProviderConfigured();
  throw new Error("Not implemented: integrate the authorized provider's PAN verification.");
}

module.exports = {
  startAadhaarOtp,
  verifyAadhaarOtp,
  verifyPan
};
