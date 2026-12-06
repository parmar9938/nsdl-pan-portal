// Secure KYC starter for the existing Express portal.
// IMPORTANT: This does NOT verify Aadhaar or PAN. It safely records consent
// and keeps the application in KYC_PENDING until an authorized provider is integrated.
// Do not accept/store Aadhaar numbers, PAN numbers, OTPs, or identity-document images here.

const express = require("express");
const crypto = require("crypto");

const router = express.Router();

// Demo-only in-memory store. Replace with your persistent database before production.
const applications = new Map();

function newId() {
  return crypto.randomUUID();
}

function cleanText(value, max = 120) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

// Start a KYC request without collecting Aadhaar/PAN numbers.
router.post("/start", express.json({ limit: "10kb" }), (req, res) => {
  const fullName = cleanText(req.body.fullName);
  const mobile = cleanText(req.body.mobile, 15);
  const email = cleanText(req.body.email, 180);
  const consent = req.body.consent === true;

  if (!fullName || !/^[6-9]\d{9}$/.test(mobile) ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !consent) {
    return res.status(400).json({
      ok: false,
      message: "Valid name, Indian mobile, email and explicit KYC consent are required."
    });
  }

  const id = newId();
  const record = {
    id,
    fullName,
    mobile,
    email,
    status: "KYC_PENDING",
    provider: null,
    createdAt: new Date().toISOString()
  };

  applications.set(id, record);

  return res.status(201).json({
    ok: true,
    applicationId: id,
    status: record.status,
    message: "KYC request created. Identity verification is not available until an authorized provider is connected."
  });
});

// Check status. In production, require the logged-in account owner and authorize access.
router.get("/status/:id", (req, res) => {
  const record = applications.get(req.params.id);
  if (!record) return res.status(404).json({ ok: false, message: "Request not found." });

  return res.json({
    ok: true,
    applicationId: record.id,
    status: record.status,
    message: record.status === "KYC_PENDING"
      ? "Verification is pending. No Aadhaar/PAN verification has been performed."
      : "Status retrieved."
  });
});

// Provider integration gate. This intentionally does not fake verification.
router.get("/provider-status", (_req, res) => {
  const configured = Boolean(
    process.env.KYC_PROVIDER_NAME &&
    process.env.KYC_PROVIDER_API_URL &&
    process.env.KYC_PROVIDER_API_KEY
  );

  res.json({
    configured,
    message: configured
      ? "Provider settings are present. Complete and test the provider-specific adapter before enabling live KYC."
      : "No KYC provider configured. Aadhaar/PAN verification is disabled."
  });
});

module.exports = router;
