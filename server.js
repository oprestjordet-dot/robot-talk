
const express = require("express");
const twilio = require("twilio");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");

const app = express();
app.use(express.json({ limit: "20kb" }));

const PORT = process.env.PORT || 3000;

const OWNER_PHONE = process.env.OWNER_PHONE;
const TWILIO_NUMBER = process.env.TWILIO_NUMBER;
const PAYMENT_WEBHOOK_SECRET = process.env.PAYMENT_WEBHOOK_SECRET;

const smsConfigured =
  process.env.TWILIO_ACCOUNT_SID &&
  process.env.TWILIO_AUTH_TOKEN &&
  OWNER_PHONE &&
  TWILIO_NUMBER;

const sms = smsConfigured
  ? twilio(
      process.env.TWILIO_ACCOUNT_SID,
      process.env.TWILIO_AUTH_TOKEN
    )
  : null;

// Midlertidig lagring. Bytt til database før ekte lansering.
const users = new Map();
const processedPayments = new Set();

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validPhone(phone) {
  return /^\+[1-9]\d{7,14}$/.test(phone);
}

async function sendOwnerSMS(message) {
  if (!sms) {
    console.log("SMS er ikke konfigurert:", message);
    return false;
  }

  await sms.messages.create({
    body: message,
    from: TWILIO_NUMBER,
    to: OWNER_PHONE
  });

  return true;
}

// Test at serveren kjører
app.get("/", (req, res) => {
  res.json({
    name: "PIXEL BOTT",
    status: "Serveren kjører!"
  });
});

// Registrering
app.post("/register", async (req, res) => {
  try {
    const {
      username,
      email,
      phone,
      password,
      smsConsent
    } = req.body;

    if (
      typeof username !== "string" ||
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return res.status(400).json({
        error: "Ugyldige opplysninger."
      });
    }

    if (
      username.trim().length < 3 ||
      username.length > 30 ||
      !validEmail(email) ||
      password.length < 10 ||
      password.length > 128
    ) {
      return res.status(400).json({
        error: "Kontroller brukernavn, e-post og passord."
      });
    }

    const cleanEmail = email.trim().toLowerCase();

    if (users.has(cleanEmail)) {
      return res.status(409).json({
        error: "Denne e-postadressen er allerede registrert."
      });
    }

    if (smsConsent && (!phone || !validPhone(phone))) {
      return res.status(400).json({
        error: "Telefonnummer må være i internasjonalt format."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    users.set(cleanEmail, {
      username: username.trim(),
      email: cleanEmail,
      phone: smsConsent ? phone : null,
      smsConsent: smsConsent === true,
      passwordHash,
      createdAt: new Date().toISOString()
    });

    try {
      await sendOwnerSMS(
        `PIXEL BOTT: Ny bruker registrert: ${username.trim()}`
      );
    } catch (error) {
      console.error("SMS-feil:", error.message);
    }

    res.status(201).json({
      success: true,
      message: "Velkommen til PIXEL BOTT!"
    });
  } catch (error) {
    console.error("Registreringsfeil:", error.message);

    res.status(500).json({
      error: "Noe gikk galt under registreringen."
    });
  }
});

// Betalingsvarsel.
// Dette endepunktet må bare kalles av en verifisert betalingsleverandør.
app.post("/plus-payment-confirmed", async (req, res) => {
  try {
    const suppliedSecret = req.headers["x-payment-secret"];

    if (
      !PAYMENT_WEBHOOK_SECRET ||
      typeof suppliedSecret !== "string" ||
      suppliedSecret.length !== PAYMENT_WEBHOOK_SECRET.length ||
      !crypto.timingSafeEqual(
        Buffer.from(suppliedSecret),
        Buffer.from(PAYMENT_WEBHOOK_SECRET)
      )
    ) {
      return res.status(401).json({
        error: "Uautorisert."
      });
    }

    const { paymentId, username, amount, currency } = req.body;

    if (
      typeof paymentId !== "string" ||
      paymentId.length < 5 ||
      paymentId.length > 200 ||
      typeof username !== "string" ||
      username.length > 30 ||
      amount !== 30 ||
      currency !== "NOK"
    ) {
      return res.status(400).json({
        error: "Ugyldig betalingsinformasjon."
      });
    }

    if (processedPayments.has(paymentId)) {
      return res.json({
        success: true,
        message: "Betalingen er allerede behandlet."
      });
    }

    // Denne demoen kontrollerer hemmelig nøkkel,
    // men ikke betalingsleverandørens signatur.
    // Ikke bruk før ekte webhook-signaturkontroll er lagt til.
    processedPayments.add(paymentId);

    try {
      await sendOwnerSMS(
        `PIXEL BOTT: PLUS-betaling bekreftet for ${username}. Beløp: 30 kr.`
      );
    } catch (error) {
      console.error("Betalings-SMS feilet:", error.message);
    }

    res.json({
      success: true,
      message: "Betalingsvarsel behandlet."
    });
  } catch (error) {
    console.error("Betalingsfeil:", error.message);

    res.status(500).json({
      error: "Kunne ikke behandle betalingen."
    });
  }
});

// Start serveren
app.listen(PORT, () => {
  console.log(`PIXEL BOTT kjører på port ${PORT}`);
});
