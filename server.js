import crypto from "crypto";
import express from "express";
import fs from "fs";
import path from "path";
import pg from "pg";

const { Pool } = pg;
const app = express();
app.use(express.json({ limit: "5mb" }));
app.use(express.urlencoded({ extended: true, limit: "5mb" }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Methods", "GET,POST,PATCH,PUT,DELETE,OPTIONS");
  res.header(
    "Access-Control-Allow-Headers",
    "Content-Type, x-admin-key, x-api-key, x-merchant-token, x-webhook-signature"
  );
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const PORT = process.env.PORT || 3000;
const DATABASE_URL = (process.env.DATABASE_URL || "").trim();
const USE_PG = Boolean(DATABASE_URL);
const pgPool = USE_PG
  ? new Pool({
      connectionString: DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : null;

const GLOBAL_WEBHOOK_SECRET = (process.env.WEBHOOK_SECRET || "").trim();
const ADMIN_PASSKEY = (process.env.ADMIN_PASSKEY || "").trim();
const DEFAULT_UPI_ID = (process.env.DEFAULT_UPI_ID || "novopay@upi").trim();
const MERCHANT_AUTH_SECRET = (
  process.env.MERCHANT_AUTH_SECRET || crypto.randomBytes(24).toString("hex")
).trim();
const GATEWAY_URL = (
  process.env.GATEWAY_URL || "https://novapay-upi-gateway.onrender.com"
)
  .trim()
  .replace(/\/+$/, "");

const STORE_FILE = path.resolve(
  (process.env.STORE_FILE || "./webhook-store.json").trim()
);

function hashPassword(plain) {
  return crypto.createHash("sha256").update(String(plain)).digest("hex");
}

function createDefaultSlots() {
  return [
    { slot_id: "SLOT_1", label: "Option 1", type: "DYNAMIC_QR", upi_id: DEFAULT_UPI_ID, qr_url: "", active: true },
    { slot_id: "SLOT_2", label: "Option 2", type: "INTENT_QR", upi_id: "", qr_url: "", active: false },
    { slot_id: "SLOT_3", label: "Option 3", type: "DYNAMIC_QR", upi_id: "", qr_url: "", active: false },
    { slot_id: "SLOT_4", label: "Option 4", type: "STATIC_QR", upi_id: "", qr_url: "", active: false },
    { slot_id: "SLOT_5", label: "Option 5", type: "DYNAMIC_QR", upi_id: "", qr_url: "", active: false }
  ];
}

const defaultMerchant = {
  merchant_id: "MERCH_DEFAULT",
  name: "Default Game Server",
  login_id: process.env.DEFAULT_MERCHANT_USER || "default_merchant",
  password_hash: hashPassword(process.env.DEFAULT_MERCHANT_PASS || "merchant123"),
  api_key: process.env.MERCHANT_API_KEY || "np_live_default_key_12345",
  webhook_secret: GLOBAL_WEBHOOK_SECRET || "default_secret_change_me",
  callback_url: (process.env.MERCHANT_CALLBACK_URL || "").trim(),
  payment_mode: "ROTATE_ALL",
  fee_percent: 0,
  balance: 0,
  active: true,
  created_at: new Date().toISOString()
};

const state = {
  usdtRate: Number(process.env.USDT_INR_RATE || 94),
  slotCursor: 0,
  paymentSlots: createDefaultSlots(),
  merchants: new Map(),
  orders: new Map(),
  creditedOrders: new Set(),
  withdrawals: new Map(),
  bankPayouts: new Map(),
  webhookLogs: []
};

function createMerchantToken(merchantId) {
  const payload = Buffer.from(
    JSON.stringify({ mid: merchantId, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", MERCHANT_AUTH_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyMerchantToken(token) {
  if (!token || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  const expected = crypto
    .createHmac("sha256", MERCHANT_AUTH_SECRET)
    .update(payload)
    .digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!parsed.mid || Date.now() > Number(parsed.exp || 0)) return null;
    return parsed.mid;
  } catch {
    return null;
  }
}

function sanitizeMerchantForAdmin(m) {
  const { password_hash, ...safe } = m;
  return safe;
}

function sanitizeMerchantForSelf(m) {
  const { password_hash, webhook_secret, ...safe } = m;
  return safe;
}

function normalizeSlots(rawSlots) {
  const base = createDefaultSlots();
  if (!Array.isArray(rawSlots)) return base;
  return base.map((def, idx) => {
    const found = rawSlots.find((s) => s && s.slot_id === def.slot_id) || rawSlots[idx];
    if (!found) return def;
    const upi = String(found.upi_id || "").trim();
    const qrUrl = String(found.qr_url || "").trim();
    const type = ["DYNAMIC_QR", "INTENT_QR", "STATIC_QR"].includes(
      String(found.type || "").toUpperCase()
    )
      ? String(found.type).toUpperCase()
      : def.type;
    return {
      slot_id: def.slot_id,
      label: String(found.label || def.label).trim() || def.label,
      type,
      upi_id: upi,
      qr_url: qrUrl,
      active: Boolean(found.active) && Boolean(upi || qrUrl)
    };
  });
}

function ensureStoreDir() {
  try {
    fs.mkdirSync(path.dirname(STORE_FILE), { recursive: true });
  } catch (_) {}
}

function buildStorePayload() {
  return {
    usdtRate: state.usdtRate,
    paymentSlots: state.paymentSlots,
    merchants: Array.from(state.merchants.values()),
    orders: Array.from(state.orders.values()),
    creditedOrders: Array.from(state.creditedOrders),
    withdrawals: Array.from(state.withdrawals.values()),
    bankPayouts: Array.from(state.bankPayouts.values()),
    webhookLogs: state.webhookLogs.slice(-200)
  };
}

function hydrateFromObject(raw) {
  if (!raw || typeof raw !== "object") return;
  if (Number(raw.usdtRate) > 0) state.usdtRate = Number(raw.usdtRate);
  state.paymentSlots = normalizeSlots(raw.paymentSlots);

  if (Array.isArray(raw.merchants) && raw.merchants.length > 0) {
    state.merchants.clear();
    for (const m of raw.merchants) {
      if (m && m.merchant_id) {
        state.merchants.set(m.merchant_id, {
          ...m,
          login_id: m.login_id || m.merchant_id.toLowerCase(),
          password_hash: m.password_hash || hashPassword("merchant123"),
          payment_mode: m.payment_mode || "ROTATE_ALL",
          fee_percent: Number(m.fee_percent || 0),
          balance: Number(m.balance || 0)
        });
      }
    }
  } else if (state.merchants.size === 0) {
    state.merchants.set(defaultMerchant.merchant_id, { ...defaultMerchant });
  }

  if (Array.isArray(raw.orders)) {
    state.orders.clear();
    for (const o of raw.orders) {
      if (o && o.order_id) state.orders.set(o.order_id, o);
    }
  }
  if (Array.isArray(raw.creditedOrders)) {
    state.creditedOrders.clear();
    for (const id of raw.creditedOrders) state.creditedOrders.add(id);
  }
  if (Array.isArray(raw.withdrawals)) {
    state.withdrawals.clear();
    for (const w of raw.withdrawals) {
      if (w && w.withdrawal_id) state.withdrawals.set(w.withdrawal_id, w);
    }
  }
  if (Array.isArray(raw.bankPayouts)) {
    state.bankPayouts.clear();
    for (const p of raw.bankPayouts) {
      if (p && p.payout_id) {
        state.bankPayouts.set(p.payout_id, {
          ...p,
          merchant_id: String(p.merchant_id || "MERCH_DEFAULT").trim()
        });
      }
    }
  }
  if (Array.isArray(raw.webhookLogs)) {
    state.webhookLogs = raw.webhookLogs.slice(-200);
  }
}

function loadStoreJson() {
  try {
    if (!fs.existsSync(STORE_FILE)) {
      state.merchants.set(defaultMerchant.merchant_id, { ...defaultMerchant });
      saveStoreJson();
      return;
    }
    const raw = JSON.parse(fs.readFileSync(STORE_FILE, "utf8"));
    hydrateFromObject(raw);
  } catch (err) {
    console.error("Failed to load webhook JSON store:", err.message);
    if (state.merchants.size === 0) {
      state.merchants.set(defaultMerchant.merchant_id, { ...defaultMerchant });
    }
  }
}

function saveStoreJson() {
  try {
    ensureStoreDir();
    fs.writeFileSync(STORE_FILE, JSON.stringify(buildStorePayload(), null, 2));
  } catch (err) {
    console.error("Failed to save webhook JSON store:", err.message);
  }
}

async function initWebhookStorage() {
  if (!USE_PG) {
    loadStoreJson();
    return;
  }

  await pgPool.query(`
    CREATE TABLE IF NOT EXISTS webhook_store (
      id INTEGER PRIMARY KEY,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  const res = await pgPool.query("SELECT data FROM webhook_store WHERE id = 1");
  if (res.rows[0]?.data) {
    hydrateFromObject(res.rows[0].data);
    console.log("Loaded webhook store from PostgreSQL");
  } else {
    state.merchants.set(defaultMerchant.merchant_id, { ...defaultMerchant });
    await saveStore();
    console.log("Seeded initial webhook store in PostgreSQL");
  }
}

async function saveStore() {
  const payload = buildStorePayload();
  if (!USE_PG) {
    saveStoreJson();
    return;
  }
  try {
    await pgPool.query(
      `INSERT INTO webhook_store (id, data, updated_at)
       VALUES (1, $1::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()`,
      [JSON.stringify(payload)]
    );
  } catch (err) {
    console.error("Failed to save webhook store to PostgreSQL:", err.message);
  }
}

function pickPaymentOptionForMerchant(merchantId, requestedSlotId = "") {
  const activeSlots = state.paymentSlots.filter((s) => s.active && (s.upi_id || s.qr_url));
  const merchant = state.merchants.get(merchantId);

  const preferredSlot = String(
    requestedSlotId ||
      (merchant && merchant.payment_mode !== "ROTATE_ALL" ? merchant.payment_mode : "") ||
      ""
  ).trim();

  if (preferredSlot) {
    const explicit = activeSlots.find((s) => s.slot_id === preferredSlot);
    if (explicit) return { ...explicit, upi_id: explicit.upi_id || DEFAULT_UPI_ID };
  }

  if (activeSlots.length > 0) {
    const chosen = activeSlots[state.slotCursor % activeSlots.length];
    state.slotCursor = (state.slotCursor + 1) % activeSlots.length;
    return { ...chosen, upi_id: chosen.upi_id || DEFAULT_UPI_ID };
  }

  return {
    slot_id: "DEFAULT",
    label: "Default UPI",
    type: "DYNAMIC_QR",
    upi_id: DEFAULT_UPI_ID,
    qr_url: "",
    active: true
  };
}

function buildBaseString(payload) {
  const keys = Object.keys(payload)
    .filter((key) => key !== "sign" && payload[key] !== undefined && payload[key] !== null)
    .sort();
  return keys
    .map((key) => {
      const val = payload[key];
      return `${key}=${typeof val === "object" ? JSON.stringify(val) : val}`;
    })
    .join("&");
}

function signPayload(payload, secret) {
  if (!secret) return "";
  return crypto.createHmac("sha256", secret).update(buildBaseString(payload)).digest("hex");
}

function extractProvidedSignature(payload, req) {
  if (typeof payload?.sign === "string" && payload.sign.trim()) return payload.sign.trim();
  return String(req?.headers?.["x-webhook-signature"] || "").trim();
}

function verifySignatureWithSecret(payload, secret, providedSign = "") {
  const sig = String(providedSign || payload?.sign || "").trim();
  if (!payload || !sig || !secret) {
    return { valid: false, reason: "missing_sign_or_secret" };
  }
  const expectedHex = crypto
    .createHmac("sha256", secret)
    .update(buildBaseString(payload))
    .digest("hex");
  const actualBuf = Buffer.from(sig, "utf8");
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  if (actualBuf.length !== expectedBuf.length) {
    return { valid: false, reason: "length_mismatch" };
  }
  const valid = crypto.timingSafeEqual(actualBuf, expectedBuf);
  return { valid, reason: valid ? "ok" : "hash_mismatch" };
}

function findMatchingMerchant(payload, req) {
  const apiKeyHeader = String(req.headers["x-api-key"] || "").trim();
  const explicitMerchantId = String(payload?.merchant_id || req.query?.merchant_id || "").trim();
  const providedSign = extractProvidedSignature(payload, req);

  if (apiKeyHeader) {
    for (const m of state.merchants.values()) {
      if (m.api_key === apiKeyHeader) return m;
    }
  }

  if (explicitMerchantId && state.merchants.has(explicitMerchantId)) {
    const targetMerchant = state.merchants.get(explicitMerchantId);
    const secretToCheck = targetMerchant.webhook_secret || GLOBAL_WEBHOOK_SECRET;
    if (!secretToCheck) return targetMerchant;
    const check = verifySignatureWithSecret(payload, secretToCheck, providedSign);
    return check.valid ? targetMerchant : null;
  }

  const candidateSecrets = [];
  if (GLOBAL_WEBHOOK_SECRET) candidateSecrets.push(GLOBAL_WEBHOOK_SECRET);
  for (const m of state.merchants.values()) {
    if (m.webhook_secret && !candidateSecrets.includes(m.webhook_secret)) {
      candidateSecrets.push(m.webhook_secret);
    }
  }

  for (const secret of candidateSecrets) {
    const check = verifySignatureWithSecret(payload, secret, providedSign);
    if (check.valid) {
      for (const m of state.merchants.values()) {
        if (m.webhook_secret === secret) return m;
      }
      return state.merchants.get(defaultMerchant.merchant_id);
    }
  }
  return null;
}

async function recordWebhookLog(entry) {
  state.webhookLogs.push({
    id: `LOG_${Date.now()}_${Math.floor(1000 + Math.random() * 9000)}`,
    timestamp: new Date().toISOString(),
    ...entry
  });
  if (state.webhookLogs.length > 200) {
    state.webhookLogs = state.webhookLogs.slice(-200);
  }
  await saveStore();
}

async function lookupGatewayPayoutMerchantId(payoutId) {
  if (!payoutId || !GATEWAY_URL) return "";
  try {
    const resp = await fetch(`${GATEWAY_URL}/api/payout/${encodeURIComponent(payoutId)}`, {
      cache: "no-store"
    });
    const json = await resp.json().catch(() => null);
    return String(json?.data?.merchant_id || "").trim();
  } catch {
    return "";
  }
}

function requireAdmin(req, res, next) {
  if (!ADMIN_PASSKEY) return next();
  const provided = String(req.headers["x-admin-key"] || req.query.key || "").trim();
  if (provided === ADMIN_PASSKEY) return next();
  return res.status(401).json({ ok: false, error: "Admin passkey required" });
}

function requireMerchant(req, res, next) {
  const token = String(req.headers["x-merchant-token"] || "").trim();
  const merchantId = verifyMerchantToken(token);
  if (!merchantId) {
    return res.status(401).json({ ok: false, error: "Merchant session expired or invalid" });
  }
  const merchant = state.merchants.get(merchantId);
  if (!merchant || merchant.active === false) {
    return res.status(403).json({ ok: false, error: "Merchant account inactive" });
  }
  req.merchant = merchant;
  return next();
}

function creditOrderIfPaid(orderRecord, merchant) {
  const numericAmount = Number(orderRecord.amount || 0);
  if (orderRecord.status === "PAID" && !state.creditedOrders.has(orderRecord.order_id)) {
    state.creditedOrders.add(orderRecord.order_id);
    const feePct = Number(merchant?.fee_percent || 0);
    const feeAmount = Number(((numericAmount * feePct) / 100).toFixed(2));
    const netCredit = Number(Math.max(0, numericAmount - feeAmount).toFixed(2));

    orderRecord.credited = true;
    orderRecord.fee_amount = feeAmount;
    orderRecord.net_credited = netCredit;
    orderRecord.credited_at = new Date().toISOString();

    if (merchant) {
      merchant.balance = Number((Number(merchant.balance || 0) + netCredit).toFixed(2));
    }
    return { newlyCredited: true, amount: numericAmount, netCredit, feeAmount };
  }
  orderRecord.credited = state.creditedOrders.has(orderRecord.order_id);
  return {
    newlyCredited: false,
    amount: numericAmount,
    netCredit: Number(orderRecord.net_credited || 0)
  };
}

async function deliverMerchantCallbackWithRetry(merchant, orderRecord, maxAttempts = 3) {
  if (!merchant || !merchant.callback_url) {
    return { forwarded: false, reason: "no_callback_url", attempts: [] };
  }

  const secret = merchant.webhook_secret || GLOBAL_WEBHOOK_SECRET;
  const eventId = `EVT_${orderRecord.order_id}_${orderRecord.status}`;
  const attempts = [];

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const started = Date.now();
    const outboundBody = {
      event: orderRecord.status === "PAID" ? "order.paid" : "order.status",
      event_id: eventId,
      timestamp: new Date().toISOString(),
      order_id: orderRecord.order_id,
      merchant_order_id: orderRecord.merchant_order_id,
      merchant_id: merchant.merchant_id,
      amount: Number(orderRecord.amount || 0).toFixed(2),
      status: orderRecord.status,
      utr: orderRecord.utr || ""
    };
    outboundBody.sign = signPayload(outboundBody, secret);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);

    try {
      const resp = await fetch(merchant.callback_url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-webhook-event-id": eventId,
          "x-webhook-signature": outboundBody.sign
        },
        body: JSON.stringify(outboundBody),
        signal: controller.signal
      });
      clearTimeout(timer);

      const text = await resp.text();
      const entry = {
        attempt,
        ok: resp.ok,
        status: resp.status,
        latency_ms: Date.now() - started,
        body: text.slice(0, 300)
      };
      attempts.push(entry);

      if (resp.ok) {
        return { forwarded: true, event_id: eventId, ...entry, attempts };
      }
    } catch (err) {
      clearTimeout(timer);
      attempts.push({
        attempt,
        ok: false,
        status: 0,
        latency_ms: Date.now() - started,
        error: err.name === "AbortError" ? "timeout_8000ms" : err.message
      });
    }

    if (attempt < maxAttempts) {
      await new Promise((r) => setTimeout(r, attempt * 1500));
    }
  }

  const last = attempts[attempts.length - 1] || {};
  return { forwarded: false, event_id: eventId, ...last, attempts };
}

async function forwardMerchantCallback(merchant, orderRecord) {
  return deliverMerchantCallbackWithRetry(merchant, orderRecord, 3);
}

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "novapay-webhook",
    storageEngine: USE_PG ? "postgresql" : "json_file",
    gatewayUrl: GATEWAY_URL,
    hasGlobalWebhookSecret: Boolean(GLOBAL_WEBHOOK_SECRET),
    hasAdminPasskey: Boolean(ADMIN_PASSKEY),
    storeFile: STORE_FILE,
    merchantsCount: state.merchants.size,
    ordersCount: state.orders.size,
    bankPayoutsCount: state.bankPayouts.size,
    usdtRate: state.usdtRate
  });
});

app.get("/pay", (req, res) => {
  const orderId = String(req.query.order_id || "").trim();
  const existing = orderId ? state.orders.get(orderId) : null;
  const merchantId = String(
    req.query.merchant_id || existing?.merchant_id || "MERCH_DEFAULT"
  ).trim();
  const slot = pickPaymentOptionForMerchant(merchantId, String(req.query.slot_id || ""));
  const amount = Number(req.query.amount ?? existing?.amount ?? 0).toFixed(2);
  const pa = String(req.query.pa || slot.upi_id || DEFAULT_UPI_ID).trim();
  const pn = String(req.query.pn || "NovaPay").trim();

  const safeJson = (v) => JSON.stringify(String(v));

  res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: #f2f4f8; color: #1f2937; min-height: 100vh; }
    .topbar { background: #4a73f3; color: #fff; text-align: center; padding: 16px; font-size: 20px; font-weight: 600; }
    .container { max-width: 440px; margin: 16px auto; padding: 0 14px; display: flex; flex-direction: column; gap: 16px; }
    .card { background: #fff; border-radius: 14px; padding: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.05); }
    .amount-label { color: #6b7280; font-size: 14px; margin-bottom: 6px; }
    .amount-row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px; }
    .amount { color: #2b67c4; font-size: 32px; font-weight: 700; font-variant-numeric: tabular-nums; }
    .badge { padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.4px; }
    .badge-pending { background: #fef3c7; color: #92400e; }
    .badge-paid { background: #d1fae5; color: #065f46; }
    .badge-failed { background: #fee2e2; color: #991b1b; }
    .order-id { color: #4b5563; font-size: 13px; word-break: break-all; }
    .method-title { color: #6b7280; font-size: 15px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .upi-btn {
      display: flex; align-items: center; justify-content: space-between;
      background: #fff; border: 1px solid #e5e7eb; border-radius: 12px;
      padding: 14px 12px; color: #111827; font-weight: 600; font-size: 15px; cursor: pointer;
    }
    .upi-btn:active { transform: scale(0.98); border-color: #4a73f3; }
    .divider { border: none; border-top: 2px dashed #fda4af; margin: 18px 0 12px; }
    .divider-blue { border: none; border-top: 2px dashed #93c5fd; margin-top: 12px; }
    .notes { color: #dc2626; font-size: 13.5px; font-style: italic; line-height: 1.6; padding-left: 16px; }
    .status-banner { display: none; text-align: center; padding: 24px 16px; }
    .poll-note { text-align: center; font-size: 12px; color: #6b7280; margin-top: 12px; }
  </style>
</head>
<body>
  <div class="topbar">Payment</div>
  <div class="container">
    <div class="card">
      <div class="amount-label">Amount Payable</div>
      <div class="amount-row">
        <div class="amount" id="amountDisplay">₹ ${amount}</div>
        <span class="badge badge-pending" id="statusBadge">PENDING</span>
      </div>
      <div class="order-id" id="orderIdDisplay">Order ID: ${orderId || "--"}</div>
    </div>

    <div class="card" id="methodsCard">
      <div class="method-title">Choose a payment method to pay</div>
      <div class="grid">
        <button class="upi-btn" onclick="openUpi('paytm')"><span style="color:#002e6e;">Paytm</span><span>&gt;</span></button>
        <button class="upi-btn" onclick="openUpi('phonepe')"><span style="color:#5f259f;">PhonePe</span><span>&gt;</span></button>
        <button class="upi-btn" onclick="openUpi('gpay')"><span style="color:#1a73e8;">G Pay</span><span>&gt;</span></button>
        <button class="upi-btn" onclick="openUpi('other')"><span>Any UPI</span><span>&gt;</span></button>
      </div>
      <hr class="divider" />
      <ol class="notes">
        <li>Please make sure you have installed the app</li>
        <li>Don't pay for the same link repeatedly</li>
      </ol>
      <hr class="divider-blue" />
      <div class="poll-note" id="pollNote">Waiting for payment confirmation...</div>
    </div>

    <div class="card status-banner" id="paidCard">
      <h2 style="color:#059669; margin-bottom:6px;">Payment Confirmed</h2>
      <p id="paidDetails" style="color:#6b7280; font-size:14px;">Your payment has been received successfully.</p>
    </div>
  </div>
  <script>
    const orderId = ${safeJson(orderId)};
    const amount = ${safeJson(amount)};
    const upiQuery = new URLSearchParams({
      pa: ${safeJson(pa)},
      pn: ${safeJson(pn)},
      tr: orderId || "ORDER",
      tn: "Order " + (orderId || ""),
      am: amount,
      cu: "INR"
    }).toString();

    function openUpi(app) {
      const schemes = {
        paytm: "paytmmp://pay?" + upiQuery,
        phonepe: "phonepe://pay?" + upiQuery,
        gpay: "tez://upi/pay?" + upiQuery,
        other: "upi://pay?" + upiQuery
      };
      window.location.href = schemes[app] || schemes.other;
    }

    let pollTimer = null;
    async function checkStatus() {
      if (!orderId) return;
      try {
        const res = await fetch("/api/order-status/" + encodeURIComponent(orderId), { cache: "no-store" });
        if (!res.ok) return;
        const data = await res.json();
        const status = String(data?.order?.status || "").toUpperCase();
        if (status === "PAID" || status === "SUCCESS") {
          clearInterval(pollTimer);
          const badge = document.getElementById("statusBadge");
          badge.textContent = "PAID";
          badge.className = "badge badge-paid";
          document.getElementById("methodsCard").style.display = "none";
          document.getElementById("paidCard").style.display = "block";
          if (data.order.utr) {
            document.getElementById("paidDetails").textContent = "UTR: " + data.order.utr;
          }
        } else if (status === "FAILED" || status === "EXPIRED") {
          clearInterval(pollTimer);
          const badge = document.getElementById("statusBadge");
          badge.textContent = status;
          badge.className = "badge badge-failed";
          document.getElementById("pollNote").textContent = "Payment " + status.toLowerCase() + ".";
        }
      } catch (_) {}
    }

    pollTimer = setInterval(checkStatus, 3000);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") checkStatus();
    });
    checkStatus();
  </script>
</body>
</html>`);
});

app.get("/api/payment-options", async (req, res) => {
  const merchantId = String(req.query.merchant_id || "MERCH_DEFAULT").trim();
  const slotId = String(req.query.slot_id || "").trim();
  const option = pickPaymentOptionForMerchant(merchantId, slotId);
  const activeOptions = state.paymentSlots.filter((s) => s.active && (s.upi_id || s.qr_url));
  await saveStore();
  return res.json({
    ok: true,
    merchant_id: merchantId,
    selected: option,
    options: activeOptions
  });
});

app.post("/webhooks/novapay", async (req, res) => {
  const body = req.body || {};

  if (body.event === "payout.status") {
    const providedSign = extractProvidedSignature(body, req);
    const payoutSecret =
      GLOBAL_WEBHOOK_SECRET ||
      state.merchants.get(defaultMerchant.merchant_id)?.webhook_secret ||
      "";

    if (payoutSecret && !verifySignatureWithSecret(body, payoutSecret, providedSign).valid) {
      await recordWebhookLog({
        type: "inbound_payout_webhook",
        status: 401,
        ok: false,
        merchant_id: body.merchant_id || null,
        payout_id: body.payout_id || null,
        error: "Invalid payout webhook signature",
        signing_base_string: buildBaseString(body),
        payload: body
      });
      return res.status(401).json({ ok: false, error: "Invalid webhook signature" });
    }

    const refId = String(body.payout_id || body.merchant_order_no || "").trim();
    const existingPayout =
      state.bankPayouts.get(refId) ||
      Array.from(state.bankPayouts.values()).find(
        (p) =>
          p.payout_id === refId ||
          p.merchant_order_no === refId ||
          (body.external_order_no && p.external_order_no === String(body.external_order_no))
      );

    let merchantId = String(body.merchant_id || existingPayout?.merchant_id || "").trim();
    if (!merchantId && (existingPayout?.payout_id || refId)) {
      merchantId = await lookupGatewayPayoutMerchantId(existingPayout?.payout_id || refId);
    }
    if (!merchantId) merchantId = "MERCH_DEFAULT";

    const updatedPayout = {
      ...(existingPayout || {
        payout_id: refId || `PO_${Date.now()}`,
        merchant_order_no: body.merchant_order_no || refId || "",
        account_type: body.account_type || "IFSC",
        account_code: String(body.account_code || "").toUpperCase(),
        account_number: body.account_number || "",
        name: body.name || "Beneficiary",
        amount: Number(body.amount || 0).toFixed(2),
        created_at: new Date().toISOString()
      }),
      merchant_id: merchantId,
      external_order_no: body.external_order_no || existingPayout?.external_order_no || "",
      account_code: body.account_code
        ? String(body.account_code).toUpperCase().trim()
        : existingPayout?.account_code || "",
      account_number: body.account_number || existingPayout?.account_number || "",
      amount:
        body.amount !== undefined
          ? Number(body.amount).toFixed(2)
          : existingPayout?.amount || "0.00",
      fee: body.fee !== undefined ? String(body.fee) : existingPayout?.fee || "",
      status: body.status || existingPayout?.status || "PENDING",
      is_reverse:
        body.is_reverse !== undefined
          ? Number(body.is_reverse)
          : existingPayout?.is_reverse || 0,
      error_message:
        body.error_message !== undefined
          ? String(body.error_message)
          : existingPayout?.error_message || "",
      utr: body.utr || body.identifier || existingPayout?.utr || "",
      updated_at: new Date().toISOString()
    };

    state.bankPayouts.set(updatedPayout.payout_id, updatedPayout);
    await saveStore();

    await recordWebhookLog({
      type: "inbound_payout_webhook",
      status: 200,
      ok: true,
      merchant_id: merchantId,
      payout_id: updatedPayout.payout_id,
      payout_status: updatedPayout.status,
      utr: updatedPayout.utr,
      payload: body
    });

    return res.status(200).json({ ok: true, payout: updatedPayout });
  }

  const matchedMerchant = findMatchingMerchant(body, req);
  const hasAnySecretConfigured =
    Boolean(GLOBAL_WEBHOOK_SECRET) ||
    Array.from(state.merchants.values()).some((m) => Boolean(m.webhook_secret));

  if (hasAnySecretConfigured && !matchedMerchant) {
    await recordWebhookLog({
      type: "inbound_webhook",
      status: 401,
      ok: false,
      order_id: body?.order_id || null,
      merchant_id: body?.merchant_id || null,
      error: "Invalid webhook signature",
      signing_base_string: buildBaseString(body),
      payload: body
    });
    return res.status(401).json({ ok: false, error: "Invalid webhook signature" });
  }

  const merchant =
    matchedMerchant || state.merchants.get(defaultMerchant.merchant_id) || defaultMerchant;
  const { order_id, merchant_order_id, status, amount, utr } = body || {};

  if (!order_id) {
    return res.status(400).json({ ok: false, error: "Missing order_id" });
  }

  const numericAmount = Number(amount || 0);
  const existing = state.orders.get(order_id);

  const record = {
    order_id,
    merchant_id: merchant.merchant_id,
    merchant_name: merchant.name,
    merchant_order_id: merchant_order_id || existing?.merchant_order_id || null,
    status: status || existing?.status || "PENDING",
    amount: Number.isFinite(numericAmount) ? numericAmount : Number(existing?.amount || 0),
    utr: utr || existing?.utr || "",
    submitted_utr: existing?.submitted_utr || "",
    credited: state.creditedOrders.has(order_id),
    created_at: existing?.created_at || new Date().toISOString(),
    updated_at: new Date().toISOString(),
    credited_at: existing?.credited_at || null
  };

  const creditResult = creditOrderIfPaid(record, merchant);
  state.orders.set(order_id, record);
  await saveStore();

  const forwardResult = await forwardMerchantCallback(merchant, record);

  await recordWebhookLog({
    type: "inbound_webhook",
    status: 200,
    ok: true,
    order_id,
    merchant_id: merchant.merchant_id,
    newly_credited: creditResult.newlyCredited,
    forward: forwardResult,
    payload: body
  });

  return res.status(200).json({
    ok: true,
    order: record,
    merchant_balance: merchant.balance,
    forward: forwardResult
  });
});

app.post("/api/orders/:orderId/utr", async (req, res) => {
  const orderId = String(req.params.orderId || "").trim();
  const utr = String(req.body?.utr || "").trim();
  if (!orderId) return res.status(400).json({ ok: false, error: "Order ID required" });
  if (!utr) return res.json({ ok: true, skipped: true, message: "UTR is optional" });

  const order = state.orders.get(orderId);
  if (order) {
    order.submitted_utr = utr;
    if (!order.utr) order.utr = utr;
    order.updated_at = new Date().toISOString();
    state.orders.set(orderId, order);
    await saveStore();
  }
  return res.json({ ok: true, order_id: orderId, utr });
});

app.get("/api/admin/payout-balance", requireAdmin, async (_req, res) => {
  try {
    const resp = await fetch(`${GATEWAY_URL}/api/payout/balance`, { cache: "no-store" });
    const data = await resp.json().catch(() => ({}));
    const ok = resp.ok && data?.code === 200 && Boolean(data?.data);
    return res.status(resp.ok ? 200 : resp.status).json({
      ok,
      error: ok ? null : data?.message || data?.error || `Gateway HTTP ${resp.status}`,
      balance: data?.data || null,
      raw: data
    });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message });
  }
});

app.post("/api/admin/payouts", requireAdmin, async (req, res) => {
  try {
    const body = req.body || {};
    const accountNumber = String(body.account_number || body.account_no || "").replace(/\s+/g, "").trim();
    const accountCode = String(body.account_code || body.ifsc || "").replace(/\s+/g, "").toUpperCase().trim();
    const amountNum = Number(body.amount);
    const beneficiaryName = String(body.name || body.beneficiary_name || "Beneficiary").trim();
    const merchantId = String(body.merchant_id || "MERCH_DEFAULT").trim();

    if (!/^\d{9,18}$/.test(accountNumber)) {
      return res.status(400).json({ ok: false, error: "Account number must be 9-18 digits" });
    }
    if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(accountCode)) {
      return res.status(400).json({ ok: false, error: "Enter a valid 11-character IFSC code" });
    }
    if (!Number.isFinite(amountNum) || amountNum <= 0) {
      return res.status(400).json({ ok: false, error: "Enter a valid payout amount" });
    }

    const resp = await fetch(`${GATEWAY_URL}/api/payout/create`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        merchant_id: merchantId,
        account_number: accountNumber,
        account_code: accountCode,
        amount: amountNum.toFixed(2),
        name: beneficiaryName,
        mobile: String(body.mobile || "9999999999").trim(),
        email: String(body.email || "payout@novopay.local").trim(),
        description: String(body.description || body.remarks || "Admin bank payout").trim(),
        merchant_order_no: body.merchant_order_no || undefined
      })
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data?.code !== 200 || !data?.data) {
      const msg = data?.message || data?.error || "Gateway payout failed";
      await recordWebhookLog({
        type: "admin_bank_payout_error",
        status: resp.status || 502,
        ok: false,
        merchant_id: merchantId,
        account_number: accountNumber,
        account_code: accountCode,
        amount: amountNum.toFixed(2),
        error: msg,
        response: data
      });
      return res.status(resp.status >= 400 ? resp.status : 502).json({ ok: false, error: msg, raw: data });
    }

    const gw = data.data;
    const payoutRecord = {
      payout_id: gw.payout_id,
      merchant_id: String(gw.merchant_id || merchantId).trim(),
      external_order_no: gw.external_order_no || "",
      merchant_order_no: gw.merchant_order_no || gw.payout_id,
      account_type: gw.account_type || "IFSC",
      account_code: gw.account_code || accountCode,
      account_number: gw.account_number || accountNumber,
      name: gw.beneficiary_name || gw.name || beneficiaryName,
      amount: gw.amount || amountNum.toFixed(2),
      fee: gw.fee || "",
      description: gw.remarks || String(body.description || "Admin bank payout"),
      status: gw.status || "PENDING",
      is_reverse: Number(gw.is_reverse || 0),
      error_message: gw.error_message || "",
      utr: gw.utr || "",
      created_at: gw.created_at || new Date().toISOString(),
      updated_at: new Date().toISOString()
    };

    state.bankPayouts.set(payoutRecord.payout_id, payoutRecord);
    await recordWebhookLog({
      type: "admin_bank_payout_create",
      status: 200,
      ok: true,
      merchant_id: payoutRecord.merchant_id,
      payout_id: payoutRecord.payout_id,
      payout_status: payoutRecord.status,
      account_code: payoutRecord.account_code,
      amount: payoutRecord.amount
    });

    return res.json({ ok: true, payout: payoutRecord });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message || "Payout request failed" });
  }
});

app.get("/api/admin/payouts/:payoutId/refresh", requireAdmin, async (req, res) => {
  try {
    const id = String(req.params.payoutId || "").trim();
    const existing = state.bankPayouts.get(id);
    if (!existing) return res.status(404).json({ ok: false, error: "Payout not found" });

    const resp = await fetch(`${GATEWAY_URL}/api/payout/${encodeURIComponent(id)}`, { cache: "no-store" });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data?.code !== 200 || !data?.data) {
      return res.status(resp.status || 502).json({ ok: false, error: data?.message || "Failed to refresh payout status" });
    }

    const gw = data.data;
    const updated = {
      ...existing,
      merchant_id: String(gw.merchant_id || existing.merchant_id || "MERCH_DEFAULT").trim(),
      external_order_no: gw.external_order_no || existing.external_order_no || "",
      status: gw.status || existing.status,
      fee: gw.fee !== undefined ? String(gw.fee) : existing.fee || "",
      is_reverse: gw.is_reverse !== undefined ? Number(gw.is_reverse) : existing.is_reverse || 0,
      error_message: gw.error_message !== undefined ? String(gw.error_message) : existing.error_message || "",
      utr: gw.utr || existing.utr || "",
      updated_at: new Date().toISOString()
    };

    state.bankPayouts.set(id, updated);
    await saveStore();
    return res.json({ ok: true, payout: updated });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message });
  }
});

app.post("/api/admin/reconcile-statement", requireAdmin, async (req, res) => {
  const entries = Array.isArray(req.body?.entries) ? req.body.entries : [];
  const matched = [];
  const unmatchedEntries = [];

  for (const rawEntry of entries) {
    const entryAmt = Number(rawEntry?.amount);
    const entryUtr = String(rawEntry?.utr || "").trim();
    if (!Number.isFinite(entryAmt) || entryAmt <= 0) continue;

    const candidate = Array.from(state.orders.values()).find((o) => {
      if (String(o.status || "").toUpperCase() === "PAID") return false;
      const sameAmt = Math.abs(Number(o.amount || 0) - entryAmt) < 0.01;
      if (!sameAmt) return false;
      const orderUtr = String(o.utr || o.submitted_utr || "").trim();
      if (entryUtr && orderUtr) return entryUtr === orderUtr;
      return true;
    });

    if (!candidate) {
      unmatchedEntries.push({ amount: entryAmt, utr: entryUtr });
      continue;
    }

    candidate.status = "PAID";
    if (entryUtr) candidate.utr = entryUtr;
    candidate.updated_at = new Date().toISOString();

    const merchant =
      state.merchants.get(candidate.merchant_id) ||
      state.merchants.get(defaultMerchant.merchant_id) ||
      defaultMerchant;

    creditOrderIfPaid(candidate, merchant);
    state.orders.set(candidate.order_id, candidate);
    const forwardResult = await forwardMerchantCallback(merchant, candidate);
    matched.push({ order_id: candidate.order_id, amount: entryAmt, utr: entryUtr, forward: forwardResult });
  }

  await saveStore();
  return res.json({ ok: true, matched_count: matched.length, matched, unmatched_entries: unmatchedEntries });
});

app.post("/api/merchant/login", (req, res) => {
  const loginId = String(req.body?.login_id || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!loginId || !password) {
    return res.status(400).json({ ok: false, error: "Login ID and password required" });
  }

  const passHash = hashPassword(password);
  const merchant = Array.from(state.merchants.values()).find(
    (m) => String(m.login_id || "").toLowerCase() === loginId && m.password_hash === passHash
  );

  if (!merchant) return res.status(401).json({ ok: false, error: "Invalid merchant credentials" });
  if (merchant.active === false) return res.status(403).json({ ok: false, error: "Merchant account disabled" });

  return res.json({
    ok: true,
    token: createMerchantToken(merchant.merchant_id),
    merchant: sanitizeMerchantForSelf(merchant),
    usdt_rate: state.usdtRate
  });
});

app.get("/api/merchant/dashboard", requireMerchant, (req, res) => {
  const m = req.merchant;
  const merchantOrders = Array.from(state.orders.values())
    .filter((o) => o.merchant_id === m.merchant_id)
    .sort((a, b) => new Date(b.updated_at || b.created_at) - new Date(a.updated_at || a.created_at));

  const merchantWithdrawals = Array.from(state.withdrawals.values())
    .filter((w) => w.merchant_id === m.merchant_id)
    .sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

  const merchantPayouts = Array.from(state.bankPayouts.values())
    .filter((p) => String(p.merchant_id || "MERCH_DEFAULT").trim() === m.merchant_id)
    .sort((a, b) => new Date(b.updated_at || b.created_at) - new Date(a.updated_at || a.created_at));

  return res.json({
    ok: true,
    read_only_orders: true,
    merchant: sanitizeMerchantForSelf(m),
    usdt_rate: state.usdtRate,
    orders: merchantOrders,
    withdrawals: merchantWithdrawals,
    payouts: merchantPayouts
  });
});

app.get("/api/merchant/webhooks", requireMerchant, (req, res) => {
  const m = req.merchant;
  const limit = Math.min(100, Math.max(1, Number(req.query.limit || 50)));
  const logs = state.webhookLogs
    .filter((l) => l.merchant_id === m.merchant_id || l.payload?.merchant_id === m.merchant_id)
    .slice(-limit)
    .reverse();
  return res.json({ ok: true, logs });
});

app.get("/api/admin/overview", requireAdmin, (_req, res) => {
  const merchantsList = Array.from(state.merchants.values()).map(sanitizeMerchantForAdmin);
  const ordersList = Array.from(state.orders.values()).sort(
    (a, b) => new Date(b.updated_at || b.created_at) - new Date(a.updated_at || a.created_at)
  );
  const withdrawalsList = Array.from(state.withdrawals.values()).sort(
    (a, b) => new Date(b.created_at) - new Date(a.created_at)
  );
  const bankPayoutsList = Array.from(state.bankPayouts.values()).sort(
    (a, b) => new Date(b.updated_at || b.created_at) - new Date(a.updated_at || a.created_at)
  );

  const totalBalance = Number(merchantsList.reduce((sum, m) => sum + Number(m.balance || 0), 0).toFixed(2));
  const paidVolume = Number(
    ordersList.filter((o) => o.status === "PAID").reduce((sum, o) => sum + Number(o.amount || 0), 0).toFixed(2)
  );
  const pendingUsdt = Number(
    withdrawalsList.filter((w) => w.status === "PENDING").reduce((sum, w) => sum + Number(w.amount_usdt || 0), 0).toFixed(4)
  );

  res.json({
    ok: true,
    usdt_rate: state.usdtRate,
    payment_slots: state.paymentSlots,
    stats: {
      merchantCount: merchantsList.length,
      orderCount: ordersList.length,
      creditedCount: state.creditedOrders.size,
      totalMerchantBalance: totalBalance,
      paidOrderVolume: paidVolume,
      pendingUsdtPayouts: pendingUsdt,
      bankPayoutCount: bankPayoutsList.length
    },
    merchants: merchantsList,
    orders: ordersList,
    withdrawals: withdrawalsList,
    bank_payouts: bankPayoutsList,
    logs: state.webhookLogs.slice(-50).reverse()
  });
});

app.post("/api/admin/payment-slots", requireAdmin, async (req, res) => {
  const incoming = Array.isArray(req.body?.slots) ? req.body.slots : [];
  state.paymentSlots = normalizeSlots(incoming);
  await saveStore();
  return res.json({ ok: true, payment_slots: state.paymentSlots });
});

app.post("/api/admin/settings/usdt-rate", requireAdmin, async (req, res) => {
  const rate = Number(req.body?.usdt_rate);
  if (!Number.isFinite(rate) || rate <= 0) {
    return res.status(400).json({ ok: false, error: "Valid INR per USDT rate required" });
  }
  state.usdtRate = Number(rate.toFixed(2));
  await saveStore();
  return res.json({ ok: true, usdt_rate: state.usdtRate });
});

app.post("/api/admin/merchants", requireAdmin, async (req, res) => {
  try {
    const name = String(req.body?.name || "").trim();
    const loginId = String(req.body?.login_id || "").trim().toLowerCase();
    const password = String(req.body?.password || "").trim() || crypto.randomBytes(6).toString("hex");
    const paymentMode = String(req.body?.payment_mode || "ROTATE_ALL").trim();
    const feePercent = Number(req.body?.fee_percent || 0);
    const webhookSecret =
      String(req.body?.webhook_secret || "").trim() ||
      GLOBAL_WEBHOOK_SECRET ||
      crypto.randomBytes(16).toString("hex");
    const callbackUrl = String(req.body?.callback_url || "").trim();
    const rawBalance = req.body?.balance;
    const parsedBalance =
      rawBalance === "" || rawBalance === undefined || rawBalance === null ? 0 : Number(rawBalance);

    if (!name) return res.status(400).json({ ok: false, error: "Merchant name is required" });
    if (!Number.isFinite(parsedBalance)) return res.status(400).json({ ok: false, error: "Initial balance must be a valid number" });
    if (!Number.isFinite(feePercent) || feePercent < 0 || feePercent >= 100) {
      return res.status(400).json({ ok: false, error: "Fee percent must be between 0 and 99" });
    }

    const merchantId = `MERCH_${Date.now().toString(36).toUpperCase()}`;
    const finalLoginId = loginId || `user_${merchantId.toLowerCase()}`;

    const duplicateLogin = Array.from(state.merchants.values()).some(
      (m) => String(m.login_id || "").toLowerCase() === finalLoginId
    );
    if (duplicateLogin) return res.status(400).json({ ok: false, error: "Login ID already exists" });

    const merchant = {
      merchant_id: merchantId,
      name,
      login_id: finalLoginId,
      password_hash: hashPassword(password),
      api_key: `np_live_${crypto.randomBytes(12).toString("hex")}`,
      webhook_secret: webhookSecret,
      callback_url: callbackUrl,
      payment_mode: paymentMode,
      fee_percent: Number(feePercent.toFixed(2)),
      balance: Number(parsedBalance.toFixed(2)),
      active: true,
      created_at: new Date().toISOString()
    };

    state.merchants.set(merchantId, merchant);
    await saveStore();
    return res.status(200).json({ ok: true, merchant: sanitizeMerchantForAdmin(merchant), generated_password: password });
  } catch (err) {
    console.error("Create merchant error:", err);
    return res.status(500).json({ ok: false, error: err.message || "Failed to create merchant" });
  }
});

app.patch("/api/admin/merchants/:merchantId", requireAdmin, async (req, res) => {
  const merchantId = String(req.params.merchantId || "").trim();
  const merchant = state.merchants.get(merchantId);
  if (!merchant) return res.status(404).json({ ok: false, error: "Merchant not found" });

  if (req.body?.callback_url !== undefined) {
    merchant.callback_url = String(req.body.callback_url || "").trim();
  }
  if (req.body?.webhook_secret !== undefined && String(req.body.webhook_secret).trim()) {
    merchant.webhook_secret = String(req.body.webhook_secret).trim();
  }
  if (req.body?.payment_mode !== undefined && String(req.body.payment_mode).trim()) {
    merchant.payment_mode = String(req.body.payment_mode).trim();
  }
  if (req.body?.fee_percent !== undefined && Number.isFinite(Number(req.body.fee_percent))) {
    merchant.fee_percent = Number(req.body.fee_percent);
  }
  if (req.body?.active !== undefined) {
    merchant.active = Boolean(req.body.active);
  }

  state.merchants.set(merchantId, merchant);
  await saveStore();
  return res.json({ ok: true, merchant: sanitizeMerchantForAdmin(merchant) });
});

app.post("/api/admin/withdrawals/:withdrawalId/mark-paid", requireAdmin, async (req, res) => {
  const id = String(req.params.withdrawalId || "").trim();
  const txHash = String(req.body?.tx_hash || "").trim();
  const w = state.withdrawals.get(id);
  if (!w) return res.status(404).json({ ok: false, error: "Withdrawal not found" });
  if (w.status !== "PENDING") return res.status(400).json({ ok: false, error: `Withdrawal is already ${w.status}` });
  w.status = "PAID";
  w.tx_hash = txHash;
  w.updated_at = new Date().toISOString();
  state.withdrawals.set(id, w);
  await saveStore();
  return res.json({ ok: true, withdrawal: w });
});

app.post("/api/admin/withdrawals/:withdrawalId/reject", requireAdmin, async (req, res) => {
  const id = String(req.params.withdrawalId || "").trim();
  const reason = String(req.body?.reason || "Rejected by admin").trim();
  const w = state.withdrawals.get(id);
  if (!w) return res.status(404).json({ ok: false, error: "Withdrawal not found" });
  if (w.status !== "PENDING") return res.status(400).json({ ok: false, error: `Withdrawal is already ${w.status}` });

  const m = state.merchants.get(w.merchant_id);
  if (m) m.balance = Number((Number(m.balance || 0) + Number(w.amount_inr || 0)).toFixed(2));
  w.status = "REJECTED";
  w.reject_reason = reason;
  w.updated_at = new Date().toISOString();
  state.withdrawals.set(id, w);
  await saveStore();
  return res.json({ ok: true, withdrawal: w, merchant_balance: m?.balance ?? null });
});

app.post("/api/admin/orders/:orderId/settle", requireAdmin, async (req, res) => {
  const orderId = String(req.params.orderId || "").trim();
  const utr = String(req.body?.utr || "").trim();
  const order = state.orders.get(orderId);
  if (!order) return res.status(404).json({ ok: false, error: "Order not found" });

  order.status = "PAID";
  if (utr) order.utr = utr;
  order.updated_at = new Date().toISOString();

  const merchant =
    state.merchants.get(order.merchant_id) ||
    state.merchants.get(defaultMerchant.merchant_id) ||
    defaultMerchant;

  creditOrderIfPaid(order, merchant);
  state.orders.set(orderId, order);
  await saveStore();

  const forwardResult = await forwardMerchantCallback(merchant, order);
  await recordWebhookLog({
    type: "admin_manual_settle",
    status: 200,
    ok: true,
    order_id: orderId,
    merchant_id: merchant.merchant_id,
    forward: forwardResult
  });

  return res.json({ ok: true, order, merchant_balance: merchant.balance, forward: forwardResult });
});

app.post("/api/admin/orders/force-settle", requireAdmin, async (req, res) => {
  const orderId = String(req.body?.order_id || "").trim();
  const utr = String(req.body?.utr || "").trim();
  const requestedMerchantId = String(req.body?.merchant_id || "").trim();
  if (!orderId) return res.status(400).json({ ok: false, error: "order_id required" });

  let order = state.orders.get(orderId);
  if (!order) {
    try {
      const resp = await fetch(`${GATEWAY_URL}/api/h2h/order/${encodeURIComponent(orderId)}`, {
        cache: "no-store"
      });
      const data = await resp.json().catch(() => null);
      const gw = data?.data;
      if (gw?.order_id) {
        const initialMerchantId = requestedMerchantId || gw.merchant_id || defaultMerchant.merchant_id;
        order = {
          order_id: gw.order_id,
          merchant_id: initialMerchantId,
          merchant_name: state.merchants.get(initialMerchantId)?.name || defaultMerchant.name,
          merchant_order_id: gw.merchant_order_id || gw.order_id,
          status: "PENDING",
          amount: Number(gw.amount || 0),
          utr: gw.utr || "",
          submitted_utr: gw.submitted_utr || "",
          credited: false,
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
          credited_at: null
        };
      }
    } catch (_) {}
  }

  if (!order) return res.status(404).json({ ok: false, error: "Order not found on webhook or gateway" });

  const merchantIdToUse = requestedMerchantId || order.merchant_id || defaultMerchant.merchant_id;
  const merchant = state.merchants.get(merchantIdToUse) || defaultMerchant;
  order.merchant_id = merchant.merchant_id;
  order.merchant_name = merchant.name;

  order.status = "PAID";
  if (utr) order.utr = utr;
  order.updated_at = new Date().toISOString();

  creditOrderIfPaid(order, merchant);
  state.orders.set(orderId, order);
  await saveStore();

  const forwardResult = await forwardMerchantCallback(merchant, order);
  await recordWebhookLog({
    type: "admin_force_settle",
    status: 200,
    ok: true,
    order_id: orderId,
    merchant_id: merchant.merchant_id,
    forward: forwardResult
  });

  return res.json({ ok: true, order, merchant_balance: merchant.balance, forward: forwardResult });
});

app.post("/api/admin/orders/:orderId/replay", requireAdmin, async (req, res) => {
  const orderId = String(req.params.orderId || "").trim();
  const order = state.orders.get(orderId);
  if (!order) return res.status(404).json({ ok: false, error: "Order not found" });

  const merchant =
    state.merchants.get(order.merchant_id) ||
    state.merchants.get(defaultMerchant.merchant_id) ||
    defaultMerchant;

  const forwardResult = await forwardMerchantCallback(merchant, order);
  await recordWebhookLog({
    type: "admin_webhook_replay",
    status: 200,
    ok: true,
    order_id: orderId,
    merchant_id: merchant.merchant_id,
    forward: forwardResult
  });

  return res.json({ ok: true, order, forward: forwardResult });
});

app.get("/api/order-status/:orderId", (req, res) => {
  const record = state.orders.get(req.params.orderId) || null;
  const merchant =
    (record && state.merchants.get(record.merchant_id)) ||
    state.merchants.get(defaultMerchant.merchant_id) ||
    defaultMerchant;

  res.json({ ok: true, order: record, balance: merchant ? merchant.balance : 0 });
});

app.get("/merchant", (_req, res) => {
  res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NovoPay Merchant Portal — Read-Only Ledger</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0b0f17; color: #e2e8f0; }
    header { background: #121826; border-bottom: 1px solid #1e293b; padding: 14px 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
    h1 { margin: 0; font-size: 17px; color: #fff; }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 20px; }
    .card { background: #121826; border: 1px solid #1e293b; border-radius: 14px; padding: 16px; margin-bottom: 16px; }
    .grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 16px; }
    .label { font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }
    .val { font-size: 22px; font-weight: 700; color: #34d399; margin-top: 6px; font-variant-numeric: tabular-nums; }
    input { width: 100%; padding: 9px 11px; margin-top: 4px; margin-bottom: 10px; border-radius: 8px; border: 1px solid #334155; background: #0b0f17; color: #fff; font-size: 13px; }
    button { padding: 7px 12px; border: 0; border-radius: 8px; background: #2563eb; color: #fff; font-weight: 600; font-size: 12px; cursor: pointer; }
    button.ghost { background: #1e293b; border: 1px solid #334155; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid #1e293b; }
    th { color: #94a3b8; }
    .mono { font-family: ui-monospace, monospace; font-size: 12px; }
    .trunc { max-width: 190px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; vertical-align: bottom; }
    .badge { padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
    .paid, .success, .settled { background: rgba(16,185,129,.18); color: #34d399; }
    .pending, .processing { background: rgba(245,158,11,.18); color: #fbbf24; }
    .rejected, .failed, .reversed { background: rgba(244,63,94,.18); color: #fb7185; }
    .row-flex { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
    .table-wrap { overflow-x: auto; }
  </style>
</head>
<body>
  <header>
    <div class="row-flex">
      <h1>NovoPay Merchant Portal</h1>
      <span class="badge pending">READ-ONLY API LEDGER</span>
    </div>
    <div id="authBar" class="row-flex"></div>
  </header>

  <div class="wrap">
    <div id="loginBox" class="card" style="max-width:400px; margin:24px auto;">
      <h2 style="margin:0 0 12px;">Merchant Sign In</h2>
      <label class="label">Login ID</label>
      <input id="loginId" type="text" placeholder="Enter your Merchant Login ID" />
      <label class="label">Password</label>
      <input id="loginPass" type="password" placeholder="Enter your password" />
      <button id="loginBtn" type="button" style="width:100%; padding:10px;">Sign In</button>
      <div id="loginMsg" class="mono" style="margin-top:8px; color:#fb7185;"></div>
    </div>

    <div id="dashBox" style="display:none;">
      <div class="grid-3">
        <div class="card"><div class="label">Available INR Balance</div><div class="val" id="mBal">₹0.00</div></div>
        <div class="card"><div class="label">Settlement Rate</div><div class="val" id="mRate" style="color:#38bdf8;">₹94.00 / USDT</div></div>
        <div class="card"><div class="label">Estimated USDT Value</div><div class="val" id="mUsdtEst" style="color:#fbbf24;">0.0000 USDT</div></div>
      </div>

      <div class="card">
        <h2 style="margin:0 0 12px; font-size:15px;">Integration Keys (Orders Created via API Only)</h2>
        <div class="row-flex" style="gap:24px;">
          <div>
            <div class="label">Merchant ID</div>
            <div class="row-flex" style="margin-top:4px;">
              <span class="mono" id="mId"></span>
              <button class="ghost" type="button" onclick="copyText('mId')">Copy</button>
            </div>
          </div>
          <div>
            <div class="label">API Key</div>
            <div class="row-flex" style="margin-top:4px;">
              <span class="mono trunc" id="mApiKey"></span>
              <button class="ghost" type="button" id="toggleKeyBtn">Reveal</button>
              <button class="ghost" type="button" onclick="copyFullKey()">Copy</button>
            </div>
          </div>
          <div><div class="label">Option Mode</div><div class="mono" id="mMode" style="margin-top:6px;"></div></div>
          <div><div class="label">Fee</div><div class="mono" id="mFee" style="margin-top:6px;"></div></div>
        </div>
      </div>

      <div class="card">
        <div class="row-flex" style="justify-content:space-between; margin-bottom:10px;">
          <h2 style="margin:0; font-size:15px;">Orders &amp; UTR Ledger</h2>
          <input id="ordSearch" type="text" placeholder="Search Order ID or UTR..." style="max-width:260px; margin:0;" />
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Order ID</th><th>Amount</th><th>UTR</th><th>Status</th></tr></thead>
            <tbody id="ordBody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="row-flex" style="justify-content:space-between; margin-bottom:10px;">
          <h2 style="margin:0; font-size:15px;">Bank Payouts</h2>
          <input id="poSearch" type="text" placeholder="Search Payout ID, Account, IFSC, UTR..." style="max-width:300px; margin:0;" />
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Payout ID</th><th>Account / IFSC</th><th>Amount</th><th>UTR</th><th>Status</th></tr></thead>
            <tbody id="poBody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h2 style="margin:0 0 10px; font-size:15px;">Webhook Delivery Logs</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>Order / Payout ID</th><th>HTTP</th><th>Result</th></tr></thead>
            <tbody id="whBody"></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>

  <script>
    const TOKEN_KEY = "novopay_merchant_token";
    let realApiKey = "";
    let keyRevealed = false;
    let allOrders = [];
    let allPayouts = [];

    function getToken() { return localStorage.getItem(TOKEN_KEY) || ""; }
    function setToken(t) { if (t) localStorage.setItem(TOKEN_KEY, t); else localStorage.removeItem(TOKEN_KEY); }
    function maskKey(k) { return k ? k.slice(0, 11) + "••••••••" + k.slice(-4) : ""; }
    function renderKey() {
      document.getElementById("mApiKey").textContent = keyRevealed ? realApiKey : maskKey(realApiKey);
      document.getElementById("toggleKeyBtn").textContent = keyRevealed ? "Hide" : "Reveal";
    }
    function copyText(id) { navigator.clipboard?.writeText(document.getElementById(id).textContent || ""); }
    function copyFullKey() { navigator.clipboard?.writeText(realApiKey || ""); }

    function renderOrders() {
      const q = (document.getElementById("ordSearch").value || "").trim().toLowerCase();
      const filtered = allOrders.filter(o =>
        !q ||
        String(o.order_id || "").toLowerCase().includes(q) ||
        String(o.utr || o.submitted_utr || "").toLowerCase().includes(q)
      );
      document.getElementById("ordBody").innerHTML = filtered.length
        ? filtered.map(o =>
            '<tr><td class="mono">' + o.order_id + '</td><td>₹' + Number(o.amount || 0).toFixed(2) +
            '</td><td class="mono">' + (o.utr || o.submitted_utr || "-") +
            '</td><td><span class="badge ' + String(o.status || '').toLowerCase() + '">' + o.status + '</span></td></tr>'
          ).join("")
        : '<tr><td colspan="4">No orders matching filter.</td></tr>';
    }

    function renderPayouts() {
      const q = (document.getElementById("poSearch").value || "").trim().toLowerCase();
      const filtered = allPayouts.filter(p =>
        !q ||
        String(p.payout_id || "").toLowerCase().includes(q) ||
        String(p.merchant_order_no || "").toLowerCase().includes(q) ||
        String(p.account_number || "").toLowerCase().includes(q) ||
        String(p.account_code || "").toLowerCase().includes(q) ||
        String(p.utr || "").toLowerCase().includes(q)
      );
      document.getElementById("poBody").innerHTML = filtered.length
        ? filtered.map(p => {
            const st = String(p.status || "PENDING").toUpperCase();
            return '<tr>' +
              '<td class="mono">' + p.payout_id + (p.merchant_order_no ? '<br/><span style="color:#94a3b8;">' + p.merchant_order_no + '</span>' : '') + '</td>' +
              '<td class="mono">' + (p.account_number || "-") + '<br/><span style="color:#38bdf8;">' + (p.account_code || "-") + '</span></td>' +
              '<td>₹' + Number(p.amount || 0).toFixed(2) + '</td>' +
              '<td class="mono">' + (p.utr || "-") + '</td>' +
              '<td><span class="badge ' + st.toLowerCase() + '">' + st + '</span></td>' +
            '</tr>';
          }).join("")
        : '<tr><td colspan="5">No bank payouts for this merchant yet.</td></tr>';
    }

    async function loadDashboard() {
      const token = getToken();
      if (!token) {
        document.getElementById("loginBox").style.display = "block";
        document.getElementById("dashBox").style.display = "none";
        document.getElementById("authBar").innerHTML = "";
        return;
      }

      const [dashRes, whRes] = await Promise.all([
        fetch("/api/merchant/dashboard", { headers: { "x-merchant-token": token } }),
        fetch("/api/merchant/webhooks?limit=30", { headers: { "x-merchant-token": token } })
      ]);
      if (!dashRes.ok) { setToken(""); return loadDashboard(); }

      const data = await dashRes.json();
      const whData = whRes.ok ? await whRes.json() : { logs: [] };
      const m = data.merchant;
      const rate = Number(data.usdt_rate || 94);
      realApiKey = m.api_key || "";
      allOrders = data.orders || [];
      allPayouts = data.payouts || [];

      document.getElementById("loginBox").style.display = "none";
      document.getElementById("dashBox").style.display = "block";
      document.getElementById("authBar").innerHTML =
        '<span class="mono">' + m.name + '</span><button class="ghost" id="logoutBtn" type="button">Logout</button>';
      document.getElementById("logoutBtn").addEventListener("click", () => { setToken(""); loadDashboard(); });

      const bal = Number(m.balance || 0);
      document.getElementById("mBal").textContent = "₹" + bal.toFixed(2);
      document.getElementById("mRate").textContent = "₹" + rate.toFixed(2) + " / USDT";
      document.getElementById("mUsdtEst").textContent = (bal / rate).toFixed(4) + " USDT";
      document.getElementById("mId").textContent = m.merchant_id;
      document.getElementById("mMode").textContent = m.payment_mode || "ROTATE_ALL";
      document.getElementById("mFee").textContent = Number(m.fee_percent || 0) + "%";
      renderKey();
      renderOrders();
      renderPayouts();

      document.getElementById("whBody").innerHTML = (whData.logs || []).length
        ? whData.logs.map(l =>
            '<tr><td class="mono">' + new Date(l.timestamp).toLocaleTimeString() + '</td>' +
            '<td class="mono">' + (l.order_id || l.payout_id || "-") + '</td>' +
            '<td><span class="badge ' + (l.ok ? 'paid' : 'failed') + '">' + l.status + '</span></td>' +
            '<td class="mono">' + (l.error || l.payout_status || (l.newly_credited ? 'Credited' : 'Recorded')) + '</td></tr>'
          ).join("")
        : '<tr><td colspan="4">No webhook logs yet.</td></tr>';
    }

    document.getElementById("toggleKeyBtn").addEventListener("click", () => { keyRevealed = !keyRevealed; renderKey(); });
    document.getElementById("ordSearch").addEventListener("input", renderOrders);
    document.getElementById("poSearch").addEventListener("input", renderPayouts);
    document.getElementById("loginBtn").addEventListener("click", async () => {
      const login_id = document.getElementById("loginId").value.trim();
      const password = document.getElementById("loginPass").value;
      const res = await fetch("/api/merchant/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ login_id, password })
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        document.getElementById("loginMsg").textContent = data.error || "Login failed";
        return;
      }
      document.getElementById("loginMsg").textContent = "";
      setToken(data.token);
      await loadDashboard();
    });

    loadDashboard();
  </script>
</body>
</html>`);
});

app.get("/admin", (_req, res) => {
  res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NovoPay Admin — 5 UPI/QR Options, Payouts &amp; Merchants</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0b0f17; color: #e2e8f0; }
    header { background: #121826; border-bottom: 1px solid #1e293b; padding: 14px 20px; display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center; }
    h1 { margin: 0; font-size: 18px; color: #fff; }
    .container { max-width: 1240px; margin: 0 auto; padding: 20px; }
    .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .card { background: #121826; border: 1px solid #1e293b; border-radius: 14px; padding: 16px; margin-bottom: 18px; }
    .label { font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }
    .val { font-size: 22px; font-weight: 700; color: #f8fafc; margin-top: 6px; font-variant-numeric: tabular-nums; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 18px; }
    .slot-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
    .slot-card { background: #0b0f17; border: 1px solid #1e293b; border-radius: 12px; padding: 12px; }
    h2 { margin: 0 0 12px; font-size: 15px; color: #fff; }
    input, select { width: 100%; padding: 8px 10px; margin-top: 4px; margin-bottom: 8px; border-radius: 8px; border: 1px solid #334155; background: #0b0f17; color: #f8fafc; font-size: 13px; }
    button { padding: 8px 12px; border: 0; border-radius: 8px; background: #10b981; color: #052e16; font-weight: 700; font-size: 13px; cursor: pointer; }
    button.secondary { background: #2563eb; color: #fff; }
    button.ghost { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid #1e293b; vertical-align: top; }
    th { color: #94a3b8; font-weight: 600; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
    .paid, .success { background: rgba(16, 185, 129, 0.18); color: #34d399; }
    .pending, .processing { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
    .failed, .reversed, .rejected { background: rgba(244, 63, 94, 0.18); color: #fb7185; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .trunc { max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; }
    .table-wrap { overflow-x: auto; }
    pre { margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #cbd5e1; max-height: 260px; overflow: auto; }
  </style>
</head>
<body>
  <header>
    <h1>NovoPay Admin — 5 UPI/QR Options, Payouts &amp; Merchants</h1>
    <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
      <a href="/merchant" style="color:#38bdf8; font-size:13px; text-decoration:none; margin-right:6px;">Open Merchant Portal →</a>
      <input id="adminKeyInput" type="password" placeholder="Admin Passkey (if set)" style="width:180px; margin:0;" />
      <button id="refreshBtn" type="button" class="ghost">Refresh</button>
    </div>
  </header>

  <div class="container">
    <div class="grid-4">
      <div class="card"><div class="label">Total Merchant Balance</div><div class="val" id="statBalance">₹0.00</div></div>
      <div class="card"><div class="label">Pending USDT Payouts</div><div class="val" id="statPendingUsdt" style="color:#fbbf24;">0.0000</div></div>
      <div class="card"><div class="label">Paid Order Volume</div><div class="val" id="statVolume">₹0.00</div></div>
      <div class="card"><div class="label">Active Merchants</div><div class="val" id="statMerchants">0</div></div>
    </div>

    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
        <h2 style="margin:0;">Bank Payout (Account No + IFSC)</h2>
        <div style="display:flex; gap:8px; align-items:center;">
          <span class="mono" id="gwBalanceBox" style="color:#38bdf8;">Gateway Balance: —</span>
          <button id="checkGwBalBtn" type="button" class="ghost">Check Gateway Balance</button>
        </div>
      </div>
      <div class="grid-2" style="margin-bottom:0;">
        <div>
          <input id="poMerchantId" type="text" placeholder="Merchant ID (default MERCH_DEFAULT)" value="MERCH_DEFAULT" />
          <input id="poName" type="text" placeholder="Beneficiary Name" />
          <input id="poAccount" type="text" placeholder="Bank Account Number (9-18 digits)" />
          <input id="poIfsc" type="text" placeholder="IFSC Code (e.g. HDFC0000123)" style="text-transform:uppercase;" />
          <input id="poAmount" type="number" step="0.01" min="1" placeholder="Amount in INR (e.g. 500.00)" />
          <input id="poDesc" type="text" placeholder="Remarks / Description (optional)" />
          <button id="sendPayoutBtn" type="button">Send Bank Payout</button>
          <div id="poMsg" class="mono" style="margin-top:8px;"></div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Payout</th><th>Account / IFSC</th><th>Amount</th><th>Status / UTR</th><th>Action</th></tr></thead>
            <tbody id="payoutsBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>5 UPI ID &amp; QR Options (Shared Across Merchants, Dynamic Amount QR)</h2>
      <div id="slotsGrid" class="slot-grid"></div>
      <div style="margin-top:12px; display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
        <button id="saveSlotsBtn" type="button" class="secondary">Save All 5 UPI / QR Options</button>
        <span id="slotsMsg" class="mono" style="color:#34d399;"></span>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2>Create Merchant &amp; Choose UPI Option Mode</h2>
        <input id="mName" type="text" placeholder="Merchant / Game Name (e.g. Happy)" />
        <input id="mLoginId" type="text" placeholder="Merchant Login ID" />
        <input id="mPassword" type="text" placeholder="Merchant Password (leave blank to auto-generate)" />
        <label class="label">Payment Option Assignment</label>
        <select id="mPaymentMode">
          <option value="ROTATE_ALL">Rotate Across All Active Options (1-5)</option>
          <option value="SLOT_1">Use Option 1</option>
          <option value="SLOT_2">Use Option 2</option>
          <option value="SLOT_3">Use Option 3</option>
          <option value="SLOT_4">Use Option 4</option>
          <option value="SLOT_5">Use Option 5</option>
        </select>
        <input id="mFee" type="number" step="0.1" placeholder="Fee % (e.g. 2 for 2%, default 0)" />
        <input id="mCallback" type="text" placeholder="Optional Merchant Callback URL (https://...)" />
        <input id="mBalance" type="number" step="0.01" placeholder="Initial Balance (e.g. 0)" />
        <button id="addMerchantBtn" type="button">+ Add Merchant</button>
        <div id="mMsg" class="mono" style="margin-top:8px; color:#34d399;"></div>
      </div>

      <div class="card">
        <h2>USDT Rate &amp; Merchants</h2>
        <div style="display:flex; gap:8px; align-items:center; margin-bottom:14px;">
          <input id="rateInput" type="number" step="0.01" placeholder="INR per 1 USDT" style="margin:0; max-width:180px;" />
          <button id="saveRateBtn" type="button" class="secondary">Update Rate</button>
          <span id="rateMsg" class="mono" style="color:#34d399;"></span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Merchant</th><th>Option Mode</th><th>Balance / API Key</th></tr></thead>
            <tbody id="merchantsBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Orders &amp; Settlements</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Order</th><th>Merchant</th><th>Amount</th><th>UTR</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody id="ordersBody"></tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
        <h2 style="margin:0;">Recent Webhook &amp; Admin Activity</h2>
        <select id="logFilter" style="width:170px; margin:0;">
          <option value="ALL">All Logs</option>
          <option value="401">401 Sig Failures</option>
          <option value="200">200 OK</option>
        </select>
      </div>
      <pre id="logsBox">Loading...</pre>
    </div>
  </div>

  <script>
    const adminKeyEl = document.getElementById("adminKeyInput");
    let currentSlots = [];
    let allLogs = [];

    function headers(extra = {}) {
      const h = { "Content-Type": "application/json", ...extra };
      if (adminKeyEl.value.trim()) h["x-admin-key"] = adminKeyEl.value.trim();
      return h;
    }

    function renderLogs() {
      const f = document.getElementById("logFilter").value;
      const list = allLogs.filter(l => f === "ALL" ? true : String(l.status) === f);
      document.getElementById("logsBox").textContent = JSON.stringify(list, null, 2);
    }

    function renderSlots() {
      const grid = document.getElementById("slotsGrid");
      grid.innerHTML = currentSlots.map((s, idx) =>
        '<div class="slot-card">' +
          '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">' +
            '<strong>' + s.slot_id + '</strong>' +
            '<label style="font-size:12px; display:flex; align-items:center; gap:4px; margin:0;">' +
              '<input type="checkbox" data-idx="' + idx + '" class="slot-active" ' + (s.active ? "checked" : "") + ' style="width:auto; margin:0;" /> Active' +
            '</label>' +
          '</div>' +
          '<label class="label">Option Type</label>' +
          '<select data-idx="' + idx + '" class="slot-type">' +
            '<option value="DYNAMIC_QR" ' + (s.type === "DYNAMIC_QR" ? "selected" : "") + '>DYNAMIC_QR</option>' +
            '<option value="INTENT_QR" ' + (s.type === "INTENT_QR" ? "selected" : "") + '>INTENT_QR</option>' +
            '<option value="STATIC_QR" ' + (s.type === "STATIC_QR" ? "selected" : "") + '>STATIC_QR</option>' +
          '</select>' +
          '<label class="label">UPI ID</label>' +
          '<input type="text" data-idx="' + idx + '" class="slot-upi" value="' + (s.upi_id || "").replace(/"/g, "&quot;") + '" />' +
          '<label class="label">QR Image URL</label>' +
          '<input type="text" data-idx="' + idx + '" class="slot-qr" value="' + (s.qr_url || "").replace(/"/g, "&quot;") + '" />' +
        '</div>'
      ).join("");
    }

    function collectSlotsFromDom() {
      return currentSlots.map((s, idx) => {
        const active = document.querySelector('.slot-active[data-idx="' + idx + '"]')?.checked || false;
        const type = document.querySelector('.slot-type[data-idx="' + idx + '"]')?.value || "DYNAMIC_QR";
        const upi_id = (document.querySelector('.slot-upi[data-idx="' + idx + '"]')?.value || "").trim();
        const qr_url = (document.querySelector('.slot-qr[data-idx="' + idx + '"]')?.value || "").trim();
        return { ...s, active: active && Boolean(upi_id || qr_url), type, upi_id, qr_url };
      });
    }

    function renderPayouts(list) {
      const body = document.getElementById("payoutsBody");
      if (!Array.isArray(list) || !list.length) {
        body.innerHTML = '<tr><td colspan="5">No bank payouts yet.</td></tr>';
        return;
      }
      body.innerHTML = list.map(p => {
        const st = String(p.status || "PENDING").toUpperCase();
        const cls = st === "SUCCESS" ? "success" : (st === "FAILED" || st === "REVERSED" ? "failed" : "pending");
        return '<tr>' +
          '<td><strong class="mono">' + p.payout_id + '</strong><br/><span class="mono" style="color:#94a3b8;">' + (p.merchant_id || "MERCH_DEFAULT") + '</span></td>' +
          '<td class="mono">' + (p.account_number || "") + '<br/><span style="color:#38bdf8;">' + (p.account_code || "") + '</span></td>' +
          '<td><strong>₹' + Number(p.amount || 0).toFixed(2) + '</strong></td>' +
          '<td><span class="badge ' + cls + '">' + st + '</span>' + (p.utr ? '<br/><span class="mono">UTR: ' + p.utr + '</span>' : '') + '</td>' +
          '<td><button type="button" class="ghost" onclick="refreshPayout(\\'' + p.payout_id + '\\')">Refresh</button></td>' +
        '</tr>';
      }).join("");
    }

    async function loadOverview() {
      const res = await fetch("/api/admin/overview", { headers: headers() });
      const data = await res.json();
      if (!res.ok || !data.ok) return;

      currentSlots = data.payment_slots || [];
      allLogs = data.logs || [];
      renderSlots();
      renderPayouts(data.bank_payouts || []);
      renderLogs();

      document.getElementById("rateInput").value = data.usdt_rate || 94;
      document.getElementById("statBalance").textContent = "₹" + Number(data.stats.totalMerchantBalance || 0).toFixed(2);
      document.getElementById("statPendingUsdt").textContent = Number(data.stats.pendingUsdtPayouts || 0).toFixed(4) + " USDT";
      document.getElementById("statVolume").textContent = "₹" + Number(data.stats.paidOrderVolume || 0).toFixed(2);
      document.getElementById("statMerchants").textContent = data.stats.merchantCount || 0;

      document.getElementById("merchantsBody").innerHTML = (data.merchants || []).map(m =>
        '<tr><td><strong>' + m.name + '</strong><br/><span class="mono" style="color:#94a3b8;">' + m.merchant_id + '</span></td>' +
        '<td class="mono">' + (m.payment_mode || "ROTATE_ALL") + '</td>' +
        '<td><strong>₹' + Number(m.balance || 0).toFixed(2) + '</strong><br/><span class="mono trunc" style="color:#94a3b8;" title="' + m.api_key + '">' + m.api_key + '</span></td></tr>'
      ).join("");

      document.getElementById("ordersBody").innerHTML = (data.orders || []).map(o => {
        const st = String(o.status || "PENDING").toUpperCase();
        return '<tr><td class="mono">' + o.order_id + '</td><td>' + (o.merchant_name || o.merchant_id) + '</td>' +
          '<td>₹' + Number(o.amount || 0).toFixed(2) + '</td><td class="mono">' + (o.utr || o.submitted_utr || "-") + '</td>' +
          '<td><span class="badge ' + (st === "PAID" ? "paid" : "pending") + '">' + st + '</span></td>' +
          '<td>' + (st !== "PAID" ? '<button type="button" onclick="settleOrder(\\'' + o.order_id + '\\')">Mark PAID</button>' : 'Settled') + '</td></tr>';
      }).join("");
    }

    document.getElementById("logFilter").addEventListener("change", renderLogs);
    document.getElementById("checkGwBalBtn").addEventListener("click", async () => {
      const box = document.getElementById("gwBalanceBox");
      box.textContent = "Gateway Balance: Checking...";
      const res = await fetch("/api/admin/payout-balance", { headers: headers() });
      const data = await res.json();
      box.textContent = (res.ok && data.ok && data.balance)
        ? "Available: ₹" + (data.balance.available_balance ?? "0.00") + " | Frozen: ₹" + (data.balance.frozen_amount ?? "0.00")
        : "Balance error: " + (data.error || data.raw?.message || "Check gateway config");
    });

    document.getElementById("sendPayoutBtn").addEventListener("click", async () => {
      const msgEl = document.getElementById("poMsg");
      msgEl.style.color = "#94a3b8";
      msgEl.textContent = "Submitting payout...";
      const payload = {
        merchant_id: (document.getElementById("poMerchantId").value || "MERCH_DEFAULT").trim(),
        name: document.getElementById("poName").value.trim(),
        account_number: document.getElementById("poAccount").value.trim(),
        account_code: document.getElementById("poIfsc").value.trim().toUpperCase(),
        amount: document.getElementById("poAmount").value,
        description: document.getElementById("poDesc").value.trim()
      };
      const res = await fetch("/api/admin/payouts", { method: "POST", headers: headers(), body: JSON.stringify(payload) });
      const data = await res.json();
      if (!res.ok || !data.ok) { msgEl.style.color = "#fb7185"; msgEl.textContent = data.error || "Payout failed"; return; }
      msgEl.style.color = "#34d399";
      msgEl.textContent = "Created " + data.payout.payout_id + " (" + data.payout.status + ")";
      await loadOverview();
    });

    async function refreshPayout(payoutId) {
      const res = await fetch("/api/admin/payouts/" + encodeURIComponent(payoutId) + "/refresh", { headers: headers() });
      if (res.ok) await loadOverview();
    }

    document.getElementById("saveSlotsBtn").addEventListener("click", async () => {
      const slots = collectSlotsFromDom();
      const res = await fetch("/api/admin/payment-slots", { method: "POST", headers: headers(), body: JSON.stringify({ slots }) });
      const data = await res.json();
      const el = document.getElementById("slotsMsg");
      if (res.ok && data.ok) { currentSlots = data.payment_slots; renderSlots(); el.style.color = "#34d399"; el.textContent = "Saved 5 UPI/QR options."; }
      else { el.style.color = "#fb7185"; el.textContent = data.error || "Failed to save slots"; }
    });

    async function settleOrder(orderId) {
      const utr = prompt("Enter UTR (optional):") || "";
      const res = await fetch("/api/admin/orders/" + encodeURIComponent(orderId) + "/settle", {
        method: "POST", headers: headers(), body: JSON.stringify({ utr })
      });
      if (res.ok) await loadOverview();
    }

    document.getElementById("saveRateBtn").addEventListener("click", async () => {
      const usdt_rate = Number(document.getElementById("rateInput").value);
      const res = await fetch("/api/admin/settings/usdt-rate", { method: "POST", headers: headers(), body: JSON.stringify({ usdt_rate }) });
      const data = await res.json();
      document.getElementById("rateMsg").textContent = res.ok ? "Saved: ₹" + data.usdt_rate : (data.error || "Error");
      if (res.ok) await loadOverview();
    });

    document.getElementById("addMerchantBtn").addEventListener("click", async () => {
      const body = {
        name: document.getElementById("mName").value.trim(),
        login_id: document.getElementById("mLoginId").value.trim(),
        password: document.getElementById("mPassword").value,
        payment_mode: document.getElementById("mPaymentMode").value,
        fee_percent: document.getElementById("mFee").value,
        callback_url: document.getElementById("mCallback").value.trim(),
        balance: document.getElementById("mBalance").value
      };
      const res = await fetch("/api/admin/merchants", { method: "POST", headers: headers(), body: JSON.stringify(body) });
      const data = await res.json();
      const msgEl = document.getElementById("mMsg");
      if (!res.ok || !data.ok) { msgEl.style.color = "#fb7185"; msgEl.textContent = data.error || "Failed to create merchant"; return; }
      msgEl.style.color = "#34d399";
      msgEl.textContent = "Created " + data.merchant.merchant_id + " | API Key: " + data.merchant.api_key;
      await loadOverview();
    });

    document.getElementById("refreshBtn").addEventListener("click", loadOverview);
    loadOverview();
  </script>
</body>
</html>`);
});

initWebhookStorage()
  .then(() => {
    app.listen(PORT, () => {
      console.log("NovoPay webhook & merchant server running on port " + PORT);
    });
  })
  .catch((err) => {
    console.error("Webhook storage initialization failed:", err);
    process.exit(1);
  });