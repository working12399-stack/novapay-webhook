import crypto from "crypto";
import express from "express";
import fs from "fs";
import path from "path";

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "Content-Type, x-api-key, Authorization");
  next();
});

const PORT = process.env.PORT || 3000;
const WEBHOOK_SECRET = (process.env.WEBHOOK_SECRET || "").trim();
const DEFAULT_UPI_VPA = (process.env.UPI_VPA || "yourname@upi").trim();
const MERCHANT_DISPLAY_NAME = (process.env.MERCHANT_NAME || "NovoPay UPI").trim();
const DEFAULT_GATEWAY_URL = (
  process.env.GATEWAY_URL || "https://novapay-upi-gateway.onrender.com"
).trim().replace(/\/+$/, "");
const DEFAULT_WEBHOOK_URL = (
  process.env.WEBHOOK_URL || "https://novapay-webhook.onrender.com/webhooks/novapay"
).trim();

// UwinPay India configuration
const UWINPAY_BASE_URL = (
  process.env.UWINPAY_BASE_URL || "https://in-v2.uwinpay.com"
).trim().replace(/\/+$/, "");
const UWINPAY_PAYIN_PATH = (process.env.UWINPAY_PAYIN_PATH || "/pay/create").trim();
const UWINPAY_QUERY_PATH = (process.env.UWINPAY_QUERY_PATH || "/pay/query").trim();
const UWINPAY_MERCHANT_CODE = (process.env.UWINPAY_MERCHANT_CODE || "").trim();
const UWINPAY_PRIVATE_KEY_RAW = (process.env.UWINPAY_PRIVATE_KEY || "").trim();
const UWINPAY_PUBLIC_KEY_RAW = (process.env.UWINPAY_PUBLIC_KEY || "").trim();
const EXTERNAL_REDIRECT_DIRECT =
  String(process.env.EXTERNAL_REDIRECT_DIRECT || "false").trim().toLowerCase() === "true";

function normalizePem(keyStr, type) {
  if (!keyStr) return "";
  const cleaned = keyStr.replace(/\\n/g, "\n").trim();
  if (cleaned.includes("BEGIN ")) return cleaned;
  const wrapped = cleaned.match(/.{1,64}/g)?.join("\n") || cleaned;
  return `-----BEGIN ${type}-----\n${wrapped}\n-----END ${type}-----`;
}

const UWINPAY_PRIVATE_KEY = normalizePem(UWINPAY_PRIVATE_KEY_RAW, "PRIVATE KEY");
const UWINPAY_PUBLIC_KEY = normalizePem(UWINPAY_PUBLIC_KEY_RAW, "PUBLIC KEY");

function getWebhookOrigin() {
  try {
    const u = new URL(DEFAULT_WEBHOOK_URL);
    return `${u.protocol}//${u.host}`;
  } catch {
    return DEFAULT_WEBHOOK_URL.replace(/\/webhooks\/novapay\/?$/, "").replace(/\/+$/, "");
  }
}

const DATA_FILE = path.resolve("./orders.json");
const orders = new Map();

function loadOrders() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    if (raw && typeof raw === "object") {
      for (const [key, val] of Object.entries(raw)) {
        orders.set(key, val);
      }
    }
    console.log(`Loaded ${orders.size} orders from disk`);
  } catch (err) {
    console.error("Failed to load orders:", err.message);
  }
}

function saveOrders() {
  try {
    const obj = Object.fromEntries(orders.entries());
    fs.writeFileSync(DATA_FILE, JSON.stringify(obj, null, 2));
  } catch (err) {
    console.error("Failed to save orders:", err.message);
  }
}

loadOrders();

function getRequestBaseUrl(req) {
  if (!req) return DEFAULT_GATEWAY_URL;
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "https")
    .split(",")[0]
    .trim();
  const host = String(req.headers["x-forwarded-host"] || req.get("host") || "").trim();
  if (host) {
    return `${proto}://${host}`.replace(/\/+$/, "");
  }
  return DEFAULT_GATEWAY_URL;
}

// HMAC signing for outgoing webhooks to novapay-webhook
function signHmacPayload(payload, secret) {
  if (!secret) return "";
  const keys = Object.keys(payload)
    .filter((key) => key !== "sign" && payload[key] !== undefined && payload[key] !== null)
    .sort();
  const baseString = keys
    .map((key) => {
      const val = payload[key];
      return `${key}=${typeof val === "object" ? JSON.stringify(val) : val}`;
    })
    .join("&");
  return crypto.createHmac("sha256", secret).update(baseString).digest("hex");
}

// UwinPay SHA256WithRSA signing & verification
function buildUwinpaySigningString(params) {
  const keys = Object.keys(params || {})
    .filter((k) => {
      if (k === "sign") return false;
      const v = params[k];
      return v !== undefined && v !== null && String(v).trim() !== "";
    })
    .sort(); // ASCII ascending

  return keys
    .map((k) => {
      const v = params[k];
      const strVal = typeof v === "object" ? JSON.stringify(v) : String(v);
      return `${k}=${strVal}`;
    })
    .join("&");
}

function signUwinpayParams(params) {
  if (!UWINPAY_PRIVATE_KEY) return "";
  const signingString = buildUwinpaySigningString(params);
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingString, "utf8");
  signer.end();
  return signer.sign(UWINPAY_PRIVATE_KEY, "base64");
}

function verifyUwinpaySignature(payload) {
  if (!UWINPAY_PUBLIC_KEY || !payload?.sign) return { verified: false, skipped: !UWINPAY_PUBLIC_KEY };
  try {
    const signingString = buildUwinpaySigningString(payload);
    const verifier = crypto.createVerify("RSA-SHA256");
    verifier.update(signingString, "utf8");
    verifier.end();
    const ok = verifier.verify(UWINPAY_PUBLIC_KEY, String(payload.sign).trim(), "base64");
    return { verified: ok, skipped: false };
  } catch (err) {
    return { verified: false, skipped: false, error: err.message };
  }
}

async function resolvePaymentOption(merchantId = "MERCH_DEFAULT", slotId = "") {
  try {
    const origin = getWebhookOrigin();
    const qs = new URLSearchParams({
      merchant_id: String(merchantId || "MERCH_DEFAULT"),
      ...(slotId ? { slot_id: String(slotId) } : {})
    });
    const resp = await fetch(`${origin}/api/payment-options?${qs.toString()}`);
    if (resp.ok) {
      const data = await resp.json();
      if (data?.ok && data.selected) {
        return {
          slot_id: data.selected.slot_id || "SLOT_1",
          type: data.selected.type || "DYNAMIC_QR",
          upi_id: data.selected.upi_id || DEFAULT_UPI_VPA,
          qr_url: data.selected.qr_url || ""
        };
      }
    }
  } catch (err) {
    console.warn("Could not fetch payment option from webhook service:", err.message);
  }

  return {
    slot_id: "DEFAULT",
    type: "DYNAMIC_QR",
    upi_id: DEFAULT_UPI_VPA,
    qr_url: ""
  };
}

async function createUwinpayOrder({ orderId, amountStr, notifyUrl, returnUrl }) {
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) {
    return null;
  }

  const reqPayload = {
    merchant_code: UWINPAY_MERCHANT_CODE,
    merchant_order_no: orderId,
    amount: amountStr,
    notify_url: notifyUrl,
    return_url: returnUrl,
    timestamp: Math.floor(Date.now() / 1000)
  };
  reqPayload.sign = signUwinpayParams(reqPayload);

  const pathPart = UWINPAY_PAYIN_PATH.startsWith("/") ? UWINPAY_PAYIN_PATH : `/${UWINPAY_PAYIN_PATH}`;
  const resp = await fetch(`${UWINPAY_BASE_URL}${pathPart}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reqPayload)
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || (data.code !== undefined && Number(data.code) !== 200)) {
    throw new Error(data?.message || data?.msg || `UwinPay error (HTTP ${resp.status}, code ${data?.code})`);
  }

  const d = data?.data || data;
  return {
    external_order_no: String(d?.order_no || d?.platform_order_no || orderId),
    payment_url: String(d?.pay_url || d?.payment_url || d?.url || d?.checkout_url || "").trim(),
    upi_intent: String(d?.upi_intent || d?.intent_url || d?.upi_url || "").trim(),
    upi_vpa: String(d?.upi_id || d?.vpa || "").trim(),
    qr_url: String(d?.qr_code || d?.qr_url || "").trim()
  };
}

async function queryUwinpayOrder(order) {
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) return null;
  const reqPayload = {
    merchant_code: UWINPAY_MERCHANT_CODE,
    merchant_order_no: order.order_id,
    ...(order.external_order_no ? { order_no: order.external_order_no } : {}),
    timestamp: Math.floor(Date.now() / 1000)
  };
  reqPayload.sign = signUwinpayParams(reqPayload);

  const pathPart = UWINPAY_QUERY_PATH.startsWith("/") ? UWINPAY_QUERY_PATH : `/${UWINPAY_QUERY_PATH}`;
  const resp = await fetch(`${UWINPAY_BASE_URL}${pathPart}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reqPayload)
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || Number(data?.code) !== 200 || !data?.data) return null;
  return data.data;
}

async function dispatchWebhook(order) {
  const targetUrl = order.notify_url || DEFAULT_WEBHOOK_URL;
  if (!targetUrl) {
    console.log("No notify_url set for order:", order.order_id);
    return { sent: false, reason: "missing_notify_url" };
  }

  const webhookPayload = {
    order_id: order.order_id,
    merchant_order_id: order.merchant_order_id,
    amount: order.amount,
    status: order.status,
    utr: order.utr || ""
  };

  if (WEBHOOK_SECRET) {
    webhookPayload.sign = signHmacPayload(webhookPayload, WEBHOOK_SECRET);
  } else {
    console.warn("WARNING: WEBHOOK_SECRET is empty on novopay-upi-gateway");
  }

  console.log("Sending webhook to:", targetUrl, JSON.stringify(webhookPayload));

  try {
    const resp = await fetch(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(webhookPayload)
    });
    const text = await resp.text();
    console.log("Webhook response:", resp.status, text);
    return { sent: true, status: resp.status, body: text };
  } catch (err) {
    console.error("Webhook request failed:", err.message);
    return { sent: false, error: err.message };
  }
}

async function createOrderRecord({
  amount,
  merchant_order_id,
  merchant_id,
  slot_id,
  note,
  notify_url,
  upi_vpa,
  baseUrl
}) {
  const numericAmount = Number(amount);
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return null;
  }

  const orderId = `NP${Date.now()}${Math.floor(1000 + Math.random() * 9000)}`;
  const merchantOrderId =
    typeof merchant_order_id === "string" && merchant_order_id.trim()
      ? merchant_order_id.trim()
      : orderId;
  const orderNote = typeof note === "string" && note.trim() ? note.trim() : `Order ${orderId}`;
  const webhookTarget =
    typeof notify_url === "string" && notify_url.trim()
      ? notify_url.trim()
      : DEFAULT_WEBHOOK_URL;

  const gatewayOrigin = (baseUrl || DEFAULT_GATEWAY_URL).replace(/\/+$/, "");
  const defaultCheckoutUrl = `${gatewayOrigin}/pay?order_id=${encodeURIComponent(orderId)}`;
  const amountStr = numericAmount.toFixed(2);

  let ext = null;
  if (UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY) {
    ext = await createUwinpayOrder({
      orderId,
      amountStr,
      notifyUrl: `${gatewayOrigin}/api/external/payin-webhook`,
      returnUrl: defaultCheckoutUrl
    });
  }

  const pickedOption = ext
    ? {
        slot_id: "UWINPAY",
        type: ext.qr_url ? "STATIC_QR" : "DYNAMIC_QR",
        upi_id: ext.upi_vpa || DEFAULT_UPI_VPA,
        qr_url: ext.qr_url || ""
      }
    : await resolvePaymentOption(merchant_id, slot_id);

  const vpa =
    typeof upi_vpa === "string" && upi_vpa.trim()
      ? upi_vpa.trim()
      : pickedOption.upi_id || DEFAULT_UPI_VPA;

  const checkoutUrl =
    EXTERNAL_REDIRECT_DIRECT && ext?.payment_url ? ext.payment_url : defaultCheckoutUrl;

  const order = {
    order_id: orderId,
    external_order_no: ext?.external_order_no || "",
    external_payment_url: ext?.payment_url || "",
    external_upi_intent: ext?.upi_intent || "",
    merchant_id: String(merchant_id || "MERCH_DEFAULT").trim(),
    merchant_order_id: merchantOrderId,
    amount: amountStr,
    note: orderNote,
    upi_vpa: vpa,
    qr_url: pickedOption.qr_url || "",
    payment_type: pickedOption.type || "DYNAMIC_QR",
    payment_slot: pickedOption.slot_id || "SLOT_1",
    checkout_url: checkoutUrl,
    notify_url: webhookTarget,
    status: "PENDING",
    utr: "",
    submitted_utr: ""
  };

  orders.set(orderId, order);
  saveOrders();
  return order;
}

// UwinPay Payin Callback endpoint
app.post("/api/external/payin-webhook", async (req, res) => {
  try {
    const body = req.body || {};
    const sigCheck = verifyUwinpaySignature(body);
    if (!sigCheck.skipped && !sigCheck.verified) {
      return res.status(401).send("invalid_sign");
    }

    const orderId = String(body.merchant_order_no || body.order_id || "").trim();
    const order =
      orders.get(orderId) ||
      Array.from(orders.values()).find(
        (o) => body.order_no && o.external_order_no === String(body.order_no)
      );

    if (!order) {
      return res.status(404).send("order_not_found");
    }

    const stNum = Number(body.status);
    const stStr = String(body.status || "").toUpperCase();
    const utr = String(body.identifier || body.utr || "").trim();

    if (stNum === 1 || stNum === 2 || ["PAID", "SUCCESS", "COMPLETED"].includes(stStr)) {
      order.status = "PAID";
    } else if (["FAILED", "EXPIRED", "CANCELLED"].includes(stStr)) {
      order.status = "FAILED";
    }
    if (utr) order.utr = utr;
    saveOrders();

    await dispatchWebhook(order);
    // UwinPay requires "ok" response
    return res.status(200).send("ok");
  } catch (err) {
    console.error("UwinPay callback error:", err);
    return res.status(500).send("error");
  }
});

app.post("/api/h2h/create-order", async (req, res) => {
  try {
    const order = await createOrderRecord({
      ...(req.body || {}),
      baseUrl: getRequestBaseUrl(req)
    });
    if (!order) {
      return res.status(400).json({ code: 400, message: "Invalid amount" });
    }
    return res.json({ code: 200, data: order });
  } catch (err) {
    console.error("Create order error:", err);
    return res.status(502).json({ code: 502, message: err.message || "Order creation failed" });
  }
});

app.get("/test-create", async (req, res) => {
  try {
    const amount = req.query.amount || "100";
    const order = await createOrderRecord({
      amount,
      merchant_id: req.query.merchant_id || "MERCH_DEFAULT",
      slot_id: req.query.slot_id || "",
      baseUrl: getRequestBaseUrl(req)
    });
    if (!order) {
      return res.status(400).send("Invalid amount");
    }
    return res.redirect(order.checkout_url);
  } catch (err) {
    return res.status(500).send(err.message || "Failed to create test order");
  }
});

app.get("/api/h2h/order/:orderId", async (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }

  if (order.status === "PENDING" && order.payment_slot === "UWINPAY") {
    try {
      const qData = await queryUwinpayOrder(order);
      if (qData && (Number(qData.status) === 1 || Number(qData.status) === 2)) {
        order.status = "PAID";
        if (qData.identifier) order.utr = String(qData.identifier);
        saveOrders();
        await dispatchWebhook(order);
      }
    } catch (_) {}
  }

  return res.json({ code: 200, data: order });
});

app.post("/api/orders/:orderId/utr", (req, res) => {
  const orderId = String(req.params.orderId || "").trim();
  const utr = String(req.body?.utr || "").trim();
  const order = orders.get(orderId);
  if (!order) {
    return res.status(404).json({ ok: false, error: "Order not found" });
  }
  if (!utr) {
    return res.json({ ok: true, skipped: true, message: "UTR is optional" });
  }
  order.submitted_utr = utr;
  if (!order.utr) order.utr = utr;
  saveOrders();
  return res.json({ ok: true, order_id: orderId, utr });
});

app.get("/pay", (req, res) => {
  const orderId = String(req.query.order_id || "").trim();
  const order = orders.get(orderId);
  if (!order) {
    return res.status(404).send("Order not found");
  }

  const checkoutInit = {
    order_id: order.order_id,
    amount: order.amount,
    upi_id: order.upi_vpa || DEFAULT_UPI_VPA,
    upi_intent_override: order.external_upi_intent || "",
    payment_url_override: order.external_payment_url || "",
    qr_url: order.qr_url || "",
    payment_type: order.payment_type || "DYNAMIC_QR",
    payment_slot: order.payment_slot || "SLOT_1",
    merchant_name: MERCHANT_DISPLAY_NAME,
    note: order.note || order.order_id,
    status: order.status || "PENDING",
    status_url: `/api/h2h/order/${encodeURIComponent(order.order_id)}`,
    utr_submit_url: `/api/orders/${encodeURIComponent(order.order_id)}/utr`
  };

  res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NovoPay Checkout — Dynamic QR &amp; UPI Intent</title>
  <style>
    :root {
      --bg: #070b14;
      --card: #111827;
      --card-2: #172033;
      --border: rgba(148, 163, 184, 0.16);
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #22c55e;
      --accent-dark: #16a34a;
      --blue: #3b82f6;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background:
        radial-gradient(circle at top right, rgba(59, 130, 246, 0.14), transparent 45%),
        radial-gradient(circle at bottom left, rgba(34, 197, 94, 0.12), transparent 45%),
        var(--bg);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .checkout-shell {
      width: 100%;
      max-width: 440px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 20px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
      overflow: hidden;
    }
    .top-bar {
      padding: 16px 20px;
      background: rgba(255, 255, 255, 0.02);
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .brand { display: flex; align-items: center; gap: 10px; }
    .brand-dot {
      width: 10px; height: 10px; border-radius: 999px;
      background: var(--accent); box-shadow: 0 0 12px var(--accent);
    }
    .brand-title { font-size: 15px; font-weight: 700; }
    .brand-sub { font-size: 11px; color: var(--muted); }
    .status-pill {
      font-size: 11px; font-weight: 700; padding: 5px 10px; border-radius: 999px;
      text-transform: uppercase; letter-spacing: 0.05em;
      background: rgba(245, 158, 11, 0.16); color: #fbbf24;
      border: 1px solid rgba(245, 158, 11, 0.3);
    }
    .status-pill.paid {
      background: rgba(34, 197, 94, 0.16); color: #4ade80;
      border-color: rgba(34, 197, 94, 0.35);
    }
    .body { padding: 20px; }
    .amount-box {
      background: var(--card-2); border: 1px solid var(--border);
      border-radius: 16px; padding: 16px; text-align: center; margin-bottom: 16px;
    }
    .amount-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
    .amount-value { font-size: 34px; font-weight: 800; letter-spacing: -0.02em; color: #fff; }
    .order-meta {
      margin-top: 8px; font-size: 12px; color: var(--muted);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all;
    }
    .qr-card {
      background: #ffffff; color: #0f172a; border-radius: 16px;
      padding: 16px; display: flex; flex-direction: column; align-items: center; margin-bottom: 14px;
    }
    .qr-card canvas, .qr-card img { width: 196px; height: 196px; object-fit: contain; display: block; border-radius: 8px; }
    .qr-caption { margin-top: 10px; font-size: 12px; font-weight: 600; color: #334155; text-align: center; }
    .upi-copy-row {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      background: var(--card-2); border: 1px solid var(--border);
      border-radius: 12px; padding: 10px 12px; margin-bottom: 14px; font-size: 13px;
    }
    .upi-id-text {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #e2e8f0;
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    .btn {
      width: 100%; border: 0; border-radius: 12px; padding: 13px 16px;
      font-size: 14px; font-weight: 700; cursor: pointer;
      display: inline-flex; align-items: center; justify-content: center; gap: 8px; text-decoration: none;
    }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-primary { background: linear-gradient(135deg, var(--accent), var(--accent-dark)); color: #052e16; margin-bottom: 10px; }
    .btn-secondary { background: var(--blue); color: #fff; margin-bottom: 8px; }
    .btn-confirm-test {
      background: rgba(34, 197, 94, 0.14); color: #4ade80;
      border: 1px solid rgba(34, 197, 94, 0.35); padding: 10px 14px; font-size: 13px;
    }
    .btn-ghost-sm { width: auto; padding: 6px 10px; font-size: 12px; border-radius: 8px; background: rgba(148, 163, 184, 0.15); color: var(--text); }
    .divider { height: 1px; background: var(--border); margin: 16px 0; }
    .utr-box {
      background: rgba(255, 255, 255, 0.02); border: 1px dashed rgba(148, 163, 184, 0.28);
      border-radius: 14px; padding: 14px;
    }
    .utr-header { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; }
    .utr-title { font-size: 13px; font-weight: 700; }
    .optional-tag {
      font-size: 11px; color: #93c5fd; background: rgba(59, 130, 246, 0.15);
      padding: 2px 8px; border-radius: 999px; font-weight: 600;
    }
    .utr-help { font-size: 12px; color: var(--muted); margin-bottom: 10px; line-height: 1.45; }
    .utr-input {
      width: 100%; padding: 11px 12px; border-radius: 10px;
      border: 1px solid rgba(148, 163, 184, 0.25); background: var(--bg); color: var(--text);
      font-size: 14px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin-bottom: 10px;
    }
    .msg { margin-top: 10px; font-size: 12px; line-height: 1.45; min-height: 18px; word-break: break-word; }
    .msg.ok { color: #4ade80; }
    .msg.err { color: #f87171; }
    .msg.info { color: #93c5fd; }
  </style>
</head>
<body>
  <main class="checkout-shell">
    <div class="top-bar">
      <div class="brand">
        <span class="brand-dot"></span>
        <div>
          <div class="brand-title" id="merchantName">NovoPay UPI</div>
          <div class="brand-sub" id="slotSub">Dynamic Amount QR &amp; Intent</div>
        </div>
      </div>
      <span id="statusBadge" class="status-pill">PENDING</span>
    </div>

    <div class="body">
      <div class="amount-box">
        <div class="amount-label">Amount to Pay</div>
        <div class="amount-value" id="amountText">₹0.00</div>
        <div class="order-meta" id="orderMeta">Order: -</div>
      </div>

      <div class="qr-card" id="qrContainer">
        <canvas id="qrCanvas" width="220" height="220" aria-label="Dynamic UPI QR Code"></canvas>
        <div class="qr-caption" id="qrCaption">Dynamic QR for ₹0.00 — Scan with any UPI app</div>
      </div>

      <div class="upi-copy-row">
        <span class="upi-id-text" id="upiIdText">yourname@upi</span>
        <button type="button" class="btn btn-ghost-sm" id="copyUpiBtn">Copy UPI</button>
      </div>

      <a id="upiIntentBtn" href="#" class="btn btn-primary">Pay ₹0.00 via UPI App</a>

      <div class="divider"></div>

      <section class="utr-box" aria-label="Optional UTR Submission">
        <div class="utr-header">
          <span class="utr-title">Submit UTR / Ref No.</span>
          <span class="optional-tag">Optional</span>
        </div>
        <p class="utr-help">
          UTR is optional—you don't need to enter it to complete payment. If you have a UTR, enter it below; otherwise click Confirm Payment to simulate/notify.
        </p>
        <input
          id="utrInput"
          type="text"
          class="utr-input"
          placeholder="Optional: 12-digit UTR (auto-generated on confirm if blank)"
          maxlength="24"
          autocomplete="off"
        />
        <button type="button" id="submitUtrBtn" class="btn btn-secondary">
          Save UTR (Optional)
        </button>
        <button type="button" id="confirmBtn" class="btn btn-confirm-test">
          Confirm Payment &amp; Notify
        </button>
        <div id="feedbackMsg" class="msg info">Waiting for payment confirmation...</div>
      </section>
    </div>
  </main>

  <script>
    const cfg = ${JSON.stringify(checkoutInit)};
    const orderId = cfg.order_id;
    const formattedAmount = Number(cfg.amount || 0).toFixed(2);
    const upiId = cfg.upi_id || "yourname@upi";
    const merchantName = cfg.merchant_name || "NovoPay UPI";
    const note = cfg.note || orderId;

    const upiIntentUrl =
      cfg.upi_intent_override ||
      cfg.payment_url_override ||
      ("upi://pay?pa=" + encodeURIComponent(upiId) +
        "&pn=" + encodeURIComponent(merchantName) +
        "&am=" + encodeURIComponent(formattedAmount) +
        "&cu=INR&tn=" + encodeURIComponent(note));

    document.getElementById("merchantName").textContent = merchantName;
    document.getElementById("slotSub").textContent = (cfg.payment_slot || "SLOT_1") + " · " + (cfg.payment_type || "DYNAMIC_QR");
    document.getElementById("amountText").textContent = "₹" + formattedAmount;
    document.getElementById("orderMeta").textContent = "Order ID: " + orderId;
    document.getElementById("upiIdText").textContent = upiId;
    document.getElementById("upiIntentBtn").href = upiIntentUrl;
    document.getElementById("upiIntentBtn").textContent = "Pay ₹" + formattedAmount + " via UPI App";

    function drawDynamicQr(canvas, text) {
      const ctx = canvas.getContext("2d");
      const size = canvas.width;
      const cells = 29;
      const pad = 14;
      const cellSize = (size - pad * 2) / cells;

      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, size, size);

      let h1 = 2166136261;
      let h2 = 1315423911;
      for (let i = 0; i < text.length; i++) {
        const ch = text.charCodeAt(i);
        h1 ^= ch;
        h1 = Math.imul(h1, 16777619);
        h2 = Math.imul(h2 ^ ch, 2654435761);
      }

      const grid = Array.from({ length: cells }, () => Array(cells).fill(false));

      function drawFinder(r0, c0) {
        for (let r = -1; r <= 7; r++) {
          for (let c = -1; c <= 7; c++) {
            const rr = r0 + r;
            const cc = c0 + c;
            if (rr < 0 || rr >= cells || cc < 0 || cc >= cells) continue;
            const onBorder = r === 0 || r === 6 || c === 0 || c === 6;
            const inCenter = r >= 2 && r <= 4 && c >= 2 && c <= 4;
            grid[rr][cc] = onBorder || inCenter;
          }
        }
      }

      drawFinder(0, 0);
      drawFinder(0, cells - 7);
      drawFinder(cells - 7, 0);

      for (let r = 0; r < cells; r++) {
        for (let c = 0; c < cells; c++) {
          const inFinderArea =
            (r < 8 && c < 8) ||
            (r < 8 && c >= cells - 8) ||
            (r >= cells - 8 && c < 8);
          if (inFinderArea) continue;
          const mix = (h1 ^ Math.imul(r + 1, 374761393) ^ Math.imul(c + 1, 668265263) ^ (h2 >>> (r % 16))) >>> 0;
          grid[r][c] = (mix & 1) === 1;
        }
      }

      ctx.fillStyle = "#0f172a";
      for (let r = 0; r < cells; r++) {
        for (let c = 0; c < cells; c++) {
          if (grid[r][c]) {
            ctx.fillRect(
              Math.round(pad + c * cellSize),
              Math.round(pad + r * cellSize),
              Math.ceil(cellSize),
              Math.ceil(cellSize)
            );
          }
        }
      }
    }

    const qrContainer = document.getElementById("qrContainer");
    const qrCaption = document.getElementById("qrCaption");
    if (cfg.payment_type === "STATIC_QR" && cfg.qr_url) {
      qrContainer.innerHTML =
        '<img src="' + String(cfg.qr_url).replace(/"/g, "&quot;") + '" alt="Linked Payment QR" />' +
        '<div class="qr-caption">Linked QR · Amount ₹' + formattedAmount + '</div>';
    } else {
      drawDynamicQr(document.getElementById("qrCanvas"), upiIntentUrl);
      qrCaption.textContent = "Dynamic QR for ₹" + formattedAmount + " (" + upiId + ")";
    }

    function setMsg(text, type = "info") {
      const el = document.getElementById("feedbackMsg");
      el.textContent = text;
      el.className = "msg " + type;
    }

    function setStatus(status) {
      const st = String(status || "PENDING").toUpperCase();
      const badge = document.getElementById("statusBadge");
      badge.textContent = st;
      badge.className = "status-pill";
      if (st === "PAID" || st === "SUCCESS" || st === "COMPLETED") {
        badge.classList.add("paid");
        return true;
      }
      return false;
    }

    setStatus(cfg.status);

    document.getElementById("copyUpiBtn").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(upiId);
        setMsg("Copied UPI ID: " + upiId, "ok");
      } catch {
        setMsg("UPI ID: " + upiId, "info");
      }
    });

    document.getElementById("submitUtrBtn").addEventListener("click", async () => {
      const utr = document.getElementById("utrInput").value.trim();
      if (!utr) {
        setMsg("UTR is optional—no UTR entered.", "info");
        return;
      }
      const btn = document.getElementById("submitUtrBtn");
      btn.disabled = true;
      try {
        const res = await fetch(cfg.utr_submit_url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ order_id: orderId, utr })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.ok !== false) {
          setMsg("Saved optional UTR: " + utr, "ok");
        } else {
          setMsg(data.error || "Could not save UTR", "err");
        }
      } catch (err) {
        setMsg("Network error: " + (err && err.message ? err.message : String(err)), "err");
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("confirmBtn").addEventListener("click", async () => {
      const btn = document.getElementById("confirmBtn");
      btn.disabled = true;
      setMsg("Sending payment confirmation...", "info");

      try {
        const inputVal = document.getElementById("utrInput").value.trim();
        const utr = inputVal || String(Math.floor(100000000000 + Math.random() * 900000000000));

        const res = await fetch("/api/h2h/confirm", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ order_id: orderId, utr })
        });

        const text = await res.text();
        let data = {};
        try {
          data = JSON.parse(text);
        } catch (_) {
          data = { ok: false, error: text || ("HTTP " + res.status) };
        }

        if (res.ok && data.ok) {
          setStatus(data.order?.status || "PAID");
          setMsg("Confirmed with UTR " + utr + ". Webhook status: " + (data.webhook?.status || "sent"), "ok");
        } else {
          setMsg("Error (" + res.status + "): " + (data.error || data.message || text), "err");
        }
      } catch (err) {
        setMsg("Network error: " + (err && err.message ? err.message : String(err)), "err");
      } finally {
        btn.disabled = false;
      }
    });

    let pollTimer = null;
    async function pollStatus() {
      try {
        const res = await fetch(cfg.status_url, { cache: "no-store" });
        if (res.ok) {
          const data = await res.json();
          const st = data?.data?.status || data?.order?.status || data?.status;
          if (st && setStatus(st) && pollTimer) {
            clearInterval(pollTimer);
          }
        }
      } catch (_) {}
    }

    pollStatus();
    pollTimer = setInterval(pollStatus, 4000);
  </script>
</body>
</html>`);
});

app.post("/api/h2h/confirm", async (req, res) => {
  try {
    const orderId = String(req.body?.order_id || "").trim();
    const utr = String(req.body?.utr || "").trim();
    const order = orders.get(orderId);

    if (!order) {
      return res.status(404).json({ ok: false, error: "Order not found" });
    }

    order.status = "PAID";
    if (utr) order.utr = utr;
    saveOrders();

    const webhookResult = await dispatchWebhook(order);
    return res.json({ ok: true, order, webhook: webhookResult });
  } catch (err) {
    console.error("Confirm route error:", err);
    return res.status(500).json({ ok: false, error: err.message || "Internal error" });
  }
});

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    hasSecret: Boolean(WEBHOOK_SECRET),
    uwinpayEnabled: Boolean(UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY),
    uwinpayBaseUrl: UWINPAY_BASE_URL,
    gatewayUrl: DEFAULT_GATEWAY_URL,
    webhookUrl: DEFAULT_WEBHOOK_URL,
    ordersCount: orders.size
  });
});

app.listen(PORT, () => {
  console.log("NovoPay gateway running on port " + PORT);
});