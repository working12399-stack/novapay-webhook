import crypto from "crypto";
import express from "express";

const app = express();
app.use(express.json());

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "Content-Type");
  next();
});

const PORT = process.env.PORT || 3000;
const WEBHOOK_SECRET = (process.env.WEBHOOK_SECRET || "").trim();

const ordersById = new Map();
const creditedOrders = new Set();
let confirmedBalance = 1000;

function verifySignature(payload, secret) {
  if (!payload || typeof payload.sign !== "string" || !payload.sign.trim() || !secret) {
    console.log("Verify debug: missing payload, sign, or secret", {
      hasPayload: Boolean(payload),
      hasSign: typeof payload?.sign === "string" && Boolean(payload.sign.trim()),
      hasSecret: Boolean(secret)
    });
    return false;
  }

  const keys = Object.keys(payload)
    .filter((key) => key !== "sign" && payload[key] !== undefined && payload[key] !== null)
    .sort();

  const baseString = keys
    .map((key) => {
      const val = payload[key];
      return `${key}=${typeof val === "object" ? JSON.stringify(val) : val}`;
    })
    .join("&");

  const expectedHex = crypto
    .createHmac("sha256", secret)
    .update(baseString)
    .digest("hex");

  console.log("Verify debug:", {
    baseString,
    receivedSign: payload.sign,
    expectedHex,
    secretLen: secret.length,
    secretPrefix: secret.slice(0, 6)
  });

  const actualBuf = Buffer.from(payload.sign.trim(), "utf8");
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  if (actualBuf.length !== expectedBuf.length) return false;

  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

app.post("/webhooks/novapay", (req, res) => {
  console.log("Incoming webhook body:", JSON.stringify(req.body));

  if (WEBHOOK_SECRET && !verifySignature(req.body, WEBHOOK_SECRET)) {
    console.log("Signature verification failed");
    return res.status(401).json({ ok: false, error: "Invalid webhook signature" });
  }

  const { order_id, merchant_order_id, status, amount, utr } = req.body || {};
  if (!order_id) {
    console.log("Missing order_id in webhook payload");
    return res.status(400).json({ ok: false, error: "Missing order_id" });
  }

  const numericAmount = Number(amount || 0);
  if (status === "PAID" && !creditedOrders.has(order_id)) {
    creditedOrders.add(order_id);
    confirmedBalance = Number((confirmedBalance + numericAmount).toFixed(2));
    console.log("Order credited:", { order_id, numericAmount, confirmedBalance });
  } else {
    console.log("Order received (not newly credited):", {
      order_id,
      status,
      alreadyCredited: creditedOrders.has(order_id)
    });
  }

  const record = {
    order_id,
    merchant_order_id: merchant_order_id || null,
    status: status || "UNKNOWN",
    amount: numericAmount,
    utr: utr || null,
    credited: creditedOrders.has(order_id),
    updated_at: new Date().toISOString()
  };

  ordersById.set(order_id, record);
  return res.status(200).json({ ok: true, order: record });
});

app.get("/api/order-status/:orderId", (req, res) => {
  const record = ordersById.get(req.params.orderId) || null;
  res.json({
    ok: true,
    order: record,
    balance: confirmedBalance
  });
});

app.get("/health", (_req, res) => {
  res.json({ ok: true, hasSecret: Boolean(WEBHOOK_SECRET) });
});

app.listen(PORT, () => {
  console.log(`Webhook server running on port ${PORT}`);
});