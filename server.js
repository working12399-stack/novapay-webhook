import crypto from "crypto";
import express from "express";
import fs from "fs";
import path from "path";

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "Content-Type, x-admin-key, x-api-key");
  next();
});

const PORT = process.env.PORT || 3000;
const GLOBAL_WEBHOOK_SECRET = (process.env.WEBHOOK_SECRET || "").trim();
const ADMIN_PASSKEY = (process.env.ADMIN_PASSKEY || "").trim();
const STORE_FILE = path.resolve("./webhook-store.json");

const defaultMerchant = {
  merchant_id: "MERCH_DEFAULT",
  name: "Default Game Server",
  api_key: process.env.MERCHANT_API_KEY || "np_live_default_key_12345",
  webhook_secret: GLOBAL_WEBHOOK_SECRET || "default_secret_change_me",
  callback_url: (process.env.MERCHANT_CALLBACK_URL || "").trim(),
  balance: 1000,
  active: true,
  created_at: new Date().toISOString()
};

const state = {
  merchants: new Map(),
  orders: new Map(),
  creditedOrders: new Set(),
  webhookLogs: []
};

function loadStore() {
  try {
    if (!fs.existsSync(STORE_FILE)) {
      state.merchants.set(defaultMerchant.merchant_id, { ...defaultMerchant });
      saveStore();
      return;
    }
    const raw = JSON.parse(fs.readFileSync(STORE_FILE, "utf8"));
    if (raw && typeof raw === "object") {
      if (Array.isArray(raw.merchants) && raw.merchants.length > 0) {
        for (const m of raw.merchants) {
          if (m && m.merchant_id) state.merchants.set(m.merchant_id, m);
        }
      } else {
        state.merchants.set(defaultMerchant.merchant_id, { ...defaultMerchant });
      }

      if (Array.isArray(raw.orders)) {
        for (const o of raw.orders) {
          if (o && o.order_id) state.orders.set(o.order_id, o);
        }
      }

      if (Array.isArray(raw.creditedOrders)) {
        for (const id of raw.creditedOrders) {
          state.creditedOrders.add(id);
        }
      }

      if (Array.isArray(raw.webhookLogs)) {
        state.webhookLogs = raw.webhookLogs.slice(-200);
      }
    }
  } catch (err) {
    console.error("Failed to load webhook store:", err.message);
    if (state.merchants.size === 0) {
      state.merchants.set(defaultMerchant.merchant_id, { ...defaultMerchant });
    }
  }
}

function saveStore() {
  try {
    const payload = {
      merchants: Array.from(state.merchants.values()),
      orders: Array.from(state.orders.values()),
      creditedOrders: Array.from(state.creditedOrders),
      webhookLogs: state.webhookLogs.slice(-200)
    };
    fs.writeFileSync(STORE_FILE, JSON.stringify(payload, null, 2));
  } catch (err) {
    console.error("Failed to save webhook store:", err.message);
  }
}

loadStore();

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
  const baseString = buildBaseString(payload);
  return crypto.createHmac("sha256", secret).update(baseString).digest("hex");
}

function verifySignatureWithSecret(payload, secret) {
  if (!payload || typeof payload.sign !== "string" || !payload.sign.trim() || !secret) {
    return { valid: false, reason: "missing_sign_or_secret" };
  }

  const baseString = buildBaseString(payload);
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
  if (actualBuf.length !== expectedBuf.length) {
    return { valid: false, reason: "length_mismatch", expectedHex };
  }

  const valid = crypto.timingSafeEqual(actualBuf, expectedBuf);
  return { valid, reason: valid ? "ok" : "hash_mismatch", expectedHex };
}

function findMatchingMerchant(payload, req) {
  const apiKeyHeader = String(req.headers["x-api-key"] || "").trim();
  const merchantIdInput = String(payload?.merchant_id || "").trim();

  if (apiKeyHeader) {
    for (const m of state.merchants.values()) {
      if (m.api_key === apiKeyHeader) return m;
    }
  }

  if (merchantIdInput && state.merchants.has(merchantIdInput)) {
    return state.merchants.get(merchantIdInput);
  }

  const candidateSecrets = [];
  if (GLOBAL_WEBHOOK_SECRET) candidateSecrets.push(GLOBAL_WEBHOOK_SECRET);
  for (const m of state.merchants.values()) {
    if (m.webhook_secret && !candidateSecrets.includes(m.webhook_secret)) {
      candidateSecrets.push(m.webhook_secret);
    }
  }

  for (const secret of candidateSecrets) {
    const check = verifySignatureWithSecret(payload, secret);
    if (check.valid) {
      for (const m of state.merchants.values()) {
        if (m.webhook_secret === secret) return m;
      }
      return state.merchants.get(defaultMerchant.merchant_id);
    }
  }

  return null;
}

function recordWebhookLog(entry) {
  state.webhookLogs.push({
    id: `LOG_${Date.now()}_${Math.floor(1000 + Math.random() * 9000)}`,
    timestamp: new Date().toISOString(),
    ...entry
  });
  if (state.webhookLogs.length > 200) {
    state.webhookLogs = state.webhookLogs.slice(-200);
  }
  saveStore();
}

function requireAdmin(req, res, next) {
  if (!ADMIN_PASSKEY) return next();
  const provided = String(req.headers["x-admin-key"] || req.query.key || "").trim();
  if (provided === ADMIN_PASSKEY) return next();
  return res.status(401).json({ ok: false, error: "Admin passkey required" });
}

function creditOrderIfPaid(orderRecord, merchant) {
  const numericAmount = Number(orderRecord.amount || 0);
  if (orderRecord.status === "PAID" && !state.creditedOrders.has(orderRecord.order_id)) {
    state.creditedOrders.add(orderRecord.order_id);
    orderRecord.credited = true;
    orderRecord.credited_at = new Date().toISOString();

    if (merchant) {
      merchant.balance = Number((Number(merchant.balance || 0) + numericAmount).toFixed(2));
    }
    return { newlyCredited: true, amount: numericAmount };
  }
  orderRecord.credited = state.creditedOrders.has(orderRecord.order_id);
  return { newlyCredited: false, amount: numericAmount };
}

async function forwardMerchantCallback(merchant, orderRecord) {
  if (!merchant || !merchant.callback_url) {
    return { forwarded: false, reason: "no_callback_url" };
  }

  const outboundBody = {
    order_id: orderRecord.order_id,
    merchant_order_id: orderRecord.merchant_order_id,
    merchant_id: merchant.merchant_id,
    amount: Number(orderRecord.amount || 0).toFixed(2),
    status: orderRecord.status,
    utr: orderRecord.utr || ""
  };
  outboundBody.sign = signPayload(outboundBody, merchant.webhook_secret || GLOBAL_WEBHOOK_SECRET);

  try {
    const resp = await fetch(merchant.callback_url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(outboundBody)
    });
    const text = await resp.text();
    return { forwarded: true, status: resp.status, body: text.slice(0, 300) };
  } catch (err) {
    return { forwarded: false, error: err.message };
  }
}

app.post("/webhooks/novapay", async (req, res) => {
  console.log("Incoming webhook body:", JSON.stringify(req.body));

  const matchedMerchant = findMatchingMerchant(req.body, req);
  const hasAnySecretConfigured =
    Boolean(GLOBAL_WEBHOOK_SECRET) ||
    Array.from(state.merchants.values()).some((m) => Boolean(m.webhook_secret));

  if (hasAnySecretConfigured && !matchedMerchant) {
    console.log("Signature verification failed");
    recordWebhookLog({
      type: "inbound_webhook",
      status: 401,
      ok: false,
      order_id: req.body?.order_id || null,
      error: "Invalid webhook signature",
      payload: req.body
    });
    return res.status(401).json({ ok: false, error: "Invalid webhook signature" });
  }

  const merchant =
    matchedMerchant || state.merchants.get(defaultMerchant.merchant_id) || defaultMerchant;
  const { order_id, merchant_order_id, status, amount, utr } = req.body || {};

  if (!order_id) {
    console.log("Missing order_id in webhook payload");
    return res.status(400).json({ ok: false, error: "Missing order_id" });
  }

  const numericAmount = Number(amount || 0);
  const existing = state.orders.get(order_id);

  const record = {
    order_id,
    merchant_id: merchant.merchant_id,
    merchant_name: merchant.name,
    merchant_order_id: merchant_order_id || existing?.merchant_order_id || null,
    status: status || existing?.status || "UNKNOWN",
    amount: Number.isFinite(numericAmount) ? numericAmount : Number(existing?.amount || 0),
    utr: utr || existing?.utr || "",
    credited: state.creditedOrders.has(order_id),
    created_at: existing?.created_at || new Date().toISOString(),
    updated_at: new Date().toISOString(),
    credited_at: existing?.credited_at || null
  };

  const creditResult = creditOrderIfPaid(record, merchant);
  if (creditResult.newlyCredited) {
    console.log("Order credited:", {
      order_id,
      merchant_id: merchant.merchant_id,
      numericAmount: creditResult.amount,
      merchantBalance: merchant.balance
    });
  } else {
    console.log("Order received (not newly credited):", {
      order_id,
      status: record.status,
      alreadyCredited: record.credited
    });
  }

  state.orders.set(order_id, record);
  saveStore();

  const forwardResult = await forwardMerchantCallback(merchant, record);

  recordWebhookLog({
    type: "inbound_webhook",
    status: 200,
    ok: true,
    order_id,
    merchant_id: merchant.merchant_id,
    newly_credited: creditResult.newlyCredited,
    forward: forwardResult,
    payload: req.body
  });

  return res.status(200).json({
    ok: true,
    order: record,
    merchant_balance: merchant.balance,
    forward: forwardResult
  });
});

app.get("/api/admin/overview", requireAdmin, (_req, res) => {
  const merchantsList = Array.from(state.merchants.values());
  const ordersList = Array.from(state.orders.values()).sort(
    (a, b) => new Date(b.updated_at || b.created_at) - new Date(a.updated_at || a.created_at)
  );

  const totalBalance = Number(
    merchantsList.reduce((sum, m) => sum + Number(m.balance || 0), 0).toFixed(2)
  );
  const paidVolume = Number(
    ordersList
      .filter((o) => o.status === "PAID")
      .reduce((sum, o) => sum + Number(o.amount || 0), 0)
      .toFixed(2)
  );

  res.json({
    ok: true,
    stats: {
      merchantCount: merchantsList.length,
      orderCount: ordersList.length,
      creditedCount: state.creditedOrders.size,
      totalMerchantBalance: totalBalance,
      paidOrderVolume: paidVolume
    },
    merchants: merchantsList,
    orders: ordersList,
    logs: state.webhookLogs.slice(-50).reverse()
  });
});

app.post("/api/admin/merchants", requireAdmin, (req, res) => {
  try {
    const name = String(req.body?.name || "").trim();
    const webhookSecret =
      String(req.body?.webhook_secret || "").trim() ||
      GLOBAL_WEBHOOK_SECRET ||
      crypto.randomBytes(16).toString("hex");
    const callbackUrl = String(req.body?.callback_url || "").trim();
    const rawBalance = req.body?.balance;
    const parsedBalance =
      rawBalance === "" || rawBalance === undefined || rawBalance === null
        ? 0
        : Number(rawBalance);

    if (!name) {
      return res.status(400).json({ ok: false, error: "Merchant name is required" });
    }

    if (!Number.isFinite(parsedBalance)) {
      return res.status(400).json({ ok: false, error: "Initial balance must be a valid number" });
    }

    const merchantId = `MERCH_${Date.now().toString(36).toUpperCase()}`;
    const merchant = {
      merchant_id: merchantId,
      name,
      api_key: `np_live_${crypto.randomBytes(12).toString("hex")}`,
      webhook_secret: webhookSecret,
      callback_url: callbackUrl,
      balance: Number(parsedBalance.toFixed(2)),
      active: true,
      created_at: new Date().toISOString()
    };

    state.merchants.set(merchantId, merchant);
    saveStore();
    return res.status(200).json({ ok: true, merchant });
  } catch (err) {
    console.error("Create merchant error:", err);
    return res.status(500).json({ ok: false, error: err.message || "Failed to create merchant" });
  }
});

app.post("/api/admin/orders/:orderId/settle", requireAdmin, async (req, res) => {
  const orderId = String(req.params.orderId || "").trim();
  const utr = String(req.body?.utr || "").trim();
  const order = state.orders.get(orderId);

  if (!order) {
    return res.status(404).json({ ok: false, error: "Order not found" });
  }

  order.status = "PAID";
  if (utr) order.utr = utr;
  order.updated_at = new Date().toISOString();

  const merchant =
    state.merchants.get(order.merchant_id) ||
    state.merchants.get(defaultMerchant.merchant_id) ||
    defaultMerchant;

  creditOrderIfPaid(order, merchant);
  state.orders.set(orderId, order);
  saveStore();

  const forwardResult = await forwardMerchantCallback(merchant, order);
  recordWebhookLog({
    type: "admin_manual_settle",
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
  if (!order) {
    return res.status(404).json({ ok: false, error: "Order not found" });
  }

  const merchant =
    state.merchants.get(order.merchant_id) ||
    state.merchants.get(defaultMerchant.merchant_id) ||
    defaultMerchant;

  const forwardResult = await forwardMerchantCallback(merchant, order);
  recordWebhookLog({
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

  res.json({
    ok: true,
    order: record,
    balance: merchant ? merchant.balance : 0
  });
});

app.get("/admin", (_req, res) => {
  res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NovoPay Merchant &amp; Admin Panel</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
    header { background: #111827; border-bottom: 1px solid #1f2937; padding: 16px 20px; display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center; }
    h1 { margin: 0; font-size: 18px; color: #fff; }
    .container { max-width: 1180px; margin: 0 auto; padding: 20px; }
    .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px; }
    .label { font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }
    .val { font-size: 24px; font-weight: 700; color: #f8fafc; margin-top: 6px; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 20px; }
    h2 { margin: 0 0 12px; font-size: 15px; color: #fff; }
    input { width: 100%; padding: 9px 11px; margin-bottom: 10px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 13px; }
    button { padding: 8px 12px; border: 0; border-radius: 8px; background: #16a34a; color: #fff; font-weight: 600; font-size: 13px; cursor: pointer; }
    button:disabled { opacity: 0.6; cursor: not-allowed; }
    button.secondary { background: #2563eb; }
    button.ghost { background: #334155; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid #334155; vertical-align: top; }
    th { color: #94a3b8; font-weight: 600; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
    .paid { background: rgba(22, 163, 74, 0.2); color: #4ade80; }
    .pending { background: rgba(234, 179, 8, 0.2); color: #facc15; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
    .table-wrap { overflow-x: auto; }
    .toolbar { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .toolbar input { width: auto; min-width: 220px; margin-bottom: 0; }
    pre { margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #cbd5e1; max-height: 260px; overflow: auto; }
  </style>
</head>
<body>
  <header>
    <h1>NovoPay Merchant &amp; Admin Panel</h1>
    <div style="display:flex; gap:8px; align-items:center;">
      <input id="adminKeyInput" type="password" placeholder="Admin Passkey (if set)" style="width:180px; margin:0;" />
      <button id="refreshBtn" type="button" class="ghost">Refresh</button>
    </div>
  </header>

  <div class="container">
    <div class="grid-4">
      <div class="card"><div class="label">Total Merchant Balance</div><div class="val" id="statBalance">₹0.00</div></div>
      <div class="card"><div class="label">Paid Order Volume</div><div class="val" id="statVolume">₹0.00</div></div>
      <div class="card"><div class="label">Orders Tracked</div><div class="val" id="statOrders">0</div></div>
      <div class="card"><div class="label">Active Merchants</div><div class="val" id="statMerchants">0</div></div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2>Create Merchant Account</h2>
        <input id="mName" type="text" placeholder="Merchant / Store Name (e.g. Alpha Store)" />
        <input id="mSecret" type="text" placeholder="Webhook Secret (leave blank to use default)" />
        <input id="mCallback" type="text" placeholder="Optional Merchant Callback URL (https://...)" />
        <input id="mBalance" type="number" step="0.01" placeholder="Initial Balance (e.g. 0)" />
        <button id="addMerchantBtn" type="button">+ Add Merchant</button>
        <div id="mMsg" class="mono" style="margin-top:8px; color:#4ade80;"></div>
      </div>

      <div class="card">
        <h2>Merchants &amp; API Keys</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Merchant</th><th>Balance</th><th>API Key / Secret</th></tr>
            </thead>
            <tbody id="merchantsBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card" style="margin-bottom:20px;">
      <h2>Orders &amp; Settlements</h2>
      <div class="toolbar">
        <input id="orderSearch" type="text" placeholder="Search Order ID, UTR, or Merchant..." />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Order</th>
              <th>Merchant</th>
              <th>Amount</th>
              <th>UTR</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="ordersBody"></tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Recent Webhook &amp; Admin Activity</h2>
      <pre id="logsBox">Loading...</pre>
    </div>
  </div>

  <script>
    let cachedData = { merchants: [], orders: [], logs: [], stats: {} };

    function getHeaders() {
      const headers = { "Content-Type": "application/json" };
      const key = document.getElementById("adminKeyInput").value.trim();
      if (key) headers["x-admin-key"] = key;
      return headers;
    }

    async function refreshAll() {
      try {
        const res = await fetch("/api/admin/overview", { headers: getHeaders() });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          document.getElementById("logsBox").textContent = "Error: " + (data.error || res.status);
          return;
        }
        cachedData = data;
        renderStats();
        renderMerchants();
        renderOrders();
        document.getElementById("logsBox").textContent = JSON.stringify(data.logs || [], null, 2);
      } catch (err) {
        document.getElementById("logsBox").textContent = "Network error: " + err.message;
      }
    }

    function renderStats() {
      const s = cachedData.stats || {};
      document.getElementById("statBalance").textContent = "₹" + Number(s.totalMerchantBalance || 0).toFixed(2);
      document.getElementById("statVolume").textContent = "₹" + Number(s.paidOrderVolume || 0).toFixed(2);
      document.getElementById("statOrders").textContent = s.orderCount || 0;
      document.getElementById("statMerchants").textContent = s.merchantCount || 0;
    }

    function renderMerchants() {
      const tbody = document.getElementById("merchantsBody");
      const list = cachedData.merchants || [];
      tbody.innerHTML = list.map(m => \`
        <tr>
          <td><strong>\${escapeHtml(m.name)}</strong><br><span class="mono">\${escapeHtml(m.merchant_id)}</span></td>
          <td><strong>₹\${Number(m.balance || 0).toFixed(2)}</strong></td>
          <td class="mono">Key: \${escapeHtml(m.api_key)}<br>Secret: \${escapeHtml(String(m.webhook_secret || "").slice(0, 6))}••••</td>
        </tr>
      \`).join("") || "<tr><td colspan='3'>No merchants yet</td></tr>";
    }

    function renderOrders() {
      const q = (document.getElementById("orderSearch").value || "").trim().toLowerCase();
      const tbody = document.getElementById("ordersBody");
      const list = (cachedData.orders || []).filter(o => {
        if (!q) return true;
        return [o.order_id, o.utr, o.merchant_id, o.merchant_name, o.status]
          .filter(Boolean)
          .some(v => String(v).toLowerCase().includes(q));
      });

      tbody.innerHTML = list.map(o => {
        const isPaid = o.status === "PAID";
        return \`
          <tr>
            <td class="mono"><strong>\${escapeHtml(o.order_id)}</strong><br>\${escapeHtml(o.updated_at || "")}</td>
            <td>\${escapeHtml(o.merchant_name || o.merchant_id || "-")}</td>
            <td><strong>₹\${Number(o.amount || 0).toFixed(2)}</strong></td>
            <td class="mono">\${escapeHtml(o.utr || "-")}</td>
            <td>
              <span class="badge \${isPaid ? "paid" : "pending"}">\${escapeHtml(o.status || "UNKNOWN")}</span>
              \${o.credited ? "<br><span style='font-size:11px;color:#4ade80;'>Credited</span>" : ""}
            </td>
            <td>
              \${!isPaid ? \`<button type="button" data-action="settle" data-order="\${escapeAttr(o.order_id)}">Mark PAID &amp; Credit</button>\` : ""}
              <button type="button" class="secondary" data-action="replay" data-order="\${escapeAttr(o.order_id)}">Replay Webhook</button>
            </td>
          </tr>
        \`;
      }).join("") || "<tr><td colspan='6'>No orders yet</td></tr>";
    }

    async function createMerchant() {
      const nameEl = document.getElementById("mName");
      const secretEl = document.getElementById("mSecret");
      const callbackEl = document.getElementById("mCallback");
      const balanceEl = document.getElementById("mBalance");
      const msgEl = document.getElementById("mMsg");
      const addBtn = document.getElementById("addMerchantBtn");

      const name = (nameEl?.value || "").trim();
      const webhook_secret = (secretEl?.value || "").trim();
      const callback_url = (callbackEl?.value || "").trim();
      const balance = (balanceEl?.value || "").trim();

      if (!name) {
        msgEl.style.color = "#f87171";
        msgEl.textContent = "Please enter a merchant name.";
        return;
      }

      addBtn.disabled = true;
      msgEl.style.color = "#94a3b8";
      msgEl.textContent = "Creating merchant...";

      try {
        const res = await fetch("/api/admin/merchants", {
          method: "POST",
          headers: getHeaders(),
          body: JSON.stringify({ name, webhook_secret, callback_url, balance })
        });
        const text = await res.text();
        let data = {};
        try {
          data = JSON.parse(text);
        } catch (_) {
          data = { ok: false, error: text || ("HTTP " + res.status) };
        }

        if (res.ok && data.ok) {
          msgEl.style.color = "#4ade80";
          msgEl.textContent = "Created " + data.merchant.merchant_id + " (" + data.merchant.name + ")";
          nameEl.value = "";
          secretEl.value = "";
          callbackEl.value = "";
          balanceEl.value = "";
          refreshAll();
        } else {
          msgEl.style.color = "#f87171";
          msgEl.textContent = "Error (" + res.status + "): " + (data.error || "Failed to create merchant");
        }
      } catch (err) {
        msgEl.style.color = "#f87171";
        msgEl.textContent = "Network error: " + (err && err.message ? err.message : String(err));
      } finally {
        addBtn.disabled = false;
      }
    }

    async function settleOrder(orderId) {
      const res = await fetch("/api/admin/orders/" + encodeURIComponent(orderId) + "/settle", {
        method: "POST",
        headers: getHeaders(),
        body: JSON.stringify({})
      });
      if (res.ok) refreshAll();
    }

    async function replayOrder(orderId) {
      const res = await fetch("/api/admin/orders/" + encodeURIComponent(orderId) + "/replay", {
        method: "POST",
        headers: getHeaders()
      });
      if (res.ok) refreshAll();
    }

    function escapeHtml(s) {
      const q = String.fromCharCode(39);
      return String(s ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .split(q).join("&#39;");
    }

    function escapeAttr(s) {
      return String(s ?? "").split("'").join("").split('"').join("");
    }

    document.getElementById("refreshBtn").addEventListener("click", refreshAll);
    document.getElementById("addMerchantBtn").addEventListener("click", createMerchant);
    document.getElementById("orderSearch").addEventListener("input", renderOrders);
    document.getElementById("ordersBody").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-action]");
      if (!btn) return;
      const orderId = btn.getAttribute("data-order");
      if (!orderId) return;
      if (btn.getAttribute("data-action") === "settle") settleOrder(orderId);
      if (btn.getAttribute("data-action") === "replay") replayOrder(orderId);
    });

    refreshAll();
    setInterval(refreshAll, 10000);
  </script>
</body>
</html>`);
});

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    hasSecret: Boolean(GLOBAL_WEBHOOK_SECRET),
    merchantsCount: state.merchants.size,
    ordersCount: state.orders.size
  });
});

app.listen(PORT, () => {
  console.log(`Webhook server & admin panel running on port ${PORT}`);
});