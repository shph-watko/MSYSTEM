import { APP_HTML } from "./ui.js";
import { connect } from "cloudflare:sockets";

const COOKIE = "msession";
const MAX_SLIP_BYTES = 4 * 1024 * 1024;
const ALLOWED_IMAGE_TYPES = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);
let googleKeys = null;
let googleKeysUntil = 0;

const id = () => crypto.randomUUID();
const iso = () => new Date().toISOString();
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers
    }
  });
const fail = (message, status = 400, extra = {}) => json({ ok: false, error: message, ...extra }, status);
const safeJson = (value, fallback = {}) => {
  try { return JSON.parse(value || ""); } catch { return fallback; }
};
const money = (value) => Math.max(0, Math.round(Number(value) || 0));
const toSlug = (value) => String(value || "").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9ก-๙]+/g, "-").replace(/^-|-$/g, "").slice(0, 72) || id().slice(0, 8);
const text = (value, max = 500) => String(value ?? "").trim().slice(0, max);
const sqlDateTime = (value) => {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) throw new Error("รูปแบบวันเวลาไม่ถูกต้อง");
  return date.toISOString().slice(0, 19).replace("T", " ");
};
const parseCookie = (header, name) => {
  const part = (header || "").split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : "";
};
const hash = async (value) => {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
};
const randomToken = (bytes = 32) => {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return [...data].map(x => x.toString(16).padStart(2, "0")).join("");
};
const b64urlToBytes = (value) => {
  const raw = atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "="));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
};
const decodeJwtPart = (value) => JSON.parse(new TextDecoder().decode(b64urlToBytes(value)));
const getCookieOptions = (age) => COOKIE + "=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + age;
const statements = (db, sql, params = []) => db.prepare(sql).bind(...params);
const first = async (db, sql, ...params) => statements(db, sql, params).first();
const all = async (db, sql, ...params) => (await statements(db, sql, params).all()).results || [];
const run = async (db, sql, ...params) => statements(db, sql, params).run();

async function googleJwks() {
  if (googleKeys && googleKeysUntil > Date.now()) return googleKeys;
  const response = await fetch("https://www.googleapis.com/oauth2/v3/certs", { cf: { cacheTtl: 3600, cacheEverything: true } });
  if (!response.ok) throw new Error("ไม่สามารถตรวจสอบบัญชี Google ได้");
  const data = await response.json();
  googleKeys = data.keys || [];
  googleKeysUntil = Date.now() + 45 * 60 * 1000;
  return googleKeys;
}

async function verifyGoogleToken(token, clientId) {
  if (!token || !clientId) throw new Error("ยังไม่ได้ตั้งค่า Google Sign-In");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("โทเคน Google ไม่ถูกต้อง");
  const header = decodeJwtPart(parts[0]);
  const claims = decodeJwtPart(parts[1]);
  if (header.alg !== "RS256" || !header.kid) throw new Error("รูปแบบโทเคนไม่ถูกต้อง");
  const jwk = (await googleJwks()).find(key => key.kid === header.kid);
  if (!jwk) {
    googleKeysUntil = 0;
    const refreshed = await googleJwks();
    const match = refreshed.find(key => key.kid === header.kid);
    if (!match) throw new Error("ไม่พบกุญแจยืนยันบัญชี Google");
  }
  const keyData = (await googleJwks()).find(key => key.kid === header.kid);
  const publicKey = await crypto.subtle.importKey("jwk", keyData, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const signed = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const valid = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, publicKey, b64urlToBytes(parts[2]), signed);
  const issuerOk = claims.iss === "https://accounts.google.com" || claims.iss === "accounts.google.com";
  if (!valid || !issuerOk || claims.aud !== clientId || !claims.sub || !claims.email || claims.email_verified !== true || Number(claims.exp) * 1000 < Date.now()) {
    throw new Error("บัญชี Google ไม่ผ่านการยืนยัน");
  }
  return claims;
}

async function getUser(request, env) {
  const token = parseCookie(request.headers.get("cookie"), COOKIE);
  if (!token) return null;
  const tokenHash = await hash(token);
  return await first(env.DB,
    "SELECT u.id,u.google_sub,u.email,u.name,u.avatar_url,u.role,u.tier,u.points,u.lifetime_spend,u.wallet_balance,u.is_active,u.created_at,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>datetime('now') AND u.is_active=1",
    tokenHash
  );
}
async function needUser(request, env) {
  const user = await getUser(request, env);
  if (!user) throw Object.assign(new Error("กรุณาเข้าสู่ระบบด้วย Google"), { status: 401 });
  return user;
}
async function needAdmin(request, env) {
  const user = await needUser(request, env);
  if (!["admin", "owner"].includes(user.role)) throw Object.assign(new Error("ไม่มีสิทธิ์เข้าถึงเมนูนี้"), { status: 403 });
  return user;
}
async function activity(env, actor, action, entityType, entityId, metadata = {}, request = null) {
  const ip = request?.headers.get("cf-connecting-ip") || "";
  await run(env.DB,
    "INSERT INTO activity_logs (id,actor_id,action,entity_type,entity_id,metadata_json,ip_hash) VALUES (?,?,?,?,?,?,?)",
    id(), actor?.id || null, action, entityType, entityId || null, JSON.stringify(metadata), ip ? await hash(ip) : null
  );
}
async function notify(env, userId, title, body, type = "info", link = "/") {
  if (!userId) return;
  await run(env.DB, "INSERT INTO notifications (id,user_id,title,body,type,link) VALUES (?,?,?,?,?,?)", id(), userId, title, body, type, link);
}
async function createAlert(env, alertType, title, detail, orderId = null, userId = null, severity = "warning") {
  await run(env.DB,
    "INSERT INTO alerts (id,severity,alert_type,title,detail,order_id,user_id,status) VALUES (?,?,?,?,?,?,?,'open')",
    id(), severity, alertType, title, detail, orderId, userId
  );
}
async function storeSetting(env, key, value) {
  await run(env.DB, "INSERT INTO settings (key,value,updated_at) VALUES (?,?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')", key, String(value));
}
async function getSetting(env, key, fallback = "") {
  const row = await first(env.DB, "SELECT value FROM settings WHERE key=?", key);
  return row ? row.value : fallback;
}
async function mailLog(env, userId, orderId, recipient, template, status, error = null) {
  await run(env.DB,
    "INSERT INTO email_logs (id,order_id,user_id,recipient,template,status,error_message) VALUES (?,?,?,?,?,?,?)",
    id(), orderId || null, userId || null, recipient, template, status, error
  );
}
function base64Utf8(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}
function base64Lines(value) {
  return value.match(/.{1,76}/g)?.join("\r\n") || "";
}
async function sendGmail(env, to, subject, html) {
  if (!env.GMAIL_USER || !env.GMAIL_APP_PASSWORD) return { sent: false, skipped: true, reason: "ยังไม่ได้ตั้งค่า Gmail" };
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) return { sent: false, error: "อีเมลปลายทางไม่ถูกต้อง" };
  let socket, reader, writer, buffer = "";
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  async function reply() {
    const lines = [];
    while (true) {
      const index = buffer.indexOf("\r\n");
      if (index < 0) {
        const part = await reader.read();
        if (part.done) throw new Error("การเชื่อมต่ออีเมลถูกปิด");
        buffer += decoder.decode(part.value, { stream: true });
        continue;
      }
      const line = buffer.slice(0, index);
      buffer = buffer.slice(index + 2);
      lines.push(line);
      if (/^\d{3} /.test(line)) return { code: Number(line.slice(0, 3)), lines };
    }
  }
  async function command(line, expected) {
    await writer.write(encoder.encode(line + "\r\n"));
    const result = await reply();
    if (!expected.includes(result.code)) throw new Error("Gmail SMTP: " + result.lines.join(" "));
    return result;
  }
  try {
    socket = connect({ hostname: "smtp.gmail.com", port: 465 }, { secureTransport: "on" });
    reader = socket.readable.getReader();
    writer = socket.writable.getWriter();
    const greeting = await reply();
    if (greeting.code !== 220) throw new Error("Gmail SMTP ไม่พร้อมให้บริการ");
    await command("EHLO msystem.local", [250]);
    await command("AUTH LOGIN", [334]);
    await command(btoa(env.GMAIL_USER), [334]);
    await command(btoa(env.GMAIL_APP_PASSWORD.replace(/\s/g, "")), [235]);
    await command("MAIL FROM:<" + env.GMAIL_USER + ">", [250]);
    await command("RCPT TO:<" + to + ">", [250, 251]);
    await command("DATA", [354]);
    const fromName = base64Utf8("MSYSTEM");
    const subject64 = base64Utf8(subject);
    const html64 = base64Lines(base64Utf8(html));
    const message = "From: =?UTF-8?B?" + fromName + "?= <" + env.GMAIL_USER + ">\r\n" +
      "To: <" + to + ">\r\n" +
      "Subject: =?UTF-8?B?" + subject64 + "?=\r\n" +
      "MIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
      html64 + "\r\n.\r\n";
    await writer.write(encoder.encode(message));
    const sent = await reply();
    if (sent.code !== 250) throw new Error("ไม่สามารถส่งอีเมลได้");
    await command("QUIT", [221]);
    await writer.close();
    socket.close();
    return { sent: true };
  } catch (error) {
    try { await writer?.abort(); } catch {}
    try { socket?.close(); } catch {}
    return { sent: false, error: error.message || "ส่งอีเมลไม่สำเร็จ" };
  }
}
function emailLayout(title, body) {
  return '<!doctype html><html><body style="margin:0;background:#f6f3ec;font-family:Arial,sans-serif;color:#283344;padding:28px"><div style="max-width:560px;margin:auto;background:#fff;border:1px solid #e9e6df;border-radius:18px;padding:28px"><div style="font-size:18px;font-weight:700;color:#416b9f;margin-bottom:22px">MSYSTEM</div><h2 style="margin:0 0 14px">' + title + '</h2><div style="line-height:1.8">' + body + '</div><p style="font-size:12px;color:#7b8795;border-top:1px solid #eee;padding-top:16px;margin-top:24px">อีเมลนี้ส่งโดยระบบสมาชิก MSYSTEM</p></div></body></html>';
}
async function sendOrderEmail(env, order, user, template, title, message) {
  if (!user?.email) return;
  const result = await sendGmail(env, user.email, title, emailLayout(title, message));
  await mailLog(env, user.id, order?.id, user.email, template, result.sent ? "sent" : (result.skipped ? "skipped" : "failed"), result.error || result.reason || null);
}
async function encryptValue(value, secret) {
  if (!secret) throw new Error("ยังไม่ได้ตั้งค่า APP_SECRET สำหรับเข้ารหัสสต็อก");
  const keyBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(value));
  const bytes = new Uint8Array(iv.length + encrypted.byteLength);
  bytes.set(iv, 0);
  bytes.set(new Uint8Array(encrypted), iv.length);
  return btoa(String.fromCharCode(...bytes));
}
async function decryptValue(value, secret) {
  if (!secret || !value) return "";
  const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  const iv = bytes.slice(0, 12);
  const keyBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, bytes.slice(12));
  return new TextDecoder().decode(decrypted);
}
function publicUser(user) {
  if (!user) return null;
  return { id: user.id, email: user.email, name: user.name, avatar_url: user.avatar_url, role: user.role, tier: user.tier, points: user.points, lifetime_spend: user.lifetime_spend, wallet_balance: user.wallet_balance, created_at: user.created_at };
}
async function publicProduct(row, env) {
  return { ...row, price: Number(row.price), compare_at_price: row.compare_at_price == null ? null : Number(row.compare_at_price), image_url: row.image_key ? "/api/media/" + encodeURIComponent(row.image_key) : null };
}
async function orderDetail(env, orderId, userId = null) {
  const order = await first(env.DB,
    "SELECT o.*,u.name AS customer_name,u.email AS customer_email FROM orders o JOIN users u ON u.id=o.user_id WHERE o.id=?",
    orderId
  );
  if (!order || (userId && order.user_id !== userId)) return null;
  const items = await all(env.DB, "SELECT oi.*,p.image_key,p.file_key,p.delivery_mode FROM order_items oi JOIN products p ON p.id=oi.product_id WHERE oi.order_id=?", orderId);
  const events = await all(env.DB, "SELECT e.status,e.message,e.created_at,u.name AS actor_name FROM order_events e LEFT JOIN users u ON u.id=e.actor_id WHERE e.order_id=? ORDER BY e.created_at ASC", orderId);
  const deliveries = await all(env.DB, "SELECT d.id,d.order_item_id,d.delivery_type,d.status,d.download_count,d.max_downloads,d.created_at,oi.product_name FROM deliveries d JOIN order_items oi ON oi.id=d.order_item_id WHERE d.order_id=?", orderId);
  for (const delivery of deliveries) {
    if (delivery.delivery_type !== "file") {
      const inventory = await first(env.DB, "SELECT payload_ciphertext,payload_type FROM digital_inventory WHERE id=(SELECT inventory_id FROM deliveries WHERE id=?)", delivery.id);
      if (inventory?.payload_ciphertext) {
        try { delivery.payload = await decryptValue(inventory.payload_ciphertext, env.APP_SECRET); delivery.payload_type = inventory.payload_type; } catch { delivery.payload_unavailable = true; }
      }
    } else {
      delivery.download_url = "/api/deliveries/" + delivery.id + "/download";
    }
  }
  return { ...order, items, events, deliveries };
}
async function updateOrderEvent(env, orderId, actorId, status, message) {
  await run(env.DB, "INSERT INTO order_events (id,order_id,actor_id,status,message) VALUES (?,?,?,?,?)", id(), orderId, actorId || null, status, message);
}
async function completeOrder(env, orderId, actor, note = "") {
  const order = await first(env.DB, "SELECT * FROM orders WHERE id=?", orderId);
  if (!order) throw new Error("ไม่พบคำสั่งซื้อ");
  if (order.status === "completed") return;
  if (order.payment_status !== "paid") throw new Error("ต้องยืนยันการชำระเงินก่อนปิดงาน");
  const items = await all(env.DB, "SELECT product_type,product_name FROM order_items WHERE order_id=?", orderId);
  const hasGame = items.some(item => String(item.product_type).toLowerCase().includes("game"));
  if (hasGame && !text(note, 500)) throw new Error("กรุณาบันทึกหมายเหตุยืนยันการเติมเกมก่อนปิดงาน");
  await run(env.DB, "UPDATE orders SET status='completed',updated_at=datetime('now'),fulfilled_at=datetime('now'),fulfillment_note=? WHERE id=?", text(note, 500), orderId);
  const user = await first(env.DB, "SELECT * FROM users WHERE id=?", order.user_id);
  if (user) {
    const pointsRate = Number(await getSetting(env, "points_per_100", "1")) || 1;
    const tier = await first(env.DB, "SELECT point_multiplier FROM memberships WHERE name=?", user.tier);
    const earned = Math.floor(Number(order.total) / 100 * pointsRate * (Number(tier?.point_multiplier) || 1));
    const redeemedAlready = await first(env.DB, "SELECT id FROM points_ledger WHERE order_id=? AND reason='redeem' LIMIT 1", orderId);
    if (Number(order.points_used) > 0 && !redeemedAlready) {
      await run(env.DB, "UPDATE users SET points=MAX(0,points-?),updated_at=datetime('now') WHERE id=?", Number(order.points_used), user.id);
      await run(env.DB, "INSERT INTO points_ledger (id,user_id,points,reason,order_id) VALUES (?,?,?,?,?)", id(), user.id, -Number(order.points_used), "redeem", orderId);
    }
    const earnedAlready = await first(env.DB, "SELECT id FROM points_ledger WHERE order_id=? AND reason='purchase' LIMIT 1", orderId);
    if (earned > 0 && !earnedAlready) {
      await run(env.DB, "UPDATE users SET points=points+?,lifetime_spend=lifetime_spend+?,updated_at=datetime('now') WHERE id=?", earned, Number(order.total), user.id);
      await run(env.DB, "INSERT INTO points_ledger (id,user_id,points,reason,order_id) VALUES (?,?,?,?,?)", id(), user.id, earned, "purchase", orderId);
    } else {
      await run(env.DB, "UPDATE users SET lifetime_spend=lifetime_spend+?,updated_at=datetime('now') WHERE id=?", Number(order.total), user.id);
    }
    const nextTier = await first(env.DB, "SELECT name FROM memberships WHERE is_active=1 AND min_spend<=? ORDER BY min_spend DESC LIMIT 1", Number(user.lifetime_spend) + Number(order.total));
    if (nextTier && nextTier.name !== user.tier) {
      await run(env.DB, "UPDATE users SET tier=? WHERE id=?", nextTier.name, user.id);
      await notify(env, user.id, "เลื่อนระดับสมาชิกสำเร็จ", "คุณได้รับระดับสมาชิก " + nextTier.name + " แล้ว", "success", "/member");
    }
    await notify(env, user.id, "คำสั่งซื้อสำเร็จแล้ว", "คำสั่งซื้อ " + order.order_no + " ดำเนินการเรียบร้อยแล้ว", "success", "/orders/" + order.id);
    await updateOrderEvent(env, orderId, actor?.id || null, "completed", text(note, 500) || "ดำเนินการเสร็จสิ้น");
    const fullOrder = { ...order, status: "completed" };
    if (env.GMAIL_USER && env.GMAIL_APP_PASSWORD) {
      await sendOrderEmail(env, fullOrder, user, "order_completed", "คำสั่งซื้อสำเร็จแล้ว", "<p>คำสั่งซื้อ <b>" + order.order_no + "</b> ดำเนินการเสร็จเรียบร้อยแล้ว</p><p>" + text(note, 500) + "</p><p>คุณสามารถตรวจสอบรายละเอียดได้จากบัญชีสมาชิก</p>");
    }
  }
  if (order.affiliate_id) {
    const affiliate = await first(env.DB, "SELECT id,commission_percent FROM affiliates WHERE id=? AND status='approved'", order.affiliate_id);
    if (affiliate) {
      const amount = Math.floor(Number(order.total) * Number(affiliate.commission_percent) / 100);
      if (amount > 0) await run(env.DB, "INSERT OR IGNORE INTO commissions (id,affiliate_id,order_id,amount,status) VALUES (?,?,?,?, 'pending')", id(), affiliate.id, orderId, amount);
    }
  }
  if (order.coupon_code) {
    const coupon = await first(env.DB, "SELECT id FROM coupons WHERE code=? COLLATE NOCASE", order.coupon_code);
    if (coupon) {
      const existing = await first(env.DB, "SELECT id FROM coupon_redemptions WHERE coupon_id=? AND order_id=?", coupon.id, orderId);
      if (!existing) {
        await run(env.DB, "INSERT INTO coupon_redemptions (id,coupon_id,user_id,order_id,discount_amount) VALUES (?,?,?,?,?)", id(), coupon.id, order.user_id, orderId, order.discount_total);
        await run(env.DB, "UPDATE coupons SET used_count=used_count+1 WHERE id=?", coupon.id);
      }
    }
  }
}
async function markPaid(env, order, actor, source = "Thunder") {
  if (order.payment_status === "paid") return;
  await run(env.DB, "UPDATE orders SET payment_status='paid',status='processing',paid_at=datetime('now'),updated_at=datetime('now') WHERE id=?", order.id);
  await updateOrderEvent(env, order.id, actor?.id || null, "processing", "ยืนยันการชำระเงินแล้ว (" + source + ")");
  const user = await first(env.DB, "SELECT * FROM users WHERE id=?", order.user_id);
  await notify(env, order.user_id, "ยืนยันการชำระเงินแล้ว", "ได้รับยอดชำระของคำสั่งซื้อ " + order.order_no + " แล้ว", "success", "/orders/" + order.id);
  if (user && env.GMAIL_USER && env.GMAIL_APP_PASSWORD) {
    await sendOrderEmail(env, order, user, "payment_confirmed", "ยืนยันการชำระเงินแล้ว", "<p>ได้รับการชำระเงินสำหรับคำสั่งซื้อ <b>" + order.order_no + "</b> แล้ว</p><p>ขณะนี้กำลังเตรียมดำเนินการส่งมอบสินค้า</p>");
  }
  const pointsUsed = Number(order.points_used) || 0;
  if (pointsUsed > 0) {
    const already = await first(env.DB, "SELECT id FROM points_ledger WHERE order_id=? AND reason='redeem' LIMIT 1", order.id);
    if (!already) {
      await run(env.DB, "UPDATE users SET points=MAX(0,points-?) WHERE id=?", pointsUsed, order.user_id);
      await run(env.DB, "INSERT INTO points_ledger (id,user_id,points,reason,order_id) VALUES (?,?,?,?,?)", id(), order.user_id, -pointsUsed, "redeem", order.id);
    }
  }
  await run(env.DB, "UPDATE flash_sales SET sold_count=sold_count+(SELECT COALESCE(SUM(quantity),0) FROM order_items WHERE order_id=? AND product_id=flash_sales.product_id) WHERE product_id IN (SELECT product_id FROM order_items WHERE order_id=?) AND is_active=1", order.id, order.id);
  await autoDeliver(env, order.id);
}
async function autoDeliver(env, orderId) {
  const items = await all(env.DB,
    "SELECT oi.id AS item_id,oi.product_id,oi.quantity,oi.product_type,p.delivery_mode,p.file_key,p.name FROM order_items oi JOIN products p ON p.id=oi.product_id WHERE oi.order_id=?",
    orderId
  );
  let pendingManual = false;
  let missingStock = false;
  for (const item of items) {
    const type = String(item.product_type || "").toLowerCase();
    if (type.includes("game") || item.delivery_mode !== "auto") { pendingManual = true; continue; }
    const already = await first(env.DB, "SELECT id FROM deliveries WHERE order_item_id=? LIMIT 1", item.item_id);
    if (already) continue;
    if (type.includes("font") && item.file_key) {
      await run(env.DB,
        "INSERT INTO deliveries (id,order_id,order_item_id,delivery_type,download_key,status) VALUES (?,?,?,?,?,'ready')",
        id(), orderId, item.item_id, "file", randomToken(20)
      );
      continue;
    }
    let allocated = 0;
    for (let i = 0; i < Number(item.quantity); i++) {
      const stock = await first(env.DB, "SELECT id,payload_ciphertext,payload_type FROM digital_inventory WHERE product_id=? AND status='available' ORDER BY created_at ASC LIMIT 1", item.product_id);
      if (!stock) break;
      const update = await run(env.DB, "UPDATE digital_inventory SET status='delivered',order_id=?,delivered_at=datetime('now') WHERE id=? AND status='available'", orderId, stock.id);
      if (Number(update.meta?.changes || 0) !== 1) continue;
      await run(env.DB, "INSERT INTO deliveries (id,order_id,order_item_id,inventory_id,delivery_type,download_key,status) VALUES (?,?,?,?,?,?,'ready')",
        id(), orderId, item.item_id, stock.id, stock.payload_type || "license_key", randomToken(20));
      allocated++;
    }
    if (allocated < Number(item.quantity)) {
      missingStock = true;
      pendingManual = true;
      await createAlert(env, "auto_delivery_stock", "สต็อกส่งมอบอัตโนมัติไม่เพียงพอ", "สินค้า " + item.name + " ต้องการ " + item.quantity + " ชิ้น แต่มีสต็อกไม่พอ", orderId, null, "critical");
    }
  }
  if (!pendingManual && !missingStock) {
    await completeOrder(env, orderId, null, "ส่งมอบสินค้าอัตโนมัติเรียบร้อยแล้ว");
  } else {
    await run(env.DB, "UPDATE orders SET status='processing',updated_at=datetime('now') WHERE id=? AND status NOT IN ('completed','cancelled')", orderId);
  }
}
async function checkCoupon(env, code, userId, subtotal) {
  if (!code) return { discount: 0, coupon: null };
  const coupon = await first(env.DB, "SELECT * FROM coupons WHERE code=? COLLATE NOCASE AND is_active=1", code);
  const now = new Date().toISOString();
  if (!coupon) throw new Error("ไม่พบคูปองนี้หรือคูปองถูกปิดใช้งาน");
  if (coupon.starts_at && new Date(coupon.starts_at) > new Date(now)) throw new Error("คูปองยังไม่เริ่มใช้งาน");
  if (coupon.ends_at && new Date(coupon.ends_at) < new Date(now)) throw new Error("คูปองหมดอายุแล้ว");
  if (subtotal < Number(coupon.min_order)) throw new Error("ยอดซื้อไม่ถึงขั้นต่ำของคูปอง");
  if (coupon.usage_limit != null && Number(coupon.used_count) >= Number(coupon.usage_limit)) throw new Error("คูปองถูกใช้ครบจำนวนแล้ว");
  const used = await first(env.DB, "SELECT COUNT(*) AS n FROM coupon_redemptions WHERE coupon_id=? AND user_id=?", coupon.id, userId);
  if (Number(used?.n || 0) >= Number(coupon.per_user_limit || 1)) throw new Error("คุณใช้คูปองนี้ครบจำนวนแล้ว");
  let discount = coupon.discount_type === "fixed" ? Number(coupon.discount_value) : Math.floor(subtotal * Number(coupon.discount_value) / 100);
  if (coupon.max_discount != null) discount = Math.min(discount, Number(coupon.max_discount));
  return { discount: Math.min(subtotal, Math.max(0, discount)), coupon };
}
async function productById(env, productId) {
  return await first(env.DB, "SELECT * FROM products WHERE id=? AND status='active'", productId);
}
async function createOrder(env, user, body, request) {
  const itemsIn = Array.isArray(body.items) ? body.items : [];
  if (!itemsIn.length || itemsIn.length > 25) throw new Error("กรุณาเลือกสินค้าอย่างน้อย 1 รายการ");
  let subtotal = 0;
  const items = [];
  for (const item of itemsIn) {
    const product = await productById(env, text(item.product_id, 80));
    if (!product) throw new Error("พบสินค้าที่ไม่พร้อมจำหน่าย");
    const qty = Math.max(1, Math.min(20, Math.floor(Number(item.quantity) || 1)));
    let unit = Number(product.price);
    let flash = await first(env.DB, "SELECT * FROM flash_sales WHERE product_id=? AND is_active=1 AND starts_at<=datetime('now') AND ends_at>=datetime('now') ORDER BY discount_percent DESC LIMIT 1", product.id);
    if (flash && (flash.stock_limit == null || Number(flash.sold_count) + qty <= Number(flash.stock_limit))) unit = Math.floor(unit * (100 - Number(flash.discount_percent)) / 100);
    if (user.role === "agent" && product.reseller_price != null) unit = Number(product.reseller_price);
    const lineTotal = unit * qty;
    subtotal += lineTotal;
    items.push({ product, qty, unit, lineTotal, options: safeJson(item.options_json, item.options || {}) });
  }
  for (const item of items) {
    const productType = String(item.product.product_type || "").toLowerCase();
    if (productType.includes("game")) {
      const playerId = text(item.options?.player_id || item.options?.uid, 80);
      if (!playerId) throw new Error("กรุณากรอก UID / Player ID สำหรับสินค้าประเภทเติมเกม");
      item.options.player_id = playerId;
      item.options.server = text(item.options.server, 80);
      item.options.player_name = text(item.options.player_name, 100);
    }
    if (productType.includes("app") && item.options?.recipient_email && !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(item.options.recipient_email)) {
      throw new Error("อีเมลสำหรับรับบริการไม่ถูกต้อง");
    }
  }
  const membership = await first(env.DB, "SELECT * FROM memberships WHERE name=? AND is_active=1", user.tier);
  const memberDiscount = Math.floor(subtotal * (Number(membership?.discount_percent) || 0) / 100);
  const couponResult = await checkCoupon(env, text(body.coupon_code, 64).toUpperCase(), user.id, subtotal - memberDiscount);
  const pointsUsed = Math.max(0, Math.min(Number(user.points) || 0, Math.floor(Number(body.points_to_use) || 0)));
  const pointsRate = Number(await getSetting(env, "points_redeem_rate", "0.1")) || 0.1;
  const pointsDiscount = Math.min(subtotal - memberDiscount - couponResult.discount, Math.floor(pointsUsed * pointsRate));
  const total = Math.max(0, subtotal - memberDiscount - couponResult.discount - pointsDiscount);
  if (total <= 0) throw new Error("ยอดชำระต้องมากกว่า 0 บาท");
  const refCode = parseCookie(request.headers.get("cookie"), "msref") || text(body.referral_code, 32).toUpperCase();
  const affiliate = refCode ? await first(env.DB, "SELECT id,referral_code FROM affiliates WHERE referral_code=? COLLATE NOCASE AND status='approved'", refCode) : null;
  const orderId = id();
  const orderNo = "MS" + new Date().toISOString().replace(/\D/g, "").slice(2, 14) + randomToken(3).toUpperCase();
  const recent = await first(env.DB, "SELECT COUNT(*) AS n FROM orders WHERE user_id=? AND created_at>=datetime('now','-10 minutes')", user.id);
  const riskFlags = [];
  if (Number(recent?.n || 0) >= 4) riskFlags.push("rapid_orders");
  if (total > 20000) riskFlags.push("high_value_order");
  const riskScore = riskFlags.length * 30;
  const statementsToRun = [
    statements(env.DB,
      "INSERT INTO orders (id,order_no,user_id,affiliate_id,subtotal,discount_total,total,coupon_code,referral_code,payment_status,status,customer_note,risk_score,risk_flags,points_used) VALUES (?,?,?,?,?,?,?,?,?,'pending','pending_payment',?,?,?,?)",
      [orderId, orderNo, user.id, affiliate?.id || null, subtotal, subtotal - total, total, couponResult.coupon?.code || null, affiliate?.referral_code || null, text(body.note, 500), riskScore, JSON.stringify(riskFlags), pointsUsed]
    ),
    statements(env.DB, "INSERT INTO order_events (id,order_id,actor_id,status,message) VALUES (?,?,?,?,?)",
      [id(), orderId, user.id, "pending_payment", "สร้างคำสั่งซื้อแล้ว รอชำระเงิน"])
  ];
  for (const item of items) {
    statementsToRun.push(statements(env.DB,
      "INSERT INTO order_items (id,order_id,product_id,product_name,product_type,quantity,unit_price,line_total,options_json) VALUES (?,?,?,?,?,?,?,?,?)",
      [id(), orderId, item.product.id, item.product.name, item.product.product_type, item.qty, item.unit, item.lineTotal, JSON.stringify(item.options)]
    ));
  }
  await env.DB.batch(statementsToRun);
  if (riskFlags.length) await createAlert(env, "order_risk", "พบคำสั่งซื้อที่ควรตรวจสอบ", "ออเดอร์ " + orderNo + " มีสัญญาณ: " + riskFlags.join(", "), orderId, user.id, "warning");
  await activity(env, user, "order_created", "order", orderId, { order_no: orderNo, total }, request);
  await notify(env, user.id, "สร้างคำสั่งซื้อแล้ว", "คำสั่งซื้อ " + orderNo + " รอชำระเงิน", "info", "/orders/" + orderId);
  return { id: orderId, order_no: orderNo, subtotal, discount_total: subtotal - total, total, status: "pending_payment" };
}
async function generateQr(env, order) {
  if (!env.THUNDER_API_KEY || !env.PROMPTPAY_MSISDN) throw Object.assign(new Error("ร้านยังไม่ได้ตั้งค่าช่องทางรับชำระเงิน กรุณาติดต่อแอดมิน"), { status: 503 });
  const prompt = String(env.PROMPTPAY_MSISDN).replace(/\D/g, "");
  const payload = { type: "PROMPTPAY", amount: Number(order.total) };
  if (prompt.length === 10 && prompt.startsWith("0")) payload.msisdn = prompt;
  else if (prompt.length === 13) payload.natId = prompt;
  else if (prompt.length === 15) payload.eWalletId = prompt;
  else throw new Error("รูปแบบพร้อมเพย์ในระบบไม่ถูกต้อง");
  const response = await fetch("https://api.thunder.in.th/v1/qr/generate", {
    method: "POST",
    headers: { "authorization": "Bearer " + env.THUNDER_API_KEY, "content-type": "application/json" },
    body: JSON.stringify(payload)
  });
  const result = await response.json();
  if (!response.ok || result.status !== 200 || !result.data?.image) throw new Error(result.message || "ไม่สามารถสร้าง QR Code ได้");
  const imageBytes = Uint8Array.from(atob(result.data.image), c => c.charCodeAt(0));
  const key = "payments/" + order.order_no + "/qr.png";
  await env.MEDIA.put(key, imageBytes, { httpMetadata: { contentType: result.data.mime || "image/png" } });
  await run(env.DB, "UPDATE orders SET payment_qr_key=?,payment_qr_payload=?,payment_expires_at=datetime('now','+20 minutes'),updated_at=datetime('now') WHERE id=?", key, result.data.payload, order.id);
  return { image: "data:" + (result.data.mime || "image/png") + ";base64," + result.data.image, expires_in: 1200 };
}
async function uploadSlip(env, user, order, file) {
  if (!file || !ALLOWED_IMAGE_TYPES.has(file.type) || file.size > MAX_SLIP_BYTES) throw new Error("รองรับ JPG, PNG, WebP หรือ GIF ขนาดไม่เกิน 4 MB");
  if (order.payment_status === "paid") throw new Error("คำสั่งซื้อนี้ได้รับการชำระเงินแล้ว");
  const ext = file.type === "image/png" ? "png" : file.type === "image/webp" ? "webp" : file.type === "image/gif" ? "gif" : "jpg";
  const key = "slips/" + order.order_no + "/" + id() + "." + ext;
  await env.MEDIA.put(key, file.stream(), { httpMetadata: { contentType: file.type } });
  await run(env.DB, "UPDATE orders SET payment_proof_key=?,payment_status='verifying',status='payment_review',updated_at=datetime('now') WHERE id=?", key, order.id);
  await updateOrderEvent(env, order.id, user.id, "payment_review", "ได้รับหลักฐานการชำระเงินแล้ว กำลังตรวจสอบ");
  if (!env.THUNDER_API_KEY) {
    await createAlert(env, "payment_manual_review", "ต้องตรวจสอบสลิปด้วยตนเอง", "ยังไม่ได้ตั้งค่าบริการตรวจสอบสลิป", order.id, user.id, "warning");
    await notify(env, user.id, "ได้รับสลิปแล้ว", "ร้านได้รับหลักฐานแล้วและจะตรวจสอบให้", "info", "/orders/" + order.id);
    return { verified: false, manual: true };
  }
  const form = new FormData();
  form.set("image", file, file.name || "payment-slip." + ext);
  form.set("matchAmount", String(Number(order.total)));
  form.set("matchAccount", "true");
  form.set("checkDuplicate", "true");
  const response = await fetch("https://api.thunder.in.th/v2/verify/bank", {
    method: "POST",
    headers: { authorization: "Bearer " + env.THUNDER_API_KEY },
    body: form
  });
  const result = await response.json();
  const data = result.data || {};
  const slipAmount = Number(data.amountInSlip ?? data.amount?.amount ?? data.amount ?? 0);
  const amountMatched = data.isAmountMatched === true || (slipAmount > 0 && Math.abs(slipAmount - Number(order.total)) < 0.01);
  const accountMatched = data.isAccountMatched === true || Boolean(data.matchedAccount);
  if (response.ok && result.success === true && amountMatched && accountMatched) {
    const latest = await first(env.DB, "SELECT * FROM orders WHERE id=?", order.id);
    await markPaid(env, latest, user, "Thunder");
    await activity(env, user, "slip_verified", "order", order.id, { amount: slipAmount, transRef: data.transRef || "" });
    return { verified: true, amount: slipAmount };
  }
  const reason = result.error?.message || result.message || (!amountMatched ? "ยอดเงินไม่ตรงกับคำสั่งซื้อ" : "ไม่สามารถยืนยันบัญชีผู้รับได้");
  await run(env.DB, "UPDATE orders SET payment_status='review',status='payment_review',updated_at=datetime('now') WHERE id=?", order.id);
  await createAlert(env, "slip_verification_failed", "ตรวจสอบสลิปไม่ผ่าน", "ออเดอร์ " + order.order_no + ": " + reason, order.id, user.id, "critical");
  await notify(env, user.id, "สลิปอยู่ระหว่างตรวจสอบ", "ยังไม่สามารถยืนยันการชำระเงินได้ กรุณารอเจ้าหน้าที่ตรวจสอบ", "warning", "/orders/" + order.id);
  return { verified: false, manual: true };
}
async function uploadToR2(env, request, folder = "uploads") {
  const form = await request.formData();
  const file = form.get("file");
  const requestedFolder = text(form.get("folder"), 30).toLowerCase();
  const allowedFolders = new Set(["products", "banners", "fonts", "claims", "tickets", "proofs"]);
  const prefix = allowedFolders.has(requestedFolder) ? requestedFolder : folder;
  if (!(file instanceof File) || file.size > 12 * 1024 * 1024) throw new Error("ไฟล์ไม่ถูกต้องหรือมีขนาดเกิน 12 MB");
  const allowed = new Set(["image/jpeg", "image/png", "image/webp", "image/gif", "font/ttf", "font/otf", "font/woff", "font/woff2", "application/zip", "application/x-zip-compressed", "application/octet-stream", "application/pdf"]);
  if (!allowed.has(file.type)) throw new Error("ชนิดไฟล์นี้ไม่รองรับ");
  const extension = (file.name.split(".").pop() || "bin").replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 8);
  const key = prefix + "/" + new Date().toISOString().slice(0, 10) + "/" + id() + "." + extension;
  await env.MEDIA.put(key, file.stream(), { httpMetadata: { contentType: file.type }, customMetadata: { originalName: file.name.slice(0, 120) } });
  return { key, url: "/api/media/" + encodeURIComponent(key), size: file.size, content_type: file.type };
}
async function mediaResponse(request, env, key) {
  const object = await env.MEDIA.get(key);
  if (!object) return fail("ไม่พบไฟล์", 404);
  const isPublic = /^(products|banners)\//.test(key);
  if (!isPublic) {
    const user = await needUser(request, env);
    if (key.startsWith("slips/") || key.startsWith("payments/")) {
      const order = await first(env.DB, "SELECT user_id FROM orders WHERE payment_proof_key=? OR payment_qr_key=?", key, key);
      if (!order || (order.user_id !== user.id && !["admin", "owner"].includes(user.role))) return fail("ไม่มีสิทธิ์ดูไฟล์นี้", 403);
    } else if (!["admin", "owner"].includes(user.role)) {
      const owns = await first(env.DB, "SELECT d.id FROM deliveries d JOIN orders o ON o.id=d.order_id WHERE o.user_id=? AND (SELECT p.file_key FROM order_items oi JOIN products p ON p.id=oi.product_id WHERE oi.id=d.order_item_id)=?", user.id, key);
      if (!owns) return fail("ไม่มีสิทธิ์ดูไฟล์นี้", 403);
    }
  }
  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("etag", object.httpEtag);
  headers.set("cache-control", isPublic ? "public, max-age=3600" : "private, no-store");
  return new Response(object.body, { headers });
}
async function routeApi(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") return new Response(null, { status: 204, headers: { "access-control-allow-methods": "GET,POST,PATCH,PUT,DELETE,OPTIONS", "access-control-allow-headers": "content-type", "access-control-max-age": "86400" } });
  if (method !== "GET" && method !== "HEAD") {
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin) return fail("คำขอไม่ถูกต้อง", 403);
  }
  if (path === "/api/health") return json({ ok: true, service: "MSYSTEM", timestamp: iso() });
  if (path === "/api/config" && method === "GET") {
    const csrf = randomToken(18);
    return json({
      ok: true,
      store_name: await getSetting(env, "store_name", "MSYSTEM"),
      announcement: await getSetting(env, "announcement", ""),
      support_email: await getSetting(env, "support_email", ""),
      google_client_id: env.GOOGLE_CLIENT_ID || "",
      currency: await getSetting(env, "currency", "THB"),
      csrf
    }, 200, { "set-cookie": "mscsrf=" + csrf + "; Path=/; Secure; SameSite=Lax; Max-Age=3600" });
  }
  if (path === "/api/auth/google" && method === "POST") {
    const body = await request.json();
    const csrfCookie = parseCookie(request.headers.get("cookie"), "mscsrf");
    if (!csrfCookie || !body.csrf || csrfCookie !== body.csrf) return fail("ไม่ผ่านการตรวจสอบความปลอดภัยของ Google Sign-In", 403);
    const claims = await verifyGoogleToken(body.credential, env.GOOGLE_CLIENT_ID);
    const email = String(claims.email).toLowerCase();
    const existing = await first(env.DB, "SELECT * FROM users WHERE google_sub=? OR email=? COLLATE NOCASE", claims.sub, email);
    const adminEmail = String(env.ADMIN_EMAIL || "").toLowerCase();
    const isConfiguredOwner = Boolean(adminEmail && email === adminEmail);
    if (existing && existing.google_sub !== claims.sub && !(isConfiguredOwner && ["admin", "owner"].includes(existing.role))) {
      throw Object.assign(new Error("อีเมลนี้ถูกผูกกับบัญชีอื่นแล้ว"), { status: 409 });
    }
    const role = isConfiguredOwner || existing?.role === "admin" || existing?.role === "owner"
      ? (existing?.role === "owner" ? "owner" : "admin") : "member";
    const userId = existing?.id || id();
    if (existing) {
      await run(env.DB, "UPDATE users SET google_sub=?,name=COALESCE(NULLIF(name,''),?),avatar_url=?,role=?,updated_at=datetime('now') WHERE id=?", claims.sub, text(claims.name, 120), claims.picture || null, role, userId);
    } else {
      await run(env.DB, "INSERT INTO users (id,google_sub,email,name,avatar_url,role,tier) VALUES (?,?,?,?,?,?, 'Member')", userId, claims.sub, email, text(claims.name, 120) || email.split("@")[0], claims.picture || null, role);
    }
    const token = randomToken(32);
    await run(env.DB, "INSERT INTO sessions (id,user_id,token_hash,expires_at) VALUES (?,?,?,datetime('now','+30 days'))", id(), userId, await hash(token));
    const user = await first(env.DB, "SELECT * FROM users WHERE id=?", userId);
    await activity(env, user, existing ? "login_google" : "register_google", "user", userId, {}, request);
    return json({ ok: true, user: publicUser(user) }, 200, { "set-cookie": COOKIE + "=" + token + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000" });
  }
  if (path === "/api/auth/logout" && method === "POST") {
    const token = parseCookie(request.headers.get("cookie"), COOKIE);
    if (token) await run(env.DB, "DELETE FROM sessions WHERE token_hash=?", await hash(token));
    return json({ ok: true }, 200, { "set-cookie": getCookieOptions(0) });
  }
  if (path === "/api/me" && method === "GET") {
    const user = await getUser(request, env);
    if (!user) return json({ ok: true, user: null });
    const unread = await first(env.DB, "SELECT COUNT(*) AS count FROM notifications WHERE user_id=? AND read_at IS NULL", user.id);
    const affiliate = await first(env.DB, "SELECT * FROM affiliates WHERE user_id=?", user.id);
    return json({ ok: true, user: publicUser(user), unread: Number(unread?.count || 0), affiliate: affiliate ? { ...affiliate } : null });
  }
  if (path === "/api/profile" && method === "PATCH") {
    const user = await needUser(request, env);
    const body = await request.json();
    const name = text(body.name, 80);
    if (name.length < 2) return fail("ชื่อที่แสดงต้องมีอย่างน้อย 2 ตัวอักษร");
    await run(env.DB, "UPDATE users SET name=?,updated_at=datetime('now') WHERE id=?", name, user.id);
    await activity(env, user, "profile_updated", "user", user.id, { name }, request);
    return json({ ok: true, name });
  }
  if (path === "/api/referral/click" && method === "POST") {
    const body = await request.json();
    const code = text(body.code, 32).toUpperCase();
    const affiliate = await first(env.DB, "SELECT id FROM affiliates WHERE referral_code=? AND status='approved'", code);
    if (!affiliate) return json({ ok: true, tracked: false });
    const ip = request.headers.get("cf-connecting-ip") || "";
    await run(env.DB, "INSERT INTO affiliate_clicks (id,affiliate_id,visitor_hash) VALUES (?,?,?)", id(), affiliate.id, ip ? await hash(ip) : null);
    return json({ ok: true, tracked: true }, 200, { "set-cookie": "msref=" + encodeURIComponent(code) + "; Path=/; Secure; SameSite=Lax; Max-Age=2592000" });
  }
  if (path === "/api/categories" && method === "GET") {
    return json({ ok: true, categories: await all(env.DB, "SELECT * FROM categories WHERE is_active=1 ORDER BY sort_order,name") });
  }
  if (path === "/api/products" && method === "GET") {
    const category = text(url.searchParams.get("category"), 80);
    const q = text(url.searchParams.get("q"), 80);
    const rows = await all(env.DB,
      "SELECT p.*,c.name AS category_name FROM products p LEFT JOIN categories c ON c.id=p.category_id WHERE p.status='active' AND (?='' OR p.category_id=? OR c.slug=?) AND (?='' OR p.name LIKE '%'||?||'%' OR p.description LIKE '%'||?||'%') ORDER BY p.featured DESC,p.sort_order,p.created_at DESC",
      category, category, category, q, q, q
    );
    return json({ ok: true, products: await Promise.all(rows.map(row => publicProduct(row, env))) });
  }
  const productMatch = path.match(/^\/api\/products\/([^/]+)$/);
  if (productMatch && method === "GET") {
    const product = await first(env.DB, "SELECT p.*,c.name AS category_name FROM products p LEFT JOIN categories c ON c.id=p.category_id WHERE p.id=? AND p.status='active'", decodeURIComponent(productMatch[1]));
    if (!product) return fail("ไม่พบสินค้า", 404);
    const reviews = await all(env.DB, "SELECT r.id,r.rating,r.title,r.body,r.created_at,u.name AS customer_name FROM reviews r JOIN users u ON u.id=r.user_id WHERE r.product_id=? AND r.status='approved' ORDER BY r.created_at DESC LIMIT 20", product.id);
    const flash = await first(env.DB, "SELECT * FROM flash_sales WHERE product_id=? AND is_active=1 AND starts_at<=datetime('now') AND ends_at>=datetime('now') ORDER BY discount_percent DESC LIMIT 1", product.id);
    return json({ ok: true, product: await publicProduct(product, env), reviews, flash_sale: flash });
  }
  if (path === "/api/flash-sales" && method === "GET") {
    const rows = await all(env.DB, "SELECT f.*,p.name AS product_name,p.price,p.image_key FROM flash_sales f JOIN products p ON p.id=f.product_id WHERE f.is_active=1 AND f.starts_at<=datetime('now') AND f.ends_at>=datetime('now') AND p.status='active' ORDER BY f.ends_at ASC");
    return json({ ok: true, flash_sales: rows.map(x => ({ ...x, image_url: x.image_key ? "/api/media/" + encodeURIComponent(x.image_key) : null })) });
  }
  if (path.startsWith("/api/media/") && method === "GET") {
    return mediaResponse(request, env, decodeURIComponent(path.slice("/api/media/".length)));
  }
  const publicReviews = path === "/api/reviews" && method === "GET";
  if (publicReviews) {
    const productId = text(url.searchParams.get("product"), 80);
    return json({ ok: true, reviews: await all(env.DB, "SELECT r.*,u.name AS customer_name FROM reviews r JOIN users u ON u.id=r.user_id WHERE r.status='approved' AND (?='' OR r.product_id=?) ORDER BY r.created_at DESC LIMIT 100", productId, productId) });
  }
  if (path === "/api/orders" && method === "POST") {
    const user = await needUser(request, env);
    const result = await createOrder(env, user, await request.json(), request);
    return json({ ok: true, order: result }, 201);
  }
  if (path === "/api/orders" && method === "GET") {
    const user = await needUser(request, env);
    const orders = await all(env.DB, "SELECT o.*, (SELECT GROUP_CONCAT(product_name, ', ') FROM order_items WHERE order_id=o.id) AS items_summary FROM orders o WHERE o.user_id=? ORDER BY o.created_at DESC LIMIT 100", user.id);
    return json({ ok: true, orders });
  }
  const orderRoute = path.match(/^\/api\/orders\/([^/]+)(?:\/(qr|slip|events))?$/);
  if (orderRoute) {
    const user = await needUser(request, env);
    const orderId = decodeURIComponent(orderRoute[1]);
    const order = await first(env.DB, "SELECT * FROM orders WHERE id=?", orderId);
    if (!order || (order.user_id !== user.id && !["admin", "owner"].includes(user.role))) return fail("ไม่พบคำสั่งซื้อ", 404);
    if (orderRoute[2] === "qr" && method === "POST") {
      const qr = await generateQr(env, order);
      return json({ ok: true, ...qr });
    }
    if (orderRoute[2] === "slip" && method === "POST") {
      const form = await request.formData();
      return json({ ok: true, ...(await uploadSlip(env, user, order, form.get("file") || form.get("image"))) });
    }
    if (orderRoute[2] === "events" && method === "GET") {
      return json({ ok: true, events: await all(env.DB, "SELECT status,message,created_at FROM order_events WHERE order_id=? ORDER BY created_at ASC", orderId) });
    }
    if (!orderRoute[2] && method === "GET") {
      return json({ ok: true, order: await orderDetail(env, orderId, user.id === order.user_id ? user.id : null) });
    }
  }
  if (path === "/api/notifications" && method === "GET") {
    const user = await needUser(request, env);
    return json({ ok: true, notifications: await all(env.DB, "SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 60", user.id) });
  }
  const notificationMatch = path.match(/^\/api\/notifications\/([^/]+)\/read$/);
  if (notificationMatch && method === "POST") {
    const user = await needUser(request, env);
    await run(env.DB, "UPDATE notifications SET read_at=datetime('now') WHERE id=? AND user_id=?", decodeURIComponent(notificationMatch[1]), user.id);
    return json({ ok: true });
  }
  if (path === "/api/points" && method === "GET") {
    const user = await needUser(request, env);
    const ledger = await all(env.DB, "SELECT * FROM points_ledger WHERE user_id=? ORDER BY created_at DESC LIMIT 60", user.id);
    return json({ ok: true, balance: Number(user.points), ledger, rate: Number(await getSetting(env, "points_redeem_rate", "0.1")) });
  }
  if (path === "/api/membership" && method === "GET") {
    const user = await needUser(request, env);
    const tiers = await all(env.DB, "SELECT * FROM memberships WHERE is_active=1 ORDER BY min_spend ASC");
    return json({ ok: true, current: user.tier, lifetime_spend: user.lifetime_spend, tiers: tiers.map(t => ({ ...t, benefits: safeJson(t.benefits_json, []) })) });
  }
  if (path === "/api/affiliate/apply" && method === "POST") {
    const user = await needUser(request, env);
    const existing = await first(env.DB, "SELECT * FROM affiliates WHERE user_id=?", user.id);
    if (existing) return json({ ok: true, affiliate: existing });
    const code = "MS" + randomToken(4).toUpperCase();
    const affiliateId = id();
    await run(env.DB, "INSERT INTO affiliates (id,user_id,referral_code,commission_percent,status) VALUES (?,?,?,?, 'pending')", affiliateId, user.id, code, 5);
    await activity(env, user, "affiliate_applied", "affiliate", affiliateId, {}, request);
    return json({ ok: true, status: "pending", referral_code: code }, 201);
  }
  if (path === "/api/affiliate" && method === "GET") {
    const user = await needUser(request, env);
    const affiliate = await first(env.DB, "SELECT * FROM affiliates WHERE user_id=?", user.id);
    if (!affiliate) return json({ ok: true, affiliate: null });
    const [orders, commissions, clicks, withdrawals] = await Promise.all([
      all(env.DB, "SELECT order_no,total,status,created_at FROM orders WHERE affiliate_id=? ORDER BY created_at DESC LIMIT 50", affiliate.id),
      all(env.DB, "SELECT c.*,o.order_no FROM commissions c JOIN orders o ON o.id=c.order_id WHERE c.affiliate_id=? ORDER BY c.created_at DESC LIMIT 100", affiliate.id),
      first(env.DB, "SELECT COUNT(*) AS count FROM affiliate_clicks WHERE affiliate_id=?", affiliate.id),
      all(env.DB, "SELECT * FROM withdrawal_requests WHERE user_id=? AND partner_type='affiliate' ORDER BY created_at DESC LIMIT 30", user.id)
    ]);
    const balance = commissions.filter(c => ["available", "pending"].includes(c.status)).reduce((sum, c) => sum + Number(c.amount), 0);
    return json({ ok: true, affiliate, orders, commissions, clicks: Number(clicks?.count || 0), withdrawals, balance });
  }
  if (path === "/api/affiliate/withdraw" && method === "POST") {
    const user = await needUser(request, env);
    const affiliate = await first(env.DB, "SELECT * FROM affiliates WHERE user_id=? AND status='approved'", user.id);
    if (!affiliate) return fail("บัญชีตัวแทนยังไม่ได้รับอนุมัติ", 403);
    const body = await request.json();
    const amount = money(body.amount);
    const [sum, min] = await Promise.all([
      first(env.DB, "SELECT COALESCE(SUM(amount),0) AS amount FROM commissions WHERE affiliate_id=? AND status='available'", affiliate.id),
      getSetting(env, "withdraw_minimum", "300")
    ]);
    if (amount < Number(min) || amount > Number(sum?.amount || 0)) return fail("ยอดถอนต่ำกว่าขั้นต่ำหรือเกินยอดที่ถอนได้");
    if (!text(body.bank_name, 80) || !text(body.account_name, 100) || !text(body.account_number, 40)) return fail("กรุณากรอกบัญชีรับเงินให้ครบ");
    await run(env.DB, "INSERT INTO withdrawal_requests (id,user_id,partner_type,amount,bank_name,account_name,account_number,status) VALUES (?,?,?,?,?,?,?,'pending')",
      id(), user.id, "affiliate", amount, text(body.bank_name, 80), text(body.account_name, 100), text(body.account_number, 40));
    await activity(env, user, "affiliate_withdraw_requested", "affiliate", affiliate.id, { amount });
    return json({ ok: true, message: "ส่งคำขอถอนเงินแล้ว" }, 201);
  }
  if (path === "/api/tickets" && method === "GET") {
    const user = await needUser(request, env);
    return json({ ok: true, tickets: await all(env.DB, "SELECT t.*,(SELECT COUNT(*) FROM ticket_messages m WHERE m.ticket_id=t.id) AS message_count FROM tickets t WHERE t.user_id=? ORDER BY t.updated_at DESC", user.id) });
  }
  if (path === "/api/tickets" && method === "POST") {
    const user = await needUser(request, env);
    const body = await request.json();
    const subject = text(body.subject, 140);
    const message = text(body.message, 4000);
    if (subject.length < 4 || message.length < 8) return fail("กรุณากรอกหัวข้อและรายละเอียดให้ครบ");
    const ticketId = id();
    const ticketNo = "TK" + randomToken(5).toUpperCase();
    await run(env.DB, "INSERT INTO tickets (id,ticket_no,user_id,order_id,category,subject,priority,status) VALUES (?,?,?,?,?,?,'normal','open')",
      ticketId, ticketNo, user.id, body.order_id || null, text(body.category, 40) || "general", subject);
    await run(env.DB, "INSERT INTO ticket_messages (id,ticket_id,sender_id,body) VALUES (?,?,?,?)", id(), ticketId, user.id, message);
    await activity(env, user, "ticket_created", "ticket", ticketId, {}, request);
    return json({ ok: true, ticket_id: ticketId, ticket_no: ticketNo }, 201);
  }
  const ticketMatch = path.match(/^\/api\/tickets\/([^/]+)(?:\/messages)?$/);
  if (ticketMatch && method === "GET") {
    const user = await needUser(request, env);
    const ticket = await first(env.DB, "SELECT * FROM tickets WHERE id=? AND user_id=?", decodeURIComponent(ticketMatch[1]), user.id);
    if (!ticket) return fail("ไม่พบ Ticket", 404);
    const messages = await all(env.DB, "SELECT m.*,u.name AS sender_name,u.role AS sender_role FROM ticket_messages m JOIN users u ON u.id=m.sender_id WHERE m.ticket_id=? ORDER BY m.created_at ASC", ticket.id);
    return json({ ok: true, ticket, messages });
  }
  if (ticketMatch && method === "POST") {
    const user = await needUser(request, env);
    const ticketId = decodeURIComponent(ticketMatch[1]);
    const ticket = await first(env.DB, "SELECT * FROM tickets WHERE id=? AND user_id=?", ticketId, user.id);
    if (!ticket) return fail("ไม่พบ Ticket", 404);
    const body = await request.json();
    const message = text(body.message, 4000);
    if (!message) return fail("กรุณาพิมพ์ข้อความ");
    await run(env.DB, "INSERT INTO ticket_messages (id,ticket_id,sender_id,body) VALUES (?,?,?,?)", id(), ticketId, user.id, message);
    await run(env.DB, "UPDATE tickets SET status='open',updated_at=datetime('now') WHERE id=?", ticketId);
    return json({ ok: true });
  }
  if (path === "/api/refunds" && method === "GET") {
    const user = await needUser(request, env);
    return json({ ok: true, claims: await all(env.DB, "SELECT * FROM refund_claims WHERE user_id=? ORDER BY created_at DESC", user.id) });
  }
  if (path === "/api/refunds" && method === "POST") {
    const user = await needUser(request, env);
    const body = await request.json();
    const order = await first(env.DB, "SELECT * FROM orders WHERE id=? AND user_id=?", text(body.order_id, 80), user.id);
    if (!order || !["paid", "completed"].includes(order.status) && order.payment_status !== "paid") return fail("ไม่พบออเดอร์หรือออเดอร์ยังไม่ชำระเงิน");
    const duplicate = await first(env.DB, "SELECT id FROM refund_claims WHERE order_id=? AND status NOT IN ('rejected','closed')", order.id);
    if (duplicate) return fail("คำสั่งซื้อนี้มีคำร้องที่ยังดำเนินการอยู่แล้ว");
    const claimId = id();
    await run(env.DB, "INSERT INTO refund_claims (id,order_id,user_id,claim_type,reason,requested_amount,status) VALUES (?,?,?,?,?,?,'submitted')",
      claimId, order.id, user.id, text(body.claim_type, 30) || "refund", text(body.reason, 2000), money(body.amount || order.total));
    await run(env.DB, "INSERT INTO refund_events (id,claim_id,actor_id,status,note) VALUES (?,?,?,?,?)", id(), claimId, user.id, "submitted", text(body.reason, 2000));
    await createAlert(env, "refund_claim", "มีคำร้องคืนเงิน/เคลมใหม่", "คำร้องจาก " + user.email, order.id, user.id, "warning");
    await notify(env, user.id, "ส่งคำร้องเรียบร้อย", "ทีมงานได้รับคำร้องของคุณแล้ว", "info", "/member");
    return json({ ok: true, claim_id: claimId }, 201);
  }
  if (path === "/api/content" && method === "GET") {
    const type = text(url.searchParams.get("type"), 30);
    const rows = await all(env.DB, "SELECT id,content_type,slug,title,content,image_key,sort_order,starts_at,ends_at FROM site_content WHERE is_active=1 AND (?='' OR content_type=?) AND (starts_at IS NULL OR starts_at<=datetime('now')) AND (ends_at IS NULL OR ends_at>=datetime('now')) ORDER BY sort_order,created_at DESC LIMIT 100", type, type);
    return json({ ok: true, content: rows.map(row => ({ ...row, image_url: row.image_key ? "/api/media/" + encodeURIComponent(row.image_key) : null })) });
  }
  if (path === "/api/reviews" && method === "POST") {
    const user = await needUser(request, env);
    const body = await request.json();
    const productId = text(body.product_id, 80);
    const orderId = text(body.order_id, 80);
    const purchased = await first(env.DB, "SELECT oi.id FROM order_items oi JOIN orders o ON o.id=oi.order_id WHERE oi.product_id=? AND o.id=? AND o.user_id=? AND o.status='completed'", productId, orderId, user.id);
    if (!purchased) return fail("รีวิวได้เฉพาะสินค้าที่ซื้อและได้รับแล้ว");
    const rating = Math.max(1, Math.min(5, Math.floor(Number(body.rating) || 0)));
    const reviewId = id();
    await run(env.DB, "INSERT INTO reviews (id,product_id,user_id,order_id,rating,title,body,status,is_verified_purchase) VALUES (?,?,?,?,?,?,?,'pending',1)",
      reviewId, productId, user.id, orderId, rating, text(body.title, 120), text(body.body, 1500));
    return json({ ok: true, review_id: reviewId }, 201);
  }
  if (path === "/api/deliveries" && method === "GET") {
    const user = await needUser(request, env);
    const deliveries = await all(env.DB, "SELECT d.id,d.delivery_type,d.status,d.created_at,oi.product_name,oi.order_id FROM deliveries d JOIN order_items oi ON oi.id=d.order_item_id JOIN orders o ON o.id=d.order_id WHERE o.user_id=? ORDER BY d.created_at DESC", user.id);
    return json({ ok: true, deliveries });
  }
  const deliveryMatch = path.match(/^\/api\/deliveries\/([^/]+)\/download$/);
  if (deliveryMatch && method === "GET") {
    const user = await needUser(request, env);
    const delivery = await first(env.DB, "SELECT d.*,o.user_id,oi.product_name,p.file_key FROM deliveries d JOIN orders o ON o.id=d.order_id JOIN order_items oi ON oi.id=d.order_item_id JOIN products p ON p.id=oi.product_id WHERE d.id=?", decodeURIComponent(deliveryMatch[1]));
    if (!delivery || (delivery.user_id !== user.id && !["admin", "owner"].includes(user.role))) return fail("ไม่พบไฟล์หรือไม่มีสิทธิ์", 404);
    if (delivery.delivery_type !== "file" || !delivery.file_key) return fail("รายการนี้ไม่มีไฟล์ดาวน์โหลด", 400);
    if (Number(delivery.download_count) >= Number(delivery.max_downloads || 5)) return fail("ดาวน์โหลดครบจำนวนที่กำหนดแล้ว", 403);
    const object = await env.MEDIA.get(delivery.file_key);
    if (!object) return fail("ไม่พบไฟล์", 404);
    await run(env.DB, "UPDATE deliveries SET download_count=download_count+1 WHERE id=?", delivery.id);
    const headers = new Headers();
    object.writeHttpMetadata(headers);
    headers.set("content-disposition", "attachment; filename*=UTF-8''" + encodeURIComponent(delivery.product_name + ".file"));
    headers.set("cache-control", "private, no-store");
    return new Response(object.body, { headers });
  }
  const adminPrefix = "/api/admin";
  if (path.startsWith(adminPrefix)) {
    const admin = await needAdmin(request, env);
    if (path === "/api/admin/fulfillment-queue" && method === "GET") {
      const type = text(url.searchParams.get("type"), 40);
      const rows = await all(env.DB,
        "SELECT o.*,u.name AS customer_name,u.email AS customer_email,(SELECT GROUP_CONCAT(product_name, ', ') FROM order_items WHERE order_id=o.id) AS items_summary,(SELECT GROUP_CONCAT(DISTINCT product_type) FROM order_items WHERE order_id=o.id) AS product_types FROM orders o JOIN users u ON u.id=o.user_id WHERE o.payment_status='paid' AND o.status IN ('processing','waiting_customer','on_hold') AND (?='' OR EXISTS (SELECT 1 FROM order_items oi WHERE oi.order_id=o.id AND oi.product_type=?)) ORDER BY o.created_at ASC LIMIT 250",
        type, type
      );
      return json({ ok: true, orders: rows });
    }
    if (path === "/api/admin/payments" && method === "GET") {
      const rows = await all(env.DB, "SELECT o.id,o.order_no,o.total,o.payment_status,o.status,o.payment_reference,o.payment_proof_key,o.created_at,u.name AS customer_name,u.email FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC LIMIT 300");
      return json({ ok: true, payments: rows.map(row => ({ ...row, slip_url: row.payment_proof_key ? "/api/media/" + encodeURIComponent(row.payment_proof_key) : null })) });
    }
    if (path === "/api/admin/email-logs" && method === "GET") {
      return json({ ok: true, email_logs: await all(env.DB, "SELECT e.*,u.name AS customer_name FROM email_logs e LEFT JOIN users u ON u.id=e.user_id ORDER BY e.created_at DESC LIMIT 300") });
    }
    if (path === "/api/admin/finance" && method === "GET") {
      const [revenue,cost,expense,refund,commission] = await Promise.all([
        first(env.DB, "SELECT COALESCE(SUM(total),0) AS amount FROM orders WHERE payment_status='paid'"),
        first(env.DB, "SELECT COALESCE(SUM(oi.quantity*p.cost_price),0) AS amount FROM order_items oi JOIN products p ON p.id=oi.product_id JOIN orders o ON o.id=oi.order_id WHERE o.payment_status='paid'"),
        first(env.DB, "SELECT COALESCE(SUM(amount),0) AS amount FROM expenses"),
        first(env.DB, "SELECT COALESCE(SUM(requested_amount),0) AS amount FROM refund_claims WHERE status='refunded'"),
        first(env.DB, "SELECT COALESCE(SUM(amount),0) AS amount FROM commissions WHERE status IN ('pending','available','paid')")
      ]);
      const recent = await all(env.DB, "SELECT * FROM expenses ORDER BY expense_date DESC,created_at DESC LIMIT 100");
      return json({ ok: true, revenue:Number(revenue?.amount||0), cost:Number(cost?.amount||0), expenses:Number(expense?.amount||0), refunds:Number(refund?.amount||0), commissions:Number(commission?.amount||0), estimated_profit:Number(revenue?.amount||0)-Number(cost?.amount||0)-Number(expense?.amount||0)-Number(refund?.amount||0)-Number(commission?.amount||0), recent_expenses:recent });
    }
    if (path === "/api/admin/expenses" && method === "GET") return json({ ok: true, expenses: await all(env.DB, "SELECT e.*,u.name AS creator_name FROM expenses e LEFT JOIN users u ON u.id=e.created_by ORDER BY expense_date DESC,created_at DESC LIMIT 300") });
    if (path === "/api/admin/expenses" && method === "POST") {
      const b = await request.json();
      if (!text(b.category,60) || !text(b.description,250) || money(b.amount)<=0) return fail("กรุณากรอกหมวดหมู่ รายละเอียด และยอดเงิน");
      const expenseId=id();
      await run(env.DB,"INSERT INTO expenses (id,category,description,amount,expense_date,reference,created_by) VALUES (?,?,?,?,?,?,?)",expenseId,text(b.category,60),text(b.description,250),money(b.amount),b.expense_date||new Date().toISOString().slice(0,10),text(b.reference,100),admin.id);
      await activity(env,admin,"expense_created","expense",expenseId,{amount:money(b.amount)},request);
      return json({ok:true,id:expenseId},201);
    }
    const expenseMatch=path.match(/^\/api\/admin\/expenses\/([^/]+)$/);
    if(expenseMatch && method==="DELETE"){await run(env.DB,"DELETE FROM expenses WHERE id=?",decodeURIComponent(expenseMatch[1]));return json({ok:true})}
    if (path === "/api/admin/content" && method === "GET") return json({ ok: true, content: await all(env.DB, "SELECT * FROM site_content ORDER BY content_type,sort_order,created_at DESC") });
    if (path === "/api/admin/content" && method === "POST") {
      const b=await request.json();const contentId=id();const title=text(b.title,160);const type=text(b.content_type,30);
      if(!title||!["banner","announcement","faq","article"].includes(type))return fail("ข้อมูลเนื้อหาไม่ถูกต้อง");
      const slug=toSlug(b.slug||title)+"-"+contentId.slice(0,5);
      await run(env.DB,"INSERT INTO site_content (id,content_type,slug,title,content,image_key,is_active,sort_order,starts_at,ends_at) VALUES (?,?,?,?,?,?,?,?,?,?)",contentId,type,slug,title,text(b.content,5000),text(b.image_key,240)||null,b.is_active===false?0:1,money(b.sort_order),sqlDateTime(b.starts_at),sqlDateTime(b.ends_at));
      await activity(env,admin,"content_created","site_content",contentId,{type},request);
      return json({ok:true,id:contentId},201);
    }
    const contentMatch=path.match(/^\/api\/admin\/content\/([^/]+)$/);
    if(contentMatch && method==="PATCH"){
      const b=await request.json();
      await run(env.DB,"UPDATE site_content SET title=?,content=?,image_key=?,is_active=?,sort_order=?,starts_at=?,ends_at=?,updated_at=datetime('now') WHERE id=?",text(b.title,160),text(b.content,5000),text(b.image_key,240)||null,b.is_active?1:0,money(b.sort_order),sqlDateTime(b.starts_at),sqlDateTime(b.ends_at),decodeURIComponent(contentMatch[1]));
      return json({ok:true});
    }
    if (path === "/api/admin/categories" && method === "GET") return json({ ok: true, categories: await all(env.DB, "SELECT * FROM categories ORDER BY sort_order,name") });
    if (path === "/api/admin/categories" && method === "PATCH") {
      const b=await request.json();await run(env.DB,"UPDATE categories SET name=?,description=?,sort_order=?,is_active=? WHERE id=?",text(b.name,80),text(b.description,500),money(b.sort_order),b.is_active?1:0,text(b.id,80));return json({ok:true});
    }
    if (path === "/api/admin/overview" && method === "GET") {
      const queries = await Promise.all([
        first(env.DB, "SELECT COALESCE(SUM(total),0) AS total,COUNT(*) AS count FROM orders WHERE payment_status='paid' AND date(created_at)=date('now')"),
        first(env.DB, "SELECT COUNT(*) AS count FROM orders WHERE status NOT IN ('completed','cancelled')"),
        first(env.DB, "SELECT COUNT(*) AS count FROM users"),
        first(env.DB, "SELECT COUNT(*) AS count FROM alerts WHERE status='open'"),
        first(env.DB, "SELECT COALESCE(SUM(total),0) AS total FROM orders WHERE payment_status='paid' AND strftime('%Y-%m',created_at)=strftime('%Y-%m','now')"),
        all(env.DB, "SELECT date(created_at) AS day,COALESCE(SUM(total),0) AS amount FROM orders WHERE payment_status='paid' AND created_at>=datetime('now','-13 days') GROUP BY date(created_at) ORDER BY day"),
        all(env.DB, "SELECT product_name,SUM(quantity) AS quantity,SUM(line_total) AS amount FROM order_items oi JOIN orders o ON o.id=oi.order_id WHERE o.payment_status='paid' GROUP BY product_id ORDER BY quantity DESC LIMIT 5")
      ]);
      return json({ ok: true, today: queries[0], pending: Number(queries[1]?.count || 0), members: Number(queries[2]?.count || 0), alerts: Number(queries[3]?.count || 0), month: queries[4], sales_chart: queries[5], best_sellers: queries[6] });
    }
    if (path === "/api/admin/orders" && method === "GET") {
      const status = text(url.searchParams.get("status"), 40);
      const type = text(url.searchParams.get("type"), 40);
      const q = text(url.searchParams.get("q"), 80);
      const rows = await all(env.DB,
        "SELECT o.*,u.name AS customer_name,u.email AS customer_email,(SELECT GROUP_CONCAT(product_name, ', ') FROM order_items WHERE order_id=o.id) AS items_summary,(SELECT GROUP_CONCAT(DISTINCT product_type) FROM order_items WHERE order_id=o.id) AS product_types FROM orders o JOIN users u ON u.id=o.user_id WHERE (?='' OR o.status=?) AND (?='' OR EXISTS (SELECT 1 FROM order_items oi WHERE oi.order_id=o.id AND oi.product_type=?)) AND (?='' OR o.order_no LIKE '%'||?||'%' OR u.email LIKE '%'||?||'%' OR u.name LIKE '%'||?||'%') ORDER BY o.created_at DESC LIMIT 250",
        status, status, type, type, q, q, q, q
      );
      return json({ ok: true, orders: rows });
    }
    const adminOrderMatch = path.match(/^\/api\/admin\/orders\/([^/]+)(?:\/(status|payment))?$/);
    if (adminOrderMatch) {
      const orderId = decodeURIComponent(adminOrderMatch[1]);
      const order = await first(env.DB, "SELECT * FROM orders WHERE id=?", orderId);
      if (!order) return fail("ไม่พบคำสั่งซื้อ", 404);
      if (adminOrderMatch[2] === "payment" && method === "POST") {
        const body = await request.json();
        if (body.action === "approve") await markPaid(env, order, admin, "ตรวจสอบโดยแอดมิน");
        else {
          await run(env.DB, "UPDATE orders SET payment_status='rejected',status='payment_rejected',updated_at=datetime('now') WHERE id=?", orderId);
          await updateOrderEvent(env, orderId, admin.id, "payment_rejected", text(body.note, 500) || "หลักฐานการชำระเงินไม่ผ่าน");
          await notify(env, order.user_id, "หลักฐานการชำระเงินไม่ผ่าน", "กรุณาติดต่อฝ่ายบริการลูกค้า", "warning", "/orders/" + orderId);
        }
        await activity(env, admin, "payment_manual_" + body.action, "order", orderId, { note: body.note }, request);
        return json({ ok: true });
      }
      if (adminOrderMatch[2] === "status" && method === "POST") {
        const body = await request.json();
        const status = text(body.status, 40);
        const allowed = ["processing", "waiting_customer", "on_hold", "completed", "cancelled"];
        if (!allowed.includes(status)) return fail("สถานะไม่ถูกต้อง");
        if (status === "completed") await completeOrder(env, orderId, admin, text(body.note, 500));
        else {
          await run(env.DB, "UPDATE orders SET status=?,assigned_to=COALESCE(?,assigned_to),updated_at=datetime('now') WHERE id=?", status, body.assigned_to ? text(body.assigned_to,80) : null, orderId);
          await updateOrderEvent(env, orderId, admin.id, status, text(body.note, 500) || status);
          await notify(env, order.user_id, "อัปเดตสถานะคำสั่งซื้อ", "ออเดอร์ " + order.order_no + " มีการอัปเดตสถานะ", "info", "/orders/" + orderId);
        }
        await activity(env, admin, "order_status_changed", "order", orderId, { status, note: body.note }, request);
        return json({ ok: true });
      }
      if (!adminOrderMatch[2] && method === "GET") return json({ ok: true, order: await orderDetail(env, orderId) });
    }
    if (path === "/api/admin/products" && method === "GET") {
      return json({ ok: true, products: await all(env.DB, "SELECT p.*,c.name AS category_name FROM products p LEFT JOIN categories c ON c.id=p.category_id ORDER BY p.created_at DESC") });
    }
    if (path === "/api/admin/products" && method === "POST") {
      const b = await request.json();
      const productId = id();
      const name = text(b.name, 140);
      if (!name || !Number.isFinite(Number(b.price))) return fail("กรุณากรอกชื่อสินค้าและราคา");
      await run(env.DB,
        "INSERT INTO products (id,category_id,name,slug,description,product_type,price,compare_at_price,cost_price,reseller_price,stock_mode,stock_count,image_key,file_key,delivery_mode,duration_days,status,featured,sort_order,custom_fields_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        productId, b.category_id || null, name, toSlug(b.slug || name) + "-" + productId.slice(0, 5), text(b.description, 3000), text(b.product_type, 40) || "app_premium", money(b.price), b.compare_at_price == null ? null : money(b.compare_at_price), money(b.cost_price), b.reseller_price == null ? null : money(b.reseller_price), b.stock_mode || "unlimited", money(b.stock_count), text(b.image_key, 240) || null, text(b.file_key, 240) || null, String(b.product_type).toLowerCase().includes("game") ? "manual" : (b.delivery_mode === "auto" ? "auto" : "manual"), b.duration_days ? money(b.duration_days) : null, b.status || "active", b.featured ? 1 : 0, money(b.sort_order), JSON.stringify(Array.isArray(b.custom_fields) ? b.custom_fields.slice(0, 10) : [])
      );
      await activity(env, admin, "product_created", "product", productId, { name }, request);
      return json({ ok: true, id: productId }, 201);
    }
    const productAdminMatch = path.match(/^\/api\/admin\/products\/([^/]+)$/);
    if (productAdminMatch && method === "PATCH") {
      const b = await request.json();
      const productId = decodeURIComponent(productAdminMatch[1]);
      const current = await first(env.DB, "SELECT * FROM products WHERE id=?", productId);
      if (!current) return fail("ไม่พบสินค้า", 404);
      const type = text(b.product_type ?? current.product_type, 40);
      const delivery = String(type).toLowerCase().includes("game") ? "manual" : (b.delivery_mode ?? current.delivery_mode);
      await run(env.DB,
        "UPDATE products SET category_id=?,name=?,description=?,product_type=?,price=?,compare_at_price=?,cost_price=?,reseller_price=?,stock_mode=?,stock_count=?,image_key=?,file_key=?,delivery_mode=?,duration_days=?,status=?,featured=?,sort_order=?,custom_fields_json=?,updated_at=datetime('now') WHERE id=?",
        b.category_id ?? current.category_id, text(b.name ?? current.name, 140), text(b.description ?? current.description, 3000), type, money(b.price ?? current.price), b.compare_at_price === undefined ? current.compare_at_price : (b.compare_at_price === null ? null : money(b.compare_at_price)), money(b.cost_price ?? current.cost_price), b.reseller_price === undefined ? current.reseller_price : (b.reseller_price === null ? null : money(b.reseller_price)), b.stock_mode ?? current.stock_mode, money(b.stock_count ?? current.stock_count), b.image_key ?? current.image_key, b.file_key ?? current.file_key, delivery === "auto" ? "auto" : "manual", b.duration_days === undefined ? current.duration_days : (b.duration_days ? money(b.duration_days) : null), b.status ?? current.status, b.featured === undefined ? current.featured : (b.featured ? 1 : 0), money(b.sort_order ?? current.sort_order), JSON.stringify(Array.isArray(b.custom_fields) ? b.custom_fields.slice(0, 10) : safeJson(current.custom_fields_json, [])), productId
      );
      await activity(env, admin, "product_updated", "product", productId, {}, request);
      return json({ ok: true });
    }
    if (productAdminMatch && method === "DELETE") {
      await run(env.DB, "UPDATE products SET status='inactive',updated_at=datetime('now') WHERE id=?", decodeURIComponent(productAdminMatch[1]));
      await activity(env, admin, "product_archived", "product", decodeURIComponent(productAdminMatch[1]), {}, request);
      return json({ ok: true });
    }
    if (path === "/api/admin/categories" && method === "POST") {
      const b = await request.json();
      const categoryId = id();
      await run(env.DB, "INSERT INTO categories (id,name,slug,description,sort_order,is_active) VALUES (?,?,?,?,?,1)", categoryId, text(b.name, 80), toSlug(b.slug || b.name), text(b.description, 500), money(b.sort_order));
      return json({ ok: true, id: categoryId }, 201);
    }
    if (path === "/api/admin/coupons" && method === "GET") return json({ ok: true, coupons: await all(env.DB, "SELECT * FROM coupons ORDER BY created_at DESC") });
    if (path === "/api/admin/coupons" && method === "POST") {
      const b = await request.json();
      const couponId = id();
      const code = text(b.code, 32).toUpperCase();
      if (!/^[A-Z0-9_-]{3,32}$/.test(code)) return fail("รหัสคูปองต้องเป็นภาษาอังกฤษ ตัวเลข หรือ _ -");
      await run(env.DB,
        "INSERT INTO coupons (id,code,description,discount_type,discount_value,min_order,max_discount,usage_limit,per_user_limit,starts_at,ends_at,is_active) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        couponId, code, text(b.description, 300), b.discount_type === "fixed" ? "fixed" : "percent", money(b.discount_value), money(b.min_order), b.max_discount == null ? null : money(b.max_discount), b.usage_limit == null ? null : money(b.usage_limit), Math.max(1, money(b.per_user_limit || 1)), sqlDateTime(b.starts_at), sqlDateTime(b.ends_at), b.is_active === false ? 0 : 1
      );
      await activity(env, admin, "coupon_created", "coupon", couponId, { code }, request);
      return json({ ok: true, id: couponId }, 201);
    }
    const couponMatch = path.match(/^\/api\/admin\/coupons\/([^/]+)$/);
    if (couponMatch && method === "PATCH") {
      const b = await request.json();
      await run(env.DB, "UPDATE coupons SET is_active=?,description=?,discount_value=?,min_order=?,ends_at=? WHERE id=?", b.is_active ? 1 : 0, text(b.description, 300), money(b.discount_value), money(b.min_order), b.ends_at || null, decodeURIComponent(couponMatch[1]));
      return json({ ok: true });
    }
    if (path === "/api/admin/flash-sales" && method === "GET") return json({ ok: true, flash_sales: await all(env.DB, "SELECT f.*,p.name AS product_name FROM flash_sales f JOIN products p ON p.id=f.product_id ORDER BY f.starts_at DESC") });
    if (path === "/api/admin/flash-sales" && method === "POST") {
      const b = await request.json();
      const saleId = id();
      const product = await first(env.DB, "SELECT id,product_type FROM products WHERE id=?", b.product_id);
      if (!product) return fail("ไม่พบสินค้า");
      await run(env.DB, "INSERT INTO flash_sales (id,product_id,title,discount_percent,stock_limit,starts_at,ends_at,is_active) VALUES (?,?,?,?,?,?,?,1)",
        saleId, product.id, text(b.title, 120), Math.max(1, Math.min(90, money(b.discount_percent))), b.stock_limit == null ? null : money(b.stock_limit), sqlDateTime(b.starts_at), sqlDateTime(b.ends_at));
      return json({ ok: true, id: saleId }, 201);
    }
    if (path === "/api/admin/flash-sales" && method === "PATCH") {
      const b = await request.json();
      await run(env.DB, "UPDATE flash_sales SET is_active=? WHERE id=?", b.is_active ? 1 : 0, text(b.id, 80));
      return json({ ok: true });
    }
    if (path === "/api/admin/memberships" && method === "GET") return json({ ok: true, tiers: await all(env.DB, "SELECT * FROM memberships ORDER BY min_spend") });
    if (path === "/api/admin/memberships" && method === "POST") {
      const b = await request.json();
      await run(env.DB, "INSERT INTO memberships (id,name,min_spend,discount_percent,point_multiplier,benefits_json,sort_order,is_active) VALUES (?,?,?,?,?,?,?,1)",
        id(), text(b.name, 50), money(b.min_spend), Math.min(50, money(b.discount_percent)), Number(b.point_multiplier) || 1, JSON.stringify(Array.isArray(b.benefits) ? b.benefits.slice(0, 10) : []), money(b.sort_order));
      return json({ ok: true });
    }
    if (path === "/api/admin/memberships" && method === "PATCH") {
      const b = await request.json();
      await run(env.DB, "UPDATE memberships SET min_spend=?,discount_percent=?,point_multiplier=?,benefits_json=?,is_active=? WHERE id=?",
        money(b.min_spend), Math.min(50, money(b.discount_percent)), Number(b.point_multiplier) || 1, JSON.stringify(b.benefits || []), b.is_active ? 1 : 0, text(b.id, 80));
      return json({ ok: true });
    }
    if (path === "/api/admin/users" && method === "GET") {
      const q = text(url.searchParams.get("q"), 80);
      return json({ ok: true, users: await all(env.DB, "SELECT id,name,email,role,tier,points,lifetime_spend,is_active,created_at FROM users WHERE (?='' OR name LIKE '%'||?||'%' OR email LIKE '%'||?||'%') ORDER BY created_at DESC LIMIT 250", q, q, q) });
    }
    const adminUserMatch = path.match(/^\/api\/admin\/users\/([^/]+)$/);
    if (adminUserMatch && method === "PATCH") {
      const b = await request.json();
      const userId = decodeURIComponent(adminUserMatch[1]);
      if (userId === admin.id && b.role && b.role !== admin.role) return fail("ไม่สามารถเปลี่ยนสิทธิ์บัญชีที่กำลังใช้งานได้");
      await run(env.DB, "UPDATE users SET name=COALESCE(?,name),role=COALESCE(?,role),tier=COALESCE(?,tier),is_active=COALESCE(?,is_active),updated_at=datetime('now') WHERE id=?",
        b.name ? text(b.name, 80) : null, b.role ? text(b.role, 20) : null, b.tier ? text(b.tier, 40) : null, b.is_active === undefined ? null : (b.is_active ? 1 : 0), userId);
      await activity(env, admin, "member_updated", "user", userId, b, request);
      return json({ ok: true });
    }
    if (path === "/api/admin/affiliates" && method === "GET") {
      return json({ ok: true, affiliates: await all(env.DB, "SELECT a.*,u.name,u.email,(SELECT COUNT(*) FROM orders o WHERE o.affiliate_id=a.id) AS order_count,(SELECT COALESCE(SUM(total),0) FROM orders o WHERE o.affiliate_id=a.id AND o.payment_status='paid') AS sales FROM affiliates a JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC") });
    }
    const affiliateAdminMatch = path.match(/^\/api\/admin\/affiliates\/([^/]+)$/);
    if (affiliateAdminMatch && method === "PATCH") {
      const b = await request.json();
      await run(env.DB, "UPDATE affiliates SET status=?,commission_percent=? WHERE id=?", text(b.status, 20), Math.min(50, Number(b.commission_percent ?? 5)), decodeURIComponent(affiliateAdminMatch[1]));
      return json({ ok: true });
    }
    if (path === "/api/admin/commissions" && method === "GET") return json({ ok: true, commissions: await all(env.DB, "SELECT c.*,a.referral_code,u.name AS affiliate_name,o.order_no FROM commissions c JOIN affiliates a ON a.id=c.affiliate_id JOIN users u ON u.id=a.user_id JOIN orders o ON o.id=c.order_id ORDER BY c.created_at DESC LIMIT 300") });
    if (path === "/api/admin/commissions" && method === "PATCH") {
      const b = await request.json();
      await run(env.DB, "UPDATE commissions SET status=? WHERE id=?", text(b.status, 20), text(b.id, 80));
      return json({ ok: true });
    }
    if (path === "/api/admin/withdrawals" && method === "GET") return json({ ok: true, withdrawals: await all(env.DB, "SELECT w.*,u.name,u.email FROM withdrawal_requests w JOIN users u ON u.id=w.user_id ORDER BY w.created_at DESC LIMIT 200") });
    const withdrawalMatch = path.match(/^\/api\/admin\/withdrawals\/([^/]+)$/);
    if (withdrawalMatch && method === "PATCH") {
      const b = await request.json();
      const status = text(b.status, 20);
      if (!["approved", "rejected", "paid"].includes(status)) return fail("สถานะไม่ถูกต้อง");
      const withdrawal = await first(env.DB, "SELECT * FROM withdrawal_requests WHERE id=?", decodeURIComponent(withdrawalMatch[1]));
      if (!withdrawal) return fail("ไม่พบคำขอถอนเงิน", 404);
      await run(env.DB, "UPDATE withdrawal_requests SET status=?,admin_note=?,reviewed_by=?,processed_at=CASE WHEN ?='paid' THEN datetime('now') ELSE processed_at END WHERE id=?",
        status, text(b.admin_note, 500), admin.id, status, withdrawal.id);
      if (status === "paid" && withdrawal.partner_type === "affiliate") {
        const affiliate = await first(env.DB, "SELECT id FROM affiliates WHERE user_id=?", withdrawal.user_id);
        if (affiliate) {
          const commissions = await all(env.DB, "SELECT id,amount FROM commissions WHERE affiliate_id=? AND status='available' ORDER BY created_at ASC", affiliate.id);
          let left = Number(withdrawal.amount);
          for (const c of commissions) {
            if (left <= 0) break;
            if (Number(c.amount) <= left) {
              await run(env.DB, "UPDATE commissions SET status='paid' WHERE id=?", c.id);
              left -= Number(c.amount);
            }
          }
        }
      }
      await notify(env, withdrawal.user_id, "อัปเดตคำขอถอนเงิน", "คำขอถอนเงินของคุณ: " + status, status === "rejected" ? "warning" : "success", "/affiliate");
      return json({ ok: true });
    }
    if (path === "/api/admin/tickets" && method === "GET") {
      return json({ ok: true, tickets: await all(env.DB, "SELECT t.*,u.name AS customer_name,u.email FROM tickets t JOIN users u ON u.id=t.user_id ORDER BY CASE t.priority WHEN 'urgent' THEN 1 WHEN 'high' THEN 2 ELSE 3 END,t.updated_at DESC LIMIT 250") });
    }
    const adminTicketMatch = path.match(/^\/api\/admin\/tickets\/([^/]+)(?:\/messages|\/status)?$/);
    if (adminTicketMatch && method === "GET") {
      const ticket = await first(env.DB, "SELECT t.*,u.name AS customer_name,u.email FROM tickets t JOIN users u ON u.id=t.user_id WHERE t.id=?", decodeURIComponent(adminTicketMatch[1]));
      if (!ticket) return fail("ไม่พบ Ticket", 404);
      return json({ ok: true, ticket, messages: await all(env.DB, "SELECT m.*,u.name AS sender_name,u.role AS sender_role FROM ticket_messages m JOIN users u ON u.id=m.sender_id WHERE m.ticket_id=? ORDER BY m.created_at ASC", ticket.id) });
    }
    if (adminTicketMatch && method === "POST") {
      const b = await request.json();
      const ticketId = decodeURIComponent(adminTicketMatch[1]);
      if (b.status) {
        await run(env.DB, "UPDATE tickets SET status=?,priority=?,updated_at=datetime('now') WHERE id=?", text(b.status, 20), text(b.priority, 20) || "normal", ticketId);
      } else if (b.message) {
        await run(env.DB, "INSERT INTO ticket_messages (id,ticket_id,sender_id,body) VALUES (?,?,?,?)", id(), ticketId, admin.id, text(b.message, 4000));
        await run(env.DB, "UPDATE tickets SET status='waiting_customer',updated_at=datetime('now') WHERE id=?", ticketId);
        const ticket = await first(env.DB, "SELECT user_id,ticket_no FROM tickets WHERE id=?", ticketId);
        await notify(env, ticket?.user_id, "มีการตอบกลับ Ticket", "เจ้าหน้าที่ตอบกลับ Ticket " + ticket?.ticket_no, "info", "/member");
      }
      return json({ ok: true });
    }
    if (path === "/api/admin/refunds" && method === "GET") {
      return json({ ok: true, claims: await all(env.DB, "SELECT r.*,u.name,u.email,o.order_no,o.total AS order_total FROM refund_claims r JOIN users u ON u.id=r.user_id JOIN orders o ON o.id=r.order_id ORDER BY r.created_at DESC LIMIT 250") });
    }
    const refundAdminMatch = path.match(/^\/api\/admin\/refunds\/([^/]+)$/);
    if (refundAdminMatch && method === "PATCH") {
      const b = await request.json();
      const claimId = decodeURIComponent(refundAdminMatch[1]);
      const status = text(b.status, 30);
      if (!["reviewing", "approved", "rejected", "refunded", "resolved"].includes(status)) return fail("สถานะคำร้องไม่ถูกต้อง");
      const claim = await first(env.DB, "SELECT * FROM refund_claims WHERE id=?", claimId);
      if (!claim) return fail("ไม่พบคำร้อง", 404);
      await run(env.DB, "UPDATE refund_claims SET status=?,admin_note=?,updated_at=datetime('now') WHERE id=?", status, text(b.admin_note, 1000), claimId);
      await run(env.DB, "INSERT INTO refund_events (id,claim_id,actor_id,status,note) VALUES (?,?,?,?,?)", id(), claimId, admin.id, status, text(b.admin_note, 1000));
      if (status === "refunded") {
        await run(env.DB, "UPDATE orders SET status='refunded',payment_status='refunded',updated_at=datetime('now') WHERE id=?", claim.order_id);
        await run(env.DB, "UPDATE commissions SET status='reversed' WHERE order_id=?", claim.order_id);
      }
      await notify(env, claim.user_id, "อัปเดตคำร้องคืนเงิน/เคลม", "สถานะคำร้องของคุณ: " + status, "info", "/member");
      await activity(env, admin, "refund_status_changed", "refund", claimId, { status }, request);
      return json({ ok: true });
    }
    if (path === "/api/admin/alerts" && method === "GET") return json({ ok: true, alerts: await all(env.DB, "SELECT a.*,u.name AS customer_name,u.email,o.order_no FROM alerts a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN orders o ON o.id=a.order_id ORDER BY CASE a.severity WHEN 'critical' THEN 1 WHEN 'warning' THEN 2 ELSE 3 END,a.created_at DESC LIMIT 250") });
    const alertMatch = path.match(/^\/api\/admin\/alerts\/([^/]+)$/);
    if (alertMatch && method === "PATCH") {
      await run(env.DB, "UPDATE alerts SET status='resolved',resolved_at=datetime('now') WHERE id=?", decodeURIComponent(alertMatch[1]));
      return json({ ok: true });
    }
    if (path === "/api/admin/inventory" && method === "GET") {
      return json({ ok: true, inventory: await all(env.DB, "SELECT i.id,i.product_id,p.name AS product_name,i.payload_type,i.status,i.order_id,i.created_at,i.delivered_at FROM digital_inventory i JOIN products p ON p.id=i.product_id ORDER BY i.created_at DESC LIMIT 300") });
    }
    if (path === "/api/admin/inventory" && method === "POST") {
      const b = await request.json();
      const product = await first(env.DB, "SELECT id,product_type FROM products WHERE id=?", text(b.product_id, 80));
      if (!product || String(product.product_type).toLowerCase().includes("game")) return fail("สต็อกอัตโนมัติใช้ได้เฉพาะแอปหรือสินค้าดิจิทัล ไม่รองรับเติมเกม");
      const cipher = await encryptValue(text(b.payload, 4000), env.APP_SECRET);
      await run(env.DB, "INSERT INTO digital_inventory (id,product_id,payload_ciphertext,payload_type,status) VALUES (?,?,?,?,'available')",
        id(), product.id, cipher, text(b.payload_type, 40) || "license_key");
      return json({ ok: true });
    }
    if (path === "/api/admin/upload" && method === "POST") {
      const result = await uploadToR2(env, request);
      await activity(env, admin, "file_uploaded", "media", result.key, { content_type: result.content_type, size: result.size }, request);
      return json({ ok: true, ...result }, 201);
    }
    if (path === "/api/admin/settings" && method === "GET") {
      const settings = await all(env.DB, "SELECT key,value FROM settings ORDER BY key");
      return json({ ok: true, settings, integration_status: {
        google: Boolean(env.GOOGLE_CLIENT_ID), thunder: Boolean(env.THUNDER_API_KEY), promptpay: Boolean(env.PROMPTPAY_MSISDN),
        gmail: Boolean(env.GMAIL_USER && env.GMAIL_APP_PASSWORD), app_secret: Boolean(env.APP_SECRET)
      } });
    }
    if (path === "/api/admin/settings" && method === "PATCH") {
      const b = await request.json();
      const allowed = new Set(["store_name", "support_email", "announcement", "currency", "points_per_100", "points_redeem_rate", "withdraw_minimum", "terms_url", "privacy_url", "contact_line", "contact_facebook", "business_hours", "order_note", "default_sla_minutes"]);
      for (const [key, value] of Object.entries(b)) if (allowed.has(key)) await storeSetting(env, key, text(value, 1000));
      await activity(env, admin, "settings_updated", "settings", "store", { keys: Object.keys(b).filter(key => allowed.has(key)) }, request);
      return json({ ok: true });
    }
    if (path === "/api/admin/reviews" && method === "GET") return json({ ok: true, reviews: await all(env.DB, "SELECT r.*,u.name AS customer_name,p.name AS product_name FROM reviews r JOIN users u ON u.id=r.user_id JOIN products p ON p.id=r.product_id ORDER BY r.created_at DESC LIMIT 250") });
    if (path === "/api/admin/reviews" && method === "PATCH") {
      const b = await request.json();
      await run(env.DB, "UPDATE reviews SET status=?,reply=? WHERE id=?", text(b.status, 20), text(b.reply, 1200), text(b.id, 80));
      return json({ ok: true });
    }
    if (path === "/api/admin/activity" && method === "GET") return json({ ok: true, activities: await all(env.DB, "SELECT a.*,u.name AS actor_name,u.email FROM activity_logs a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.created_at DESC LIMIT 300") });
    if (path === "/api/admin/reports" && method === "GET") {
      const [byType, daily, monthly, costs] = await Promise.all([
        all(env.DB, "SELECT oi.product_type,SUM(oi.line_total) AS sales,SUM(oi.quantity) AS quantity FROM order_items oi JOIN orders o ON o.id=oi.order_id WHERE o.payment_status='paid' GROUP BY oi.product_type"),
        all(env.DB, "SELECT date(created_at) day,SUM(total) revenue,COUNT(*) orders FROM orders WHERE payment_status='paid' AND created_at>=datetime('now','-30 days') GROUP BY date(created_at) ORDER BY day"),
        all(env.DB, "SELECT strftime('%Y-%m',created_at) month,SUM(total) revenue,COUNT(*) orders FROM orders WHERE payment_status='paid' GROUP BY strftime('%Y-%m',created_at) ORDER BY month DESC LIMIT 12"),
        first(env.DB, "SELECT COALESCE(SUM(oi.quantity*p.cost_price),0) AS cost FROM order_items oi JOIN orders o ON o.id=oi.order_id JOIN products p ON p.id=oi.product_id WHERE o.payment_status='paid'")
      ]);
      return json({ ok: true, by_type: byType, daily, monthly, estimated_cost: Number(costs?.cost || 0) });
    }
    if (path === "/api/admin/email-test" && method === "POST") {
      const b = await request.json();
      const to = text(b.to, 120) || admin.email;
      const result = await sendGmail(env, to, "ทดสอบระบบอีเมล MSYSTEM", emailLayout("ทดสอบการส่งอีเมล", "<p>ระบบอีเมล MSYSTEM ส่งข้อความทดสอบได้แล้ว</p>"));
      await mailLog(env, admin.id, null, to, "test", result.sent ? "sent" : "failed", result.error || result.reason || null);
      return json({ ok: result.sent, result }, result.sent ? 200 : 400);
    }
    return fail("ไม่พบเมนูแอดมินนี้", 404);
  }
  return fail("ไม่พบ API", 404);
}

export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);
      if (url.pathname.startsWith("/api/")) {
        return await routeApi(request, env, ctx);
      }
      const config = await first(env.DB, "SELECT value FROM settings WHERE key='store_name'");
      return new Response(APP_HTML.replaceAll("{{STORE_NAME}}", text(config?.value || "MSYSTEM", 80)), {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin" }
      });
    } catch (error) {
      const status = Number(error.status) || 400;
      return fail(error.message || "เกิดข้อผิดพลาดในระบบ", status);
    }
  },
  async scheduled(controller, env, ctx) {
    const expired = await all(env.DB, "SELECT id,user_id,order_no FROM orders WHERE payment_status IN ('pending','verifying','review') AND status IN ('pending_payment','payment_review') AND created_at<datetime('now','-2 days')");
    for (const order of expired) {
      await run(env.DB, "UPDATE orders SET status='cancelled',payment_status='expired',updated_at=datetime('now') WHERE id=?", order.id);
      await updateOrderEvent(env, order.id, null, "cancelled", "หมดเวลาชำระเงิน");
      await notify(env, order.user_id, "คำสั่งซื้อหมดอายุ", "คำสั่งซื้อ " + order.order_no + " ถูกยกเลิกเนื่องจากไม่ชำระเงิน", "warning", "/orders");
    }
    await run(env.DB, "UPDATE flash_sales SET is_active=0 WHERE ends_at<datetime('now') AND is_active=1");
    await run(env.DB, "UPDATE commissions SET status='available' WHERE status='pending' AND created_at<datetime('now','-7 days')");
    const lateOrders = await all(env.DB, "SELECT id,order_no,user_id FROM orders WHERE payment_status='paid' AND status IN ('processing','waiting_customer','on_hold') AND created_at<datetime('now','-1 day')");
    for (const order of lateOrders) {
      const exists = await first(env.DB, "SELECT id FROM alerts WHERE order_id=? AND alert_type='order_sla_late' AND status='open'", order.id);
      if (!exists) await createAlert(env, "order_sla_late", "ออเดอร์ดำเนินการเกินกำหนด", "คำสั่งซื้อ " + order.order_no + " ค้างเกิน 24 ชั่วโมง", order.id, order.user_id, "warning");
    }
    await run(env.DB, "UPDATE orders SET status='cancelled',payment_status='expired',updated_at=datetime('now') WHERE payment_status IN ('pending','verifying','review') AND payment_expires_at IS NOT NULL AND payment_expires_at<datetime('now') AND status IN ('pending_payment','payment_review')");
  }
};