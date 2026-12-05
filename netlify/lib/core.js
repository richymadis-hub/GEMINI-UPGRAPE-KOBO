import { getStore } from "@netlify/blobs";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import webpush from "web-push";

export const DAY = 864e5;
export const PLANS = { weekly: { kobo: 35000, days: 7 }, monthly: { kobo: 150000, days: 30 } };
export const STAFF = {
  admin: { role: "admin", hash: "$2a$10$/cC1BhYVaRroZj097wzLouVV7of3x.FV9mjLCXyswS084K7W2Xi6K" },
  it1: { role: "it", hash: "$2a$10$YrjnkpVKz6Uaz/ypkkEc/eOYE/Fz.0l9p4dNuvbgbeOE.TgwIvmGm" },
  it2: { role: "it", hash: "$2a$10$eu08rHcze4tbB/dDT/KTru7cnlPeGnHyqocsVlWgjoV5spPwCTiYm" },
  it3: { role: "it", hash: "$2a$10$Q.dswQZSXnbNVO0UdbsPKuZy12pZgCiVZyKgMxe5n/RpROYE/YU2K" },
};
export const env = (k) => process.env[k] || "";
export const store = (n) => getStore({ name: n, consistency: "strong" });

export class HttpError extends Error { constructor(s, m) { super(m); this.s = s; } }
export const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" } });
export const body = async (req) => {
  const t = await req.text();
  if (!t) return {};
  try { return JSON.parse(t); } catch { throw new HttpError(400, "Invalid JSON body"); }
};
export const str = (v, n) => String(v ?? "").trim().slice(0, n);
export const num = (v, min, max) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw new HttpError(400, "Invalid number");
  return Math.round(n * 100) / 100;
};
export const phoneOf = (v, optional = false) => {
  let p = String(v || "").replace(/\D/g, "");
  if (!p && optional) return "";
  if (p.startsWith("0")) p = "234" + p.slice(1);
  if (!/^234[789]\d{9}$/.test(p)) throw new HttpError(400, "Enter a valid Nigerian phone number");
  return p;
};
export const normPhone = (p) => {
  let d = String(p || "").replace(/\D/g, "");
  if (d.startsWith("234") && d.length === 13) d = "0" + d.slice(3);
  return d;
};
export const wat = (t = Date.now()) => new Date(t + 36e5).toISOString().slice(0, 10);
export const activeUntil = (o) => Math.max(o.trialEnds || 0, o.paidUntil || 0);
export const addDays = (u, n) => { u.paidUntil = Math.max(Date.now(), u.paidUntil || 0, u.trialEnds || 0) + n * DAY; };
export const ipOf = (req) => (req.headers.get("x-nf-client-connection-ip") || req.headers.get("x-forwarded-for") || "x").split(",")[0].trim();
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

export const pub = (u, owner = u) => ({
  phone: u.phone,
  name: u.name || "",
  position: u.position || (u.role === "staff" ? "Staff" : "Owner"),
  shop: owner.shop,
  shopAddress: owner.shopAddress || "",
  shopPhone: owner.shopPhone || owner.phone || "",
  role: u.role === "staff" ? "staff" : "owner",
  trialEnds: owner.trialEnds,
  paidUntil: owner.paidUntil || 0,
  active: activeUntil(owner) > Date.now(),
  refCode: u.role === "staff" ? "" : owner.refCode || "",
  remind: !!owner.remind,
});

export async function authed(req) {
  const t = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  let u = null;
  try {
    const payload = jwt.verify(t, env("JWT_SECRET"));
    const sub = String(payload.sub || "");
    if (sub.startsWith("shopstaff:")) {
      // Token issued for passwordless staff (shopstaff:<ownerPhone>:<staffId>)
      const [, ownerPhone, staffId] = sub.split(":");
      const owner = await store("users").get(ownerPhone, { type: "json" });
      if (!owner || owner.suspended) throw new HttpError(403, "Account suspended.");
      const list = (await store("staff").get(ownerPhone, { type: "json" })) || [];
      const member = list.find((s) => typeof s === "object" && s.id === staffId);
      if (!member) throw new HttpError(401, "Staff access revoked. Please log in again.");
      return {
        u: { phone: member.id, name: member.name, position: member.position, role: "staff", owner: ownerPhone },
        owner,
        shop: owner.phone,
        isOwner: false,
      };
    }
    if (!sub.startsWith("staff:")) u = await store("users").get(sub, { type: "json" });
  } catch (e) {
    if (e instanceof HttpError) throw e;
  }
  if (!u) throw new HttpError(401, "Please log in again");
  const owner = u.role === "staff" ? await store("users").get(u.owner, { type: "json" }) : u;
  if (!owner) throw new HttpError(401, "Please log in again");
  if (u.suspended || owner.suspended) throw new HttpError(403, "Account suspended. Please contact support.");
  return { u, owner, shop: owner.phone, isOwner: u.role !== "staff" };
}

function envStaff() {
  const map = {};
  try {
    for (const [p, c] of Object.entries(JSON.parse(env("ADMIN_ACCOUNTS_JSON") || "{}"))) {
      const k = normPhone(p);
      if (k && c && c.password) map[k] = { password: String(c.password).trim(), role: c.role === "it" ? "it" : "admin" };
    }
  } catch {}
  const pw = env("ADMIN_PASSWORD").trim();
  for (const p of (env("ADMIN_PHONES") || env("ADMIN_PHONE")).split(",").map(normPhone).filter(Boolean)) {
    if (!map[p] && pw) map[p] = { password: pw, role: "admin" };
  }
  return map;
}

export async function staffCheck(idRaw, pw) {
  const key = String(idRaw || "").trim().toLowerCase();
  if (STAFF[key] && await bcrypt.compare(pw, STAFF[key].hash)) return { ok: true, key, role: STAFF[key].role };
  const map = envStaff(), ph = normPhone(idRaw);
  if (map[ph] && safeEq(pw.trim(), map[ph].password)) return { ok: true, key: ph, role: map[ph].role };
  return null;
}

export async function rateLimit(key, max, winMs) {
  const rs = store("rl"), now = Date.now(), cur = (await rs.get(key, { type: "json" })) || { n: 0, exp: now + winMs };
  if (cur.exp < now) { cur.n = 0; cur.exp = now + winMs; }
  cur.n++;
  await rs.setJSON(key, cur);
  if (cur.n > max) throw new HttpError(429, "Too many requests. Please try again shortly.");
}

export async function track(evt, uid, meta = {}, opts = {}) {
  const day = wat();
  if (opts.evt !== false) {
    await store("events").setJSON(String(Date.now()).padStart(13, "0") + "-" + crypto.randomUUID().slice(0, 6), { at: Date.now(), evt, uid, ...meta });
  }
  const st = store("stats"), cur = (await st.get("d:" + day, { type: "json" })) || {};
  cur[evt] = (cur[evt] || 0) + (opts.n || 1);
  await st.setJSON("d:" + day, cur);
}

export async function markActive(shop) {
  const k = "a:" + wat(), as = store("act"), list = (await as.get(k, { type: "json" })) || [];
  if (!list.includes(shop)) { list.push(shop); await as.setJSON(k, list.slice(-5000)); }
}

export async function sendSms(phone, text) {
  if (!env("TERMII_API_KEY")) return;
  await fetch("https://api.ng.termii.com/api/sms/send", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ to: phone, from: env("TERMII_SENDER") || "KoboDesk", sms: text, type: "plain", channel: "generic", api_key: env("TERMII_API_KEY") }),
  });
}

export async function sendWhatsApp(phone, shop) {
  if (!env("WHATSAPP_TOKEN") || !env("WHATSAPP_PHONE_ID")) throw new HttpError(503, "WhatsApp reminders are not configured yet.");
  const r = await fetch(`https://graph.facebook.com/v20.0/${env("WHATSAPP_PHONE_ID")}/messages`, {
    method: "POST",
    headers: { authorization: "Bearer " + env("WHATSAPP_TOKEN"), "content-type": "application/json" },
    body: JSON.stringify({
      messaging_product: "whatsapp",
      to: phone,
      type: "text",
      text: { body: `Reminder from KoboDesk: Time to close today's sales, expenses and debtors for ${shop}. Open KoboDesk to review and share your daily report.` },
    }),
  });
  if (!r.ok) throw new HttpError(502, "WhatsApp message failed");
}

export const pushReady = () => !!(env("VAPID_PUBLIC_KEY") && env("VAPID_PRIVATE_KEY"));
export async function sendPush(phone, payload) {
  if (!pushReady()) return false;
  webpush.setVapidDetails(env("VAPID_SUBJECT") || "mailto:support@kobodesk.ng", env("VAPID_PUBLIC_KEY"), env("VAPID_PRIVATE_KEY"));
  const ps = store("push"), list = (await ps.get(phone, { type: "json" })) || [];
  if (!list.length) return false;
  const keep = [];
  for (const sub of list) {
    try { await webpush.sendNotification(sub, JSON.stringify(payload)); keep.push(sub); }
    catch (e) { if (e.statusCode !== 404 && e.statusCode !== 410) keep.push(sub); }
  }
  if (keep.length !== list.length) await ps.setJSON(phone, keep);
  return keep.length > 0;
}
