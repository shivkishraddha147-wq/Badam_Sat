/*
  House of Games: push notification relay (Cloudflare Worker, one file, no packages).

  What it does
    1. POST /subscribe    a signed-in player stores their phone's push address.
    2. POST /unsubscribe  removes it (sign-out, notifications off).
    3. POST /notify       a signed-in player asks to notify a FRIEND (message, invite, friend request).
    4. GET  /             health check.

  Safety
    - Every call carries the player's Firebase ID token. The Worker checks its signature and expiry itself.
    - For /notify the Worker reads the friends document from Firestore using that same token, so the
      normal Firestore security rules decide whether the two people really are friends.
    - Push addresses are only accepted from the known browser push services.

  Settings (Cloudflare dashboard -> your Worker -> Settings)
    KV namespace binding : PUSH_KV
    Secret               : VAPID_PRIVATE   (base64url, 32 bytes)
    Variable             : VAPID_PUBLIC    (base64url, 65 bytes)
    Variable             : VAPID_SUBJECT   (for example mailto:you@example.com)
*/

const PROJECT = "gappa-games";
const ALLOWED_ORIGINS = ["https://shivkishraddha147-wq.github.io"];
const PUSH_HOSTS = [/(^|\.)push\.services\.mozilla\.com$/, /^fcm\.googleapis\.com$/, /^android\.googleapis\.com$/, /(^|\.)push\.apple\.com$/, /(^|\.)notify\.windows\.com$/];
const JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
const MAX_SUBS = 5;

const te = new TextEncoder(), td = new TextDecoder();
const b64uEnc = buf => { const b = new Uint8Array(buf); let s = ""; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const b64uDec = str => { str = String(str).replace(/-/g, "+").replace(/_/g, "/"); while (str.length % 4) str += "="; const s = atob(str), b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); return b; };
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };

/* ---------- Firebase ID token check ---------- */
let jwksCache = { at: 0, keys: null };
async function getJwks() {
  if (jwksCache.keys && Date.now() - jwksCache.at < 3600e3) return jwksCache.keys;
  const r = await fetch(JWKS_URL);
  if (!r.ok) throw new Error("jwks");
  jwksCache = { at: Date.now(), keys: (await r.json()).keys };
  return jwksCache.keys;
}
async function verifyIdToken(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) throw new Error("token");
  const head = JSON.parse(td.decode(b64uDec(parts[0]))), claims = JSON.parse(td.decode(b64uDec(parts[1])));
  if (head.alg !== "RS256") throw new Error("alg");
  const jwk = (await getJwks()).find(k => k.kid === head.kid);
  if (!jwk) throw new Error("kid");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64uDec(parts[2]), te.encode(parts[0] + "." + parts[1]));
  const now = Math.floor(Date.now() / 1000);
  if (!ok || claims.aud !== PROJECT || claims.iss !== "https://securetoken.google.com/" + PROJECT || !claims.sub || claims.exp < now || claims.iat > now + 300) throw new Error("claims");
  return { uid: claims.sub, email: claims.email || "", name: claims.name || "" };
}

/* ---------- Web Push (RFC 8291 encryption, RFC 8292 VAPID) ---------- */
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, len * 8));
}
async function encryptPayload(keys, plain) {
  const uaPub = b64uDec(keys.p256dh), auth = b64uDec(keys.auth), salt = crypto.getRandomValues(new Uint8Array(16));
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, kp.privateKey, 256));
  const prk = await hkdf(auth, secret, concat(te.encode("WebPush: info\0"), uaPub, asPub), 32);
  const cek = await hkdf(salt, prk, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, prk, te.encode("Content-Encoding: nonce\0"), 12);
  const aes = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aes, concat(plain, new Uint8Array([2]))));
  return concat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([65]), asPub, ct);   // record size 4096
}
async function vapidJwt(env, audience) {
  const pub = b64uDec(env.VAPID_PUBLIC);
  const jwk = { kty: "EC", crv: "P-256", x: b64uEnc(pub.slice(1, 33)), y: b64uEnc(pub.slice(33, 65)), d: env.VAPID_PRIVATE };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = b64uEnc(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const body = b64uEnc(te.encode(JSON.stringify({ aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT })));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(head + "." + body));
  return head + "." + body + "." + b64uEnc(sig);
}
async function sendPush(env, sub, payload, ttl) {
  const body = await encryptPayload(sub.keys, te.encode(JSON.stringify(payload)));
  const jwt = await vapidJwt(env, new URL(sub.endpoint).origin);
  return fetch(sub.endpoint, { method: "POST", body, headers: {
    "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: String(ttl), Urgency: "high",
    Authorization: "vapid t=" + jwt + ", k=" + env.VAPID_PUBLIC } });
}

/* ---------- helpers ---------- */
const cors = origin => ({ "Access-Control-Allow-Origin": ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0], "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Allow-Methods": "POST, GET, OPTIONS", "Vary": "Origin" });
const json = (obj, status, origin) => new Response(JSON.stringify(obj), { status: status || 200, headers: { "Content-Type": "application/json", ...cors(origin) } });
const okEndpoint = u => { try { const x = new URL(u); return x.protocol === "https:" && PUSH_HOSTS.some(r => r.test(x.hostname)); } catch (e) { return false; } };
const clean = (s, n) => String(s || "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, n);
const hits = new Map();   // best-effort rate limit per Worker instance
function limited(uid) { const m = Math.floor(Date.now() / 60000), k = uid + ":" + m, n = (hits.get(k) || 0) + 1; hits.set(k, n); if (hits.size > 500) for (const x of hits.keys()) if (!x.endsWith(":" + m)) hits.delete(x); return n > 40; }
async function loadSubs(env, uid) { try { return JSON.parse((await env.PUSH_KV.get("s:" + uid)) || "[]"); } catch (e) { return []; } }

async function readFriendDoc(token, a, b) {
  const pid = a < b ? a + "_" + b : b + "_" + a;
  const r = await fetch("https://firestore.googleapis.com/v1/projects/" + PROJECT + "/databases/(default)/documents/friends/" + pid, { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) return null;
  const f = (await r.json()).fields || {};
  const names = {}; const nf = (f.names && f.names.mapValue && f.names.mapValue.fields) || {};
  for (const k of Object.keys(nf)) names[k] = nf[k].stringValue || "";
  return { status: f.status && f.status.stringValue, from: f.from && f.from.stringValue, names };
}


async function readGroupDoc(token, gid) {
  const r = await fetch("https://firestore.googleapis.com/v1/projects/" + PROJECT + "/databases/(default)/documents/groups/" + gid, { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) return null;
  const f = (await r.json()).fields || {};
  const members = ((f.members && f.members.arrayValue && f.members.arrayValue.values) || []).map(v => v.stringValue).filter(Boolean);
  const names = {}; const nf = (f.names && f.names.mapValue && f.names.mapValue.fields) || {};
  for (const k of Object.keys(nf)) names[k] = nf[k].stringValue || "";
  return { name: f.name && f.name.stringValue, owner: f.owner && f.owner.stringValue, members, names };
}
async function deliver(env, to, payload, ttl) {
  const subs = await loadSubs(env, to);
  let sent = 0; const dead = [];
  await Promise.all(subs.map(async s => { try { const r = await sendPush(env, s, payload, ttl); if (r.ok) sent++; else if (r.status === 404 || r.status === 410) dead.push(s.endpoint); } catch (e) {} }));
  if (dead.length) { const keep = subs.filter(x => !dead.includes(x.endpoint)); if (keep.length) await env.PUSH_KV.put("s:" + to, JSON.stringify(keep)); else await env.PUSH_KV.delete("s:" + to); }
  return sent;
}

/* ---------- routes ---------- */
async function handle(req, env) {
  const origin = req.headers.get("Origin") || "", url = new URL(req.url);
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(origin) });
  if (req.method === "GET") return json({ ok: true }, 200, origin);
  if (req.method !== "POST") return json({ error: "method" }, 405, origin);
  if (!ALLOWED_ORIGINS.includes(origin)) return json({ error: "origin" }, 403, origin);
  const auth = req.headers.get("Authorization") || "";
  let me; try { me = await verifyIdToken(auth.replace(/^Bearer /, "")); } catch (e) { return json({ error: "auth" }, 401, origin); }
  let body; try { body = await req.json(); } catch (e) { return json({ error: "body" }, 400, origin); }
  if (limited(me.uid)) return json({ error: "slow down" }, 429, origin);

  if (url.pathname === "/subscribe") {
    const s = body.subscription || {};
    if (!okEndpoint(s.endpoint) || !s.keys || !s.keys.p256dh || !s.keys.auth) return json({ error: "subscription" }, 400, origin);
    let subs = await loadSubs(env, me.uid);
    if (!subs.some(x => x.endpoint === s.endpoint)) {
      subs.push({ endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth }, ts: Date.now() });
      subs = subs.slice(-MAX_SUBS);
      await env.PUSH_KV.put("s:" + me.uid, JSON.stringify(subs));
    }
    return json({ ok: true }, 200, origin);
  }
  if (url.pathname === "/unsubscribe") {
    const subs = await loadSubs(env, me.uid), keep = subs.filter(x => x.endpoint !== body.endpoint);
    if (keep.length !== subs.length) { if (keep.length) await env.PUSH_KV.put("s:" + me.uid, JSON.stringify(keep)); else await env.PUSH_KV.delete("s:" + me.uid); }
    return json({ ok: true }, 200, origin);
  }
  if (url.pathname === "/notify" && body.gid) {
    const gid = String(body.gid), type = body.type;
    if (!/^[A-Za-z0-9]{10,40}$/.test(gid) || !["gmsg", "ginv", "gadd"].includes(type)) return json({ error: "request" }, 400, origin);
    const g = await readGroupDoc(auth.replace(/^Bearer /, ""), gid);
    if (!g || !g.members.includes(me.uid)) return json({ error: "not in group" }, 403, origin);
    const gname = clean(g.name, 24) || "Group", who = clean(g.names[me.uid], 20) || "A friend", text = clean(body.text, 100);
    let targets, payload, ttl = 86400;
    if (type === "gadd") {
      const to = String(body.to || "");
      if (g.owner !== me.uid || to === me.uid || !g.members.includes(to)) return json({ error: "request" }, 400, origin);
      targets = [to]; payload = { t: "House of Games", b: who + " added you to the group " + gname, tag: "ga-" + gid };
    } else {
      targets = g.members.filter(u => u !== me.uid);
      payload = type === "gmsg" ? { t: gname, b: who + ": " + (text || "Sent a message"), tag: "g-" + gid } : { t: gname, b: who + " " + (text || "invited the group to play"), tag: "gi-" + gid };
      if (type === "ginv") ttl = 900;
    }
    let sent = 0;
    for (const u of targets.slice(0, 10)) sent += await deliver(env, u, payload, ttl);
    return json({ ok: true, sent }, 200, origin);
  }
  if (url.pathname === "/notify") {
    const to = String(body.to || ""), type = body.type;
    if (!/^[A-Za-z0-9]{10,40}$/.test(to) || to === me.uid || !["msg", "invite", "friend"].includes(type)) return json({ error: "request" }, 400, origin);
    const doc = await readFriendDoc(auth.replace(/^Bearer /, ""), me.uid, to);
    if (!doc) return json({ error: "not friends" }, 403, origin);
    if (type === "friend" ? !(doc.status === "pending" && doc.from === me.uid) : doc.status !== "ok") return json({ error: "not friends" }, 403, origin);
    const subs = await loadSubs(env, to);
    const name = clean(doc.names[me.uid], 20) || "A friend";
    const text = clean(body.text, 100);
    const payload = type === "msg" ? { t: name, b: text || "Sent you a message", tag: "m-" + me.uid }
      : type === "invite" ? { t: name, b: text || "Invited you to play", tag: "i-" + me.uid }
      : { t: "House of Games", b: name + " sent you a friend request", tag: "f-" + me.uid };
    const ttl = type === "invite" ? 900 : 86400;
    let sent = 0; const dead = [];
    await Promise.all(subs.map(async s => { try { const r = await sendPush(env, s, payload, ttl); if (r.ok) sent++; else if (r.status === 404 || r.status === 410) dead.push(s.endpoint); } catch (e) {} }));
    if (dead.length) { const keep = subs.filter(x => !dead.includes(x.endpoint)); if (keep.length) await env.PUSH_KV.put("s:" + to, JSON.stringify(keep)); else await env.PUSH_KV.delete("s:" + to); }
    return json({ ok: true, sent }, 200, origin);
  }
  if (url.pathname === "/welcome") {
    // one welcome email per account, sent through a small Google Apps Script web app (see welcome-mail.gs)
    if (!env.MAIL_URL || !env.MAIL_SECRET || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(me.email)) return json({ ok: true, sent: false }, 200, origin);
    if (await env.PUSH_KV.get("w:" + me.uid)) return json({ ok: true, sent: false }, 200, origin);
    // abuse guards: one mail per address ever, and a global daily cap (Gmail allows ~100/day)
    const ek = "we:" + me.email.toLowerCase(), dk = "wd:" + new Date().toISOString().slice(0, 10);
    if (await env.PUSH_KV.get(ek)) return json({ ok: true, sent: false }, 200, origin);
    const dn = parseInt(await env.PUSH_KV.get(dk) || "0", 10) || 0;
    if (dn >= 60) return json({ ok: true, sent: false }, 200, origin);
    await env.PUSH_KV.put("w:" + me.uid, "1");
    await env.PUSH_KV.put(ek, "1");
    await env.PUSH_KV.put(dk, String(dn + 1), { expirationTtl: 172800 });
    try {
      const r = await fetch(env.MAIL_URL, { method: "POST", headers: { "Content-Type": "text/plain" }, body: JSON.stringify({ secret: env.MAIL_SECRET, to: me.email, name: (String(clean(body.name, 20) || clean(me.name, 20) || "").replace(/[^\p{L}\p{N} \-']/gu, "").trim() || "there") }), redirect: "follow" });
      if (!r.ok) throw new Error("mail " + r.status);
    } catch (e) { await env.PUSH_KV.delete("w:" + me.uid); await env.PUSH_KV.delete(ek); return json({ ok: false }, 502, origin); }
    return json({ ok: true, sent: true }, 200, origin);
  }
  return json({ error: "not found" }, 404, origin);
}

export default { fetch: (req, env) => handle(req, env).catch(() => json({ error: "server" }, 500, req.headers.get("Origin") || "")) };
