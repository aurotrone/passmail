// Passmail — single Cloudflare Worker.
// fetch handler: web UI + JSON API. email handler: Email Routing catch-all
// for passmail.cc.cd / aaravmail.cc.cd / temppass.cc.cd -> D1 inbox.
// No fake data: every screen reads real rows from D1.

const DEFAULT_DOMAINS = ["passmail.cc.cd", "aaravmail.cc.cd", "temppass.cc.cd"];
const SESSION_DAYS = 30;
const PBKDF2_ITERATIONS = 100000;

function domains(env) {
  const list = (env.DOMAINS || "").split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
  return list.length ? list : DEFAULT_DOMAINS;
}
function uid() { return crypto.randomUUID(); }
function now() { return Date.now(); }
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
}
function err(message, status = 400) { return json({ ok: false, error: message }, status); }

function b64(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hashPassword(password, saltBytes) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations: PBKDF2_ITERATIONS }, key, 256);
  return b64(bits);
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function randomLocalPart() {
  const words = ["blue", "fast", "calm", "nova", "echo", "mint", "orbit", "pixel", "river", "solar", "velvet", "zebra"];
  const w = words[Math.floor(Math.random() * words.length)];
  const n = Math.floor(1000 + Math.random() * 9000);
  return w + n;
}

// ---------- sessions ----------
async function createSession(env, userId) {
  const token = randomToken();
  const id = await sha256Hex(token);
  const expires = now() + SESSION_DAYS * 24 * 60 * 60 * 1000;
  await env.DB.prepare("INSERT INTO sessions (id, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)")
    .bind(id, userId, expires, now()).run();
  return token;
}
function sessionCookie(token, maxAgeSeconds) {
  return "passmail_session=" + token + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + maxAgeSeconds;
}
async function currentUser(request, env) {
  const cookie = request.headers.get("cookie") || "";
  const match = cookie.match(/(?:^|;\s*)passmail_session=([^;]+)/);
  if (!match) return null;
  const id = await sha256Hex(decodeURIComponent(match[1]));
  const row = await env.DB.prepare(
    "SELECT u.id, u.name, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ?")
    .bind(id, now()).first();
  return row || null;
}
async function requireUser(request, env) {
  const user = await currentUser(request, env);
  if (!user) throw err("Login required", 401);
  return user;
}
async function bodyJson(request) {
  try { return await request.json(); } catch { return {}; }
}
function cleanEmail(v) { return String(v || "").trim().toLowerCase(); }
function validEmail(v) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v); }

// ---------- auth ----------
async function signup(request, env) {
  const b = await bodyJson(request);
  const name = String(b.name || "").trim().slice(0, 80);
  const email = cleanEmail(b.email);
  const password = String(b.password || "");
  if (!name) return err("Name required");
  if (!validEmail(email)) return err("Valid email required");
  if (password.length < 8) return err("Password must be at least 8 characters");
  const exists = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
  if (exists) return err("Account already exists. Please login.", 409);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt);
  const id = uid();
  await env.DB.prepare("INSERT INTO users (id, name, email, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, name, email, hash, b64(salt), now()).run();
  const token = await createSession(env, id);
  return json({ ok: true, user: { id, name, email } }, 201, { "set-cookie": sessionCookie(token, SESSION_DAYS * 86400) });
}
async function login(request, env) {
  const b = await bodyJson(request);
  const email = cleanEmail(b.email);
  const password = String(b.password || "");
  const user = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
  if (!user) return err("Email or password is wrong", 401);
  const hash = await hashPassword(password, unb64(user.password_salt));
  if (!timingSafeEqual(hash, user.password_hash)) return err("Email or password is wrong", 401);
  const token = await createSession(env, user.id);
  return json({ ok: true, user: { id: user.id, name: user.name, email: user.email } }, 200,
    { "set-cookie": sessionCookie(token, SESSION_DAYS * 86400) });
}
async function logout(request, env) {
  const cookie = request.headers.get("cookie") || "";
  const match = cookie.match(/(?:^|;\s*)passmail_session=([^;]+)/);
  if (match) {
    const id = await sha256Hex(decodeURIComponent(match[1]));
    await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(id).run();
  }
  return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
}
function googleLogin(env) {
  // Placeholder on purpose: real Google OAuth needs a Google Cloud OAuth
  // client. Set GOOGLE_CLIENT_ID (var) + GOOGLE_CLIENT_SECRET (secret) and
  // implement the code exchange here. We do not fake a Google login.
  if (!env.GOOGLE_CLIENT_ID) {
    return err("Google login is not set up yet. It needs a Google OAuth Client ID (GOOGLE_CLIENT_ID) from Google Cloud Console.", 501);
  }
  const redirect = "https://passmail.cc.cd/api/auth/google/callback";
  const url = "https://accounts.google.com/o/oauth2/v2/auth?client_id=" + encodeURIComponent(env.GOOGLE_CLIENT_ID)
    + "&redirect_uri=" + encodeURIComponent(redirect) + "&response_type=code&scope=" + encodeURIComponent("openid email profile");
  return Response.redirect(url, 302);
}

// ---------- temp mail addresses ----------
async function listAddresses(user, env) {
  const { results } = await env.DB.prepare(
    `SELECT a.id, a.local_part, a.domain, a.full_address, a.created_at, a.expires_at,
            (SELECT COUNT(*) FROM messages m WHERE m.address_id = a.id) AS message_count
     FROM addresses a WHERE a.user_id = ? AND (a.expires_at IS NULL OR a.expires_at > ?)
     ORDER BY a.created_at DESC`).bind(user.id, now()).all();
  return json({ ok: true, domains: domains(env), addresses: results });
}
async function createAddress(request, user, env) {
  const b = await bodyJson(request);
  const domain = String(b.domain || domains(env)[0]).trim().toLowerCase();
  if (!domains(env).includes(domain)) return err("Domain not allowed");
  let local = String(b.local_part || "").trim().toLowerCase();
  if (local) {
    if (!/^[a-z0-9][a-z0-9._-]{1,30}$/.test(local)) return err("Name must be 2-31 chars: letters, numbers, dot, dash, underscore");
  } else {
    local = randomLocalPart();
  }
  const full = local + "@" + domain;
  const spans = { "1h": 3600000, "6h": 21600000, "1d": 86400000, "7d": 604800000, "never": null };
  const expiryKey = String(b.expiry || "never");
  if (!(expiryKey in spans)) return err("Expiry must be 1h, 6h, 1d, 7d or never");
  const expiresAt = spans[expiryKey] === null ? null : now() + spans[expiryKey];
  const exists = await env.DB.prepare("SELECT id, expires_at FROM addresses WHERE full_address = ?").bind(full).first();
  if (exists && (exists.expires_at === null || exists.expires_at > now()))
    return err("That address is already taken. Try another name.", 409);
  if (exists) await env.DB.prepare("DELETE FROM addresses WHERE id = ?").bind(exists.id).run();
  const id = uid(); const t = now();
  await env.DB.prepare("INSERT INTO addresses (id, user_id, local_part, domain, full_address, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(id, user.id, local, domain, full, t, expiresAt).run();
  return json({ ok: true, address: { id, local_part: local, domain, full_address: full, created_at: t, expires_at: expiresAt, message_count: 0 } }, 201);
}
async function burnAddress(user, env, id) {
  const res = await env.DB.prepare("DELETE FROM addresses WHERE id = ? AND user_id = ?").bind(id, user.id).run();
  if (!res.meta.changes) return err("Address not found", 404);
  return json({ ok: true, burned: true }); // messages cascade-delete with the address
}

// ---------- inbox ----------
async function listMessages(request, user, env) {
  const addressId = new URL(request.url).searchParams.get("address_id") || "";
  const addr = await env.DB.prepare("SELECT id, full_address FROM addresses WHERE id = ? AND user_id = ? AND (expires_at IS NULL OR expires_at > ?)")
    .bind(addressId, user.id, now()).first();
  if (!addr) return err("Address not found", 404);
  const { results } = await env.DB.prepare(
    "SELECT id, sender, subject, otp, received_at, substr(body_text, 1, 160) AS preview FROM messages WHERE address_id = ? ORDER BY received_at DESC LIMIT 100")
    .bind(addressId).all();
  return json({ ok: true, address: addr, messages: results });
}
async function getMessage(user, env, id) {
  const row = await env.DB.prepare(
    `SELECT m.id, m.sender, m.subject, m.body_text, m.otp, m.received_at, a.full_address
     FROM messages m JOIN addresses a ON a.id = m.address_id
     WHERE m.id = ? AND a.user_id = ?`).bind(id, user.id).first();
  if (!row) return err("Message not found", 404);
  return json({ ok: true, message: row });
}
async function deleteMessage(user, env, id) {
  const res = await env.DB.prepare(
    "DELETE FROM messages WHERE id = ? AND address_id IN (SELECT id FROM addresses WHERE user_id = ?)")
    .bind(id, user.id).run();
  if (!res.meta.changes) return err("Message not found", 404);
  return json({ ok: true });
}

// ---------- notes ----------
async function listNotes(user, env) {
  const { results } = await env.DB.prepare(
    "SELECT id, title, body, created_at, updated_at FROM notes WHERE user_id = ? ORDER BY updated_at DESC LIMIT 200")
    .bind(user.id).all();
  return json({ ok: true, notes: results });
}
async function createNote(request, user, env) {
  const b = await bodyJson(request);
  const title = String(b.title || "").trim().slice(0, 200);
  const body = String(b.body || "").slice(0, 200000);
  if (!title && !body) return err("Note is empty");
  const id = uid(); const t = now();
  await env.DB.prepare("INSERT INTO notes (id, user_id, title, body, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, user.id, title, body, t, t).run();
  return json({ ok: true, note: { id, title, body, created_at: t, updated_at: t } }, 201);
}
async function updateNote(request, user, env, id) {
  const b = await bodyJson(request);
  const title = String(b.title || "").trim().slice(0, 200);
  const body = String(b.body || "").slice(0, 200000);
  const res = await env.DB.prepare("UPDATE notes SET title = ?, body = ?, updated_at = ? WHERE id = ? AND user_id = ?")
    .bind(title, body, now(), id, user.id).run();
  if (!res.meta.changes) return err("Note not found", 404);
  return json({ ok: true });
}
async function deleteNote(user, env, id) {
  const res = await env.DB.prepare("DELETE FROM notes WHERE id = ? AND user_id = ?").bind(id, user.id).run();
  if (!res.meta.changes) return err("Note not found", 404);
  return json({ ok: true });
}

// ---------- saved items / links ----------
async function listSaved(user, env) {
  const { results } = await env.DB.prepare(
    "SELECT id, title, url, note, created_at, updated_at FROM saved_items WHERE user_id = ? ORDER BY updated_at DESC LIMIT 200")
    .bind(user.id).all();
  return json({ ok: true, items: results });
}
async function createSaved(request, user, env) {
  const b = await bodyJson(request);
  const title = String(b.title || "").trim().slice(0, 200);
  const url = String(b.url || "").trim().slice(0, 2000);
  const note = String(b.note || "").slice(0, 5000);
  if (!title && !url && !note) return err("Saved item is empty");
  if (url && !/^https?:\/\//i.test(url)) return err("Link must start with http:// or https://");
  const id = uid(); const t = now();
  await env.DB.prepare("INSERT INTO saved_items (id, user_id, title, url, note, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(id, user.id, title, url, note, t, t).run();
  return json({ ok: true, item: { id, title, url, note, created_at: t, updated_at: t } }, 201);
}
async function updateSaved(request, user, env, id) {
  const b = await bodyJson(request);
  const title = String(b.title || "").trim().slice(0, 200);
  const url = String(b.url || "").trim().slice(0, 2000);
  const note = String(b.note || "").slice(0, 5000);
  if (url && !/^https?:\/\//i.test(url)) return err("Link must start with http:// or https://");
  const res = await env.DB.prepare("UPDATE saved_items SET title = ?, url = ?, note = ?, updated_at = ? WHERE id = ? AND user_id = ?")
    .bind(title, url, note, now(), id, user.id).run();
  if (!res.meta.changes) return err("Saved item not found", 404);
  return json({ ok: true });
}
async function deleteSaved(user, env, id) {
  const res = await env.DB.prepare("DELETE FROM saved_items WHERE id = ? AND user_id = ?").bind(id, user.id).run();
  if (!res.meta.changes) return err("Saved item not found", 404);
  return json({ ok: true });
}


// ---------- password vault (Pass tab) ----------
// NOTE: passwords are stored as plain text in the user's own D1 database
// for now (no fake encryption claim). UI says this plainly.
const PASS_CATEGORIES = ["Social", "Bank", "Shopping", "Work", "Other"];
function cleanPass(b) {
  let category = String(b.category || "Other").trim().slice(0, 40) || "Other";
  return {
    name: String(b.name || "").trim().slice(0, 120),
    number: String(b.number || "").trim().slice(0, 40),
    email: String(b.email || "").trim().slice(0, 200),
    password: String(b.password || "").slice(0, 500),
    description: String(b.description || "").slice(0, 5000),
    category,
  };
}
async function listPasswords(user, env) {
  const { results } = await env.DB.prepare(
    "SELECT id, name, number, email, password, description, category, created_at, updated_at FROM passwords WHERE user_id = ? ORDER BY category, name COLLATE NOCASE")
    .bind(user.id).all();
  return json({ ok: true, categories: PASS_CATEGORIES, passwords: results });
}
async function createPassword(request, user, env) {
  const v = cleanPass(await bodyJson(request));
  if (!v.name) return err("Name required");
  if (!v.password && !v.email && !v.number) return err("Enter an email/username, number or password");
  const id = uid(); const t = now();
  await env.DB.prepare("INSERT INTO passwords (id, user_id, name, number, email, password, description, category, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(id, user.id, v.name, v.number, v.email, v.password, v.description, v.category, t, t).run();
  return json({ ok: true, password: { id, ...v, created_at: t, updated_at: t } }, 201);
}
async function updatePassword(request, user, env, id) {
  const v = cleanPass(await bodyJson(request));
  if (!v.name) return err("Name required");
  const res = await env.DB.prepare("UPDATE passwords SET name=?, number=?, email=?, password=?, description=?, category=?, updated_at=? WHERE id=? AND user_id=?")
    .bind(v.name, v.number, v.email, v.password, v.description, v.category, now(), id, user.id).run();
  if (!res.meta.changes) return err("Password entry not found", 404);
  return json({ ok: true });
}
async function deletePassword(user, env, id) {
  const res = await env.DB.prepare("DELETE FROM passwords WHERE id = ? AND user_id = ?").bind(id, user.id).run();
  if (!res.meta.changes) return err("Password entry not found", 404);
  return json({ ok: true });
}

// ---------- incoming email (Email Routing -> Worker) ----------
export function extractOtp(text) {
  const s = String(text || "");
  const labelled = s.match(/(?:otp|code|verification|verify|pin|passcode)[^\d]{0,30}(\d{4,8})\b/i);
  if (labelled) return labelled[1];
  const any = s.match(/\b(\d{6})\b/) || s.match(/\b(\d{4,8})\b/);
  return any ? any[1] : null;
}
function decodeQuotedPrintable(s) {
  return s.replace(/=\r?\n/g, "").replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}
function decodeBody(part, encoding) {
  try {
    if (/base64/i.test(encoding)) return decodeURIComponent(escape(atob(part.replace(/\s/g, ""))));
    if (/quoted-printable/i.test(encoding)) return decodeURIComponent(escape(decodeQuotedPrintable(part)));
  } catch { /* fall through to raw */ }
  return part;
}
function stripHtml(html) {
  return html.replace(/<style[\s\S]*?<\/style>/gi, " ").replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n").replace(/<\/p>/gi, "\n\n").replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
}
export function parseMime(raw) {
  const splitAt = raw.search(/\r?\n\r?\n/);
  const head = splitAt >= 0 ? raw.slice(0, splitAt) : "";
  const body = splitAt >= 0 ? raw.slice(splitAt).replace(/^\r?\n\r?\n/, "") : raw;
  const headers = {};
  for (const line of head.replace(/\r?\n[ \t]+/g, " ").split(/\r?\n/)) {
    const i = line.indexOf(":");
    if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
  }
  const ctype = headers["content-type"] || "text/plain";
  const boundary = (ctype.match(/boundary="?([^";]+)"?/i) || [])[1];
  let text = "";
  if (boundary) {
    const parts = body.split("--" + boundary);
    let html = "";
    for (const part of parts) {
      const pSplit = part.search(/\r?\n\r?\n/);
      if (pSplit < 0) continue;
      const pHead = part.slice(0, pSplit).toLowerCase();
      const pBody = part.slice(pSplit).replace(/^\r?\n\r?\n/, "");
      const enc = (pHead.match(/content-transfer-encoding:\s*([^\r\n]+)/) || [])[1] || "";
      if (pHead.includes("text/plain") && !text) text = decodeBody(pBody, enc).trim();
      else if (pHead.includes("text/html") && !html) html = decodeBody(pBody, enc);
    }
    if (!text && html) text = stripHtml(html);
  } else if (/text\/html/i.test(ctype)) {
    text = stripHtml(decodeBody(body, headers["content-transfer-encoding"] || ""));
  } else {
    text = decodeBody(body, headers["content-transfer-encoding"] || "").trim();
  }
  return { subject: headers.subject || "", text: text.slice(0, 100000) };
}

async function handleEmail(message, env) {
  const to = String(message.to || "").trim().toLowerCase();
  const addr = await env.DB.prepare("SELECT id, expires_at FROM addresses WHERE full_address = ?").bind(to).first();
  if (!addr || (addr.expires_at !== null && addr.expires_at <= now())) { message.setReject("Address not found or expired"); return; }
  const raw = await new Response(message.raw).text();
  const parsed = parseMime(raw);
  const subject = parsed.subject || "(no subject)";
  const otp = extractOtp(subject + "\n" + parsed.text);
  await env.DB.prepare(
    "INSERT INTO messages (id, address_id, sender, subject, body_text, otp, received_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(uid(), addr.id, String(message.from || ""), subject, parsed.text, otp, now()).run();
}

// ---------- router ----------
async function api(request, env, path) {
  const method = request.method;
  if (path === "/api/health") return json({ ok: true, app: "passmail", domains: domains(env) });
  if (path === "/api/auth/signup" && method === "POST") return signup(request, env);
  if (path === "/api/auth/login" && method === "POST") return login(request, env);
  if (path === "/api/auth/logout" && method === "POST") return logout(request, env);
  if (path === "/api/auth/google" && method === "GET") return googleLogin(env);
  if (path === "/api/auth/me" && method === "GET") {
    const user = await currentUser(request, env);
    return json({ ok: true, user, domains: domains(env), google_ready: Boolean(env.GOOGLE_CLIENT_ID) });
  }
  const user = await requireUser(request, env);
  let m;
  if (path === "/api/addresses" && method === "GET") return listAddresses(user, env);
  if (path === "/api/addresses" && method === "POST") return createAddress(request, user, env);
  if ((m = path.match(/^\/api\/addresses\/([\w-]+)$/)) && method === "DELETE") return burnAddress(user, env, m[1]);
  if (path === "/api/messages" && method === "GET") return listMessages(request, user, env);
  if ((m = path.match(/^\/api\/messages\/([\w-]+)$/)) && method === "GET") return getMessage(user, env, m[1]);
  if ((m = path.match(/^\/api\/messages\/([\w-]+)$/)) && method === "DELETE") return deleteMessage(user, env, m[1]);
  if (path === "/api/notes" && method === "GET") return listNotes(user, env);
  if (path === "/api/notes" && method === "POST") return createNote(request, user, env);
  if ((m = path.match(/^\/api\/notes\/([\w-]+)$/)) && method === "PUT") return updateNote(request, user, env, m[1]);
  if ((m = path.match(/^\/api\/notes\/([\w-]+)$/)) && method === "DELETE") return deleteNote(user, env, m[1]);
  if (path === "/api/passwords" && method === "GET") return listPasswords(user, env);
  if (path === "/api/passwords" && method === "POST") return createPassword(request, user, env);
  if ((m = path.match(/^\/api\/passwords\/([\w-]+)$/)) && method === "PUT") return updatePassword(request, user, env, m[1]);
  if ((m = path.match(/^\/api\/passwords\/([\w-]+)$/)) && method === "DELETE") return deletePassword(user, env, m[1]);
  if (path === "/api/saved" && method === "GET") return listSaved(user, env);
  if (path === "/api/saved" && method === "POST") return createSaved(request, user, env);
  if ((m = path.match(/^\/api\/saved\/([\w-]+)$/)) && method === "PUT") return updateSaved(request, user, env, m[1]);
  if ((m = path.match(/^\/api\/saved\/([\w-]+)$/)) && method === "DELETE") return deleteSaved(user, env, m[1]);
  return err("Not found", 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/api/")) return await api(request, env, url.pathname);
      return new Response(UI_HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
    } catch (e) {
      if (e instanceof Response) return e;
      return err("Server error: " + (e && e.message ? e.message : "unknown"), 500);
    }
  },
  async email(message, env) {
    await handleEmail(message, env);
  },
};

// ---------- UI (modern minimal, mobile-first) ----------
const UI_HTML = `<!doctype html>
<html lang="en" data-theme="dark"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Passmail — Temp Mail, Pass, Notes</title>
<script>try{var t=localStorage.getItem("passmail_theme");if(t)document.documentElement.dataset.theme=t}catch(e){}</script>
<style>
:root{--bg:#eef1fa;--card:#fff;--card2:#fff;--line:#e2e7f5;--text:#11172b;--muted:#5d6884;--faint:#8b95b0;--accent:#6d5cff;--accent2:#3b82f6;--danger:#d93a3a;--ok:#0a9d68;--input:#fff;--shadow:0 6px 20px rgba(30,40,90,.07);--chip:#e8ecfa}
html[data-theme=dark]{--bg:#0a0f1e;--card:#111830;--card2:#131b36;--line:#1f2a4d;--text:#f4f6ff;--muted:#9aa6c7;--faint:#6e7aa3;--danger:#ff7a7a;--ok:#3ddc97;--input:#0d1428;--shadow:none;--chip:#1a2342}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
.wrap{max-width:720px;margin:0 auto;padding:0 16px 110px}
header{position:sticky;top:0;z-index:20;display:flex;justify-content:space-between;align-items:center;gap:10px;padding:18px 0 12px;background:var(--bg)}
.logo{font-size:26px;font-weight:800;letter-spacing:-.5px}.logo span{color:var(--text)}
.hbtns{display:flex;gap:10px;align-items:center}
#who{color:var(--muted);font-size:12px;text-align:right;word-break:break-all;max-width:180px}
.iconbtn{width:46px;height:46px;border-radius:14px;padding:0;display:grid;place-items:center;background:var(--card);border:1px solid var(--line);color:var(--text)}
.card{background:transparent;border:0;padding:4px 0;margin:14px 0}
.panel{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:20px;margin:14px 0;box-shadow:var(--shadow)}
.card h2{margin:0;font-size:19px}.sub{color:var(--muted);font-size:14px;margin:5px 0 0}
.head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:12px}
.badge{font-size:12px;font-weight:700;color:var(--ok);border:1px solid var(--ok);padding:4px 10px;border-radius:999px;white-space:nowrap}
h3{margin:0;font-size:16.5px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}p{margin:8px 0}
label{display:block;font-size:13px;font-weight:600;color:var(--muted);margin:14px 0 7px}
input,select,textarea{width:100%;background:var(--input);border:1px solid var(--line);color:var(--text);border-radius:14px;padding:14px 16px;font-size:16px;font-family:inherit;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(109,92,255,.22)}
#passSearch,#noteSearch{border-radius:16px;padding:15px 18px}
textarea{min-height:110px;resize:vertical}textarea.big{min-height:220px}
button{background:linear-gradient(90deg,#8b5cf6,#3b82f6);color:#fff;border:0;border-radius:14px;padding:13px 18px;font-size:15px;font-weight:700;font-family:inherit;cursor:pointer}
button.ghost{background:var(--chip);border:1px solid var(--line);color:var(--text);font-weight:600}
button.danger{background:transparent;border:1px solid var(--danger);color:var(--danger);font-weight:600}
button.small{padding:9px 13px;font-size:13px;border-radius:11px}button.full{width:100%}
button.plus{position:fixed;right:22px;bottom:26px;z-index:30;width:64px;height:64px;border-radius:20px;font-size:34px;font-weight:400;padding:0;line-height:1;box-shadow:0 12px 28px rgba(80,70,255,.45)}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1;min-width:0}.row .fixed{flex:0 0 auto}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:13px}.actions button{flex:1;min-width:86px}
.divider{display:flex;align-items:center;gap:12px;color:var(--faint);font-size:12px;margin:18px 0 4px}
.divider:before,.divider:after{content:"";flex:1;height:1px;background:var(--line)}
#auth{max-width:440px;margin:26px auto;background:var(--card);border:1px solid var(--line);border-radius:22px;padding:28px 24px;box-shadow:var(--shadow)}#auth h2{font-size:26px}
.switchline{text-align:center;margin-top:16px}#authSwitch{background:none;border:0;color:var(--accent);padding:4px;font-size:14px}
.domains{display:flex;flex-wrap:wrap;gap:7px;margin-top:14px}
.domains i{font-style:normal;font-size:12px;color:var(--muted);background:var(--chip);padding:6px 11px;border-radius:999px}
.tabs{display:flex;gap:9px;margin:8px 0 16px;overflow-x:auto;padding-bottom:2px}
.tabs button{flex:0 0 auto;background:var(--chip);color:var(--muted);padding:11px 22px;border-radius:999px;font-size:15.5px;font-weight:600}
.tabs button.on{background:linear-gradient(90deg,#8b5cf6,#3b82f6);color:#fff}
.item{border:1px solid var(--line);border-radius:18px;padding:15px 16px;margin:11px 0;background:var(--card2);box-shadow:var(--shadow)}
.item.tap{cursor:pointer}
.lrow{display:flex;align-items:center;gap:14px}
.avatar{flex:0 0 auto;width:52px;height:52px;border-radius:15px;display:grid;place-items:center;color:#fff;font-size:21px;font-weight:700;background:linear-gradient(135deg,#8b5cf6,#3b82f6)}
.lmain{flex:1;min-width:0}
.addr{font-weight:700;font-size:16px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.catchip{flex:0 0 auto;font-size:12px;color:var(--muted);background:var(--chip);padding:5px 11px;border-radius:999px;max-width:120px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.muted{color:var(--muted);font-size:13px}.meta{color:var(--muted);font-size:13.5px;margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.preview{color:var(--muted);font-size:14px;margin-top:9px;word-break:break-word}
.empty{text-align:center;color:var(--muted);padding:28px 14px;border:1px dashed var(--line);border-radius:18px}
.empty b{display:block;color:var(--text);font-size:15px;margin-bottom:4px}
.otpbox{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;border:1px solid var(--ok);border-radius:16px;padding:12px 16px;margin:12px 0}
.otp{font-size:34px;font-weight:800;letter-spacing:5px;color:var(--ok)}
.otplabel{font-size:11px;font-weight:700;letter-spacing:1.5px;color:var(--muted);text-transform:uppercase}
.msg{white-space:pre-wrap;word-break:break-word;line-height:1.65;background:var(--input);border:1px solid var(--line);border-radius:14px;padding:16px;font-size:15px;max-height:420px;overflow:auto;margin-top:10px}
.err{color:var(--danger);font-size:14px}.hidden{display:none!important}
a{color:var(--accent2);word-break:break-all}.foot{margin-top:30px;text-align:center}
.chips{display:flex;gap:8px;flex-wrap:nowrap;overflow-x:auto;margin:14px 0;padding-bottom:2px}
.chips button{flex:0 0 auto;padding:9px 17px;border-radius:999px;font-size:13.5px;background:var(--chip);color:var(--muted);font-weight:600}
.chips button.on{background:linear-gradient(90deg,#8b5cf6,#3b82f6);color:#fff}
.genrow{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:6px 0 18px}
.genbox{border-radius:20px;padding:20px 16px;text-align:left;cursor:pointer;border:1px solid var(--line);background:var(--card2);color:var(--text);box-shadow:var(--shadow)}
.genbox.primary{background:linear-gradient(135deg,#8b5cf6,#3b82f6);color:#fff;border:0}
.genbox .gic{font-size:26px;display:block;margin-bottom:8px}
.genbox b{font-size:17px;display:block}.genbox span{font-size:13px;opacity:.85;display:block;margin-top:3px;font-weight:500}
.backbar{display:flex;align-items:center;gap:12px;margin:4px 0 14px}
.backbtn{flex:0 0 auto;width:44px;height:44px;border-radius:14px;padding:0;font-size:20px;background:var(--card);border:1px solid var(--line);color:var(--text)}
.backbar h2{font-size:20px;margin:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.screen{animation:fade .18s ease}@keyframes fade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.pwrow{display:flex;gap:8px;align-items:center}.pwrow input{flex:1}
.kv{font-size:14px;margin:5px 0;word-break:break-all}.kv b{color:var(--muted);font-weight:600}
#passForm,#noteForm,#savedForm{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:6px 18px 18px;margin:12px 0}
button{transition:transform .15s ease,opacity .15s ease}button:active{transform:scale(.98)}button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.tabs button{display:inline-flex;align-items:center;gap:8px}.tabs svg{width:18px;height:18px}
.searchwrap{position:relative}.searchwrap svg{position:absolute;left:16px;top:50%;transform:translateY(-50%);width:20px;height:20px;color:var(--faint);pointer-events:none}.searchwrap input{padding-left:48px}
#avatarBtn{width:46px;height:46px;border-radius:50%;padding:0;font-size:18px;font-weight:800;background:linear-gradient(135deg,#8b5cf6,#3b82f6);display:grid;place-items:center}
.profilewrap{position:relative}.menu{position:absolute;right:0;top:56px;width:280px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px;box-shadow:0 20px 48px rgba(0,0,0,.35);z-index:50}
.menu h3{white-space:normal}.menu .mrow{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:12px 0;border-top:1px solid var(--line);margin-top:12px}
#toast{position:fixed;left:50%;bottom:104px;transform:translate(-50%,16px);background:#171f3d;color:#fff;border:1px solid #2b3866;padding:12px 18px;border-radius:999px;font-size:14px;font-weight:600;opacity:0;pointer-events:none;transition:.25s;z-index:99;display:flex;gap:8px;align-items:center}#toast.show{opacity:1;transform:translate(-50%,0)}
.skel{height:86px;border-radius:18px;margin:11px 0;background:linear-gradient(100deg,var(--card2) 40%,var(--chip) 50%,var(--card2) 60%);background-size:200% 100%;animation:shim 1.2s infinite}@keyframes shim{to{background-position:-200% 0}}
.empty svg{width:40px;height:40px;color:var(--faint);margin-bottom:8px}
.genbox .gic svg{width:28px;height:28px}.backbtn{display:grid;place-items:center}.backbtn svg{width:20px;height:20px}
@media(max-width:560px){.wrap{padding:0 14px 110px}.row{flex-direction:column}.row .fixed{flex:1}#who{display:none}.otp{font-size:30px}.tabs button{padding:10px 17px}}
</style></head><body><div class="wrap">
<header>
<div class="logo">Passmail</div>
<div class="hbtns"><button id="themeBtn" class="iconbtn" title="Toggle theme" aria-label="Toggle theme"></button><div class="profilewrap"><button id="avatarBtn" class="hidden" title="Profile" aria-label="Profile">?</button><div id="profileMenu" class="menu hidden"><h3 id="profileName"></h3><p class="muted" id="profileEmail" style="word-break:break-all"></p><div class="mrow"><span>Theme</span><button class="small ghost" id="menuTheme">Toggle</button></div><div class="mrow"><span>Account</span><button class="small danger" id="logout">Log out</button></div></div></div></div>
</header>
<section id="auth" class="card">
<h2 id="authTitle">Login</h2><p class="sub">Temporary mail, passwords and notes in one account.</p>
<div id="nameField" class="hidden"><label>Name</label><input id="name" autocomplete="name" placeholder="Your name"></div>
<label>Email</label><input id="email" type="email" autocomplete="email" placeholder="you@example.com">
<label>Password</label><input id="password" type="password" autocomplete="current-password" placeholder="At least 8 characters">
<p id="authErr" class="err"></p><button id="authBtn" class="full">Login</button>
<div class="divider">or</div><button class="ghost full" id="googleBtn">Continue with Google</button>
<p id="googleNote" class="muted" style="text-align:center"></p>
<p class="switchline"><button id="authSwitch">New here? Create account</button></p>
<div class="domains"><i>@passmail.cc.cd</i><i>@aaravmail.cc.cd</i><i>@temppass.cc.cd</i></div>
</section>
<main id="app" class="hidden">
<nav class="tabs"><button data-tab="mail" class="on"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>Mail</button><button data-tab="pass"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>Passwords</button><button data-tab="notes"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15.5 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V8.5z"/><path d="M15 3v6h6M9 13h6M9 17h4"/></svg>Notes</button><button data-tab="saved"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21l-7-5-7 5V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z"/></svg>Saved</button></nav>
<section id="tab-mail">
<div id="mailHome" class="screen">
<div class="genrow">
<button class="genbox primary" id="genNew"><span class="gic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2 3 14h7l-1 8 10-12h-7z"/></svg></span><b>Generate New</b><span>Random address in one tap</span></button>
<button class="genbox" id="genCustom"><span class="gic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg></span><b>Custom</b><span>Choose name and duration</span></button>
</div>
<p id="genErr" class="err"></p>
<div class="head"><div><h2>My Mails</h2><p class="sub">Tap an address to open its inbox.</p></div></div>
<div id="addresses"><div class="skel"></div><div class="skel"></div></div>
</div>
<div id="customScreen" class="screen hidden">
<div class="backbar"><button class="backbtn" data-back="home" aria-label="Back"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg></button><div><h2>Custom mail</h2><p class="sub">Choose a name, domain and duration.</p></div></div>
<div class="panel" style="margin-top:0">
<label>Custom name</label><input id="local" placeholder="e.g. aarav123" autocomplete="off">
<label>Domain</label><select id="domain"></select>
<label>Duration</label><select id="expiry"><option value="1h">1 hour</option><option value="6h">6 hours</option><option value="1d" selected>1 day</option><option value="7d">7 days</option><option value="never">Never expires</option></select>
<p id="addrErr" class="err"></p><button class="full" id="createAddr">Create address</button>
</div></div>
<div id="inboxScreen" class="screen hidden">
<div class="backbar"><button class="backbtn" data-back="home" aria-label="Back"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg></button><div style="min-width:0"><h2 id="inboxFor">Inbox</h2><p class="sub">Auto-checks every 12 seconds</p></div><span class="badge" style="margin-left:auto">Live</span></div>
<div class="actions" style="margin:0 0 6px"><button class="small ghost" id="copyAddr">Copy address</button><button class="small danger" id="burnAddr">Burn mail</button></div>
<div id="inbox"></div>
</div>
<div id="messageScreen" class="screen hidden">
<div class="backbar"><button class="backbtn" data-back="inbox" aria-label="Back"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg></button><div><h2>Message</h2></div></div>
<div class="panel" style="margin-top:0"><h2 id="rSubject" style="font-size:20px;white-space:normal"></h2><p class="sub" id="rMeta"></p><div id="rOtp"></div><div class="msg" id="rBody" style="max-height:none"></div>
<div class="actions"><button class="small danger" id="delMsg">Delete message</button></div></div>
</div>
</section>
<section id="tab-pass" class="hidden">
<div class="card"><div class="head"><div><h2>My Passwords</h2><p class="sub">All your passwords. Tap + to add one.</p></div><button class="plus" id="passPlus">+</button></div>
<div class="searchwrap"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg><input id="passSearch" placeholder="Search passwords"></div>
<div class="chips" id="passCats"></div>
<div id="passForm" class="hidden"><div class="backbar" style="margin-top:14px"><button class="backbtn" data-formback="passForm" aria-label="Back"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg></button><h2>Password</h2></div>
<label>Name *</label><input id="pName" placeholder="e.g. Instagram, HDFC Bank">
<div class="row"><div><label>Number / Phone</label><input id="pNumber" placeholder="Phone number" inputmode="tel"></div>
<div><label>Email / Username</label><input id="pEmail" placeholder="Email or username"></div></div>
<label>Password</label><div class="pwrow"><input id="pPassword" type="password" placeholder="Password"><button class="ghost small fixed" id="pShow" type="button">Show</button></div>
<label>Description</label><textarea id="pDesc" placeholder="Optional note"></textarea>
<label>Category</label><select id="pCategory"><option>Social</option><option>Bank</option><option>Shopping</option><option>Work</option><option>Other</option><option value="__custom">Custom</option></select>
<div id="pCustomWrap" class="hidden"><label>Your category</label><input id="pCustom" placeholder="Category name"></div>
<p id="passErr" class="err"></p>
<div class="row"><button id="passSave">Save password</button><button class="ghost" id="passCancel">Cancel</button></div>
</div>
<p class="muted">Note: passwords are stored in your own database, currently as plain text. Encryption is planned.</p>
<div id="passwords"></div></div>
</section>
<section id="tab-notes" class="hidden">
<div class="card"><div class="head"><div><h2>My Notes</h2><p class="sub">Paste long content too. Tap + for a new note.</p></div><button class="plus" id="notePlus">+</button></div>
<div class="searchwrap"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg><input id="noteSearch" placeholder="Search notes"></div>
<div id="noteForm" class="hidden"><div class="backbar" style="margin-top:14px"><button class="backbtn" data-formback="noteForm" aria-label="Back"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg></button><h2>Note</h2></div>
<label>Title</label><input id="noteTitle" placeholder="Note title">
<label>Note</label><textarea id="noteBody" class="big" placeholder="Write or paste long content here"></textarea>
<p class="muted" id="noteCount">0 characters</p><p id="noteErr" class="err"></p>
<div class="row"><button id="addNote">Save note</button><button class="ghost" id="noteCancel">Cancel</button></div>
</div><div id="notes"></div></div>
</section>
<section id="tab-saved" class="hidden">
<div class="card"><div class="head"><div><h2>Saved links</h2><p class="sub">Keep important links here.</p></div><button class="plus" id="savedPlus">+</button></div>
<div id="savedForm" class="hidden"><div class="backbar" style="margin-top:14px"><button class="backbtn" data-formback="savedForm" aria-label="Back"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg></button><h2>Saved link</h2></div>
<label>Title</label><input id="savedTitle" placeholder="What are you saving?">
<label>Link</label><input id="savedUrl" placeholder="https://example.com" inputmode="url">
<label>Note</label><textarea id="savedNote" placeholder="Why did you save it?"></textarea>
<p id="savedErr" class="err"></p>
<div class="row"><button id="addSaved">Save</button><button class="ghost" id="savedCancel">Cancel</button></div>
</div><div id="saved"></div></div>
</section>
<div class="foot"><p class="muted">Passmail · passmail.cc.cd</p></div>
</main></div><div id="toast" role="status"></div>
<script>
var state={user:null,domains:[],addresses:[],currentAddress:null,signup:false,poll:null,passwords:[],passCat:"All",editPass:null,notes:[],editNote:null};
function el(id){return document.getElementById(id)}
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function api(p,o){o=o||{};o.headers={"content-type":"application/json"};if(o.body&&typeof o.body!=="string")o.body=JSON.stringify(o.body);
return fetch(p,o).then(function(r){return r.json().then(function(d){if(!r.ok)throw new Error(d.error||"Something went wrong");return d})})}
function when(ts){return new Date(ts).toLocaleString()}
function toast(m){var t=el("toast");t.textContent=m;t.classList.add("show");clearTimeout(t._h);t._h=setTimeout(function(){t.classList.remove("show")},2200)}
function copyText(t,b){if(navigator.clipboard)navigator.clipboard.writeText(t);toast("Copied")}
function avatar(n){var c=String(n||"?").trim().charAt(0).toUpperCase()||"?";return '<div class="avatar">'+esc(c)+"</div>"}
function otpBox(otp,btn){return '<div class="otpbox"><div><div class="otplabel">OTP Code</div><div class="otp">'+esc(otp)+'</div></div>'+(btn?'<button class="small ghost" data-otp="'+esc(otp)+'">Copy OTP</button>':"")+'</div>'}
function expiryText(a){if(!a.expires_at)return "Never expires";var ms=a.expires_at-Date.now();if(ms<=0)return "Expired";
var h=Math.floor(ms/3600000),m=Math.floor(ms%3600000/60000);return h>=24?Math.floor(h/24)+"d "+(h%24)+"h left":h+"h "+m+"m left"}
var SUN='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
var MOON='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>';
function setTheme(t){document.documentElement.dataset.theme=t;el("themeBtn").innerHTML=t==="dark"?SUN:MOON;try{localStorage.setItem("passmail_theme",t)}catch(e){}}
setTheme(document.documentElement.dataset.theme||"dark");
function toggleTheme(){setTheme(document.documentElement.dataset.theme==="dark"?"light":"dark")}
el("themeBtn").onclick=toggleTheme;el("menuTheme").onclick=toggleTheme;
el("avatarBtn").onclick=function(e){e.stopPropagation();el("profileMenu").classList.toggle("hidden")};
document.addEventListener("click",function(e){if(!e.target.closest(".profilewrap"))el("profileMenu").classList.add("hidden")});
function showAuth(){el("auth").classList.remove("hidden");el("app").classList.add("hidden");el("avatarBtn").classList.add("hidden");el("profileMenu").classList.add("hidden")}
function showApp(){el("auth").classList.add("hidden");el("app").classList.remove("hidden");
el("avatarBtn").classList.remove("hidden");el("avatarBtn").textContent=(state.user.name||"?").trim().charAt(0).toUpperCase();el("profileName").textContent=state.user.name;el("profileEmail").textContent=state.user.email;
el("domain").innerHTML=state.domains.map(function(d){return '<option value="'+esc(d)+'">@'+esc(d)+"</option>"}).join("");
loadAddresses();loadPasswords();loadNotes();loadSaved()}
el("authSwitch").onclick=function(){state.signup=!state.signup;
el("authTitle").textContent=state.signup?"Create account":"Login";el("authBtn").textContent=state.signup?"Create account":"Login";
el("authSwitch").textContent=state.signup?"Already have an account? Login":"New here? Create account";
el("nameField").classList.toggle("hidden",!state.signup)};
el("authBtn").onclick=function(){el("authErr").textContent="";var p={email:el("email").value,password:el("password").value};
if(state.signup)p.name=el("name").value;
api(state.signup?"/api/auth/signup":"/api/auth/login",{method:"POST",body:p}).then(function(d){state.user=d.user;showApp()}).catch(function(e){el("authErr").textContent=e.message})};
el("googleBtn").onclick=function(){api("/api/auth/google").catch(function(e){el("googleNote").textContent=e.message})};
el("logout").onclick=function(){if(!confirm("Log out of Passmail?"))return;api("/api/auth/logout",{method:"POST"}).then(function(){state.user=null;showAuth();toast("Logged out")})};
document.querySelectorAll(".tabs button").forEach(function(b){b.onclick=function(){
document.querySelectorAll(".tabs button").forEach(function(x){x.classList.remove("on")});b.classList.add("on");
["mail","pass","notes","saved"].forEach(function(t){el("tab-"+t).classList.toggle("hidden",t!==b.dataset.tab)});if(b.dataset.tab==="mail")showMail("mailHome")}});
function loadAddresses(){api("/api/addresses").then(function(d){state.addresses=d.addresses;state.domains=d.domains;
if(!d.addresses.length){el("addresses").innerHTML='<div class="empty"><b>No addresses yet</b>Generate your first temporary address above.</div>';return}
el("addresses").innerHTML=d.addresses.map(function(a){
return '<div class="item tap" data-tap="'+a.id+'"><div class="lrow">'+avatar(a.local_part)+'<div class="lmain"><div class="addr">'+esc(a.full_address)+'</div>'+
'<div class="meta">'+a.message_count+' mail · '+expiryText(a)+'</div></div><span class="catchip">@'+esc(a.domain)+'</span></div>'+
'<div class="actions"><button class="small" data-inbox="'+a.id+'">Open inbox</button>'+
'<button class="small ghost" data-copy="'+esc(a.full_address)+'">Copy</button>'+
'<button class="small danger" data-burn="'+a.id+'">Burn</button></div></div>'}).join("");
el("addresses").querySelectorAll("[data-tap]").forEach(function(c){c.onclick=function(e){if(e.target.tagName!=="BUTTON")openInbox(c.dataset.tap)}});
el("addresses").querySelectorAll("[data-inbox]").forEach(function(b){b.onclick=function(){openInbox(b.dataset.inbox)}});
el("addresses").querySelectorAll("[data-copy]").forEach(function(b){b.onclick=function(){copyText(b.dataset.copy,b)}});
el("addresses").querySelectorAll("[data-burn]").forEach(function(b){b.onclick=function(){
if(!confirm("Delete this address and all its messages?"))return;
api("/api/addresses/"+b.dataset.burn,{method:"DELETE"}).then(function(){loadAddresses()})}});
}).catch(function(e){el("addresses").innerHTML='<p class="err">'+esc(e.message)+"</p>"})}
function showMail(name){["mailHome","customScreen","inboxScreen","messageScreen"].forEach(function(id){el(id).classList.toggle("hidden",id!==name)});window.scrollTo({top:0,behavior:"smooth"})}
document.querySelectorAll("[data-back]").forEach(function(b){b.onclick=function(){showMail(b.dataset.back==="inbox"?"inboxScreen":"mailHome");if(b.dataset.back==="home"){loadAddresses()}}});
document.querySelectorAll("[data-formback]").forEach(function(b){b.onclick=function(){el(b.dataset.formback).classList.add("hidden")}});
el("genCustom").onclick=function(){el("addrErr").textContent="";showMail("customScreen")};
el("genNew").onclick=function(){el("genErr").textContent="";el("genNew").disabled=true;
api("/api/addresses",{method:"POST",body:{local_part:"",domain:state.domains[0],expiry:"1d"}})
.then(function(d){el("genNew").disabled=false;state.addresses.unshift(d.address);loadAddresses();openInbox(d.address.id)})
.catch(function(e){el("genNew").disabled=false;el("genErr").textContent=e.message})};
el("createAddr").onclick=function(){el("addrErr").textContent="";
api("/api/addresses",{method:"POST",body:{local_part:el("local").value,domain:el("domain").value,expiry:el("expiry").value}})
.then(function(d){el("local").value="";state.addresses.unshift(d.address);loadAddresses();openInbox(d.address.id)}).catch(function(e){el("addrErr").textContent=e.message})};
el("copyAddr").onclick=function(){var a=state.addresses.filter(function(x){return x.id===state.currentAddress})[0];if(a)copyText(a.full_address,el("copyAddr"))};
el("burnAddr").onclick=function(){if(!state.currentAddress||!confirm("Delete this address and all its messages?"))return;
api("/api/addresses/"+state.currentAddress,{method:"DELETE"}).then(function(){state.currentAddress=null;showMail("mailHome");loadAddresses()})};
function openInbox(id){state.currentAddress=id;var a=state.addresses.filter(function(x){return x.id===id})[0];
el("inboxFor").textContent=a?a.full_address:"Inbox";showMail("inboxScreen");loadInbox();
if(state.poll)clearInterval(state.poll);state.poll=setInterval(function(){if(state.currentAddress&&!el("inboxScreen").classList.contains("hidden"))loadInbox(true)},12000)}
function loadInbox(quiet){if(!state.currentAddress)return;
api("/api/messages?address_id="+encodeURIComponent(state.currentAddress)).then(function(d){
el("inboxFor").textContent=d.address.full_address;
if(!d.messages.length){el("inbox").innerHTML='<div class="empty"><b>No mail yet</b>Checking every 12 seconds.</div>';return}
el("inbox").innerHTML=d.messages.map(function(m){
return '<div class="item tap" data-openmsg="'+m.id+'"><div class="lrow">'+avatar(m.sender)+'<div class="lmain"><h3>'+esc(m.subject||"(no subject)")+'</h3><div class="meta">'+esc(m.sender)+'</div></div>'+(m.otp?'<span class="catchip">OTP</span>':"")+'</div><div class="meta" style="margin-top:8px">'+when(m.received_at)+'</div>'+
(m.otp?otpBox(m.otp,true):"")+(m.preview?'<p class="preview">'+esc(m.preview)+'</p>':"")+
'<div class="actions"><button class="small" data-open="'+m.id+'">Read message</button><button class="small danger" data-delmsg="'+m.id+'">Delete</button></div></div>'}).join("");
el("inbox").querySelectorAll("[data-open]").forEach(function(b){b.onclick=function(e){e.stopPropagation();readMessage(b.dataset.open)}});
el("inbox").querySelectorAll("[data-openmsg]").forEach(function(c){c.onclick=function(e){if(e.target.tagName!=="BUTTON")readMessage(c.dataset.openmsg)}});
el("inbox").querySelectorAll("[data-otp]").forEach(function(b){b.onclick=function(){copyText(b.dataset.otp,b)}});
el("inbox").querySelectorAll("[data-delmsg]").forEach(function(b){b.onclick=function(){api("/api/messages/"+b.dataset.delmsg,{method:"DELETE"}).then(function(){loadInbox();loadAddresses()})}});
}).catch(function(e){if(!quiet)el("inbox").innerHTML='<p class="err">'+esc(e.message)+"</p>"})}
function readMessage(id){api("/api/messages/"+id).then(function(d){var m=d.message;state.currentMessage=m.id;
el("rSubject").textContent=m.subject||"(no subject)";
el("rMeta").textContent="From "+m.sender+" · to "+m.full_address+" · "+when(m.received_at);
el("rOtp").innerHTML=m.otp?otpBox(m.otp,true):"";el("rBody").textContent=m.body_text||"(empty mail)";
el("rOtp").querySelectorAll("[data-otp]").forEach(function(b){b.onclick=function(){copyText(b.dataset.otp,b)}});
showMail("messageScreen")})}
el("delMsg").onclick=function(){if(!state.currentMessage||!confirm("Delete this message?"))return;
api("/api/messages/"+state.currentMessage,{method:"DELETE"}).then(function(){showMail("inboxScreen");loadInbox();loadAddresses()})};
function loadPasswords(){api("/api/passwords").then(function(d){state.passwords=d.passwords;renderPass()}).catch(function(e){el("passwords").innerHTML='<p class="err">'+esc(e.message)+"</p>"})}
function renderPass(){var q=el("passSearch").value.toLowerCase();
var cats=["All"];state.passwords.forEach(function(p){if(cats.indexOf(p.category)<0)cats.push(p.category)});
el("passCats").innerHTML=cats.map(function(c){return '<button data-cat="'+esc(c)+'" class="'+(state.passCat===c?"on":"")+'">'+esc(c)+"</button>"}).join("");
el("passCats").querySelectorAll("[data-cat]").forEach(function(b){b.onclick=function(){state.passCat=b.dataset.cat;renderPass()}});
var list=state.passwords.filter(function(p){return (state.passCat==="All"||p.category===state.passCat)&&
(!q||(p.name+" "+p.email+" "+p.number+" "+p.category+" "+p.description).toLowerCase().indexOf(q)>=0)});
if(!list.length){el("passwords").innerHTML='<div class="empty"><b>No passwords found</b>Tap + to add your first password.</div>';return}
var html="",lastCat=null;
list.forEach(function(p){
html+='<div class="item"><div class="lrow">'+avatar(p.name)+'<div class="lmain"><h3>'+esc(p.name)+'</h3><div class="meta">'+esc(p.email||p.number||p.description||"none")+'</div></div><span class="catchip">'+esc(p.category)+'</span></div>'+
(p.email?'<div class="kv"><b>Email/User:</b> '+esc(p.email)+'</div>':"")+
(p.number?'<div class="kv"><b>Number:</b> '+esc(p.number)+'</div>':"")+
(p.password?'<div class="kv"><b>Password:</b> <span data-pw="'+p.id+'">••••••••</span></div>':"")+
(p.description?'<p class="preview">'+esc(p.description)+'</p>':"")+
'<div class="actions">'+(p.password?'<button class="small ghost" data-show="'+p.id+'">Show</button><button class="small ghost" data-copypw="'+p.id+'">Copy password</button>':"")+
'<button class="small" data-editpass="'+p.id+'">Edit</button><button class="small danger" data-delpass="'+p.id+'">Delete</button></div></div>'});
el("passwords").innerHTML=html;
el("passwords").querySelectorAll("[data-show]").forEach(function(b){b.onclick=function(){
var p=state.passwords.filter(function(x){return x.id===b.dataset.show})[0];var s=el("passwords").querySelector('[data-pw="'+p.id+'"]');
var show=s.textContent.indexOf("•")>=0;s.textContent=show?p.password:"••••••••";b.textContent=show?"Hide":"Show"}});
el("passwords").querySelectorAll("[data-copypw]").forEach(function(b){b.onclick=function(){
var p=state.passwords.filter(function(x){return x.id===b.dataset.copypw})[0];copyText(p.password,b)}});
el("passwords").querySelectorAll("[data-editpass]").forEach(function(b){b.onclick=function(){
var p=state.passwords.filter(function(x){return x.id===b.dataset.editpass})[0];state.editPass=p.id;
el("pName").value=p.name;el("pNumber").value=p.number;el("pEmail").value=p.email;el("pPassword").value=p.password;el("pDesc").value=p.description;
var opts=["Social","Bank","Shopping","Work","Other"];
if(opts.indexOf(p.category)>=0){el("pCategory").value=p.category;el("pCustomWrap").classList.add("hidden")}
else{el("pCategory").value="__custom";el("pCustom").value=p.category;el("pCustomWrap").classList.remove("hidden")}
el("passForm").classList.remove("hidden");el("passForm").scrollIntoView({behavior:"smooth"})}});
el("passwords").querySelectorAll("[data-delpass]").forEach(function(b){b.onclick=function(){
if(!confirm("Delete this password?"))return;
api("/api/passwords/"+b.dataset.delpass,{method:"DELETE"}).then(loadPasswords)}})}
el("passSearch").oninput=renderPass;
el("passPlus").onclick=function(){state.editPass=null;["pName","pNumber","pEmail","pPassword","pDesc","pCustom"].forEach(function(i){el(i).value=""});
el("passForm").classList.toggle("hidden")};
el("passCancel").onclick=function(){el("passForm").classList.add("hidden");state.editPass=null};
el("pShow").onclick=function(){var i=el("pPassword");i.type=i.type==="password"?"text":"password";el("pShow").textContent=i.type==="password"?"Show":"Hide"};
el("pCategory").onchange=function(){el("pCustomWrap").classList.toggle("hidden",el("pCategory").value!=="__custom")};
el("passSave").onclick=function(){el("passErr").textContent="";
var cat=el("pCategory").value==="__custom"?(el("pCustom").value.trim()||"Other"):el("pCategory").value;
var body={name:el("pName").value,number:el("pNumber").value,email:el("pEmail").value,password:el("pPassword").value,description:el("pDesc").value,category:cat};
var req=state.editPass?api("/api/passwords/"+state.editPass,{method:"PUT",body:body}):api("/api/passwords",{method:"POST",body:body});
req.then(function(){toast("Password saved");el("passForm").classList.add("hidden");state.editPass=null;loadPasswords()}).catch(function(e){el("passErr").textContent=e.message})};
function loadNotes(){api("/api/notes").then(function(d){state.notes=d.notes;renderNotes()})}
function renderNotes(){var q=el("noteSearch").value.toLowerCase();
var list=state.notes.filter(function(n){return !q||(n.title+" "+n.body).toLowerCase().indexOf(q)>=0});
el("notes").innerHTML=list.length?list.map(function(n){
return '<div class="item"><div class="lrow">'+avatar(n.title||"N")+'<div class="lmain"><h3>'+esc(n.title||"Untitled")+'</h3><div class="meta">'+esc((n.body||"").slice(0,60))+'</div></div></div><div class="msg">'+esc(n.body)+'</div>'+
'<div class="meta">'+when(n.updated_at)+' · '+n.body.length+' characters</div>'+
'<div class="actions"><button class="small" data-editnote="'+n.id+'">Edit</button><button class="small danger" data-delnote="'+n.id+'">Delete</button></div></div>'}).join("")
:'<div class="empty"><b>No notes yet</b>Tap + to create your first note.</div>';
el("notes").querySelectorAll("[data-editnote]").forEach(function(b){b.onclick=function(){
var n=state.notes.filter(function(x){return x.id===b.dataset.editnote})[0];state.editNote=n.id;
el("noteTitle").value=n.title;el("noteBody").value=n.body;el("noteCount").textContent=n.body.length+" characters";
el("noteForm").classList.remove("hidden");el("noteForm").scrollIntoView({behavior:"smooth"})}});
el("notes").querySelectorAll("[data-delnote]").forEach(function(b){b.onclick=function(){
if(!confirm("Delete this note?"))return;
api("/api/notes/"+b.dataset.delnote,{method:"DELETE"}).then(loadNotes)}})}
el("noteSearch").oninput=renderNotes;
el("noteBody").oninput=function(){el("noteCount").textContent=el("noteBody").value.length+" characters"};
el("notePlus").onclick=function(){state.editNote=null;el("noteTitle").value="";el("noteBody").value="";el("noteCount").textContent="0 characters";el("noteForm").classList.toggle("hidden")};
el("noteCancel").onclick=function(){el("noteForm").classList.add("hidden");state.editNote=null};
el("addNote").onclick=function(){el("noteErr").textContent="";
var body={title:el("noteTitle").value,body:el("noteBody").value};
var req=state.editNote?api("/api/notes/"+state.editNote,{method:"PUT",body:body}):api("/api/notes",{method:"POST",body:body});
req.then(function(){toast("Note saved");el("noteForm").classList.add("hidden");state.editNote=null;loadNotes()}).catch(function(e){el("noteErr").textContent=e.message})};
function loadSaved(){api("/api/saved").then(function(d){
el("saved").innerHTML=d.items.length?d.items.map(function(s){
return '<div class="item"><div class="lrow">'+avatar(s.title||"S")+'<div class="lmain"><h3>'+esc(s.title||"Untitled")+'</h3><div class="meta">'+esc(s.url||s.note||"")+'</div></div></div>'+
(s.url?'<p><a href="'+esc(s.url)+'" target="_blank" rel="noopener noreferrer">'+esc(s.url)+"</a></p>":"")+
(s.note?'<div class="msg">'+esc(s.note)+"</div>":"")+
'<div class="meta">'+when(s.updated_at)+'</div><div class="actions"><button class="small danger" data-delsaved="'+s.id+'">Delete</button></div></div>'}).join("")
:'<div class="empty"><b>Nothing saved yet</b>Tap + to save your first link.</div>';
el("saved").querySelectorAll("[data-delsaved]").forEach(function(b){b.onclick=function(){
api("/api/saved/"+b.dataset.delsaved,{method:"DELETE"}).then(loadSaved)}})})}
el("savedPlus").onclick=function(){el("savedForm").classList.toggle("hidden")};
el("savedCancel").onclick=function(){el("savedForm").classList.add("hidden")};
el("addSaved").onclick=function(){el("savedErr").textContent="";
api("/api/saved",{method:"POST",body:{title:el("savedTitle").value,url:el("savedUrl").value,note:el("savedNote").value}})
.then(function(){toast("Saved");el("savedTitle").value="";el("savedUrl").value="";el("savedNote").value="";el("savedForm").classList.add("hidden");loadSaved()})
.catch(function(e){el("savedErr").textContent=e.message})};
api("/api/auth/me").then(function(d){state.domains=d.domains;
if(d.user){state.user=d.user;showApp()}else{showAuth();
if(!d.google_ready)el("googleNote").textContent="Google sign-in is not set up yet. Please use email."}
}).catch(showAuth);
</script></body></html>
`;
