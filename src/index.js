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
    `SELECT a.id, a.local_part, a.domain, a.full_address, a.created_at,
            (SELECT COUNT(*) FROM messages m WHERE m.address_id = a.id) AS message_count
     FROM addresses a WHERE a.user_id = ? ORDER BY a.created_at DESC`).bind(user.id).all();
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
  const exists = await env.DB.prepare("SELECT id FROM addresses WHERE full_address = ?").bind(full).first();
  if (exists) return err("That address is already taken. Try another name.", 409);
  const id = uid();
  await env.DB.prepare("INSERT INTO addresses (id, user_id, local_part, domain, full_address, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, user.id, local, domain, full, now()).run();
  return json({ ok: true, address: { id, local_part: local, domain, full_address: full, created_at: now(), message_count: 0 } }, 201);
}
async function burnAddress(user, env, id) {
  const res = await env.DB.prepare("DELETE FROM addresses WHERE id = ? AND user_id = ?").bind(id, user.id).run();
  if (!res.meta.changes) return err("Address not found", 404);
  return json({ ok: true, burned: true }); // messages cascade-delete with the address
}

// ---------- inbox ----------
async function listMessages(request, user, env) {
  const addressId = new URL(request.url).searchParams.get("address_id") || "";
  const addr = await env.DB.prepare("SELECT id, full_address FROM addresses WHERE id = ? AND user_id = ?")
    .bind(addressId, user.id).first();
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
  const body = String(b.body || "").slice(0, 20000);
  if (!title && !body) return err("Note is empty");
  const id = uid(); const t = now();
  await env.DB.prepare("INSERT INTO notes (id, user_id, title, body, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, user.id, title, body, t, t).run();
  return json({ ok: true, note: { id, title, body, created_at: t, updated_at: t } }, 201);
}
async function updateNote(request, user, env, id) {
  const b = await bodyJson(request);
  const title = String(b.title || "").trim().slice(0, 200);
  const body = String(b.body || "").slice(0, 20000);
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
  const addr = await env.DB.prepare("SELECT id FROM addresses WHERE full_address = ?").bind(to).first();
  if (!addr) { message.setReject("Address not found"); return; }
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
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Passmail — temp mail, notes, saved</title>
<style>
:root{--bg:#0b0d12;--card:#141824;--line:#232a3d;--text:#eef1f8;--muted:#98a2b8;--accent:#6d7cff;--danger:#ff6b6b;--ok:#3ddc97}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:880px;margin:0 auto;padding:20px 16px 90px}
header{display:flex;justify-content:space-between;align-items:center;padding:8px 0 18px}
.logo{font-size:24px;font-weight:800;letter-spacing:-.5px}.logo span{color:var(--accent)}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px;margin:14px 0}
h2{margin:0 0 12px;font-size:18px}h3{margin:0 0 8px;font-size:15px}
p{color:var(--muted);line-height:1.5}label{display:block;font-size:13px;color:var(--muted);margin:12px 0 6px}
input,select,textarea{width:100%;background:#0e1220;border:1px solid var(--line);color:var(--text);border-radius:10px;padding:12px;font-size:15px}
textarea{min-height:90px;resize:vertical}
button{background:var(--accent);color:#fff;border:0;border-radius:10px;padding:12px 16px;font-size:15px;font-weight:600;cursor:pointer}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--text)}
button.danger{background:transparent;border:1px solid var(--danger);color:var(--danger)}
button.small{padding:8px 12px;font-size:13px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.row>*{flex:1}.row .fixed{flex:0 0 auto}
.tabs{display:flex;gap:8px;margin:10px 0}.tabs button{flex:1;background:transparent;border:1px solid var(--line);color:var(--muted)}
.tabs button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.item{border:1px solid var(--line);border-radius:12px;padding:14px;margin:10px 0;background:#101524}
.addr{font-weight:700;word-break:break-all}.muted{color:var(--muted);font-size:13px}
.otp{font-size:34px;font-weight:800;letter-spacing:4px;color:var(--ok);margin:8px 0}
.msg{white-space:pre-wrap;word-break:break-word;line-height:1.55;background:#0e1220;border:1px solid var(--line);border-radius:10px;padding:14px}
.err{color:var(--danger)}.ok{color:var(--ok)}.hidden{display:none}
a{color:var(--accent)}
@media(max-width:560px){.row{flex-direction:column;align-items:stretch}}
</style></head><body><div class="wrap">
<header><div class="logo">Pass<span>mail</span></div><div id="who" class="muted"></div></header>

<section id="auth" class="card hidden">
  <h2 id="authTitle">Login</h2>
  <p>Temp mail on passmail.cc.cd, aaravmail.cc.cd and temppass.cc.cd. Notes and saved links stay with your account.</p>
  <div id="nameField" class="hidden"><label>Name</label><input id="name" autocomplete="name" placeholder="Your name"></div>
  <label>Email</label><input id="email" type="email" autocomplete="email" placeholder="you@example.com">
  <label>Password</label><input id="password" type="password" autocomplete="current-password" placeholder="At least 8 characters">
  <p id="authErr" class="err"></p>
  <div class="row"><button id="authBtn">Login</button><button class="ghost" id="authSwitch">Create account</button></div>
  <p><button class="ghost" id="googleBtn" style="width:100%">Continue with Google</button></p>
  <p id="googleNote" class="muted"></p>
</section>

<main id="app" class="hidden">
  <div class="tabs">
    <button data-tab="mail" class="on">Mail</button><button data-tab="notes">Notes</button><button data-tab="saved">Saved</button>
  </div>

  <section id="tab-mail">
    <div class="card"><h2>New temp address</h2>
      <div class="row">
        <input id="local" placeholder="Custom name (optional)">
        <select id="domain"></select>
        <button class="fixed" id="createAddr">Create</button>
      </div>
      <p class="muted">Leave the name empty for a random address. Mail arrives in the inbox below.</p>
      <p id="addrErr" class="err"></p>
    </div>
    <div class="card"><h2>Your addresses</h2><div id="addresses"><p class="muted">Loading…</p></div></div>
    <div class="card"><h2>Inbox</h2><div id="inbox"><p class="muted">Pick an address above.</p></div></div>
    <div class="card hidden" id="reader"><h2 id="rSubject"></h2><p class="muted" id="rMeta"></p>
      <div id="rOtp"></div><div class="msg" id="rBody"></div></div>
  </section>

  <section id="tab-notes" class="hidden">
    <div class="card"><h2>New note</h2>
      <input id="noteTitle" placeholder="Title"><label>Note</label>
      <textarea id="noteBody" placeholder="Write something…"></textarea>
      <p><button id="addNote">Save note</button></p><p id="noteErr" class="err"></p>
    </div>
    <div id="notes"></div>
  </section>

  <section id="tab-saved" class="hidden">
    <div class="card"><h2>Save a link or item</h2>
      <input id="savedTitle" placeholder="Title"><label>Link</label>
      <input id="savedUrl" placeholder="https://…"><label>Note</label>
      <textarea id="savedNote" placeholder="Why you saved it…"></textarea>
      <p><button id="addSaved">Save</button></p><p id="savedErr" class="err"></p>
    </div>
    <div id="saved"></div>
  </section>
  <p><button class="ghost" id="logout">Logout</button></p>
</main>
</div>
<script>
var state={user:null,domains:[],addresses:[],currentAddress:null,signup:false,poll:null};
function el(id){return document.getElementById(id)}
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function api(path,opts){opts=opts||{};opts.headers={"content-type":"application/json"};
  if(opts.body&&typeof opts.body!=="string")opts.body=JSON.stringify(opts.body);
  return fetch(path,opts).then(function(r){return r.json().then(function(d){if(!r.ok)throw new Error(d.error||"Something went wrong");return d})})}
function when(ts){return new Date(ts).toLocaleString()}
function copyText(t){if(navigator.clipboard)navigator.clipboard.writeText(t)}

function showAuth(){el("auth").classList.remove("hidden");el("app").classList.add("hidden");el("who").textContent=""}
function showApp(){el("auth").classList.add("hidden");el("app").classList.remove("hidden");
  el("who").textContent=state.user.name+" · "+state.user.email;
  el("domain").innerHTML=state.domains.map(function(d){return '<option value="'+esc(d)+'">@'+esc(d)+"</option>"}).join("");
  loadAddresses();loadNotes();loadSaved()}

el("authSwitch").onclick=function(){state.signup=!state.signup;
  el("authTitle").textContent=state.signup?"Create account":"Login";
  el("authBtn").textContent=state.signup?"Create account":"Login";
  el("authSwitch").textContent=state.signup?"Already have an account":"Create account";
  el("nameField").classList.toggle("hidden",!state.signup)};
el("authBtn").onclick=function(){el("authErr").textContent="";
  var payload={email:el("email").value,password:el("password").value};
  if(state.signup)payload.name=el("name").value;
  api(state.signup?"/api/auth/signup":"/api/auth/login",{method:"POST",body:payload})
    .then(function(d){state.user=d.user;showApp()})
    .catch(function(e){el("authErr").textContent=e.message})};
el("googleBtn").onclick=function(){api("/api/auth/google").catch(function(e){el("googleNote").textContent=e.message})};
el("logout").onclick=function(){api("/api/auth/logout",{method:"POST"}).then(function(){state.user=null;showAuth()})};

document.querySelectorAll(".tabs button").forEach(function(b){b.onclick=function(){
  document.querySelectorAll(".tabs button").forEach(function(x){x.classList.remove("on")});
  b.classList.add("on");
  ["mail","notes","saved"].forEach(function(t){el("tab-"+t).classList.toggle("hidden",t!==b.dataset.tab)})}});

function loadAddresses(){api("/api/addresses").then(function(d){state.addresses=d.addresses;state.domains=d.domains;
  if(!state.addresses.length){el("addresses").innerHTML='<p class="muted">No address yet. Create one above.</p>';return}
  el("addresses").innerHTML=state.addresses.map(function(a){
    return '<div class="item"><div class="addr">'+esc(a.full_address)+'</div>'+
    '<p class="muted">'+a.message_count+' mail · created '+when(a.created_at)+'</p>'+
    '<div class="row"><button class="small" data-inbox="'+a.id+'">Open inbox</button>'+
    '<button class="small ghost" data-copy="'+esc(a.full_address)+'">Copy</button>'+
    '<button class="small danger" data-burn="'+a.id+'">Burn</button></div></div>'}).join("");
  el("addresses").querySelectorAll("[data-inbox]").forEach(function(b){b.onclick=function(){openInbox(b.dataset.inbox)}});
  el("addresses").querySelectorAll("[data-copy]").forEach(function(b){b.onclick=function(){copyText(b.dataset.copy);b.textContent="Copied"}});
  el("addresses").querySelectorAll("[data-burn]").forEach(function(b){b.onclick=function(){
    if(!confirm("Burn this address and delete its mail?"))return;
    api("/api/addresses/"+b.dataset.burn,{method:"DELETE"}).then(function(){
      if(state.currentAddress===b.dataset.burn){state.currentAddress=null;el("inbox").innerHTML='<p class="muted">Pick an address above.</p>'}
      loadAddresses()})}});
}).catch(function(e){el("addresses").innerHTML='<p class="err">'+esc(e.message)+"</p>"})}

el("createAddr").onclick=function(){el("addrErr").textContent="";
  api("/api/addresses",{method:"POST",body:{local_part:el("local").value,domain:el("domain").value}})
    .then(function(d){el("local").value="";loadAddresses();openInbox(d.address.id)})
    .catch(function(e){el("addrErr").textContent=e.message})};

function openInbox(id){state.currentAddress=id;loadInbox();
  if(state.poll)clearInterval(state.poll);
  state.poll=setInterval(function(){if(state.currentAddress)loadInbox(true)},12000)}
function loadInbox(quiet){if(!state.currentAddress)return;
  api("/api/messages?address_id="+encodeURIComponent(state.currentAddress)).then(function(d){
    if(!d.messages.length){el("inbox").innerHTML='<p class="muted">No mail yet for '+esc(d.address.full_address)+'. Checking every 12 seconds…</p>';return}
    el("inbox").innerHTML='<p class="muted">'+esc(d.address.full_address)+'</p>'+d.messages.map(function(m){
      return '<div class="item"><h3>'+esc(m.subject||"(no subject)")+'</h3>'+
      '<p class="muted">From '+esc(m.sender)+' · '+when(m.received_at)+'</p>'+
      (m.otp?'<div class="otp">'+esc(m.otp)+'</div><button class="small ghost" data-otp="'+esc(m.otp)+'">Copy OTP</button>':"")+
      '<p class="muted">'+esc(m.preview||"")+'</p>'+
      '<div class="row"><button class="small" data-open="'+m.id+'">Read</button>'+
      '<button class="small danger" data-delmsg="'+m.id+'">Delete</button></div></div>'}).join("");
    el("inbox").querySelectorAll("[data-open]").forEach(function(b){b.onclick=function(){readMessage(b.dataset.open)}});
    el("inbox").querySelectorAll("[data-otp]").forEach(function(b){b.onclick=function(){copyText(b.dataset.otp);b.textContent="Copied"}});
    el("inbox").querySelectorAll("[data-delmsg]").forEach(function(b){b.onclick=function(){
      api("/api/messages/"+b.dataset.delmsg,{method:"DELETE"}).then(function(){loadInbox();loadAddresses()})}});
  }).catch(function(e){if(!quiet)el("inbox").innerHTML='<p class="err">'+esc(e.message)+"</p>"})}
function readMessage(id){api("/api/messages/"+id).then(function(d){var m=d.message;
  el("reader").classList.remove("hidden");
  el("rSubject").textContent=m.subject||"(no subject)";
  el("rMeta").textContent="From "+m.sender+" · to "+m.full_address+" · "+when(m.received_at);
  el("rOtp").innerHTML=m.otp?'<div class="otp">'+esc(m.otp)+'</div>':"";
  el("rBody").textContent=m.body_text||"(empty mail)";
  el("reader").scrollIntoView({behavior:"smooth"})})}

function loadNotes(){api("/api/notes").then(function(d){
  el("notes").innerHTML=d.notes.length?d.notes.map(function(n){
    return '<div class="item"><h3>'+esc(n.title||"Untitled")+'</h3><div class="msg">'+esc(n.body)+'</div>'+
    '<p class="muted">'+when(n.updated_at)+'</p><button class="small danger" data-delnote="'+n.id+'">Delete</button></div>'}).join("")
    :'<div class="card"><p class="muted">No notes yet.</p></div>';
  el("notes").querySelectorAll("[data-delnote]").forEach(function(b){b.onclick=function(){
    api("/api/notes/"+b.dataset.delnote,{method:"DELETE"}).then(loadNotes)}});
})}
el("addNote").onclick=function(){el("noteErr").textContent="";
  api("/api/notes",{method:"POST",body:{title:el("noteTitle").value,body:el("noteBody").value}})
    .then(function(){el("noteTitle").value="";el("noteBody").value="";loadNotes()})
    .catch(function(e){el("noteErr").textContent=e.message})};

function loadSaved(){api("/api/saved").then(function(d){
  el("saved").innerHTML=d.items.length?d.items.map(function(s){
    return '<div class="item"><h3>'+esc(s.title||"Untitled")+'</h3>'+
    (s.url?'<p><a href="'+esc(s.url)+'" target="_blank" rel="noopener noreferrer">'+esc(s.url)+"</a></p>":"")+
    (s.note?'<div class="msg">'+esc(s.note)+"</div>":"")+
    '<p class="muted">'+when(s.updated_at)+'</p><button class="small danger" data-delsaved="'+s.id+'">Delete</button></div>'}).join("")
    :'<div class="card"><p class="muted">Nothing saved yet.</p></div>';
  el("saved").querySelectorAll("[data-delsaved]").forEach(function(b){b.onclick=function(){
    api("/api/saved/"+b.dataset.delsaved,{method:"DELETE"}).then(loadSaved)}});
})}
el("addSaved").onclick=function(){el("savedErr").textContent="";
  api("/api/saved",{method:"POST",body:{title:el("savedTitle").value,url:el("savedUrl").value,note:el("savedNote").value}})
    .then(function(){el("savedTitle").value="";el("savedUrl").value="";el("savedNote").value="";loadSaved()})
    .catch(function(e){el("savedErr").textContent=e.message})};

api("/api/auth/me").then(function(d){state.domains=d.domains;
  if(d.user){state.user=d.user;showApp()}else{showAuth();
    if(!d.google_ready)el("googleNote").textContent="Google login needs a Google OAuth Client ID first. Email login works now."}
}).catch(showAuth);
</script></body></html>`;
