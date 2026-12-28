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
<title>Passmail — Temp Mail, Notes, Saved</title>
<meta name="description" content="Apna temp mail, notes aur saved links — ek hi jagah.">
<style>
:root{
  --bg:#0a0c11;--bg2:#10131d;--card:#151926;--card2:#1a1f30;--line:#262d42;
  --text:#f2f4fa;--muted:#9aa4bd;--faint:#6b7590;
  --accent:#6d7cff;--accent2:#8b5cf6;--danger:#ff6b6b;--ok:#3ddc97;
  --radius:18px;--shadow:0 12px 32px rgba(0,0,0,.35);
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html{scroll-behavior:smooth}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;
  background:radial-gradient(900px 420px at 50% -120px,rgba(109,124,255,.22),transparent 65%),var(--bg);
  color:var(--text);line-height:1.5}
.wrap{max-width:860px;margin:0 auto;padding:0 16px 72px}

/* ---------- header ---------- */
header{position:sticky;top:0;z-index:20;display:flex;justify-content:space-between;align-items:center;gap:12px;
  padding:14px 0;margin-bottom:8px;background:linear-gradient(var(--bg) 78%,transparent)}
.logo{display:flex;align-items:center;gap:10px;font-size:23px;font-weight:800;letter-spacing:-.5px}
.logo .mark{width:36px;height:36px;border-radius:11px;display:grid;place-items:center;color:#fff;flex:0 0 auto;
  background:linear-gradient(135deg,var(--accent),var(--accent2));box-shadow:0 6px 18px rgba(109,124,255,.45)}
.logo span{color:var(--accent)}
#who{color:var(--muted);font-size:13px;text-align:right;word-break:break-all;max-width:55%}

/* ---------- cards & sections ---------- */
.card{background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--line);
  border-radius:var(--radius);padding:20px;margin:16px 0;box-shadow:var(--shadow)}
.card h2{margin:0;font-size:18px;letter-spacing:-.2px}
.sub{color:var(--muted);font-size:14px;margin:6px 0 0}
.head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:14px}
.head .sub{margin-top:3px}
.badge{flex:0 0 auto;font-size:12px;font-weight:700;color:var(--ok);border:1px solid rgba(61,220,151,.4);
  background:rgba(61,220,151,.1);padding:4px 10px;border-radius:999px}
h3{margin:0 0 6px;font-size:16px;letter-spacing:-.2px}
p{margin:8px 0}
label{display:block;font-size:13px;font-weight:600;color:var(--muted);margin:16px 0 7px}
label:first-of-type{margin-top:6px}

/* ---------- forms ---------- */
input,select,textarea{width:100%;background:#0d1019;border:1px solid var(--line);color:var(--text);
  border-radius:12px;padding:13px 14px;font-size:16px;font-family:inherit;outline:none;transition:border-color .15s,box-shadow .15s}
input::placeholder,textarea::placeholder{color:var(--faint)}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(109,124,255,.22)}
textarea{min-height:96px;resize:vertical}
select{appearance:none}
button{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;border:0;border-radius:12px;
  padding:13px 18px;font-size:15px;font-weight:700;font-family:inherit;cursor:pointer;transition:transform .08s,opacity .15s}
button:active{transform:scale(.98)}
button.ghost{background:rgba(255,255,255,.04);border:1px solid var(--line);color:var(--text);font-weight:600}
button.danger{background:transparent;border:1px solid rgba(255,107,107,.55);color:var(--danger);font-weight:600}
button.small{padding:9px 13px;font-size:13px;border-radius:10px}
button.full{width:100%}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:stretch}
.row>*{flex:1;min-width:0}
.row .fixed{flex:0 0 auto}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.actions button{flex:1;min-width:96px}
.divider{display:flex;align-items:center;gap:12px;color:var(--faint);font-size:12px;margin:18px 0 4px}
.divider:before,.divider:after{content:"";flex:1;height:1px;background:var(--line)}

/* ---------- auth ---------- */
#auth{max-width:440px;margin:26px auto 16px;padding:28px 24px}
#auth h2{font-size:26px;letter-spacing:-.5px}
#auth .sub{margin-bottom:18px}
#authErr{min-height:0}
.switchline{text-align:center;color:var(--muted);font-size:14px;margin-top:16px}
#authSwitch{background:none;border:0;color:var(--accent);padding:4px;font-size:14px}
.domains{display:flex;flex-wrap:wrap;gap:7px;margin-top:14px}
.domains i{font-style:normal;font-size:12px;color:var(--muted);border:1px solid var(--line);
  background:rgba(255,255,255,.03);padding:5px 10px;border-radius:999px}

/* ---------- tabs ---------- */
.tabs{position:sticky;top:64px;z-index:15;display:flex;gap:6px;margin:10px 0 4px;padding:6px;
  background:rgba(16,19,29,.92);border:1px solid var(--line);border-radius:16px;backdrop-filter:blur(10px)}
.tabs button{flex:1;background:transparent;color:var(--muted);padding:11px 6px;border-radius:11px;font-size:15px}
.tabs button.on{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;
  box-shadow:0 6px 16px rgba(109,124,255,.35)}

/* ---------- list items ---------- */
.item{border:1px solid var(--line);border-radius:14px;padding:16px;margin:12px 0;background:rgba(255,255,255,.025)}
.item:first-child{margin-top:2px}.item:last-child{margin-bottom:2px}
.addr{font-weight:700;font-size:16px;word-break:break-all;letter-spacing:-.2px}
.muted{color:var(--muted);font-size:13px}
.meta{color:var(--faint);font-size:12.5px;margin-top:4px}
.preview{color:var(--muted);font-size:14px;margin-top:8px;word-break:break-word;
  display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.empty{text-align:center;color:var(--muted);padding:26px 14px;border:1px dashed var(--line);border-radius:14px}
.empty b{display:block;color:var(--text);font-size:15px;margin-bottom:4px}
.otpbox{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  background:rgba(61,220,151,.08);border:1px solid rgba(61,220,151,.35);border-radius:14px;padding:12px 16px;margin:12px 0}
.otp{font-size:34px;font-weight:800;letter-spacing:5px;color:var(--ok);line-height:1.15}
.otplabel{font-size:11px;font-weight:700;letter-spacing:1.5px;color:var(--muted);text-transform:uppercase}
.msg{white-space:pre-wrap;word-break:break-word;line-height:1.65;background:#0d1019;
  border:1px solid var(--line);border-radius:12px;padding:16px;font-size:15px}
.err{color:var(--danger);font-size:14px}
.err:not(:empty){background:rgba(255,107,107,.09);border:1px solid rgba(255,107,107,.35);
  border-radius:10px;padding:10px 12px}
.ok{color:var(--ok)}
.hidden{display:none!important}
a{color:var(--accent);word-break:break-all}
#reader h2{word-break:break-word}
.foot{margin-top:26px;text-align:center}
.foot .muted{margin-top:12px}

@media(max-width:560px){
  .wrap{padding:0 13px 64px}
  .card{padding:17px 15px;margin:13px 0}
  #auth{margin-top:14px;padding:24px 18px}
  .row{flex-direction:column}
  .row .fixed{flex:1}
  .actions button{min-width:0}
  .otp{font-size:30px;letter-spacing:4px}
  #who{display:none}
  .tabs{top:62px}
}
</style></head><body><div class="wrap">
<header>
  <div class="logo"><span class="mark"><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="m3.5 7 8.5 6 8.5-6"/></svg></span>Pass<span>mail</span></div>
  <div id="who"></div>
</header>

<section id="auth" class="card hidden">
  <h2 id="authTitle">Login</h2>
  <p class="sub">Apna temp mail, notes aur saved links — sab ek hi account me.</p>
  <div id="nameField" class="hidden"><label for="name">Name</label><input id="name" autocomplete="name" placeholder="Tumhara naam"></div>
  <label for="email">Email</label>
  <input id="email" type="email" autocomplete="email" placeholder="you@example.com">
  <label for="password">Password</label>
  <input id="password" type="password" autocomplete="current-password" placeholder="Kam se kam 8 characters">
  <p id="authErr" class="err"></p>
  <button id="authBtn" class="full">Login</button>
  <div class="divider">ya</div>
  <button class="ghost full" id="googleBtn">Continue with Google</button>
  <p id="googleNote" class="muted" style="text-align:center"></p>
  <p class="switchline"><button id="authSwitch">Create account</button></p>
  <div class="domains"><i>@passmail.cc.cd</i><i>@aaravmail.cc.cd</i><i>@temppass.cc.cd</i></div>
</section>

<main id="app" class="hidden">
  <nav class="tabs">
    <button data-tab="mail" class="on">Mail</button>
    <button data-tab="notes">Notes</button>
    <button data-tab="saved">Saved</button>
  </nav>

  <section id="tab-mail">
    <div class="card">
      <div class="head"><div><h2>New temp address</h2>
      <p class="sub">Naam khali chhodo to random address ban jayega.</p></div></div>
      <div class="row">
        <input id="local" placeholder="Apna naam (optional)" autocomplete="off">
        <select id="domain" aria-label="Domain"></select>
        <button class="fixed" id="createAddr">Create</button>
      </div>
      <p id="addrErr" class="err"></p>
    </div>

    <div class="card">
      <div class="head"><div><h2>Your addresses</h2>
      <p class="sub">Inbox kholo, address copy karo, ya burn karke khatam karo.</p></div></div>
      <div id="addresses"><div class="empty"><b>Loading…</b>Ek second ruko.</div></div>
    </div>

    <div class="card">
      <div class="head"><div><h2>Inbox</h2>
      <p class="sub">Mail aate hi yahan dikhega. OTP bada aur clear milega.</p></div>
      <span class="badge">Auto-check</span></div>
      <div id="inbox"><div class="empty"><b>Koi address select nahi hai</b>Upar se ek address ka inbox kholo.</div></div>
    </div>

    <div class="card hidden" id="reader">
      <div class="head"><div><h2 id="rSubject"></h2><p class="sub" id="rMeta"></p></div></div>
      <div id="rOtp"></div>
      <div class="msg" id="rBody"></div>
    </div>
  </section>

  <section id="tab-notes" class="hidden">
    <div class="card">
      <div class="head"><div><h2>New note</h2>
      <p class="sub">Kuch bhi likh ke save kar lo, sirf tumhe dikhega.</p></div></div>
      <label for="noteTitle">Title</label>
      <input id="noteTitle" placeholder="Note ka title">
      <label for="noteBody">Note</label>
      <textarea id="noteBody" placeholder="Yahan likho…"></textarea>
      <p id="noteErr" class="err"></p>
      <button id="addNote" class="full">Save note</button>
    </div>
    <div id="notes"></div>
  </section>

  <section id="tab-saved" class="hidden">
    <div class="card">
      <div class="head"><div><h2>Save a link</h2>
      <p class="sub">Important links aur cheezein yahan safe rakho.</p></div></div>
      <label for="savedTitle">Title</label>
      <input id="savedTitle" placeholder="Kya save kar rahe ho?">
      <label for="savedUrl">Link</label>
      <input id="savedUrl" placeholder="https://…" inputmode="url">
      <label for="savedNote">Note (optional)</label>
      <textarea id="savedNote" placeholder="Kyun save kiya?"></textarea>
      <p id="savedErr" class="err"></p>
      <button id="addSaved" class="full">Save</button>
    </div>
    <div id="saved"></div>
  </section>

  <div class="foot">
    <button class="ghost" id="logout">Logout</button>
    <p class="muted">Passmail · passmail.cc.cd</p>
  </div>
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
function otpBox(otp,btn){return '<div class="otpbox"><div><div class="otplabel">OTP Code</div><div class="otp">'+esc(otp)+'</div></div>'+(btn?'<button class="small ghost" data-otp="'+esc(otp)+'">Copy OTP</button>':"")+'</div>'}

function showAuth(){el("auth").classList.remove("hidden");el("app").classList.add("hidden");el("who").textContent=""}
function showApp(){el("auth").classList.add("hidden");el("app").classList.remove("hidden");
  el("who").textContent=state.user.name+" · "+state.user.email;
  el("domain").innerHTML=state.domains.map(function(d){return '<option value="'+esc(d)+'">@'+esc(d)+"</option>"}).join("");
  loadAddresses();loadNotes();loadSaved()}

el("authSwitch").onclick=function(){state.signup=!state.signup;
  el("authTitle").textContent=state.signup?"Create account":"Login";
  el("authBtn").textContent=state.signup?"Create account":"Login";
  el("authSwitch").textContent=state.signup?"Already have an account? Login":"New ho? Create account";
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
  if(!state.addresses.length){el("addresses").innerHTML='<div class="empty"><b>Abhi koi address nahi hai</b>Upar se pehla temp address banao.</div>';return}
  el("addresses").innerHTML=state.addresses.map(function(a){
    return '<div class="item"><div class="addr">'+esc(a.full_address)+'</div>'+
    '<div class="meta">'+a.message_count+' mail · bana '+when(a.created_at)+'</div>'+
    '<div class="actions"><button class="small" data-inbox="'+a.id+'">Inbox kholo</button>'+
    '<button class="small ghost" data-copy="'+esc(a.full_address)+'">Copy</button>'+
    '<button class="small danger" data-burn="'+a.id+'">Burn</button></div></div>'}).join("");
  el("addresses").querySelectorAll("[data-inbox]").forEach(function(b){b.onclick=function(){openInbox(b.dataset.inbox)}});
  el("addresses").querySelectorAll("[data-copy]").forEach(function(b){b.onclick=function(){copyText(b.dataset.copy);b.textContent="Copied ✓"}});
  el("addresses").querySelectorAll("[data-burn]").forEach(function(b){b.onclick=function(){
    if(!confirm("Ye address aur iske saare mail delete kar dein?"))return;
    api("/api/addresses/"+b.dataset.burn,{method:"DELETE"}).then(function(){
      if(state.currentAddress===b.dataset.burn){state.currentAddress=null;el("inbox").innerHTML='<div class="empty"><b>Koi address select nahi hai</b>Upar se ek address ka inbox kholo.</div>'}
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
    if(!d.messages.length){el("inbox").innerHTML='<div class="empty"><b>Abhi koi mail nahi aaya</b>'+esc(d.address.full_address)+' par mail bhejo, har 12 second me check ho raha hai…</div>';return}
    el("inbox").innerHTML='<p class="muted" style="margin-top:0">'+esc(d.address.full_address)+'</p>'+d.messages.map(function(m){
      return '<div class="item"><h3>'+esc(m.subject||"(no subject)")+'</h3>'+
      '<div class="meta">From '+esc(m.sender)+' · '+when(m.received_at)+'</div>'+
      (m.otp?otpBox(m.otp,true):"")+
      (m.preview?'<p class="preview">'+esc(m.preview)+'</p>':"")+
      '<div class="actions"><button class="small" data-open="'+m.id+'">Poora mail padho</button>'+
      '<button class="small danger" data-delmsg="'+m.id+'">Delete</button></div></div>'}).join("");
    el("inbox").querySelectorAll("[data-open]").forEach(function(b){b.onclick=function(){readMessage(b.dataset.open)}});
    el("inbox").querySelectorAll("[data-otp]").forEach(function(b){b.onclick=function(){copyText(b.dataset.otp);b.textContent="Copied ✓"}});
    el("inbox").querySelectorAll("[data-delmsg]").forEach(function(b){b.onclick=function(){
      api("/api/messages/"+b.dataset.delmsg,{method:"DELETE"}).then(function(){loadInbox();loadAddresses()})}});
  }).catch(function(e){if(!quiet)el("inbox").innerHTML='<p class="err">'+esc(e.message)+"</p>"})}
function readMessage(id){api("/api/messages/"+id).then(function(d){var m=d.message;
  el("reader").classList.remove("hidden");
  el("rSubject").textContent=m.subject||"(no subject)";
  el("rMeta").textContent="From "+m.sender+" · to "+m.full_address+" · "+when(m.received_at);
  el("rOtp").innerHTML=m.otp?otpBox(m.otp,false):"";
  el("rBody").textContent=m.body_text||"(empty mail)";
  el("reader").scrollIntoView({behavior:"smooth"})})}

function loadNotes(){api("/api/notes").then(function(d){
  el("notes").innerHTML=d.notes.length?d.notes.map(function(n){
    return '<div class="card"><h3>'+esc(n.title||"Untitled")+'</h3><div class="msg">'+esc(n.body)+'</div>'+
    '<div class="meta">'+when(n.updated_at)+'</div><div class="actions"><button class="small danger" data-delnote="'+n.id+'">Delete</button></div></div>'}).join("")
    :'<div class="card"><div class="empty"><b>Abhi koi note nahi hai</b>Upar pehla note likh ke save karo.</div></div>';
  el("notes").querySelectorAll("[data-delnote]").forEach(function(b){b.onclick=function(){
    api("/api/notes/"+b.dataset.delnote,{method:"DELETE"}).then(loadNotes)}});
})}
el("addNote").onclick=function(){el("noteErr").textContent="";
  api("/api/notes",{method:"POST",body:{title:el("noteTitle").value,body:el("noteBody").value}})
    .then(function(){el("noteTitle").value="";el("noteBody").value="";loadNotes()})
    .catch(function(e){el("noteErr").textContent=e.message})};

function loadSaved(){api("/api/saved").then(function(d){
  el("saved").innerHTML=d.items.length?d.items.map(function(s){
    return '<div class="card"><h3>'+esc(s.title||"Untitled")+'</h3>'+
    (s.url?'<p><a href="'+esc(s.url)+'" target="_blank" rel="noopener noreferrer">'+esc(s.url)+"</a></p>":"")+
    (s.note?'<div class="msg">'+esc(s.note)+"</div>":"")+
    '<div class="meta">'+when(s.updated_at)+'</div><div class="actions"><button class="small danger" data-delsaved="'+s.id+'">Delete</button></div></div>'}).join("")
    :'<div class="card"><div class="empty"><b>Abhi kuch save nahi hai</b>Upar pehla link save karo.</div></div>';
  el("saved").querySelectorAll("[data-delsaved]").forEach(function(b){b.onclick=function(){
    api("/api/saved/"+b.dataset.delsaved,{method:"DELETE"}).then(loadSaved)}});
})}
el("addSaved").onclick=function(){el("savedErr").textContent="";
  api("/api/saved",{method:"POST",body:{title:el("savedTitle").value,url:el("savedUrl").value,note:el("savedNote").value}})
    .then(function(){el("savedTitle").value="";el("savedUrl").value="";el("savedNote").value="";loadSaved()})
    .catch(function(e){el("savedErr").textContent=e.message})};

api("/api/auth/me").then(function(d){state.domains=d.domains;
  if(d.user){state.user=d.user;showApp()}else{showAuth();
    if(!d.google_ready)el("googleNote").textContent="Google login abhi setup nahi hai. Email se login karo."}
}).catch(showAuth);
</script></body></html>`;
