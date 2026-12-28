// PostNest Mail — free, receive-only temp mail for postnest.cc.cd
// Cloudflare Email Routing (catch-all) -> this Worker -> D1.
// Zero dependencies, single file. Secret-code inboxes, optional Google
// account (lifetime addresses); guest mail auto-deletes after 7 days.
// © 2026 Khalid Hasan. All rights reserved.

const DOMAINS = ["postnest.cc.cd", "inboxnest.cc.cd", "postinbox.cc.cd", "postnest.kz.ci", "inboxnest.pvf.cc", "postinbox.xyz.ci"];
const DOMAIN = DOMAINS[0]; // primary domain (site + Google OAuth live here)
const MAX_RAW_BYTES = 2 * 1024 * 1024; // stop reading huge mail beyond this
const MAX_BODY_CHARS = 512 * 1024; // stored body cap (text and html each)
const RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const GUEST_ADDRESS_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_ADDRESSES_PER_ACCOUNT = 30;
const MALE_NAMES = ["arif","tanvir","rakib","shakib","mahmud","hasan","imran","farhan","nadim","sajib","mehedi","raihan","tanim","shanto","rimon","sumon","bijoy","anwar","kamal","jamal","rubel","sohel","masud","nurul","abdul","mohammad","ahmed","rahim","karim","salim","harun","ismail","yusuf","ibrahim","omar","ali","rahul","amit","sourav","debashish","james","michael","david","john","robert","daniel","matthew","andrew","joshua","ryan","kevin","brian"];
const FEMALE_NAMES = ["fatima","ayesha","nusrat","sharmin","farhana","tania","rumana","shirin","nasrin","anjali","priya","sadia","mariam","khadija","sumaiya","tasnim","farida","salma","rukhsana","shahana","parvin","rokeya","sultana","jannat","mim","sanjida","tanisha","arifa","nafisa","rabeya","sarah","emily","jessica","ashley","amanda","jennifer","michelle","laura","anna","julia","emma","olivia","sophia","isabella","mia","ava","amelia","harper","evelyn","abigail"];
const LAST_NAMES = ["hasan","hossain","ahmed","rahman","islam","uddin","alam","khan","chowdhury","sarkar","mia","ali","mahmud","kabir","haque","rahim","karim","das","roy","saha","chakraborty","banerjee","smith","johnson","brown","taylor","miller","davis","garcia","wilson","moore","anderson","thomas","jackson","white","harris","martin","clark","lewis","walker","hall"];

// ---------------------------------------------------------------------------
// MIME parsing helpers (exported for local tests)
// ---------------------------------------------------------------------------

function bytesFromLatin1(str) {
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) bytes[i] = str.charCodeAt(i) & 0xff;
  return bytes;
}

function decodeBytes(bytes, charset) {
  const label = (charset || "utf-8").trim().toLowerCase() || "utf-8";
  try {
    return new TextDecoder(label, { fatal: false }).decode(bytes);
  } catch {
    try {
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } catch {
      let out = "";
      for (const b of bytes) out += String.fromCharCode(b);
      return out;
    }
  }
}

export function decodeBase64ToBytes(input) {
  const clean = String(input || "").replace(/[^A-Za-z0-9+/=]/g, "");
  if (!clean) return new Uint8Array(0);
  try {
    const bin = atob(clean);
    return bytesFromLatin1(bin);
  } catch {
    return new Uint8Array(0);
  }
}

export function decodeQuotedPrintableToBytes(input) {
  const s = String(input || "").replace(/=\r?\n/g, ""); // soft line breaks
  const bytes = [];
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "=" && /^[0-9A-Fa-f]{2}$/.test(s.slice(i + 1, i + 3))) {
      bytes.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(c.charCodeAt(0) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

// RFC 2047 encoded-word decoding for headers (Subject, From, ...).
export function decodeEncodedWords(value) {
  if (!value) return "";
  // Adjacent encoded words separated only by whitespace join without the space.
  const joined = String(value).replace(/(\?=)[ \t]+(=\?)/g, "$1$2");
  return joined.replace(
    /=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g,
    (match, charset, encoding, text) => {
      try {
        let bytes;
        if (encoding.toLowerCase() === "b") {
          bytes = decodeBase64ToBytes(text);
        } else {
          bytes = decodeQuotedPrintableToBytes(text.replace(/_/g, " "));
        }
        return decodeBytes(bytes, charset);
      } catch {
        return match;
      }
    },
  );
}

function splitHeadersBody(raw) {
  const m = raw.match(/\r\n\r\n|\n\n|\r\r/);
  if (!m) return { headerText: raw, body: "" };
  return {
    headerText: raw.slice(0, m.index),
    body: raw.slice(m.index + m[0].length),
  };
}

export function parseHeaders(headerText) {
  const headers = {};
  let lastKey = null;
  for (const line of String(headerText || "").split(/\r\n|\n|\r/)) {
    if (/^[ \t]/.test(line) && lastKey) {
      headers[lastKey] += " " + line.trim(); // folded header
      continue;
    }
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (headers[key] === undefined) headers[key] = val;
    else headers[key] += ", " + val;
    lastKey = key;
  }
  return headers;
}

function parseContentType(value) {
  const result = { type: "text/plain", charset: "utf-8", boundary: null };
  if (!value) return result;
  const parts = String(value).split(";");
  result.type = (parts[0] || "text/plain").trim().toLowerCase() || "text/plain";
  for (const part of parts.slice(1)) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    let val = part.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1);
    }
    if (key === "charset") result.charset = val || "utf-8";
    if (key === "boundary") result.boundary = val || null;
  }
  return result;
}

function decodePartBody(body, transferEncoding, charset) {
  const enc = (transferEncoding || "").trim().toLowerCase();
  let bytes;
  if (enc === "base64") bytes = decodeBase64ToBytes(body);
  else if (enc === "quoted-printable") bytes = decodeQuotedPrintableToBytes(body);
  else bytes = bytesFromLatin1(body); // 7bit / 8bit / binary / unknown
  return decodeBytes(bytes, charset);
}

// Recursively collect text/plain and text/html leaf parts.
function collectParts(headers, body, out, depth) {
  if (depth > 10) return;
  const ct = parseContentType(headers["content-type"]);

  if (ct.type.startsWith("multipart/") && ct.boundary) {
    const marker = "--" + ct.boundary;
    const segments = body.split(marker);
    // segments[0] is preamble; last segment starts with "--" (closing).
    for (let i = 1; i < segments.length; i++) {
      let seg = segments[i];
      if (seg.startsWith("--")) break;
      seg = seg.replace(/^\r\n|^\n|^\r/, "").replace(/\r\n$|\n$|\r$/, "");
      const sub = splitHeadersBody(seg);
      collectParts(parseHeaders(sub.headerText), sub.body, out, depth + 1);
    }
    return;
  }

  const disposition = (headers["content-disposition"] || "").toLowerCase();
  if (disposition.startsWith("attachment")) {
    // Attachment files are not stored; keep the filename so users know one came.
    const m = /filename\*?=(?:"([^"]+)"|([^;]+))/i.exec(headers["content-disposition"] || "") ||
      /name\*?=(?:"([^"]+)"|([^;]+))/i.exec(headers["content-type"] || "");
    const name = m ? decodeEncodedWords((m[1] || m[2] || "").trim()) : "attachment";
    if (name && out.attachments.length < 20) out.attachments.push(name.slice(0, 200));
    return;
  }

  if (ct.type === "text/plain" || ct.type === "text/html") {
    const text = decodePartBody(body, headers["content-transfer-encoding"], ct.charset);
    if (ct.type === "text/plain" && !out.text) out.text = text;
    if (ct.type === "text/html" && !out.html) out.html = text;
  }
}

// Parse a raw RFC 822 message (as a latin1-preserving string).
// Never throws: returns whatever could be extracted.
export function parseEmail(raw) {
  const result = { from: "", subject: "", date: "", text: "", html: "", attachments: [] };
  try {
    const { headerText, body } = splitHeadersBody(String(raw || ""));
    const headers = parseHeaders(headerText);
    result.from = decodeEncodedWords(headers["from"] || "").trim();
    result.subject = decodeEncodedWords(headers["subject"] || "").trim();
    result.date = (headers["date"] || "").trim();
    const out = { text: "", html: "", attachments: [] };
    collectParts(headers, body, out, 0);
    result.text = out.text || "";
    result.html = out.html || "";
    result.attachments = out.attachments || [];
    // Plain-text fallback: strip tags from HTML if no text part exists.
    if (!result.text && result.html) {
      result.text = result.html
        .replace(/<style[\s\S]*?<\/style>/gi, " ")
        .replace(/<script[\s\S]*?<\/script>/gi, " ")
        .replace(/<br\s*\/?>/gi, "\n")
        .replace(/<\/p>/gi, "\n\n")
        .replace(/<[^>]+>/g, " ")
        .replace(/&nbsp;/gi, " ")
        .replace(/&amp;/gi, "&")
        .replace(/&lt;/gi, "<")
        .replace(/&gt;/gi, ">")
        .replace(/[ \t]+/g, " ")
        .replace(/\n{3,}/g, "\n\n")
        .trim();
    }
  } catch {
    // Malformed mail: return whatever we have (possibly empty fields).
  }
  return result;
}

// ---------------------------------------------------------------------------
// D1
// ---------------------------------------------------------------------------

let tablesReady = null;
function ensureTables(env) {
  if (!tablesReady) tablesReady = ensureTablesOnce(env).catch((e) => { tablesReady = null; throw e; });
  return tablesReady;
}
async function ensureTablesOnce(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS mails (" +
      "id TEXT PRIMARY KEY, " +
      "address TEXT NOT NULL, " +
      "sender TEXT NOT NULL DEFAULT '', " +
      "subject TEXT NOT NULL DEFAULT '', " +
      "body_text TEXT NOT NULL DEFAULT '', " +
      "body_html TEXT NOT NULL DEFAULT '', " +
      "created_at INTEGER NOT NULL)",
  ).run();
  // Gzip-compressed bodies (BLOB) — added after launch, so ALTER old DBs.
  for (const col of ["body_text_gz", "body_html_gz", "attachments", "otp", "verify_url"]) {
    try {
      await env.DB.prepare("ALTER TABLE mails ADD COLUMN " + col + (col === "body_text_gz" || col === "body_html_gz" ? " BLOB" : " TEXT DEFAULT ''")).run();
    } catch { /* column already exists */ }
  }
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_mails_address_created " +
      "ON mails (address, created_at DESC)",
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS addresses (" +
      "address TEXT PRIMARY KEY, code_hash TEXT, user_id TEXT, " +
      "created_at INTEGER, last_used_at INTEGER)",
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS users (" +
      "id TEXT PRIMARY KEY, google_sub TEXT UNIQUE, email TEXT, name TEXT, " +
      "created_at INTEGER)",
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS rate_limits (" +
      "bucket TEXT PRIMARY KEY, count INTEGER NOT NULL, window_start INTEGER NOT NULL)",
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS sessions (" +
      "token_hash TEXT PRIMARY KEY, user_id TEXT, expires_at INTEGER)",
  ).run();
}
const ensureTable = ensureTables;

async function gzipText(text) {
  if (!text) return null;
  try {
    const stream = new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  } catch { return null; }
}

async function gunzipBytes(blob) {
  if (!blob) return "";
  try {
    const bytes = blob instanceof Uint8Array ? blob : new Uint8Array(blob);
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
    return await new Response(stream).text();
  } catch { return ""; }
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text)));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomFromAlphabet(alphabet, len) {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const b of bytes) out += alphabet[b % alphabet.length];
  return out;
}

function generateSecretCode() {
  // Mixed upper + lower + digits, e.g. PN-aB3x-K9mZ
  const upper = "ABCDEFGHJKMNPQRSTUVWXYZ";
  const lower = "abcdefghjkmnpqrstuvwxyz";
  const digits = "23456789";
  const all = upper + lower + digits;
  const group = () => {
    const chars = [randomFromAlphabet(upper, 1), randomFromAlphabet(lower, 1),
      randomFromAlphabet(digits, 1), randomFromAlphabet(all, 1)];
    for (let i = chars.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join("");
  };
  return "PN-" + group() + "-" + group() + "-" + group();
}

function generateRandomLocal(gender) {
  const pool = gender === "male" ? MALE_NAMES
    : gender === "female" ? FEMALE_NAMES
    : MALE_NAMES.concat(FEMALE_NAMES);
  const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];
  const first = pick(pool);
  let last = pick(LAST_NAMES);
  if (last === first) last = pick(LAST_NAMES);
  const style = Math.random();
  if (style < 0.45) return first + "." + last;
  if (style < 0.7) return first + last;
  if (style < 0.85) return first + "." + last + Math.floor(10 + Math.random() * 90);
  if (style < 0.95) return first + Math.floor(10 + Math.random() * 90);
  return first.charAt(0) + "." + last;
}

function parseCookies(request) {
  const out = {};
  for (const part of String(request.headers.get("cookie") || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

async function getSessionUser(env, request) {
  const token = parseCookies(request)["pn_session"];
  if (!token) return null;
  const row = await env.DB.prepare(
    "SELECT u.id, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id " +
      "WHERE s.token_hash = ? AND s.expires_at > ?",
  ).bind(await sha256Hex(token), Date.now()).first();
  return row || null;
}

// Returns { ok, row, user } or { ok:false, status, error }.
async function authorizeAddress(env, request, address) {
  const row = await env.DB.prepare(
    "SELECT address, code_hash, user_id FROM addresses WHERE address = ?",
  ).bind(address).first();
  if (!row) return { ok: false, status: 403, error: "unclaimed" };
  const user = await getSessionUser(env, request);
  if (user && row.user_id && row.user_id === user.id) return { ok: true, row, user };
  const code = String(request.headers.get("x-secret-code") || "").trim();
  if (code && row.code_hash && (await sha256Hex(code)) === row.code_hash) {
    return { ok: true, row, user };
  }
  return { ok: false, status: 403, error: "forbidden" };
}

function truncate(str, max) {
  const s = String(str || "");
  return s.length > max ? s.slice(0, max) : s;
}

// ---------------------------------------------------------------------------
// Email handler (Cloudflare Email Routing catch-all -> this Worker)
// ---------------------------------------------------------------------------

async function handleEmail(message, env) {
  try {
    const address = String(message.to || "").trim().toLowerCase();
    if (!validAddress(address)) return;
    await ensureTables(env);
    const claimed = await env.DB.prepare(
      "SELECT address FROM addresses WHERE address = ?",
    ).bind(address).first();
    if (!claimed) return; // unknown address: drop, never store

    // Read raw mail, capped. Decode as latin1 so bytes survive for MIME parsing.
    let raw = "";
    try {
      const buf = await new Response(message.raw).arrayBuffer();
      const capped = buf.byteLength > MAX_RAW_BYTES ? buf.slice(0, MAX_RAW_BYTES) : buf;
      raw = decodeBytes(new Uint8Array(capped), "iso-8859-1");
    } catch {
      raw = "";
    }

    const parsed = parseEmail(raw);
    const sender = truncate(parsed.from || String(message.from || ""), 500);
    const subject = truncate(parsed.subject || "(no subject)", 500);

    // Flood guard: at most 200 stored mails per address; drop beyond that.
    const cnt = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM mails WHERE address = ?",
    ).bind(address).first();
    if (cnt && Number(cnt.n) >= 200) return;
    const textBody = truncate(parsed.text, MAX_BODY_CHARS);
    const htmlBody = truncate(parsed.html, MAX_BODY_CHARS);
    const hay = subject + " " + textBody;
    let otpMatch = null;
    const kw = /(?:code|otp|verif\w*|pin|kode|kod)[^0-9]{0,40}?(\d{4,8})\b/i.exec(hay) ||
      /\b(\d{4,8})\b[^a-z0-9]{0,20}?(?:code|otp|pin)/i.exec(hay);
    if (kw && !/^(19|20)\d\d$/.test(kw[1])) otpMatch = kw;
    const linkMatch = /https?:\/\/[^\s"'<>]+/gi;
    let verifyUrl = "";
    for (const u of (textBody.match(linkMatch) || [])) {
      if (/verif|confirm|activate|reset|magic|login|auth/i.test(u)) { verifyUrl = u.slice(0, 1000); break; }
    }
    const textGz = await gzipText(textBody);
    const htmlGz = await gzipText(htmlBody);
    await env.DB.prepare(
      "INSERT INTO mails (id, address, sender, subject, body_text, body_html, created_at, body_text_gz, body_html_gz, attachments, otp, verify_url) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
      .bind(
        crypto.randomUUID(),
        address,
        sender,
        subject,
        textGz ? "" : textBody,
        htmlGz ? "" : htmlBody,
        Date.now(),
        textGz,
        htmlGz,
        truncate((parsed.attachments || []).join("\n"), 2000),
        otpMatch ? otpMatch[1] : "",
        verifyUrl,
      )
      .run();
    await env.DB.prepare(
      "UPDATE addresses SET last_used_at = ? WHERE address = ?",
    ).bind(Date.now(), address).run();
  } catch (err) {
    // Never bounce mail because of a parsing/storage hiccup if we can avoid it;
    // log for `wrangler tail` and swallow.
    console.error("email handler error:", err && err.message ? err.message : err);
  }
}

// ---------------------------------------------------------------------------
// HTTP API + UI
// ---------------------------------------------------------------------------

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "content-security-policy":
    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
    "img-src 'self' data: https:; connect-src 'self'; frame-src 'self' blob: data:; " +
    "object-src 'none'; base-uri 'none'; form-action 'self' https://accounts.google.com; " +
    "frame-ancestors 'none'",
};
function withSecurity(response) {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
  return new Response(response.body, { status: response.status, headers });
}
// Fixed-window rate limit per hashed IP. Returns true when over the limit.
async function rateLimited(env, request, action, max, windowMs) {
  try {
    const ip = request.headers.get("cf-connecting-ip") ||
      (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() || "unknown";
    const bucket = action + ":" + (await sha256Hex(ip)).slice(0, 32);
    const now = Date.now();
    const row = await env.DB.prepare(
      "SELECT count, window_start FROM rate_limits WHERE bucket = ?",
    ).bind(bucket).first();
    if (!row || now - row.window_start >= windowMs) {
      await env.DB.prepare(
        "INSERT INTO rate_limits (bucket, count, window_start) VALUES (?, 1, ?) " +
        "ON CONFLICT(bucket) DO UPDATE SET count = 1, window_start = excluded.window_start",
      ).bind(bucket, now).run();
      return false;
    }
    if (row.count >= max) return true;
    await env.DB.prepare(
      "UPDATE rate_limits SET count = count + 1 WHERE bucket = ?",
    ).bind(bucket).run();
    return false;
  } catch { return false; } // never break the site because the limiter hiccuped
}
function tooMany() {
  return json({ error: "rate_limited", message: "Too many requests — please wait a bit." }, 429);
}

function validAddress(address) {
  if (!address || address.length > 254) return false;
  const a = address.trim().toLowerCase();
  for (const domain of DOMAINS) {
    if (a.endsWith("@" + domain)) {
      const local = a.slice(0, -(domain.length + 1));
      return /^[a-z0-9][a-z0-9._-]{0,63}$/.test(local);
    }
  }
  return false;
}

function htmlPage(title, bodyHtml) {
  return new Response(
    `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width, initial-scale=1">` +
    `<title>${title} — PostNest Mail</title><style>` +
    `body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#0b1220;` +
    `color:#e2e8f0;max-width:760px;margin:0 auto;padding:32px 18px 48px;line-height:1.65}` +
    `h1{font-size:26px}h2{font-size:18px;margin-top:26px;color:#22d3ee}` +
    `a{color:#7dd3fc}footer{margin-top:36px;color:#94a3b8;font-size:13px}</style></head>` +
    `<body>${bodyHtml}<footer>© 2026 Khalid Hasan. All rights reserved. · ` +
    `<a href="/">Home</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a> · <a href="/abuse">Abuse</a></footer></body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
      "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" } },
  );
}

const PRIVACY_HTML = `<h1>Privacy Policy</h1>
<p>PostNest Mail (postnest.cc.cd, inboxnest.cc.cd, postinbox.cc.cd) is a free, receive-only temporary email service.</p>
<h2>What we store</h2>
<p>Email addresses you claim, a hashed secret code for each address, the content of
mail received at those addresses (sender, subject and body), and — if you sign in
with Google — your Google account email address and name so your addresses can be
kept under your account.</p>
<h2>Retention</h2>
<p>Mail to guest (non-account) addresses is deleted after 7 days, and inactive guest
addresses are released after 30 days. Addresses claimed while signed in are kept
under your account; old mail may still be removed if storage limits require it.</p>
<h2>Sharing</h2>
<p>We do not sell your data. Data is stored on Cloudflare infrastructure solely to
operate this service. Anyone with an address's secret code can read its inbox, so
keep your code private.</p>
<h2>Contact</h2>
<p>Questions about privacy can be sent to the site operator via postnest.cc.cd.</p>`;

const ABUSE_HTML = `<h1>Abuse</h1>
<p>PostNest Mail is a receive-only temporary email service. It cannot send mail.
Guest mail is deleted after 7 days.</p>
<p>If an address on our domains is being used for abuse, or you are a site owner
who wants our domains blocked on your service, contact the operator via
postnest.cc.cd with the address and details. Abusive addresses are removed.</p>`;
const TERMS_HTML = `<h1>Terms of Service</h1>
<p>By using PostNest Mail you agree to these terms.</p>
<h2>Service</h2>
<p>PostNest provides free, receive-only temporary email addresses. There is no
guarantee of delivery, availability or permanent storage. Guest mail is deleted
after 7 days.</p>
<h2>Acceptable use</h2>
<p>You must not use this service for spam, fraud, phishing, malware, harassment,
ban evasion, or any illegal activity, or to bypass another service's rules.
Addresses used for abuse may be removed without notice.</p>
<h2>Accounts</h2>
<p>If you sign in with Google, addresses you claim are kept under your account,
up to a maximum of 30 email addresses per account.
You are responsible for keeping your secret codes private.</p>
<h2>Liability</h2>
<p>The service is provided "as is" without warranties. © 2026 Khalid Hasan.</p>`;

async function readJsonBody(request) {
  const len = Number(request.headers.get("content-length") || 0);
  if (len > 16384) return {};
  try { return await request.json(); } catch { return {}; }
}

async function countOwnedAddresses(env, userId) {
  const row = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM addresses WHERE user_id = ?",
  ).bind(userId).first();
  return row ? Number(row.n) || 0 : 0;
}
function limitReached() {
  return json({
    ok: false,
    error: "limit_reached",
    message: "You can have at most " + MAX_ADDRESSES_PER_ACCOUNT +
      " email addresses per account.",
    limit: MAX_ADDRESSES_PER_ACCOUNT,
  }, 403);
}

const RESERVED_LOCALS = new Set(("admin administrator postmaster hostmaster webmaster abuse security support " +
  "billing noreply no-reply root system ssladmin info contact help sales legal privacy terms " +
  "postnest mail email inbox official team service account verify verification").split(" "));
async function claimAddress(env, request) {
  const body = await readJsonBody(request);
  const gender = ["male", "female", "both"].includes(body.gender) ? body.gender : "both";
  let domain = DOMAIN;
  if (body.domain !== undefined && body.domain !== null && String(body.domain).trim() !== "") {
    domain = String(body.domain).trim().toLowerCase().replace(/^@/, "");
    if (!DOMAINS.includes(domain)) return json({ error: "unknown domain" }, 400);
  }
  const user = await getSessionUser(env, request);
  const now = Date.now();
  const code = generateSecretCode();
  const codeHash = await sha256Hex(code);

  const tryClaim = async (address) => {
    try {
      await env.DB.prepare(
        "INSERT INTO addresses (address, code_hash, user_id, created_at, last_used_at) VALUES (?, ?, ?, ?, ?)",
      ).bind(address, codeHash, user ? user.id : null, now, now).run();
      return true;
    } catch { return false; } // primary-key conflict = already claimed
  };

  if (body.custom !== undefined && body.custom !== null && String(body.custom).trim() !== "") {
    const customRaw = String(body.custom).trim().toLowerCase();
    const local = customRaw.replace(/@.*$/, "");
    if (customRaw.includes("@")) {
      const customDomain = customRaw.slice(customRaw.indexOf("@") + 1);
      if (!DOMAINS.includes(customDomain)) return json({ error: "unknown domain" }, 400);
      if (body.domain && customDomain !== domain) return json({ error: "unknown domain" }, 400);
      domain = customDomain;
    }
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(local)) return json({ error: "invalid name" }, 400);
    if (RESERVED_LOCALS.has(local)) return json({ error: "reserved name" }, 400);
    const address = local + "@" + domain;
    if (user) {
      const existing = await env.DB.prepare(
        "SELECT user_id FROM addresses WHERE address = ?",
      ).bind(address).first();
      if (existing && existing.user_id === user.id) {
        return json({ address, lifetime: true, alreadyOwned: true });
      }
      if (!existing && (await countOwnedAddresses(env, user.id)) >= MAX_ADDRESSES_PER_ACCOUNT) {
        return limitReached();
      }
    }
    if (!(await tryClaim(address))) return json({ error: "taken" }, 409);
    return json({ address, code, lifetime: !!user });
  }
  if (user && (await countOwnedAddresses(env, user.id)) >= MAX_ADDRESSES_PER_ACCOUNT) {
    return limitReached();
  }
  for (let i = 0; i < 25; i++) {
    const address = generateRandomLocal(gender) + "@" + domain;
    if (await tryClaim(address)) return json({ address, code, lifetime: !!user });
  }
  return json({ error: "could not generate a free address" }, 503);
}

async function handleFetch(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/" || path === "/index.html") {
    return new Response(UI_HTML, {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "public, max-age=30, stale-while-revalidate=300",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      },
    });
  }
  if (path === "/robots.txt") return new Response(
    "User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: https://" + DOMAIN + "/sitemap.xml\n",
    { headers: { "content-type": "text/plain; charset=utf-8" } });
  if (path === "/sitemap.xml") return new Response(
    '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
    ["/", "/privacy", "/terms"].map((u) => "<url><loc>https://" + DOMAIN + u + "</loc></url>").join("") +
    "</urlset>\n", { headers: { "content-type": "application/xml; charset=utf-8" } });
  if (path === "/abuse") return htmlPage("Abuse", ABUSE_HTML);
  if (path === "/manifest.webmanifest") return new Response(JSON.stringify({
    name: "PostNest Mail", short_name: "PostNest", start_url: "/", display: "standalone",
    background_color: "#0b1220", theme_color: "#0b1220",
    icons: [{ src: "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%F0%9F%93%AC%3C/text%3E%3C/svg%3E", sizes: "any", type: "image/svg+xml" }],
  }), { headers: { "content-type": "application/manifest+json" } });
  if (path === "/privacy") return htmlPage("Privacy Policy", PRIVACY_HTML);
  if (path === "/terms") return htmlPage("Terms of Service", TERMS_HTML);
  if (path === "/api/health") return json({ ok: true, domain: DOMAIN, domains: DOMAINS });

  await ensureTables(env);

  // --- Google login -------------------------------------------------------
  if (path === "/auth/google" && request.method === "GET") {
    // OAuth redirect + session cookie live on the primary domain only;
    // send sign-ins from the other domains there first.
    if (url.hostname !== DOMAIN) {
      return new Response(null, {
        status: 302,
        headers: { location: "https://" + DOMAIN + "/auth/google" },
      });
    }
    if (!env.GOOGLE_CLIENT_ID) {
      return htmlPage("Sign in",
        "<h1>Google login is being set up</h1><p>Please check back soon. " +
        "Guest addresses with secret codes work as usual.</p>");
    }
    const state = randomFromAlphabet("ABCDEFGHJKMNPQRSTUVWXYZ23456789abcdefghjkmnpqrstuvwxyz", 24);
    const params = new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      redirect_uri: "https://" + DOMAIN + "/auth/google/callback",
      response_type: "code",
      scope: "openid email profile",
      state,
      prompt: "select_account",
    });
    return new Response(null, {
      status: 302,
      headers: {
        location: "https://accounts.google.com/o/oauth2/v2/auth?" + params.toString(),
        "set-cookie": `pn_oauth_state=${state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`,
      },
    });
  }

  if (path === "/auth/google/callback" && request.method === "GET") {
    const fail = (msg) => htmlPage("Sign in failed",
      `<h1>Sign in failed</h1><p>${msg}</p><p><a href="/">Back to PostNest</a></p>`);
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
      return htmlPage("Sign in",
        "<h1>Google login is being set up</h1><p>Please check back soon.</p>");
    }
    const code = url.searchParams.get("code") || "";
    const state = url.searchParams.get("state") || "";
    if (!code || !state || state !== parseCookies(request)["pn_oauth_state"]) {
      return fail("Invalid or expired sign-in request. Please try again.");
    }
    try {
      const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code,
          client_id: env.GOOGLE_CLIENT_ID,
          client_secret: env.GOOGLE_CLIENT_SECRET,
          redirect_uri: "https://" + DOMAIN + "/auth/google/callback",
          grant_type: "authorization_code",
        }),
      });
      if (!tokenRes.ok) return fail("Google sign-in could not be completed.");
      const tokens = await tokenRes.json();
      const infoRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        headers: { authorization: "Bearer " + tokens.access_token },
      });
      if (!infoRes.ok) return fail("Could not read your Google profile.");
      const info = await infoRes.json();
      if (!info.sub) return fail("Could not read your Google profile.");

      let user = await env.DB.prepare(
        "SELECT id, email, name FROM users WHERE google_sub = ?",
      ).bind(String(info.sub)).first();
      if (!user) {
        user = { id: crypto.randomUUID(), email: info.email || "", name: info.name || "" };
        await env.DB.prepare(
          "INSERT INTO users (id, google_sub, email, name, created_at) VALUES (?, ?, ?, ?, ?)",
        ).bind(user.id, String(info.sub), user.email, user.name, Date.now()).run();
      } else {
        await env.DB.prepare("UPDATE users SET email = ?, name = ? WHERE id = ?")
          .bind(info.email || user.email, info.name || user.name, user.id).run();
      }
      const token = randomFromAlphabet(
        "ABCDEFGHJKMNPQRSTUVWXYZ23456789abcdefghjkmnpqrstuvwxyz", 48);
      await env.DB.prepare(
        "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
      ).bind(await sha256Hex(token), user.id, Date.now() + SESSION_MS).run();
      return new Response(null, {
        status: 302,
        headers: {
          location: "/",
          "set-cookie":
            `pn_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_MS / 1000}`,
        },
      });
    } catch (err) {
      console.error("google callback error:", err && err.message ? err.message : err);
      return fail("Google sign-in could not be completed.");
    }
  }

  if (path === "/auth/logout" && request.method === "POST") {
    const token = parseCookies(request)["pn_session"];
    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
        .bind(await sha256Hex(token)).run();
    }
    const res = json({ ok: true });
    res.headers.set("set-cookie",
      "pn_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0");
    return res;
  }

  if (path === "/api/me" && request.method === "GET") {
    const user = await getSessionUser(env, request);
    if (!user) return json({ user: null, addresses: [], limit: MAX_ADDRESSES_PER_ACCOUNT });
    const { results } = await env.DB.prepare(
      "SELECT address, created_at, last_used_at FROM addresses WHERE user_id = ? " +
        "ORDER BY created_at DESC LIMIT 200",
    ).bind(user.id).all();
    return json({
      user: { email: user.email, name: user.name },
      addresses: (results || []).map((r) => ({ ...r, lifetime: true })),
      limit: MAX_ADDRESSES_PER_ACCOUNT,
      count: (results || []).length,
    });
  }

  // --- Address claiming / restore ----------------------------------------
  if (path === "/api/address" && request.method === "POST") {
    if (await rateLimited(env, request, "claim", 30, 3600000)) return tooMany();
    return claimAddress(env, request);
  }

  if (path === "/api/address" && request.method === "DELETE") {
    if (await rateLimited(env, request, "delete-address", 30, 3600000)) return tooMany();
    const address = (url.searchParams.get("address") || "").trim().toLowerCase();
    if (!validAddress(address)) return json({ error: "invalid address" }, 400);
    const auth = await authorizeAddress(env, request, address);
    if (!auth.ok) return json({ error: auth.error }, auth.status);
    // Only the owning account (or secret-code holder) reaches here.
    await env.DB.prepare("DELETE FROM mails WHERE address = ?").bind(address).run();
    await env.DB.prepare("DELETE FROM addresses WHERE address = ?").bind(address).run();
    return json({ ok: true, deleted: address });
  }

  if (path === "/api/restore" && request.method === "POST") {
    if (await rateLimited(env, request, "restore", 15, 3600000)) return tooMany();
    const body = await readJsonBody(request);
    const address = String(body.address || "").trim().toLowerCase();
    const code = String(body.code || "").trim();
    if (!validAddress(address) || !code) return json({ ok: false, error: "invalid" }, 400);
    const row = await env.DB.prepare(
      "SELECT address, code_hash, user_id FROM addresses WHERE address = ?",
    ).bind(address).first();
    if (!row || !row.code_hash || (await sha256Hex(code)) !== row.code_hash) {
      return json({ ok: false, error: "restore failed" }, 403);
    }
    const user = await getSessionUser(env, request);
    let lifetime = !!row.user_id;
    if (user && !row.user_id &&
        (await countOwnedAddresses(env, user.id)) >= MAX_ADDRESSES_PER_ACCOUNT) {
      return limitReached();
    }
    if (user && !row.user_id) {
      await env.DB.prepare("UPDATE addresses SET user_id = ?, last_used_at = ? WHERE address = ?")
        .bind(user.id, Date.now(), address).run();
      lifetime = true;
    } else {
      await env.DB.prepare("UPDATE addresses SET last_used_at = ? WHERE address = ?")
        .bind(Date.now(), address).run();
    }
    return json({ ok: true, address, lifetime });
  }

  if (path === "/api/counts" && request.method === "POST") {
    if (await rateLimited(env, request, "counts", 120, 600000)) return tooMany();
    const body = await readJsonBody(request);
    const items = Array.isArray(body.items) ? body.items.slice(0, 30) : [];
    const user = await getSessionUser(env, request);
    const counts = {};
    for (const item of items) {
      const address = String(item.address || "").trim().toLowerCase();
      if (!validAddress(address)) continue;
      const row = await env.DB.prepare(
        "SELECT code_hash, user_id FROM addresses WHERE address = ?",
      ).bind(address).first();
      if (!row) { counts[address] = 0; continue; }
      const codeOk = row.code_hash &&
        (await sha256Hex(String(item.code || "").trim())) === row.code_hash;
      const ownerOk = user && row.user_id === user.id;
      if (!codeOk && !ownerOk) continue;
      const c = await env.DB.prepare(
        "SELECT COUNT(*) AS n FROM mails WHERE address = ?",
      ).bind(address).first();
      counts[address] = c ? c.n : 0;
    }
    return json({ counts });
  }

  // --- Inbox (secret code or owning session required) ---------------------
  if (path === "/api/mails" && request.method === "GET") {
    if (await rateLimited(env, request, "mails", 240, 600000)) return tooMany();
    const address = (url.searchParams.get("address") || "").trim().toLowerCase();
    if (!validAddress(address)) return json({ error: "invalid address" }, 400);
    const auth = await authorizeAddress(env, request, address);
    if (!auth.ok) return json({ error: auth.error }, auth.status);
    const { results } = await env.DB.prepare(
      "SELECT id, sender, subject, created_at, otp, verify_url FROM mails " +
        "WHERE address = ? ORDER BY created_at DESC LIMIT 50",
    ).bind(address).all();
    return json({ address, lifetime: !!auth.row.user_id, mails: results || [] });
  }

  if (path === "/api/mail" && (request.method === "GET" || request.method === "DELETE")) {
    if (await rateLimited(env, request, "mail", 240, 600000)) return tooMany();
    const id = url.searchParams.get("id") || "";
    if (!id || id.length > 64) return json({ error: "invalid id" }, 400);
    const row = await env.DB.prepare(
      "SELECT id, address, sender, subject, body_text, body_html, body_text_gz, body_html_gz, created_at, attachments, otp, verify_url " +
        "FROM mails WHERE id = ?",
    ).bind(id).first();
    if (!row) return json({ error: "not found" }, 404);
    const auth = await authorizeAddress(env, request, row.address);
    if (!auth.ok) return json({ error: auth.error }, auth.status);
    if (request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM mails WHERE id = ?").bind(id).run();
      return json({ ok: true });
    }
    const wantHtml = url.searchParams.get("html") === "1";
    const htmlBody = wantHtml
      ? (row.body_html_gz ? await gunzipBytes(row.body_html_gz) : row.body_html) : "";
    const textBody = row.body_text_gz ? await gunzipBytes(row.body_text_gz) : row.body_text;
    return json({
      id: row.id, address: row.address, sender: row.sender, subject: row.subject,
      body_text: textBody,
      body_html: htmlBody,
      created_at: row.created_at,
      attachments: row.attachments ? String(row.attachments).split("\n").filter(Boolean) : [],
      otp: row.otp || "", verify_url: row.verify_url || "",
      has_html: !!(row.body_html || row.body_html_gz),
    });
  }

  return json({ error: "not found" }, 404);
}

// ---------------------------------------------------------------------------
// UI (single page, inline CSS/JS, no external assets)
// ---------------------------------------------------------------------------

const UI_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PostNest Mail — Free Temporary Email & Temp Mail Inbox</title>
<meta name="description" content="PostNest Mail is a free temporary email service: instant disposable temp mail inbox with secret-code restore and Google login. Receive mail on postnest.cc.cd, inboxnest.cc.cd and postinbox.cc.cd — no sign-up needed to start.">
<meta name="keywords" content="temporary email, temp mail, disposable email, free temp inbox, throwaway email, PostNest Mail">
<link rel="canonical" href="https://postnest.cc.cd/">
<meta property="og:type" content="website">
<meta property="og:site_name" content="PostNest Mail">
<meta property="og:title" content="PostNest Mail — Free Temporary Email & Temp Mail Inbox">
<meta property="og:description" content="Free temporary email with secret-code restore and Google login. Instant disposable inbox, no sign-up needed to start.">
<meta property="og:url" content="https://postnest.cc.cd/">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="PostNest Mail — Free Temporary Email & Temp Mail Inbox">
<meta name="twitter:description" content="Free temporary email with secret-code restore and Google login. Instant disposable inbox.">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"WebApplication","name":"PostNest Mail","url":"https://postnest.cc.cd/","applicationCategory":"UtilitiesApplication","operatingSystem":"Web","description":"Free temporary email service with secret-code restore and Google login.","offers":{"@type":"Offer","price":"0","priceCurrency":"USD"},"author":{"@type":"Person","name":"Md. Khalid Hasan Bhuiyan Shezan","url":"https://github.com/khalidhasanbhuiyan"}}</script>
<meta name="theme-color" content="#0b1220">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%F0%9F%93%AC%3C/text%3E%3C/svg%3E">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: linear-gradient(160deg, #0b1220 0%, #0f1d33 55%, #082f2e 100%);
    color: #e2e8f0; min-height: 100vh; padding: 24px 16px 48px;
  }
  .wrap { max-width: 760px; margin: 0 auto; }
  header { text-align: center; margin: 18px 0 22px; }
  .logo { font-size: 44px; line-height: 1; }
  h1 { font-size: 30px; letter-spacing: -0.5px; margin-top: 6px; }
  h1 .nest { color: #22d3ee; }
  .tagline { color: #64748b; margin-top: 6px; font-size: 15px; }
  .card {
    background: rgba(15,23,42,0.88); border: 1px solid #334155;
    border-radius: 20px; padding: 20px; margin-bottom: 16px;
    box-shadow: 0 10px 30px rgba(0,0,0,0.45);
  }
  .label { font-size: 12px; font-weight: 700; letter-spacing: 1px;
    text-transform: uppercase; color: #22d3ee; margin-bottom: 10px; }
  .address-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .address {
    flex: 1 1 260px; font-size: 17px; font-weight: 600; word-break: break-all;
    background: #0b1220; border: 1.5px dashed #0e7490; border-radius: 12px;
    padding: 12px 14px; display: flex; align-items: center;
  }
  button {
    font: inherit; font-size: 14px; font-weight: 600; cursor: pointer;
    border: none; border-radius: 12px; padding: 12px 16px;
    background: radial-gradient(circle, rgba(8,145,178,.8), transparent 70%); color: #fff; transition: background .15s, transform .1s;
  }
  button:hover { background: #0e7490; }
  button:active { transform: scale(0.97); }
  button.ghost { background: #1e293b; color: #7dd3fc; }
  button.ghost:hover { background: #334155; }
  button.danger { background: #3f1d2b; color: #fda4af; }
  button.danger:hover { background: #571f33; }
  .custom-row { display: flex; gap: 8px; margin-top: 12px; flex-wrap: wrap; }
  .custom-row input {
    flex: 1 1 200px; font: inherit; font-size: 15px; padding: 11px 14px;
    border: 1.5px solid #334155; border-radius: 12px; outline: none; background: #0b1220; color: #e2e8f0;
  }
  .custom-row input:focus { border-color: #22d3ee; }
  .gender-row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 12px; }
  .gender-row .gender-label { font-size: 13px; font-weight: 600; color: #64748b; }
  .seg { display: inline-flex; background: #1e293b; border-radius: 12px; padding: 4px; gap: 4px; }
  .seg button { background: transparent; color: #7dd3fc; padding: 8px 16px; border-radius: 9px; }
  .seg button:hover { background: #334155; }
  .seg button.active { background: radial-gradient(circle, rgba(8,145,178,.8), transparent 70%); color: #fff; }
  .domain-select { font: inherit; font-size: 14px; font-weight: 600; color: #7dd3fc;
    background: #1e293b; border: 1.5px solid #334155; border-radius: 12px;
    padding: 9px 12px; outline: none; cursor: pointer; }
  .domain-select:focus { border-color: #22d3ee; }
  .hint { color: #94a3b8; font-size: 13px; margin-top: 10px; }
  .history-item { display: flex; gap: 8px; align-items: center; justify-content: space-between;
    background: #111c30; border: 1px solid #1e3a5f; border-radius: 12px;
    padding: 10px 12px; margin-top: 8px; flex-wrap: wrap; }
  .history-item .h-addr { font-size: 14px; font-weight: 600; word-break: break-all; }
  .history-item .h-time { font-size: 12px; color: #94a3b8; }
  .history-item button { padding: 8px 14px; }
  .inbox-head { display: flex; align-items: center; justify-content: space-between; }
  .inbox-head .label { margin-bottom: 0; }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%;
    background: #22c55e; margin-right: 6px; animation: pulse 2s infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.35; } }
  .mail-item {
    width: 100%; text-align: left; background: #111c30; color: inherit;
    border: 1px solid #1e3a5f; border-radius: 14px; padding: 14px 16px;
    margin-top: 10px; display: block;
  }
  .mail-item:hover { background: #16233a; border-color: #0e7490; }
  .mail-from { font-weight: 700; font-size: 15px; word-break: break-all; }
  .mail-subject { color: #cbd5e1; font-size: 14px; margin-top: 2px; word-break: break-word; }
  .mail-time { color: #94a3b8; font-size: 12px; margin-top: 4px; }
  .empty { text-align: center; padding: 34px 10px; color: #94a3b8; }
  .empty .big { font-size: 40px; margin-bottom: 8px; }
  .reader-head { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .reader-subject { font-size: 19px; font-weight: 700; word-break: break-word; }
  .reader-meta { color: #64748b; font-size: 13px; margin: 6px 0 14px; word-break: break-all; }
  .reader-text {
    white-space: pre-wrap; word-break: break-word; font-size: 15px; line-height: 1.6;
    background: #0b1220; border-radius: 12px; padding: 16px;
  }
  iframe.mail-frame {
    width: 100%; height: 480px; border: 1px solid #334155; background: #fff;
    border-radius: 12px; background: #fff;
  }
  .hidden { display: none !important; }
  footer { text-align: center; color: #94a3b8; font-size: 13px; margin-top: 8px; line-height: 1.7; }
  .auth-bar { display: flex; gap: 8px; align-items: center; justify-content: center;
    flex-wrap: wrap; margin-top: 14px; font-size: 14px; color: #94a3b8; }
  .auth-bar button { padding: 9px 16px; }
  .code-row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: 12px; }
  .code-box { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 16px;
    font-weight: 700; letter-spacing: 1px; background: #0b1220; border: 1.5px solid #334155;
    border-radius: 12px; padding: 11px 14px; }
  .code-row button { padding: 10px 14px; }
  .badge { display: inline-block; font-size: 12px; font-weight: 700; border-radius: 999px;
    padding: 3px 10px; background: #134e4a; color: #5eead4; }
  .badge.guest { background: #1e293b; color: #94a3b8; }
  footer a { color: #7dd3fc; }
  .toast {
    position: fixed; left: 50%; bottom: 26px; transform: translateX(-50%) translateY(80px);
    background: #1e293b; color: #fff; padding: 11px 20px; border-radius: 999px;
    font-size: 14px; font-weight: 600; opacity: 0; transition: all .25s; pointer-events: none;
  }
  .toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }

  /* Liquid Glass (iOS-style) */
  body::before, body::after {
    content: ""; position: fixed; border-radius: 50%; 
    z-index: -1; pointer-events: none; opacity: .55;
  }
  body::before { width: 420px; height: 420px; background: radial-gradient(circle, rgba(8,145,178,.8), transparent 70%); top: -140px; left: -100px; }
  body::after { width: 380px; height: 380px; background: radial-gradient(circle, rgba(13,148,136,.8), transparent 70%); bottom: -120px; right: -80px; }
  .card {
    background: linear-gradient(135deg, rgba(255,255,255,.14), rgba(255,255,255,.04) 45%, rgba(255,255,255,.09));
    -webkit-backdrop-filter: blur(12px) saturate(160%);
    backdrop-filter: blur(12px) saturate(160%);
    border: 1px solid rgba(255,255,255,.22);
    box-shadow: 0 18px 40px rgba(0,0,0,.38), inset 0 1px 0 rgba(255,255,255,.35),
      inset 0 -1px 0 rgba(255,255,255,.08);
  }
  .address, .code-box, .reader-text {
    background: linear-gradient(135deg, rgba(255,255,255,.12), rgba(255,255,255,.03));
    -webkit-backdrop-filter: blur(8px) saturate(140%);
    backdrop-filter: blur(8px) saturate(140%);
    box-shadow: inset 0 1px 0 rgba(255,255,255,.3);
  }
  button {
    background: linear-gradient(135deg, rgba(34,211,238,.85), rgba(8,145,178,.75));
    -webkit-backdrop-filter: blur(8px) saturate(150%);
    backdrop-filter: blur(8px) saturate(150%);
    border: 1px solid rgba(255,255,255,.28);
    box-shadow: 0 8px 22px rgba(8,145,178,.35), inset 0 1px 0 rgba(255,255,255,.45);
  }
  button.ghost {
    background: linear-gradient(135deg, rgba(255,255,255,.16), rgba(255,255,255,.05));
    color: #a5f3fc;
  }
  button.danger {
    background: linear-gradient(135deg, rgba(244,114,182,.28), rgba(190,24,93,.22));
    color: #fbcfe8;
  }
  .seg, .domain-select, .custom-row input {
    background: linear-gradient(135deg, rgba(255,255,255,.13), rgba(255,255,255,.04));
    -webkit-backdrop-filter: blur(8px) saturate(140%);
    backdrop-filter: blur(8px) saturate(140%);
    border: 1px solid rgba(255,255,255,.2);
    box-shadow: inset 0 1px 0 rgba(255,255,255,.28);
  }
  .history-item, .mail-item {
    background: linear-gradient(135deg, rgba(255,255,255,.11), rgba(255,255,255,.03));
    border: 1px solid rgba(255,255,255,.18);
    box-shadow: inset 0 1px 0 rgba(255,255,255,.26);
  }
  .toast {
    background: rgba(30,41,59,.55);
    -webkit-backdrop-filter: blur(10px) saturate(160%);
    backdrop-filter: blur(10px) saturate(160%);
    border: 1px solid rgba(255,255,255,.25);
  }
  @supports not (backdrop-filter: blur(1px)) {
    .card { background: rgba(15,23,42,.92); }
  }

  /* Smooth / lightweight */
  html { scroll-behavior: smooth; }
  body { -webkit-overflow-scrolling: touch; overscroll-behavior-y: contain; }
  button, .mail-item, .history-item { touch-action: manipulation; }
  .card { content-visibility: auto; contain-intrinsic-size: auto 320px; }
  .mail-item, .history-item { contain: layout style; }
  @media (prefers-reduced-motion: reduce) {
    html { scroll-behavior: auto; }
    * { animation: none !important; transition: none !important; }
  }

  /* Readability fix: darker glass, stronger text */
  .card {
    background: linear-gradient(135deg, rgba(15,23,42,.88), rgba(15,23,42,.78));
    border-color: rgba(255,255,255,.16);
  }
  .address, .code-box, .reader-text, .history-item, .mail-item,
  .seg, .domain-select, .custom-row input {
    background: rgba(2,6,23,.72);
  }
  body::before, body::after { opacity: .32; }
  .hint, .h-time, .mail-time { color: #cbd5e1; }
  .mail-subject { color: #f1f5f9; }

  /* Ultra-lightweight: no blur, no heavy shadows */
  * { -webkit-backdrop-filter: none !important; backdrop-filter: none !important;
      transition: none !important; animation: none !important; }
  body::before, body::after { display: none; }
  .card { content-visibility: visible; box-shadow: 0 4px 14px rgba(0,0,0,.35);
    background: #0f172a; }
  button { box-shadow: none; }
  .address, .code-box, .reader-text, .history-item, .mail-item { box-shadow: none; }

  /* Light theme */
  html[data-theme="light"] body { background: #eef4f8; color: #0f172a; }
  html[data-theme="light"] .card { background: #ffffff; border-color: #d7e3ee; box-shadow: 0 4px 14px rgba(15,23,42,.08); }
  html[data-theme="light"] .address, html[data-theme="light"] .code-box,
  html[data-theme="light"] .reader-text, html[data-theme="light"] .history-item,
  html[data-theme="light"] .mail-item, html[data-theme="light"] .seg,
  html[data-theme="light"] .domain-select, html[data-theme="light"] .custom-row input {
    background: #f1f7fb; color: #0f172a; border-color: #d7e3ee; }
  html[data-theme="light"] .hint, html[data-theme="light"] .h-time,
  html[data-theme="light"] .mail-time, html[data-theme="light"] .tagline { color: #475569; }
  html[data-theme="light"] .mail-subject, html[data-theme="light"] .h-addr { color: #0f172a; }
  html[data-theme="light"] button.ghost { background: #e0f2fe; color: #0369a1; }
  html[data-theme="light"] .seg button { color: #475569; }
  html[data-theme="light"] .seg button.active { background: #0891b2; color: #fff; }

  /* Mobile */
  @media (max-width: 640px) {
    body { padding: 12px 10px 28px; }
    h1 { font-size: 28px; }
    .card { padding: 16px 14px; border-radius: 16px; }
    .address { font-size: 15px; word-break: break-all; }
    .address-row button { flex: 1 1 auto; }
    button { padding: 10px 12px; font-size: 14px; }
    .history-item { flex-direction: column; align-items: stretch; gap: 10px; }
    .history-item > span { display: flex; flex-wrap: wrap; gap: 6px; }
    .history-item > span button { flex: 1 1 auto; }
    .h-addr { word-break: break-all; font-size: 14px; }
    .custom-row { flex-direction: column; }
    .custom-row input, .custom-row button { width: 100%; flex: none; height: 48px; }
    .reader-head { flex-direction: column; align-items: stretch; }
    .mail-from, .mail-subject { word-break: break-word; }
    .seg button { padding: 8px 10px; font-size: 13px; }
    .code-box { font-size: 14px; }
  }

  html[data-theme="light"] button.danger { background: #fce7f3; color: #9d174d; border-color: #f9a8d4; }
  html[data-theme="light"] .badge { background: #0f766e; color: #fff; }
  html[data-theme="light"] .badge.guest { background: #334155; color: #fff; }
  html[data-theme="light"] .label, html[data-theme="light"] .gender-label { color: #0369a1; }
  html[data-theme="light"] .toast { background: #0f172a; color: #fff; }
  html[data-theme="light"] input::placeholder { color: #64748b; }
  html[data-theme="light"] footer, html[data-theme="light"] .footer { color: #475569; }
  html[data-theme="light"] a { color: #0369a1; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="logo">📬</div>
    <h1>Post<span class="nest">Nest</span> Mail</h1>
    <p class="tagline">Free temporary email with a secret code — sign in to keep addresses for life.</p>
    <div class="seg" id="themeSeg" style="display:inline-flex;margin-top:10px">
      <button type="button" data-theme="light">Light</button>
      <button type="button" data-theme="dark">Dark</button>
      <button type="button" data-theme="system">System</button>
    </div>
    <div class="auth-bar" id="authBar"><a href="https://postnest.cc.cd/auth/google"><button type="button">Sign in with Google</button></a><span>to keep your addresses for life</span></div>
  </header>

  <section class="card">
    <div class="label">Your address</div>
    <div class="gender-row">
      <span class="gender-label">Name type</span>
      <div class="seg" id="genderSeg">
        <button type="button" data-gender="both">Both</button>
        <button type="button" data-gender="male">♂ Male</button>
        <button type="button" data-gender="female">♀ Female</button>
      </div>
      <span class="gender-label">Domain</span>
      <select id="domainSelect" class="domain-select" aria-label="Email domain">
        <option value="postnest.cc.cd">@postnest.cc.cd</option>
        <option value="inboxnest.cc.cd">@inboxnest.cc.cd</option>
        <option value="postinbox.cc.cd">@postinbox.cc.cd</option>
        <option value="postnest.kz.ci">@postnest.kz.ci</option>
        <option value="inboxnest.pvf.cc">@inboxnest.pvf.cc</option>
        <option value="postinbox.xyz.ci">@postinbox.xyz.ci</option>
      </select>
    </div>
    <div class="address-row">
      <div class="address" id="address">…</div>
      <button id="copyBtn" type="button">Copy</button>
      <button id="qrBtn" class="ghost" type="button">Backup</button>
      <button id="newBtn" class="ghost" type="button">↻ New address</button>
    </div>
    <div class="code-row">
      <span class="gender-label" style="font-size:13px;font-weight:600;color:#94a3b8">Secret code</span>
      <span class="code-box" id="codeBox">••••••••••</span>
      <button id="codeToggle" class="ghost" type="button">Show</button>
      <button id="codeCopy" class="ghost" type="button">Copy code</button>
      <span class="badge guest" id="lifetimeBadge">Guest</span>
    </div>
    <div class="custom-row">
      <input id="customInput" type="text" placeholder="Choose your own name (e.g. hello)" maxlength="64" autocomplete="off">
      <button id="customBtn" class="ghost" type="button">Use this name</button>
    </div>
    <div class="restore-box">
      <div class="label" style="margin-top:16px">Restore email</div>
      <div class="custom-row" style="margin-top:0">
        <input id="restoreInput" type="text" placeholder="Previous address" maxlength="254" autocomplete="off">
        <input id="restoreCode" type="text" placeholder="Secret code (PN-XXXX-XXXX)" maxlength="20" autocomplete="off">
        <button id="restoreBtn" class="ghost" type="button">Restore</button>
      </div>
      <div id="historyBulk"></div>
      <div id="historyList"></div>
    </div>
  </section>

  <section class="card hidden" id="myCard">
    <div class="label">My addresses <span id="myUsage" style="text-transform:none;letter-spacing:0;color:#94a3b8"></span></div>
    <div id="myBulk"></div>
    <div id="myList"></div>
  </section>

  <section class="card hidden" id="readerCard">
    <div class="reader-head">
      <div class="reader-subject" id="readerSubject"></div>
      <div>
        <button id="backBtn" class="ghost" type="button">← Inbox</button>
        <button id="deleteBtn" class="danger" type="button">Delete</button>
      </div>
    </div>
    <div class="reader-meta" id="readerMeta"></div>
    <div id="readerExtras"></div>
    <div id="readerBody"></div>
  </section>

  <section class="card" id="inboxCard">
    <div class="inbox-head">
      <div class="label"><span class="dot"></span>Inbox</div>
      <span>
        <button id="notifyBtn" class="ghost" type="button">🔔 Notify</button>
        <button id="refreshBtn" class="ghost" type="button">Refresh</button>
        <span id="refreshCountdown" class="h-time"></span>
      </span>
    </div>
    <div class="custom-row">
      <input id="searchInput" type="search" placeholder="Search sender or subject…" autocomplete="off">
    </div>
    <div id="mailBulk"></div>
    <div id="inboxList"></div>
    <div class="empty" id="emptyState">
      <div class="big">📭</div>
      <div>No mail yet.<br>Send something to your address and it will appear here.</div>
    </div>
  </section>

  <footer>
    Receive-only mail. Guest mail auto-deletes after 7 days; signed-in addresses are kept for life.<br>
    Keep your secret code private — anyone with it can read the inbox.<br>
    © 2026 Khalid Hasan. All rights reserved. · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a>
  </footer>
</div>
<div class="toast" id="toast">Copied!</div>

<script>
(function () {
  var themePref = "system";
  try { themePref = localStorage.getItem("postnest-theme") || "system"; } catch (e) {}
  function applyTheme() {
    var dark = themePref === "dark" ||
      (themePref === "system" && window.matchMedia &&
       window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    document.querySelectorAll("#themeSeg button").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-theme") === themePref);
    });
  }
  document.querySelectorAll("#themeSeg button").forEach(function (b) {
    b.addEventListener("click", function () {
      themePref = b.getAttribute("data-theme");
      try { localStorage.setItem("postnest-theme", themePref); } catch (e) {}
      applyTheme();
    });
  });
  if (window.matchMedia) {
    var mq = window.matchMedia("(prefers-color-scheme: dark)");
    if (mq.addEventListener) mq.addEventListener("change", applyTheme);
  }
  applyTheme();
  var DOMAIN = "postnest.cc.cd";
  var DOMAINS = ["postnest.cc.cd", "inboxnest.cc.cd", "postinbox.cc.cd", "postnest.kz.ci", "inboxnest.pvf.cc", "postinbox.xyz.ci"];
  var domain = DOMAIN;
  domain = DOMAINS[Math.floor(Math.random() * DOMAINS.length)];
  if (DOMAINS.indexOf(domain) === -1) domain = DOMAIN;
  var gender = "both";
  try { gender = localStorage.getItem("postnest-gender") || "both"; } catch (e) {}
  if (gender !== "male" && gender !== "female") gender = "both";
  var addressEl = document.getElementById("address");
  var listEl = document.getElementById("inboxList");
  var emptyEl = document.getElementById("emptyState");
  var readerCard = document.getElementById("readerCard");
  var inboxCard = document.getElementById("inboxCard");
  var currentId = null;
  var address = "";
  var code = "";
  var codeShown = false;
  var me = { user: null, addresses: [] };
  var locked = false;

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function toast(msg) {
    var t = document.getElementById("toast");
    t.textContent = msg;
    t.classList.add("show");
    setTimeout(function () { t.classList.remove("show"); }, 2200);
  }
  function copyText(text, msg) {
    function done() { toast(msg); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallback(); });
    } else fallback();
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); done(); } catch (e) { toast(text); }
      document.body.removeChild(ta);
    }
  }
  function loadCodes() {
    try { return JSON.parse(localStorage.getItem("postnest-codes") || "{}"); } catch (e) { return {}; }
  }
  function saveCode(addr, c) {
    if (!addr || !c) return;
    try {
      var codes = loadCodes(); codes[addr] = c;
      localStorage.setItem("postnest-codes", JSON.stringify(codes));
    } catch (e) {}
  }
  function loadHistory() {
    try { return JSON.parse(localStorage.getItem("postnest-history") || "[]"); } catch (e) { return []; }
  }
  function isOwned(addr) {
    return me.addresses.some(function (a) { return a.address === addr; });
  }
  function paintCode() {
    document.getElementById("codeBox").textContent =
      code ? (codeShown ? code : "••••••••••") : "—";
    document.getElementById("codeToggle").textContent = codeShown ? "Hide" : "Show";
    var badge = document.getElementById("lifetimeBadge");
    if (isOwned(address)) { badge.textContent = "Saved · Lifetime"; badge.className = "badge"; }
    else { badge.textContent = "Guest — mail deletes after 7 days"; badge.className = "badge guest"; }
  }
  function openInboxPopup(addr) {
    var old = document.getElementById("inboxPopup");
    if (old) old.remove();
    var overlay = document.createElement("div");
    overlay.id = "inboxPopup";
    overlay.style.cssText = "position:fixed;inset:0;background:rgba(2,6,23,.72);z-index:60;" +
      "display:flex;align-items:center;justify-content:center;padding:16px";
    overlay.innerHTML =
      '<div class="card" style="max-width:640px;width:100%;max-height:85vh;overflow:auto;margin:0">' +
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px">' +
      '<b style="word-break:break-all">' + esc(addr) + '</b>' +
      '<button type="button" class="ghost" id="popupClose">Close</button></div>' +
      '<div id="popupMails" style="margin-top:12px">Loading…</div></div>';
    document.body.appendChild(overlay);
    overlay.addEventListener("click", function (e) { if (e.target === overlay) overlay.remove(); });
    document.getElementById("popupClose").addEventListener("click", function () { overlay.remove(); });
    var c = loadCodes()[addr] || "";
    fetch("/api/mails?address=" + encodeURIComponent(addr),
      { headers: c ? { "x-secret-code": c } : {} })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (data && data.mails && data.mails.length) return data;
        return new Promise(function (res) { setTimeout(res, 800); }).then(function () {
          return fetch("/api/mails?address=" + encodeURIComponent(addr),
            { headers: c ? { "x-secret-code": c } : {} }).then(function (r) { return r.json(); });
        });
      })
      .then(function (data) {
        var box2 = document.getElementById("popupMails");
        if (!box2) return;
        if (!data.mails) {
          box2.innerHTML = '<p class="hint">Could not load inbox (' +
            esc(data.error || "error") + '). Close and try again.</p>'; return;
        }
        if (!data.mails.length) {
          box2.innerHTML = '<p class="hint">No mail yet for this address.</p>'; return;
        }
        box2.innerHTML = "";
        data.mails.forEach(function (m) {
          var btn = document.createElement("button");
          btn.type = "button"; btn.className = "mail-item"; btn.style.width = "100%";
          btn.innerHTML = '<div class="mail-from">' + esc(m.sender || "Unknown") + "</div>" +
            '<div class="mail-subject">' + esc(m.subject || "(no subject)") + "</div>" +
            '<div class="mail-time">' + esc(relTime(m.created_at)) + "</div>";
          btn.addEventListener("click", function () {
            overlay.remove();
            setAddress(addr, c);
            setTimeout(function () { openMail(m.id); }, 50);
          });
          box2.appendChild(btn);
        });
      })
      .catch(function () {
        var box2 = document.getElementById("popupMails");
        if (box2) box2.textContent = "Could not load inbox.";
      });
  }
  function renderHistory() {
    var box = document.getElementById("historyList");
    var hist = loadHistory();
    if (!hist.length) { box.innerHTML = ""; document.getElementById("historyBulk").innerHTML = ""; return; }
    box.innerHTML = hist.map(function (h) {
      return '<div class="history-item"><label style="display:flex;gap:10px;align-items:center">' +
        '<input type="checkbox" class="hist-check" data-addr="' + esc(h.address) + '" style="width:18px;height:18px">' +
        '<span><span class="h-addr" data-openaddr="' + esc(h.address) + '" style="cursor:pointer;color:#22d3ee">' + esc(h.address) + '</span> ' +
        '<span class="badge" data-count="' + esc(h.address) + '">…</span><br>' +
        '<span class="h-time">' + esc(new Date(h.at).toLocaleString()) + '</span><br>' +
        '<span class="h-time">Restore code: <b>' + esc(loadCodes()[h.address] || "—") + '</b></span></span></label>' +
        '<span>' +
        '<button type="button" class="ghost" data-copyemail="' + esc(h.address) + '">Copy email</button> ' +
        '<button type="button" class="ghost" data-copycode="' + esc(h.address) + '">Backup</button> ' +
        '<button type="button" class="danger" data-histdelete="' + esc(h.address) + '">Delete</button></span></div>';
    }).join("");
    bulkBar("historyBulk", ".hist-check");
    box.querySelectorAll("[data-openaddr]").forEach(function (el) {
      el.addEventListener("click", function () {
        openInboxPopup(el.getAttribute("data-openaddr"));
      });
    });
    fetch("/api/counts", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ items: hist.map(function (h) {
        return { address: h.address, code: loadCodes()[h.address] || "" };
      }) }),
    }).then(function (r) { return r.json(); }).then(function (data) {
      document.querySelectorAll("[data-count]").forEach(function (el) {
        var n = data.counts ? data.counts[el.getAttribute("data-count")] : undefined;
        el.textContent = n === undefined ? "" : n + (n === 1 ? " message" : " messages");
      });
    }).catch(function () {});
    box.querySelectorAll("[data-copyemail]").forEach(function (b) {
      b.addEventListener("click", function () {
        copyText(b.getAttribute("data-copyemail"), "Email copied!");
      });
    });
    box.querySelectorAll("[data-copycode]").forEach(function (b) {
      b.addEventListener("click", function () {
        var addr2 = b.getAttribute("data-copycode");
        var c = loadCodes()[addr2];
        if (c) copyText(addr2 + " | " + c, "Email + restore code copied!");
        else toast("No restore code saved for this address");
      });
    });
    box.querySelectorAll("[data-histdelete]").forEach(function (b) {
      b.addEventListener("click", function () { deleteAddresses([b.getAttribute("data-histdelete")]); });
    });
    box.querySelectorAll("[data-restore]").forEach(function (b) {
      b.addEventListener("click", function () {
        var addr = b.getAttribute("data-restore");
        var c = loadCodes()[addr] || "";
        if (c || isOwned(addr)) setAddress(addr, c);
        else {
          document.getElementById("restoreInput").value = addr;
          document.getElementById("restoreCode").focus();
          toast("Enter the secret code for this address");
        }
      });
    });
  }
  function setAddress(a, c) {
    address = String(a || "").toLowerCase();
    code = c || loadCodes()[address] || "";
    if (code) saveCode(address, code);
    codeShown = false;
    locked = false;
    addressEl.textContent = address;
    try {
      localStorage.setItem("postnest-address", address);
    } catch (e) {}
    paintCode();
    closeReader();
    renderHistory();
    loadInbox();
  }
  function authHeaders() {
    return code ? { "x-secret-code": code } : {};
  }
  function authHeadersFor(addr) {
    var c = loadCodes()[addr] || (addr === address ? code : "");
    return c ? { "x-secret-code": c } : {};
  }
  function deleteAddresses(list) {
    if (!list.length) { toast("Select at least one address first"); return; }
    var msg = "⚠️ PERMANENT DELETE\\n\\n" + list.length + " address(es) and ALL their mail will be deleted forever:\\n\\n" +
      list.join("\\n") + "\\n\\nThis cannot be undone. Delete permanently?";
    if (!confirm(msg)) return;
    Promise.all(list.map(function (addr) {
      return fetch("/api/address?address=" + encodeURIComponent(addr),
        { method: "DELETE", headers: authHeadersFor(addr) })
        .then(function (r) { return r.json(); })
        .then(function (d) { return d && d.ok; })
        .catch(function () { return false; });
    })).then(function (results) {
      var okCount = results.filter(Boolean).length;
      // Forget deleted addresses locally too.
      try {
        var codes = loadCodes();
        list.forEach(function (a) { delete codes[a]; });
        localStorage.setItem("postnest-codes", JSON.stringify(codes));
        var hist = loadHistory().filter(function (h) { return list.indexOf(h.address) === -1; });
        localStorage.setItem("postnest-history", JSON.stringify(hist));
      } catch (e) {}
      toast(okCount + " address(es) permanently deleted");
      if (list.indexOf(address) > -1) newAddress();
      refreshMe(); renderHistory();
    });
  }
  function bulkBar(elId, checkboxSelector) {
    var bar = document.getElementById(elId);
    bar.innerHTML =
      '<div class="custom-row" style="margin:4px 0 8px">' +
      '<button type="button" class="ghost" data-selectall>Select all</button>' +
      '<button type="button" class="danger" data-deleteselected>Delete selected</button></div>';
    bar.querySelector("[data-selectall]").addEventListener("click", function () {
      var boxes = document.querySelectorAll(checkboxSelector);
      var allChecked = Array.prototype.every.call(boxes, function (c) { return c.checked; });
      boxes.forEach(function (c) { c.checked = !allChecked; });
    });
    bar.querySelector("[data-deleteselected]").addEventListener("click", function () {
      var picked = [];
      document.querySelectorAll(checkboxSelector).forEach(function (c) {
        if (c.checked) picked.push(c.getAttribute("data-addr"));
      });
      deleteAddresses(picked);
    });
  }
  function claim(payload) {
    return fetch("/api/address", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }).then(function (r) {
      return r.json().then(function (data) { return { status: r.status, data: data }; });
    });
  }
  function newAddress() {
    claim({ gender: gender, domain: domain }).then(function (res) {
      if (res.status === 200 && res.data.address) {
        setAddress(res.data.address, res.data.code);
        toast("New address ready — save your secret code");
        refreshMe();
      } else if (res.data && res.data.error === "limit_reached") {
        toast("You already have 30 addresses — that is the per-account limit");
        refreshMe();
      } else toast("Could not create address, try again");
    }).catch(function () { toast("Could not create address, try again"); });
  }
  var mailCache = [], seenIds = null;
  function relTime(ts) {
    var d = Date.now() - ts;
    if (d < 60000) return "just now";
    if (d < 3600000) return Math.floor(d / 60000) + " min ago";
    if (d < 86400000) return Math.floor(d / 3600000) + " hr ago";
    return new Date(ts).toLocaleDateString();
  }
  function renderInbox() {
    var q = (document.getElementById("searchInput").value || "").toLowerCase();
    var mails = mailCache.filter(function (m) {
      return !q || (m.sender || "").toLowerCase().indexOf(q) > -1 ||
        (m.subject || "").toLowerCase().indexOf(q) > -1;
    });
    listEl.innerHTML = "";
    emptyEl.style.display = mails.length ? "none" : "block";
    if (!mails.length) emptyEl.innerHTML = mailCache.length
      ? '<div class="big">🔍</div><div>No mail matches your search.</div>'
      : '<div class="big">📭</div><div>No mail yet.<br>Send something to your address and it will appear here.</div>';
    mails.forEach(function (m) {
      var row = document.createElement("div");
      row.style.display = "flex"; row.style.gap = "8px"; row.style.alignItems = "stretch";
      var check = document.createElement("input");
      check.type = "checkbox"; check.className = "mail-check";
      check.setAttribute("data-id", m.id);
      check.style.width = "18px"; check.style.height = "18px"; check.style.marginTop = "24px";
      var btn = document.createElement("button");
      btn.className = "mail-item"; btn.type = "button"; btn.style.flex = "1";
      btn.innerHTML =
        '<div class="mail-from">' + esc(m.sender || "Unknown sender") + "</div>" +
        '<div class="mail-subject">' + esc(m.subject || "(no subject)") + "</div>" +
        '<div class="mail-time">' + esc(relTime(m.created_at)) + " · " +
        esc(new Date(m.created_at).toLocaleString()) +
        (m.otp ? ' · <span class="badge" data-otp="' + esc(m.otp) + '" title="Tap to copy">📋 ' + esc(m.otp) + "</span>" : "") + "</div>";
      btn.addEventListener("click", function (e) {
        var otpEl = e.target.closest ? e.target.closest("[data-otp]") : null;
        if (otpEl) { copyText(otpEl.getAttribute("data-otp"), "Code copied!"); return; }
        openMail(m.id);
      });
      btn.addEventListener("pointerenter", function () {
        if (!mailDetailCache[m.id]) {
          fetch("/api/mail?html=1&id=" + encodeURIComponent(m.id), { headers: authHeaders() })
            .then(function (r) { return r.json(); })
            .then(function (d) { if (d && !d.error) mailDetailCache[m.id] = d; })
            .catch(function () {});
        }
      });
      var del = document.createElement("button");
      del.type = "button"; del.className = "danger"; del.textContent = "Delete";
      del.style.marginTop = "10px";
      del.addEventListener("click", function () { deleteMails([m.id]); });
      row.appendChild(check); row.appendChild(btn); row.appendChild(del);
      listEl.appendChild(row);
    });
    var bar = document.getElementById("mailBulk");
    if (mailCache.length) {
      bar.innerHTML =
        '<div class="custom-row" style="margin:4px 0 0">' +
        '<button type="button" class="ghost" id="mailSelectAll">Select all</button>' +
        '<button type="button" class="danger" id="mailDeleteSelected">Delete selected</button></div>';
      document.getElementById("mailSelectAll").addEventListener("click", function () {
        var boxes = document.querySelectorAll(".mail-check");
        var allChecked = Array.prototype.every.call(boxes, function (c) { return c.checked; });
        boxes.forEach(function (c) { c.checked = !allChecked; });
      });
      document.getElementById("mailDeleteSelected").addEventListener("click", function () {
        var picked = [];
        document.querySelectorAll(".mail-check").forEach(function (c) {
          if (c.checked) picked.push(c.getAttribute("data-id"));
        });
        deleteMails(picked);
      });
    } else bar.innerHTML = "";
  }
  function deleteMails(ids) {
    if (!ids.length) { toast("Select at least one email first"); return; }
    if (!confirm("⚠️ PERMANENT DELETE\\n\\n" + ids.length +
      " email(s) will be deleted forever. This cannot be undone. Delete permanently?")) return;
    Promise.all(ids.map(function (id) {
      return fetch("/api/mail?id=" + encodeURIComponent(id),
        { method: "DELETE", headers: authHeaders() })
        .then(function (r) { return r.ok; }).catch(function () { return false; });
    })).then(function (results) {
      toast(results.filter(Boolean).length + " email(s) permanently deleted");
      seenIds = null;
      loadInbox();
    });
  }
  var inboxSeq = 0;
  function loadInbox() {
    if (!address || locked) return;
    var seq = ++inboxSeq;
    var forAddress = address;
    fetch("/api/mails?address=" + encodeURIComponent(address), { headers: authHeaders() })
      .then(function (r) {
        if (r.status === 403) {
          locked = true;
          listEl.innerHTML = "";
          emptyEl.style.display = "block";
          emptyEl.innerHTML = '<div class="big">🔒</div><div>This inbox is locked.<br>' +
            'Restore it with its secret code below, or create a new address.</div>';
          return null;
        }
        return r.json();
      })
      .then(function (data) {
        if (!data || seq !== inboxSeq || forAddress !== address) return;
        mailCache = data.mails || [];
        var fresh = mailCache.filter(function (m) { return seenIds && !seenIds[m.id]; });
        if (fresh.length) {
          toast("New mail from " + (fresh[0].sender || "unknown"));
          if (window.Notification && Notification.permission === "granted") {
            try { new Notification("PostNest — new mail", { body: fresh[0].subject || "" }); } catch (e) {}
          }
        }
        seenIds = {};
        mailCache.forEach(function (m) { seenIds[m.id] = 1; });
        document.title = mailCache.length
          ? "(" + mailCache.length + ") PostNest Mail" : "PostNest Mail — free temporary email";
        renderInbox();
      })
      .catch(function () { /* keep old list on transient errors */ });
  }
  var mailDetailCache = {};
  function openMail(id) {
    // Open instantly with what we already know; body fills in when it arrives.
    var known = mailCache.filter(function (x) { return x.id === id; })[0] || {};
    document.getElementById("readerSubject").textContent = known.subject || "(no subject)";
    document.getElementById("readerMeta").textContent = "From: " + (known.sender || "unknown");
    document.getElementById("readerExtras").innerHTML = "";
    document.getElementById("readerBody").innerHTML =
      '<div class="reader-text">Loading…</div>';
    readerCard.classList.remove("hidden");
    inboxCard.classList.add("hidden");
    var cached = mailDetailCache[id];
    var request = cached ? Promise.resolve(cached)
      : fetch("/api/mail?html=1&id=" + encodeURIComponent(id), { headers: authHeaders() })
          .then(function (r) { return r.json(); })
          .then(function (m) { if (m && !m.error) mailDetailCache[id] = m; return m; });
    request
      .then(function (m) {
        if (!m || m.error) { toast("Mail not found"); return; }
        currentId = m.id;
        document.getElementById("readerSubject").textContent = m.subject || "(no subject)";
        document.getElementById("readerMeta").textContent =
          "From: " + (m.sender || "unknown") + "  ·  " + new Date(m.created_at).toLocaleString();
        var extras = document.getElementById("readerExtras");
        extras.innerHTML = "";
        var codeMatch = /\b(\d{4,8})\b/.exec((m.subject || "") + " " + (m.body_text || ""));
        if (codeMatch && /code|otp|verif|pin/i.test((m.subject || "") + " " + (m.body_text || ""))) {
          var chip = document.createElement("button");
          chip.type = "button"; chip.className = "ghost"; chip.style.marginBottom = "12px";
          chip.textContent = "📋 Copy code: " + codeMatch[1];
          chip.addEventListener("click", function () { copyText(codeMatch[1], "Code copied!"); });
          extras.appendChild(chip);
        }
        if (m.verify_url) {
          var vchip = document.createElement("a");
          vchip.href = m.verify_url; vchip.target = "_blank";
          vchip.rel = "noopener noreferrer";
          vchip.style.cssText = "display:inline-block;margin:0 8px 12px 0;padding:10px 16px;" +
            "border-radius:12px;background:#164e63;color:#a5f3fc;text-decoration:none;font-weight:600";
          var vhost = m.verify_url;
          try { vhost = new URL(m.verify_url).hostname; } catch (e) {}
          vchip.textContent = "🔗 Open verification link (" + vhost + ")";
          extras.appendChild(vchip);
        }
        if (m.attachments && m.attachments.length) {
          var att = document.createElement("p");
          att.className = "hint"; att.style.margin = "0 0 12px";
          att.textContent = "📎 Attachments (not stored): " + m.attachments.join(", ");
          extras.appendChild(att);
        }
        var body = document.getElementById("readerBody");
        body.innerHTML = "";
        if (m.body_html) {
          var frame = document.createElement("iframe");
          frame.className = "mail-frame";
          frame.setAttribute("sandbox", "allow-popups allow-popups-to-escape-sandbox");
          var blockedHtml = m.body_html
            .replace(/<img([^>]*?)\ssrc\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '<img$1 data-blocked-src=$2')
            .replace(/\ssrcset\s*=\s*("[^"]*"|'[^']*')/gi, ' data-blocked-srcset=$1')
            .replace(/url\(\s*['"]?https?:[^)]+\)/gi, 'url()');
          frame.srcdoc = blockedHtml;
          if (blockedHtml !== m.body_html) {
            var loadBtn = document.createElement("button");
            loadBtn.type = "button"; loadBtn.className = "ghost"; loadBtn.style.marginBottom = "12px";
            loadBtn.textContent = "🖼 Remote images blocked — Load images";
            loadBtn.addEventListener("click", function () {
              frame.srcdoc = m.body_html; loadBtn.remove();
            });
            extras.appendChild(loadBtn);
          }
          body.appendChild(frame);
        } else {
          var pre = document.createElement("div");
          pre.className = "reader-text";
          pre.textContent = m.body_text || "(empty message)";
          body.appendChild(pre);
        }

      })
      .catch(function () { toast("Could not load mail"); });
  }
  function closeReader() {
    currentId = null;
    readerCard.classList.add("hidden");
    inboxCard.classList.remove("hidden");
  }
  function paintAuth() {
    var bar = document.getElementById("authBar");
    if (me.user) {
      bar.innerHTML = "<span>Signed in as <b>" + esc(me.user.email || me.user.name || "") +
        '</b></span><button id="logoutBtn" class="ghost" type="button">Logout</button>';
      document.getElementById("logoutBtn").addEventListener("click", function () {
        fetch("/auth/logout", { method: "POST" }).then(function () {
          me = { user: null, addresses: [] };
          paintAuth(); paintMy(); paintCode();
          toast("Logged out");
        });
      });
    } else {
      bar.innerHTML = '<a href="https://postnest.cc.cd/auth/google"><button type="button">Sign in with Google</button></a>' +
        "<span>to keep your addresses for life</span>";
    }
  }
  function paintMy() {
    var card = document.getElementById("myCard");
    var box = document.getElementById("myList");
    if (!me.user) { card.classList.add("hidden"); box.innerHTML = ""; return; }
    card.classList.remove("hidden");
    var limit = me.limit || 30;
    document.getElementById("myUsage").textContent =
      "· " + me.addresses.length + " / " + limit + " addresses" +
      (me.addresses.length >= limit ? " — limit reached" : "");
    if (!me.addresses.length) {
      box.innerHTML = '';
      return;
    }
    box.innerHTML = me.addresses.map(function (a) {
      return '<div class="history-item"><label style="display:flex;gap:10px;align-items:center">' +
        '<input type="checkbox" class="my-check" data-addr="' + esc(a.address) + '" style="width:18px;height:18px">' +
        '<span><span class="h-addr">' + esc(a.address) + '</span><br>' +
        '<span class="h-time">Lifetime address</span></span></label>' +
        '<span><button type="button" class="ghost" data-open="' + esc(a.address) + '">Open inbox</button> ' +
        '<button type="button" class="danger" data-delete="' + esc(a.address) + '">Delete</button></span></div>';
    }).join("");
    bulkBar("myBulk", ".my-check");
    box.querySelectorAll("[data-delete]").forEach(function (b) {
      b.addEventListener("click", function () { deleteAddresses([b.getAttribute("data-delete")]); });
    });
    box.querySelectorAll("[data-open]").forEach(function (b) {
      b.addEventListener("click", function () {
        setAddress(b.getAttribute("data-open"), loadCodes()[b.getAttribute("data-open")] || "");
      });
    });
  }
  var migrated = false;
  function refreshMe() {
    return fetch("/api/me").then(function (r) { return r.json(); })
      .then(function (data) {
        me = data || { user: null, addresses: [] };
        paintAuth(); paintMy(); paintCode();
        // Google sync: attach this browser's saved guest addresses to the account.
        if (me.user && !migrated) {
          migrated = true;
          var owned = {};
          me.addresses.forEach(function (a) { owned[a.address] = 1; });
          var pending = loadHistory().filter(function (h) {
            return !owned[h.address] && loadCodes()[h.address];
          });
          if (pending.length) {
            Promise.all(pending.map(function (h) {
              return fetch("/api/restore", {
                method: "POST", headers: { "content-type": "application/json" },
                body: JSON.stringify({ address: h.address, code: loadCodes()[h.address] }),
              }).catch(function () {});
            })).then(function () {
              toast("Your saved addresses are now synced to your account");
              migrated = true;
              fetch("/api/me").then(function (r) { return r.json(); })
                .then(function (d) { me = d; paintAuth(); paintMy(); paintCode(); })
                .catch(function () {});
            });
          }
        }
      })
      .catch(function () {});
  }

  document.getElementById("qrBtn").addEventListener("click", function () {
    if (address && code) copyText(address + " | " + code, "Email + restore code copied!");
    else if (address) copyText(address, "Address copied!");
  });
  document.getElementById("copyBtn").addEventListener("click", function () {
    copyText(address, "Address copied — saved to your email list");
    if (address) {
      try {
        var hist = loadHistory().filter(function (h) { return h.address !== address; });
        hist.unshift({ address: address, at: Date.now() });
        localStorage.setItem("postnest-history", JSON.stringify(hist.slice(0, 30)));
      } catch (e) {}
      if (code) saveCode(address, code);
      renderHistory();
    }
  });
  document.getElementById("codeToggle").addEventListener("click", function () {
    codeShown = !codeShown; paintCode();
  });
  document.getElementById("codeCopy").addEventListener("click", function () {
    if (code) copyText(code, "Secret code copied!");
    else toast("No secret code for this address");
  });
  document.getElementById("newBtn").addEventListener("click", newAddress);
  var segButtons = document.querySelectorAll("#genderSeg button");
  function paintGender() {
    segButtons.forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-gender") === gender);
    });
  }
  segButtons.forEach(function (b) {
    b.addEventListener("click", function () {
      gender = b.getAttribute("data-gender");
      try { localStorage.setItem("postnest-gender", gender); } catch (e) {}
      paintGender();
      toast(gender === "male" ? "Male names selected — tap New address"
        : gender === "female" ? "Female names selected — tap New address"
        : "Both selected — tap New address");
    });
  });
  paintGender();
  var domainSelect = document.getElementById("domainSelect");
  domainSelect.value = domain;
  domainSelect.addEventListener("change", function () {
    domain = domainSelect.value;
    
    toast("@" + domain + " selected — tap New address");
  });
  document.getElementById("customBtn").addEventListener("click", function () {
    var input = document.getElementById("customInput");
    var name = input.value.trim().toLowerCase().replace(/@.*$/, "");
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) {
      toast("Use letters, numbers, dots or dashes"); return;
    }
    claim({ custom: name, domain: domain }).then(function (res) {
      if (res.status === 200) {
        input.value = "";
        setAddress(res.data.address, res.data.code || loadCodes()[res.data.address] || "");
        toast(res.data.alreadyOwned ? "That address is already yours"
          : "Address claimed — save your secret code");
        refreshMe();
      } else if (res.data && res.data.error === "limit_reached") {
        toast("You already have 30 addresses — that is the per-account limit");
        refreshMe();
      } else if (res.status === 409) {
        toast("That name is already taken — restore it with its secret code if it is yours");
      } else toast("Could not claim that name");
    }).catch(function () { toast("Could not claim that name"); });
  });
  function autoCaptureRestore(text) {
    var emailMatch = /[a-z0-9._-]+@[a-z0-9.-]+\.[a-z]{2,}/i.exec(text || "");
    var codeMatch = /PN-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}(?:-[A-Za-z0-9]{4})?/.exec(text || "");
    if (emailMatch) document.getElementById("restoreInput").value = emailMatch[0].toLowerCase();
    if (codeMatch) document.getElementById("restoreCode").value = codeMatch[0];
    if (emailMatch && codeMatch) toast("Email + code captured — tap Restore inbox");
  }
  ["restoreInput", "restoreCode"].forEach(function (id) {
    var el = document.getElementById(id);
    el.addEventListener("paste", function (e) {
      var text = (e.clipboardData || window.clipboardData).getData("text");
      if (text && /PN-/.test(text)) { e.preventDefault(); autoCaptureRestore(text); }
    });
    el.addEventListener("input", function () {
      if (/PN-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}(?:-[A-Za-z0-9]{4})?/.test(el.value) && el.value.indexOf("@") > -1) {
        autoCaptureRestore(el.value);
      }
    });
  });
  document.getElementById("restoreBtn").addEventListener("click", function () {
    var value = document.getElementById("restoreInput").value.trim().toLowerCase();
    var restoreCode = document.getElementById("restoreCode").value.trim();
    if (value && value.indexOf("@") === -1) value = value + "@" + domain;
    if (!/^[a-z0-9][a-z0-9._-]{0,63}@[a-z0-9.-]+\.[a-z]{2,}$/.test(value) || !restoreCode) {
      toast("Enter the address and its secret code"); return;
    }
    fetch("/api/restore", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ address: value, code: restoreCode }),
    }).then(function (r) { return r.json().then(function (d) { return { status: r.status, data: d }; }); })
      .then(function (res) {
        if (res.status === 200 && res.data.ok) {
          document.getElementById("restoreInput").value = "";
          document.getElementById("restoreCode").value = "";
          setAddress(value, restoreCode);
          toast(res.data.lifetime ? "Email restored — now a lifetime address" : "Email restored");
          refreshMe();
        } else if (res.data && res.data.error === "limit_reached") {
          toast("Your account already has 30 addresses, so this one cannot be added");
          refreshMe();
        } else toast("Restore failed — check the address and secret code");
      })
      .catch(function () { toast("Restore failed — check the address and secret code"); });
  });
  document.getElementById("refreshBtn").addEventListener("click", function () { locked = false; countdown = 5; loadInbox(); });
  document.getElementById("searchInput").addEventListener("input", renderInbox);
  document.getElementById("notifyBtn").addEventListener("click", function () {
    if (!window.Notification) { toast("Notifications not supported here"); return; }
    Notification.requestPermission().then(function (perm) {
      toast(perm === "granted" ? "New-mail notifications on" : "Notifications blocked");
    });
  });
  document.getElementById("backBtn").addEventListener("click", function () { closeReader(); loadInbox(); });
  document.getElementById("deleteBtn").addEventListener("click", function () {
    if (!currentId) return;
    fetch("/api/mail?id=" + encodeURIComponent(currentId),
      { method: "DELETE", headers: authHeaders() })
      .then(function () { toast("Deleted"); closeReader(); loadInbox(); })
      .catch(function () { toast("Delete failed"); });
  });

  refreshMe().then(function () {
    var saved = null;
    try { saved = localStorage.getItem("postnest-address"); } catch (e) {}
    if (saved && DOMAINS.some(function (d) { return saved.endsWith("@" + d); }) &&
        (loadCodes()[saved] || isOwned(saved))) {
      setAddress(saved, loadCodes()[saved] || "");
    } else if (me.user && me.addresses.length) {
      setAddress(me.addresses[0].address, loadCodes()[me.addresses[0].address] || "");
    } else {
      newAddress();
    }
  });

  var countdown = 5;
  var pollStartedAt = Date.now();
  function nextPollDelay() {
    var mins = (Date.now() - pollStartedAt) / 60000;
    return mins < 2 ? 5 : mins < 10 ? 15 : 30;
  }
  function paintCountdown() {
    var el = document.getElementById("refreshCountdown");
    if (el) el.textContent = "Auto-refresh in " + countdown + "s";
  }
  paintCountdown();
  setInterval(function () {
    if (document.hidden) return;
    countdown--;
    if (countdown <= 0) {
      countdown = nextPollDelay();
      if (readerCard.classList.contains("hidden")) loadInbox();
    }
    paintCountdown();
  }, 1000);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) { pollStartedAt = Date.now(); countdown = 5; paintCountdown(); loadInbox(); }
  });
})();
</script>
</body>
</html>`;

export default {
  async email(message, env, ctx) {
    ctx.waitUntil(handleEmail(message, env));
  },

  async fetch(request, env, ctx) {
    try {
      return withSecurity(await handleFetch(request, env));
    } catch (err) {
      console.error("fetch handler error:", err && err.message ? err.message : err);
      return json({ error: "internal error" }, 500);
    }
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      (async () => {
        await ensureTables(env);
        const now = Date.now();
        // Guest/unclaimed mail older than 7 days; account mail is kept.
        await env.DB.prepare(
          "DELETE FROM mails WHERE created_at < ? AND address NOT IN " +
            "(SELECT address FROM addresses WHERE user_id IS NOT NULL)",
        ).bind(now - RETENTION_MS).run();
        // Release inactive guest address names after 30 days.
        await env.DB.prepare(
          "DELETE FROM addresses WHERE user_id IS NULL AND " +
            "COALESCE(last_used_at, created_at, 0) < ?",
        ).bind(now - GUEST_ADDRESS_RETENTION_MS).run();
        await env.DB.prepare("DELETE FROM rate_limits WHERE window_start < ?")
          .bind(now - 86400000).run();
        await env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?")
          .bind(now).run();
      })(),
    );
  },
};
