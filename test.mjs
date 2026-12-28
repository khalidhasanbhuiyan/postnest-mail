// Local tests for the PostNest MIME parser + API validation.
// Run: node test.mjs   (no network, no credentials)
import assert from "node:assert";
import worker, { parseEmail, decodeEncodedWords } from "./worker.js";
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";

// Real SQLite behind the D1 prepare/bind/run/all/first surface.
function makeEnv(extra = {}) {
  const db = new DatabaseSync(":memory:");
  const DB = {
    prepare(sql) {
      return {
        args: [],
        bind(...args) { this.args = args; return this; },
        async run() { db.prepare(sql).run(...this.args); return { success: true }; },
        async all() { return { results: db.prepare(sql).all(...this.args) }; },
        async first() { return db.prepare(sql).get(...this.args) || null; },
      };
    },
  };
  return { env: { DB, ...extra }, db };
}
const sha256 = (t) => createHash("sha256").update(t).digest("hex");

const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

// 1) Multipart/alternative: encoded-word subject/from, base64 text, QP html.
const subject = "Your code is 482913 ✓";
const fromName = "PostNest Team";
const textBody = "Hello!\nYour verification code is 482913.\n— PostNest";
const rawMultipart = [
  `From: =?UTF-8?B?${b64(fromName)}?= <no-reply@example.com>`,
  "To: happynest123@postnest.cc.cd",
  `Subject: =?UTF-8?B?${b64(subject)}?=`,
  "Date: Sun, 27 Dec 2026 16:20:00 +0600",
  "MIME-Version: 1.0",
  'Content-Type: multipart/alternative; boundary="BOUNDARY42"',
  "",
  "preamble ignored",
  "--BOUNDARY42",
  'Content-Type: text/plain; charset="utf-8"',
  "Content-Transfer-Encoding: base64",
  "",
  b64(textBody),
  "--BOUNDARY42",
  'Content-Type: text/html; charset="utf-8"',
  "Content-Transfer-Encoding: quoted-printable",
  "",
  "<p>Hello! Code: <b>482913</b> =E2=9C=93</p>",
  "--BOUNDARY42--",
  "",
].join("\r\n");

const parsed = parseEmail(rawMultipart);
assert.equal(parsed.subject, subject, "subject decoded");
assert.equal(parsed.from, `${fromName} <no-reply@example.com>`, "from decoded");
assert.equal(parsed.text, textBody, "base64 text extracted");
assert.ok(parsed.html.includes("<b>482913</b>"), "html extracted");
assert.ok(parsed.html.includes("✓"), "quoted-printable utf-8 decoded");
console.log("ok 1 multipart base64/QP + encoded-word headers");

// 2) Single-part quoted-printable with soft breaks + Q-encoded subject.
const rawQp = [
  "From: sender@example.org",
  "Subject: =?UTF-8?Q?Hello_World?=",
  "Content-Type: text/plain; charset=utf-8",
  "Content-Transfer-Encoding: quoted-printable",
  "",
  "Line one is long and contin=",
  "ues here. Price: =E2=82=AC5",
].join("\n");
const parsedQp = parseEmail(rawQp);
assert.equal(parsedQp.subject, "Hello World");
assert.ok(parsedQp.text.includes("continues here"), "soft break joined");
assert.ok(parsedQp.text.includes("€5"), "qp euro decoded");
console.log("ok 2 quoted-printable single part");

// 3) Nested multipart/mixed with attachment (attachment must be skipped).
const rawMixed = [
  "From: a@b.com",
  "Subject: with attachment",
  'Content-Type: multipart/mixed; boundary="OUTER"',
  "",
  "--OUTER",
  'Content-Type: multipart/alternative; boundary="INNER"',
  "",
  "--INNER",
  "Content-Type: text/plain; charset=utf-8",
  "",
  "plain nested body",
  "--INNER--",
  "--OUTER",
  "Content-Type: application/octet-stream",
  "Content-Disposition: attachment; filename=x.bin",
  "Content-Transfer-Encoding: base64",
  "",
  b64("binaryjunk"),
  "--OUTER--",
].join("\r\n");
const parsedMixed = parseEmail(rawMixed);
assert.equal(parsedMixed.text.trim(), "plain nested body");
assert.equal(parsedMixed.html, "");
console.log("ok 3 nested multipart, attachment skipped");

// 4) Malformed mail never throws.
for (const junk of ["", "garbage with no headers", "Subject: x", "\x00\x01\x02 binary", null, undefined]) {
  const p = parseEmail(junk);
  assert.equal(typeof p.subject, "string");
  assert.equal(typeof p.text, "string");
}
assert.equal(decodeEncodedWords("plain subject"), "plain subject");
console.log("ok 4 malformed mail does not throw");

// 5) Fetch handler: UI serves, API validates address domain.
const { env: mockEnv, db } = makeEnv();
const ui = await worker.fetch(new Request("https://postnest.cc.cd/"), mockEnv, {});
assert.equal(ui.status, 200);
const uiText = await ui.text();
assert.ok(uiText.includes("PostNest"), "UI contains brand");
assert.ok(uiText.includes("© 2026 Khalid Hasan. All rights reserved."), "copyright footer");
assert.ok(uiText.includes("Restore"), "UI has restore");
assert.ok(uiText.includes("Secret code"), "UI has secret code row");
assert.ok(uiText.includes('sandbox'), "UI uses sandboxed iframe for HTML mail");

const bad = await worker.fetch(
  new Request("https://postnest.cc.cd/api/mails?address=evil@gmail.com"), mockEnv, {});
assert.equal(bad.status, 400, "foreign domain rejected");

const unclaimed = await worker.fetch(
  new Request("https://postnest.cc.cd/api/mails?address=test@postnest.cc.cd"), mockEnv, {});
assert.equal(unclaimed.status, 403, "unclaimed inbox locked");
assert.equal((await unclaimed.json()).error, "unclaimed");
console.log("ok 5 fetch UI + API validation + unclaimed lock");

// 6) Claim + secret code protection + restore.
const claimRes = await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ custom: "claimtest" }),
}), mockEnv, {});
assert.equal(claimRes.status, 200);
const claim = await claimRes.json();
assert.equal(claim.address, "claimtest@postnest.cc.cd");
assert.match(claim.code, /^PN-[A-Za-z2-9]{4}-[A-Za-z2-9]{4}-[A-Za-z2-9]{4}$/, "code format");
assert.equal(claim.lifetime, false, "guest claim not lifetime");
// Only the hash is stored.
const storedRow = db.prepare("SELECT code_hash FROM addresses WHERE address = ?")
  .get("claimtest@postnest.cc.cd");
assert.equal(storedRow.code_hash, sha256(claim.code), "code stored hashed");

const dup = await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ custom: "claimtest" }),
}), mockEnv, {});
assert.equal(dup.status, 409, "duplicate custom claim conflicts");

const randomClaim = await (await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ gender: "female" }),
}), mockEnv, {})).json();
assert.ok(randomClaim.address.endsWith("@postnest.cc.cd"), "random claim works");
assert.match(randomClaim.code, /^PN-/, "random claim has code");

const noCode = await worker.fetch(
  new Request("https://postnest.cc.cd/api/mails?address=claimtest@postnest.cc.cd"), mockEnv, {});
assert.equal(noCode.status, 403, "no code -> 403");
const wrongCode = await worker.fetch(new Request(
  "https://postnest.cc.cd/api/mails?address=claimtest@postnest.cc.cd",
  { headers: { "x-secret-code": "PN-XXXX-XXXX" } }), mockEnv, {});
assert.equal(wrongCode.status, 403, "wrong code -> 403");
const rightCode = await worker.fetch(new Request(
  "https://postnest.cc.cd/api/mails?address=claimtest@postnest.cc.cd",
  { headers: { "x-secret-code": claim.code } }), mockEnv, {});
assert.equal(rightCode.status, 200, "right code -> 200");
assert.deepEqual((await rightCode.json()).mails, []);

const badRestore = await worker.fetch(new Request("https://postnest.cc.cd/api/restore", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ address: "claimtest@postnest.cc.cd", code: "PN-XXXX-XXXX" }),
}), mockEnv, {});
assert.equal(badRestore.status, 403, "bad restore rejected");
const goodRestore = await worker.fetch(new Request("https://postnest.cc.cd/api/restore", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ address: "claimtest@postnest.cc.cd", code: claim.code }),
}), mockEnv, {});
assert.equal(goodRestore.status, 200);
assert.equal((await goodRestore.json()).ok, true);
console.log("ok 6 claim + code verify + restore");

// 7) /api/me unauthenticated; Google login degrades without env secrets.
const meAnon = await (await worker.fetch(
  new Request("https://postnest.cc.cd/api/me"), mockEnv, {})).json();
assert.deepEqual(meAnon, { user: null, addresses: [], limit: 30 });
const googlePage = await worker.fetch(
  new Request("https://postnest.cc.cd/auth/google"), mockEnv, {});
assert.equal(googlePage.status, 200);
assert.ok((await googlePage.text()).includes("being set up"), "graceful no-secrets page");
const privacy = await worker.fetch(new Request("https://postnest.cc.cd/privacy"), mockEnv, {});
assert.equal(privacy.status, 200);
assert.ok((await privacy.text()).includes("Khalid Hasan"));
console.log("ok 7 me anonymous + google graceful + privacy");

// 8) Session user: restore attaches to account (lifetime), inbox via cookie.
db.prepare("INSERT INTO users (id, google_sub, email, name, created_at) VALUES (?, ?, ?, ?, ?)")
  .run("user-1", "sub-1", "owner@example.com", "Owner", Date.now());
db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
  .run(sha256("test-session-token"), "user-1", Date.now() + 86400000);
const cookie = { cookie: "pn_session=test-session-token" };
const attach = await worker.fetch(new Request("https://postnest.cc.cd/api/restore", {
  method: "POST", headers: { "content-type": "application/json", ...cookie },
  body: JSON.stringify({ address: "claimtest@postnest.cc.cd", code: claim.code }),
}), mockEnv, {});
assert.equal((await attach.json()).lifetime, true, "restore attaches to account");
const me = await (await worker.fetch(
  new Request("https://postnest.cc.cd/api/me", { headers: cookie }), mockEnv, {})).json();
assert.equal(me.user.email, "owner@example.com");
assert.equal(me.addresses.length, 1);
assert.equal(me.addresses[0].address, "claimtest@postnest.cc.cd");
const cookieInbox = await worker.fetch(new Request(
  "https://postnest.cc.cd/api/mails?address=claimtest@postnest.cc.cd",
  { headers: cookie }), mockEnv, {});
assert.equal(cookieInbox.status, 200, "owner session opens inbox without code");
console.log("ok 8 session attach-to-account + me + cookie inbox");

// 8b) 30-address-per-account limit: 31st claim / restore-attach rejected,
//     already-owned restore and guest claiming still work.
for (let i = 0; i < 29; i++) {
  db.prepare("INSERT INTO addresses (address, code_hash, user_id, created_at, last_used_at) VALUES (?, ?, ?, ?, ?)")
    .run(`seed${i}@postnest.cc.cd`, sha256("PN-SEED-SEED"), "user-1", Date.now(), Date.now());
}
const overRandom = await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json", ...cookie },
  body: JSON.stringify({ gender: "both" }),
}), mockEnv, {});
assert.equal(overRandom.status, 403, "31st random claim rejected");
assert.equal((await overRandom.json()).error, "limit_reached");
const overCustom = await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json", ...cookie },
  body: JSON.stringify({ custom: "onemore" }),
}), mockEnv, {});
assert.equal(overCustom.status, 403, "31st custom claim rejected");
const guestClaim = await (await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ custom: "guestextra" }),
}), mockEnv, {})).json();
assert.ok(guestClaim.code, "guest claiming unchanged at account limit");
const overAttach = await worker.fetch(new Request("https://postnest.cc.cd/api/restore", {
  method: "POST", headers: { "content-type": "application/json", ...cookie },
  body: JSON.stringify({ address: "guestextra@postnest.cc.cd", code: guestClaim.code }),
}), mockEnv, {});
assert.equal(overAttach.status, 403, "restore-attach beyond limit rejected");
assert.equal((await overAttach.json()).error, "limit_reached");
const ownRestore = await worker.fetch(new Request("https://postnest.cc.cd/api/restore", {
  method: "POST", headers: { "content-type": "application/json", ...cookie },
  body: JSON.stringify({ address: "claimtest@postnest.cc.cd", code: claim.code }),
}), mockEnv, {});
assert.equal(ownRestore.status, 200, "already-owned restore still works at limit");
const ownReclaim = await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json", ...cookie },
  body: JSON.stringify({ custom: "claimtest" }),
}), mockEnv, {});
assert.equal(ownReclaim.status, 200, "already-owned re-claim still works at limit");
const meFull = await (await worker.fetch(
  new Request("https://postnest.cc.cd/api/me", { headers: cookie }), mockEnv, {})).json();
assert.equal(meFull.count, 30);
assert.equal(meFull.limit, 30);
console.log("ok 8b 30-address-per-account limit");

// 9) Email handler stores gzip body; reading it back decompresses.
let waited = null;
const ctx = { waitUntil(p) { waited = p; } };
await worker.email(
  { to: "ClaimTest@PostNest.CC.CD", from: "no-reply@example.com",
    raw: new Response(rawMultipart).body },
  mockEnv, ctx,
);
await waited;
const mailRow = db.prepare("SELECT * FROM mails WHERE address = ?").get("claimtest@postnest.cc.cd");
assert.ok(mailRow, "mail stored");
assert.equal(mailRow.subject, subject);
assert.ok(mailRow.body_text_gz && mailRow.body_text_gz.length > 0, "body gzipped");
assert.equal(mailRow.body_text, "", "plain body empty when gzipped");
const list = await (await worker.fetch(new Request(
  "https://postnest.cc.cd/api/mails?address=claimtest@postnest.cc.cd",
  { headers: { "x-secret-code": claim.code } }), mockEnv, {})).json();
assert.equal(list.mails.length, 1);
const full = await (await worker.fetch(new Request(
  "https://postnest.cc.cd/api/mail?id=" + list.mails[0].id,
  { headers: { "x-secret-code": claim.code } }), mockEnv, {})).json();
assert.ok(full.body_text.includes("482913"), "gzip body round-trips");
assert.equal(full.has_html, true, "has_html flag");
const fullHtml = await (await worker.fetch(new Request(
  "https://postnest.cc.cd/api/mail?html=1&id=" + list.mails[0].id,
  { headers: { "x-secret-code": claim.code } }), mockEnv, {})).json();
assert.ok(fullHtml.body_html.includes("482913"), "gzip html round-trips");
console.log("ok 9 email gzip store + decompress read");

// 10) Scheduled cleanup: guest old mail deleted, account mail kept,
//     inactive guest address released, expired session removed.
const now = Date.now();
db.prepare("INSERT INTO mails (id, address, sender, subject, body_text, body_html, created_at) VALUES (?, ?, '', '', '', '', ?)")
  .run("old-guest", "guestold@postnest.cc.cd", now - 8 * 86400000);
db.prepare("INSERT INTO mails (id, address, sender, subject, body_text, body_html, created_at) VALUES (?, ?, '', '', '', '', ?)")
  .run("old-account", "claimtest@postnest.cc.cd", now - 8 * 86400000);
db.prepare("INSERT INTO addresses (address, code_hash, user_id, created_at, last_used_at) VALUES (?, ?, NULL, ?, ?)")
  .run("guestold@postnest.cc.cd", "x", now - 40 * 86400000, now - 40 * 86400000);
db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
  .run("expired-hash", "user-1", now - 1000);
await worker.scheduled({}, mockEnv, ctx);
await waited;
assert.equal(db.prepare("SELECT COUNT(*) c FROM mails WHERE id = 'old-guest'").get().c, 0,
  "guest old mail deleted");
assert.equal(db.prepare("SELECT COUNT(*) c FROM mails WHERE id = 'old-account'").get().c, 1,
  "account old mail kept");
assert.equal(db.prepare("SELECT COUNT(*) c FROM addresses WHERE address = 'guestold@postnest.cc.cd'").get().c, 0,
  "inactive guest address released");
assert.equal(db.prepare("SELECT COUNT(*) c FROM addresses WHERE address = 'claimtest@postnest.cc.cd'").get().c, 1,
  "account address kept");
assert.equal(db.prepare("SELECT COUNT(*) c FROM sessions WHERE token_hash = 'expired-hash'").get().c, 0,
  "expired session removed");
console.log("ok 10 cleanup keeps account mail, deletes guest mail/address/session");

// 11) Multi-domain: claim/restore/inbox/email across all three domains.
const health = await (await worker.fetch(
  new Request("https://postnest.cc.cd/api/health"), mockEnv, {})).json();
assert.deepEqual(health.domains,
  ["postnest.cc.cd", "inboxnest.cc.cd", "postinbox.cc.cd", "postnest.kz.ci", "inboxnest.pvf.cc", "postinbox.xyz.ci"], "health lists domains");
assert.ok(uiText.includes('id="domainSelect"'), "UI has domain selector");
assert.ok(uiText.includes("@inboxnest.cc.cd") && uiText.includes("@postinbox.cc.cd"),
  "UI selector lists new domains");

const inboxClaimRes = await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ custom: "multitest", domain: "inboxnest.cc.cd" }),
}), mockEnv, {});
assert.equal(inboxClaimRes.status, 200);
const inboxClaim = await inboxClaimRes.json();
assert.equal(inboxClaim.address, "multitest@inboxnest.cc.cd");
assert.match(inboxClaim.code, /^PN-/);

const postRandom = await (await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ gender: "male", domain: "postinbox.cc.cd" }),
}), mockEnv, {})).json();
assert.ok(postRandom.address.endsWith("@postinbox.cc.cd"), "random claim on postinbox");

const unknownDomain = await worker.fetch(new Request("https://postnest.cc.cd/api/address", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ custom: "nope", domain: "evil.example.com" }),
}), mockEnv, {});
assert.equal(unknownDomain.status, 400, "unknown domain rejected");

const inboxList = await worker.fetch(new Request(
  "https://inboxnest.cc.cd/api/mails?address=multitest@inboxnest.cc.cd",
  { headers: { "x-secret-code": inboxClaim.code } }), mockEnv, {});
assert.equal(inboxList.status, 200, "inbox opens on second domain with code");

const inboxRestore = await worker.fetch(new Request("https://postnest.cc.cd/api/restore", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ address: "multitest@inboxnest.cc.cd", code: inboxClaim.code }),
}), mockEnv, {});
assert.equal(inboxRestore.status, 200, "restore works across domains");

await worker.email(
  { to: "MultiTest@InboxNest.CC.CD", from: "no-reply@example.com",
    raw: new Response(rawMultipart).body },
  mockEnv, ctx,
);
await waited;
assert.ok(db.prepare("SELECT id FROM mails WHERE address = ?")
  .get("multitest@inboxnest.cc.cd"), "email handler accepts inboxnest mail");
await worker.email(
  { to: postRandom.address, from: "no-reply@example.com",
    raw: new Response(rawMultipart).body },
  mockEnv, ctx,
);
await waited;
assert.ok(db.prepare("SELECT id FROM mails WHERE address = ?")
  .get(postRandom.address), "email handler accepts postinbox mail");
await worker.email(
  { to: "someone@gmail.com", from: "no-reply@example.com",
    raw: new Response(rawMultipart).body },
  mockEnv, ctx,
);
await waited;
assert.equal(db.prepare("SELECT COUNT(*) c FROM mails WHERE address = 'someone@gmail.com'")
  .get().c, 0, "email handler ignores foreign domains");

const oauthRedirect = await worker.fetch(
  new Request("https://inboxnest.cc.cd/auth/google"), mockEnv, {});
assert.equal(oauthRedirect.status, 302, "sign-in from other domain redirects");
assert.equal(oauthRedirect.headers.get("location"),
  "https://postnest.cc.cd/auth/google", "sign-in goes to primary domain");
console.log("ok 11 multi-domain claim/restore/inbox/email + oauth primary redirect");

// UI inline script must parse (a broken escape once killed the whole page).
{
  const res = await worker.fetch(new Request("https://postnest.cc.cd/"), mockEnv, {});
  const html = await res.text();
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
  assert.ok(scripts.length >= 1, "UI script present");
  for (const code of scripts) new Function(code); // throws on syntax error
  assert.ok(html.includes("Sign in with Google"), "Google button in initial HTML");
  console.log("ok 12 UI script parses + instant Google button");
}

console.log("\nAll PostNest tests passed.");
