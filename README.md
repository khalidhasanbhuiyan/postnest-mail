<p align="center"><img src="logo.png" width="120" alt="postnest-mail logo"></p>

# PostNest Mail — Free Temporary Email & Temp Mail

Free temporary email (temp mail / disposable inbox) with a secret code for every inbox — no sign-up needed to
start, and a Google account if you want your addresses to stay yours for life.

**Live:** https://postnest.cc.cd

## Features

- **Three domains** — create addresses on `@postnest.cc.cd`,
  `@inboxnest.cc.cd`, or `@postinbox.cc.cd` and switch between them in the UI.
- **Real-looking names** — generated addresses look like real people
  (e.g. `tanvir.hasan@postnest.cc.cd`), with a **Male / Female / Both**
  selector. Changing the selector never regenerates your current address;
  it applies when you tap **New address**. Custom names are supported too.
- **Secret-code restore** — every address gets a `PN-XXXX-XXXX` secret code
  (hidden until you tap Show). The inbox only opens with the code or with the
  owning account session, so knowing an address is not enough to read its
  mail. Restore an inbox on any device with address + code.
- **Google login** — sign in with Google and every address you claim is saved
  to your account, up to **30 addresses per account**.
- **Guest vs. account lifetime** — guest addresses work with just the secret
  code, but their mail is deleted after **7 days**. Addresses claimed while
  signed in belong to your account for life and their mail is kept.
- **Compressed storage** — mail bodies are gzip-compressed before being stored,
  so the free database holds several times more mail.
- **Minimal, professional UI** — dark navy/cyan, no clutter, auto-refreshing
  inbox, sandboxed HTML mail rendering, copy buttons everywhere they help.
- **Receive-only** — PostNest receives mail; it does not send.

## Architecture

One zero-dependency Cloudflare Worker (`worker.js`) does everything:

- **Cloudflare Email Routing** catch-all rules on each domain deliver incoming
  mail to the Worker's `email()` handler, which parses raw MIME by hand
  (multipart, base64 / quoted-printable, RFC 2047 encoded-words, HTML-to-text
  fallback; attachments are skipped).
- **Cloudflare D1** (SQLite) stores addresses, hashed secret codes, users,
  sessions, and gzip-compressed mail. Secret codes and session tokens are
  stored only as SHA-256 hashes.
- The same Worker serves the single-page UI, the JSON API
  (`/api/address`, `/api/restore`, `/api/mails`, `/api/mail`, `/api/me`,
  `/api/health`), Google OAuth (`/auth/google`), and `/privacy` + `/terms`.
- A daily cron trigger deletes guest mail older than 7 days, releases inactive
  guest addresses, and removes expired sessions.

No npm dependencies, no build step.

## Self-hosting

You need a domain you control and a free Cloudflare account.

1. **Get a domain** and add it as a zone on Cloudflare (Free plan). Point the
   domain's nameservers at the pair Cloudflare assigns. (The live site uses
   free subdomains; any domain whose DNS Cloudflare can host works. For extra
   domains, repeat and add them to `DOMAINS` in `worker.js` and to the routes
   in `wrangler.toml`.)
2. **Create the database:**
   ```bash
   npx wrangler d1 create postnest-mail
   ```
   Put the returned database ID into `wrangler.toml`
   (replace `YOUR_D1_DATABASE_ID`). Tables are created automatically.
3. **Deploy the Worker:**
   ```bash
   npx wrangler deploy
   ```
4. **Enable Email Routing** on each zone in the Cloudflare dashboard, then set
   the **Catch-all address** rule to **Send to a Worker → postnest-mail**.
   Cloudflare adds the MX/SPF/DKIM records itself.
5. **Google login (optional):** create an OAuth 2.0 Web client in Google Cloud
   Console with redirect URI `https://YOUR-DOMAIN/auth/google/callback`, then:
   ```bash
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   ```
   Without these secrets the site still works fully for guests; the sign-in
   button shows a friendly "being set up" page.

Run the tests with `node test.mjs` (uses a local SQLite-backed mock D1).

## Storage and free-tier notes

The whole service runs on Cloudflare's free plan:

- Workers Free: 100,000 requests/day.
- D1 Free: 500 MB per database, up to 10 databases / 5 GB per account,
  5M rows read and 100k rows written per day.
- Email Routing is included free with a Cloudflare zone.

Guest mail auto-deletes after 7 days and bodies are gzip-compressed, so
storage stays small in practice. If the first database ever approaches
~400 MB, the expansion path is to shard by address hash across additional D1
databases (up to the 5 GB account total), and beyond that archive older mail
to an external free store. Cloudflare R2 (10 GB free) is another option but
requires a payment method to activate, so it is not used here.

## Acceptable use

PostNest is for legitimate temporary-email use: sign-ups, testing, and keeping
your real inbox clean. Do not use it for spam, fraud, harassment, ban evasion,
or anything illegal. Addresses that abuse the service may be removed. Keep
your secret codes private — anyone with a code can read that inbox. Do not
use temporary addresses for banking or other critical accounts.

## License

Proprietary — see [LICENSE](LICENSE). All rights reserved.

© 2026 Khalid Hasan. All rights reserved.
