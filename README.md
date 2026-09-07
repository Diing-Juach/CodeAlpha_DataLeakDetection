# CodeAlpha · Data Leak Detection

A small web service that shows how a **SQL‑injection attack leaks private data**
— and how two independent safeguards stop it. It comes with an interactive
console page where every button talks to the real backend, so you can try the
attacks yourself and watch them fail.

Built for **CodeAlpha internship Task 2**.

**Live demo:** <https://codealpha-dataleak-989811288357.me-central1.run.app>

---

## Try it in 30 seconds

You only need [Node.js](https://nodejs.org) 20 or newer. No database, no Docker.

```bash
npm install
npm run demo
```

Open <http://localhost:3000>. The command prints a test login and an admin
token to paste into the page.

---

## What problem does this solve?

Many apps build database queries by gluing strings together:

```js
"SELECT * FROM users WHERE email = '" + userInput + "'"
```

If someone types `' OR 1=1 --` into the input, the query becomes
`... WHERE email = '' OR 1=1 --'`, which is always true — and the database
happily returns **every user**. That is a *SQL injection*, and it is one of the
most common causes of real‑world data breaches.

This project stops it with **two separate layers**, either of which is enough on
its own:

| Layer | Plain description | Analogy |
| --- | --- | --- |
| **1 — Detector** | Every incoming request is scanned for attack patterns (`OR 1=1`, `UNION SELECT`, `DROP TABLE`, …). A match is logged and (by default) rejected with `400 Bad Request`. | A metal detector at the door. |
| **2 — Safe queries** | The database is never handed a glued‑together string. User input is sent *separately* from the query, so the database treats `' OR 1=1 --` as a literal search term that simply matches nothing. | The input is put in a sealed envelope the database can't misread. |

There is also a **deliberately broken** endpoint (`/demo/vulnerable-search`,
off by default) that *does* glue strings together, so you can see the leak
happen and compare it with the safe path.

### The other protections

- **Passwords** are hashed with bcrypt — the database never stores the real
  password.
- **Secrets you save** are encrypted with AES‑256‑GCM before they hit the
  database. Stored rows are unreadable without the key.
- **Logging in** gives you a JWT (a signed token) that expires after 2 hours.
- **The bulk "export everyone" endpoint** ignores your login completely. It
  needs a separate *capability token* — so a normal user account, even a
  logged‑in one, can never dump everybody's data.
- Standard hardening: security headers, a strict Content‑Security‑Policy,
  request size limits, and per‑IP rate limiting on the login routes.

New here? See the [Glossary](#glossary) at the bottom.

---

## What you'll see on the page

The console has four panels:

1. **Identity** — register an account, then log in. You get a token, shown
   truncated, that the rest of the page reuses.
2. **Vault** — type a secret, click *Encrypt & store*. The response shows only
   ciphertext. Click *Retrieve & decrypt* to get it back — but only for your own
   session.
3. **Injection range** — pick an attack string and fire it at all three targets
   at once:
   - the login route → **blocked** by the detector,
   - the safe search → **neutralised** (runs, returns 0 rows),
   - the broken search → **leaks** every row (if the vulnerable demo is on).
4. **Privileged export** — try the admin export with no token (denied), with a
   valid capability token (returns encrypted data), and ask for plaintext
   (refused unless the server explicitly allows it).

A status bar up top polls `/health` and shows whether the detector is armed and
whether the vulnerable demo is exposed.

---

## Run with Docker and a real database

```bash
cp .env.example .env
npm run keygen      # prints the three secrets you need
#  paste JWT_SECRET, DATA_KEY_BASE64 and ADMIN_CAPABILITY_TOKEN into .env
docker compose up --build
```

App and UI at <http://localhost:3000>, PostgreSQL alongside it. The database
schema is created automatically. To watch the leak, set
`ENABLE_VULNERABLE_DEMO=true` in `.env` first.

Without Docker: point `DATABASE_URL` at any PostgreSQL instance and run
`npm start`.

---

## Run the tests

```bash
npm test
```

46 tests run against an in‑memory PostgreSQL (no setup needed):

- **API tests** exercise the real routes — encryption round‑trips and tamper
  detection, the injection signatures (including checks that normal text is
  *not* flagged), login, per‑user isolation of secrets, every capability check,
  and the plaintext‑export switch.
- **Browser tests** load the actual `index.html` + `app.js` into a headless DOM
  and click the real buttons: register/login, encrypt/retrieve, the three
  injection lanes, and the admin export — verifying the page itself, not just
  the API.

GitHub Actions runs the same suite plus a Docker build on every push.

---

## Project layout

```text
src/
  config.js         reads + checks environment variables on startup
  server.js         starts the HTTP server
  app.js            assembles the Express app
  container.js      wires the pieces below together
  db/               database connection + query helpers + schema runner
  crypto/           AES-256-GCM encryption, hashing
  middleware/       detector, auth, capability check, rate limit, validation
  repositories/     the only code that talks SQL (always parameterised)
  services/         business logic (auth, secrets, admin export)
  routes/           HTTP endpoints
  public/           the console page (index.html + styles.css + app.js)
sql/schema.sql      database tables
test/               the test suite
```

The app is assembled from a "container" that receives its database as an
argument, which is why the full stack can be tested without a real database.

---

## API reference

| Method | Path | Needs | What it does |
| --- | --- | --- | --- |
| POST | `/auth/register` | — | create an account (`{ email, password }`, password ≥ 8) |
| POST | `/auth/login` | — | returns a JWT token |
| GET | `/me` | JWT | your account details |
| POST | `/me/secret` | JWT | encrypt and store a secret |
| GET | `/me/secret` | JWT | decrypt and return your latest secret |
| GET | `/demo/safe-search?q=` | — | safe, parameterised search |
| GET | `/demo/vulnerable-search?q=` | — | the broken one; returns `404` unless enabled |
| GET | `/admin/export-users` | capability token | export accounts + encrypted secrets |
| GET | `/admin/export-users?plaintext=true` | capability token | also decrypts — only if the server allows it |
| GET | `/health` | — | status, version, and which features are on |

JWT goes in `Authorization: Bearer <token>`. The capability token goes in the
`X-Capability` header.

---

## Configuration

Set these in `.env` (see `.env.example`). Run `npm run keygen` to generate the
secrets.

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | — | PostgreSQL connection string (not needed for tests) |
| `JWT_SECRET` | — | key used to sign login tokens (16+ characters) |
| `DATA_KEY_BASE64` | — | encryption key — base64 that decodes to exactly 32 bytes |
| `ADMIN_CAPABILITY_TOKEN` | — | if set, the server registers it as an `admin:export` token on boot |
| `BLOCK_SQLI` | `true` | `true` = detector rejects attacks; `false` = only logs them |
| `ENABLE_VULNERABLE_DEMO` | `false` | turn on the intentionally unsafe endpoint |
| `ALLOW_PLAINTEXT_EXPORT` | `false` | let the admin export decrypt secrets |
| `TRUST_PROXY` | `true` | trust the proxy header for the real client IP (needed on Cloud Run) |
| `RATE_LIMIT_WINDOW_MS` / `RATE_LIMIT_MAX` | `60000` / `30` | login attempts allowed per IP per window |
| `PORT` | `8080` | port to listen on |

> **Note:** the rate limiter and detector counters live in memory, so they
> count per running instance. That is fine for the single‑instance demo; a
> multi‑instance deployment would need a shared store (there's a note in
> `src/middleware/rateLimit.js`).

---

## How it's deployed

A multi‑stage [Dockerfile](Dockerfile) installs only production dependencies
from the lockfile, runs as a non‑root user, and includes a health check. The
server starts listening immediately and connects to the database afterwards, so
a slow or briefly unavailable database never blocks startup. On shutdown it
finishes in‑flight requests and closes the database pool cleanly. It runs on
**Google Cloud Run** with **Cloud SQL** for PostgreSQL.

---

## Glossary

- **SQL injection** — tricking an app into running attacker‑controlled SQL by
  smuggling it through a normal input field.
- **Parameterised query** — sending the SQL and the user's values to the
  database separately, so values can never be executed as code.
- **WAF‑style detector** — a filter that recognises known attack strings in a
  request and blocks them before they reach the app logic.
- **bcrypt** — a slow, salted password‑hashing algorithm; the stored hash can't
  be reversed to the password.
- **JWT (JSON Web Token)** — a compact signed token the client sends on each
  request to prove it is logged in.
- **AES‑256‑GCM** — modern authenticated encryption. "Authenticated" means
  decryption fails if the data was altered. Each message uses a fresh random
  **IV** (initialisation vector) and produces an **auth tag** used to verify
  integrity.
- **Capability token** — a random secret that grants one specific power
  (here, "export users"), independent of any user account. The server stores
  only its hash.
- **CSP (Content‑Security‑Policy)** — a browser rule set that limits where a
  page may load scripts, styles and fonts from, reducing the damage from any
  injected markup.
