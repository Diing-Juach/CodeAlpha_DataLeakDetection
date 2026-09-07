"use strict";

/**
 * Zero-setup demo: boots the full app against an in-memory Postgres (pg-mem),
 * applies the schema, seeds a few rows and an admin capability, and serves the
 * console UI. No Docker, no database.
 *
 *   npm run demo   ->   http://localhost:3000
 *
 * Dev only — pg-mem is a devDependency and data is lost on exit.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { newDb } = require("pg-mem");

const { load } = require("../src/config");
const { createDatabase } = require("../src/db");
const { createContainer } = require("../src/container");
const { createApp } = require("../src/app");
const { createLogger } = require("../src/logger");
const { sha256Base64 } = require("../src/crypto/hash");

const PORT = Number(process.env.PORT || 3000);
const CAP = process.env.ADMIN_CAPABILITY_TOKEN || "demo-capability-" + crypto.randomBytes(12).toString("hex");

(async () => {
  const mem = newDb();
  mem.public.none(fs.readFileSync(path.join(__dirname, "..", "sql", "schema.sql"), "utf8"));
  const pool = new (mem.adapters.createPg().Pool)();

  const config = load({
    NODE_ENV: "development",
    // Never dialled — the pg-mem pool above is injected into the container.
    DATABASE_URL: "postgresql://pg-mem/in-memory",
    JWT_SECRET: crypto.randomBytes(32).toString("base64url"),
    DATA_KEY_BASE64: crypto.randomBytes(32).toString("base64"),
    ENABLE_VULNERABLE_DEMO: "true",
    RATE_LIMIT_MAX: "500"
  });

  const logger = createLogger({ base: { service: "dataleak-demo" } });
  const db = createDatabase(pool, logger);
  const container = createContainer({ db, config, logger });
  const app = createApp(container);

  const bcrypt = require("bcryptjs");
  for (const email of ["ann@corp.test", "ben@corp.test", "cat@corp.test", "dan@other.test"]) {
    await db.query("INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)", [
      crypto.randomUUID(),
      email,
      bcrypt.hashSync("password123", 12)
    ]);
  }
  await db.query("INSERT INTO capabilities (id, token_hash, scope, expires_at) VALUES ($1, $2, $3, NULL)", [
    crypto.randomUUID(),
    sha256Base64(CAP),
    "admin:export"
  ]);

  const server = app.listen(PORT, () => {
    logger.info("demo ready", { url: `http://localhost:${PORT}` });
    console.log(`\n  console   http://localhost:${PORT}`);
    console.log(`  login     ann@corp.test / password123`);
    console.log(`  X-Capability token for panel 04:\n  ${CAP}\n`);
    console.log("  press Ctrl+C to stop\n");
  });

  server.on("error", (err) => {
    if (err.code === "EADDRINUSE") {
      console.error(
        `\n  Port ${PORT} is already in use.\n` +
          `  Something else (maybe an earlier demo) is still running.\n` +
          `  Stop it, or pick another port:  PORT=3001 npm run demo\n`
      );
    } else {
      console.error(err);
    }
    process.exit(1);
  });

  const stop = () => server.close(() => process.exit(0));
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
