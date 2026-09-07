"use strict";

const fs = require("fs");
const crypto = require("crypto");
const { newDb } = require("pg-mem");

const { SCHEMA_PATH } = require("../../src/db/migrate");
const { createDatabase } = require("../../src/db");
const { createContainer } = require("../../src/container");
const { createApp } = require("../../src/app");
const { load } = require("../../src/config");
const { sha256Base64 } = require("../../src/crypto/hash");

const silentLogger = {
  debug() {},
  info() {},
  warn() {},
  error() {},
  child() {
    return silentLogger;
  }
};

/**
 * Spins up the *entire* application stack against an in-memory Postgres.
 * Same container, same routes, same middleware as production — only the
 * database driver differs.
 */
function buildContext(overrides = {}) {
  const mem = newDb();
  mem.public.none(fs.readFileSync(SCHEMA_PATH, "utf8"));
  const pg = mem.adapters.createPg();
  const pool = new pg.Pool();

  const config = load({
    NODE_ENV: "test",
    JWT_SECRET: "test-secret-value-0123456789",
    DATA_KEY_BASE64: crypto.randomBytes(32).toString("base64"),
    RATE_LIMIT_MAX: "1000",
    ...overrides
  });

  const db = createDatabase(pool, silentLogger);
  const container = createContainer({ db, config, logger: silentLogger });
  const app = createApp(container);

  /** Insert a capability row directly (bypasses the boot upsert). */
  async function grantCapability(rawToken, { scope = "admin:export", expiresAt = null } = {}) {
    await db.query(
      `INSERT INTO capabilities (id, token_hash, scope, expires_at) VALUES ($1, $2, $3, $4)`,
      [crypto.randomUUID(), sha256Base64(rawToken), scope, expiresAt]
    );
  }

  return { app, container, db, config, mem, grantCapability, close: () => pool.end() };
}

module.exports = { buildContext, silentLogger };
