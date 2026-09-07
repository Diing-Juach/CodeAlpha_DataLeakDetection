"use strict";

/**
 * Thin wrapper around a pg-compatible pool.
 *
 * Every caller in the codebase goes through `query(text, params)` and is
 * expected to pass a parameterised statement — string interpolation into SQL
 * is the bug class this whole project exists to demonstrate, so the repository
 * layer never builds SQL by concatenation (the one deliberate exception lives
 * in routes/demo.js and is loudly labelled).
 */
function createDatabase(pool, logger = console) {
  async function query(text, params = []) {
    const started = process.hrtime.bigint();
    try {
      return await pool.query(text, params);
    } finally {
      const ms = Number(process.hrtime.bigint() - started) / 1e6;
      if (ms > 200 && typeof logger.warn === "function") {
        logger.warn("slow query", { ms: Math.round(ms), sql: text.slice(0, 120) });
      }
    }
  }

  /** Runs `fn` inside a transaction, rolling back on any throw. */
  async function withTransaction(fn) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch {
        /* connection already broken */
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async function healthcheck() {
    await pool.query("SELECT 1");
    return true;
  }

  async function close() {
    await pool.end();
  }

  return { query, withTransaction, healthcheck, close, pool };
}

module.exports = { createDatabase };
