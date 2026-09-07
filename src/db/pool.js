"use strict";

const { Pool } = require("pg");

/**
 * Builds a real Postgres connection pool from config. Kept separate from the
 * query helpers so tests can hand `createDatabase()` a pg-mem pool instead.
 */
function createPool(config) {
  const pool = new Pool({
    connectionString: config.databaseUrl,
    max: Number(process.env.PG_POOL_MAX || 10),
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
    // Managed Postgres (Cloud SQL, RDS, Neon, ...) terminates TLS; local Docker
    // does not. Enable verification only when a CA bundle is provided.
    ssl:
      process.env.PGSSLMODE === "require" || process.env.DB_SSL === "true"
        ? { rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== "false" }
        : false
  });

  return pool;
}

module.exports = { createPool };
