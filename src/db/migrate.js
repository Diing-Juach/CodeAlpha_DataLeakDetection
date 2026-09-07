"use strict";

const fs = require("fs");
const path = require("path");

const SCHEMA_PATH = path.join(__dirname, "..", "..", "sql", "schema.sql");

/**
 * Applies the (idempotent) schema. Safe to run on every boot: every statement
 * is `CREATE ... IF NOT EXISTS`. In local Docker the Postgres image also runs
 * this file on first init; running it again here is a no-op and means the app
 * is self-sufficient on managed Postgres where no init hook exists.
 */
async function migrate(db, logger = console) {
  const sql = fs.readFileSync(SCHEMA_PATH, "utf8");
  await db.query(sql);
  if (typeof logger.info === "function") logger.info("schema applied", { file: "sql/schema.sql" });
}

module.exports = { migrate, SCHEMA_PATH };
