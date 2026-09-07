"use strict";

const { randomUUID } = require("crypto");

const isUniqueViolation = (err) =>
  err && (err.code === "23505" || /duplicate key|unique constraint/i.test(err.message || ""));

const clampLimit = (n, def, max = 1000) => {
  const v = Number.parseInt(n, 10);
  return Number.isFinite(v) && v > 0 ? Math.min(v, max) : def;
};

/**
 * All access to the `users` table. Every value is passed as a bound parameter;
 * the only interpolation is an integer LIMIT that is coerced with parseInt
 * first, so it can never carry a payload.
 */
function createUserRepo(db) {
  function normalizeEmail(email) {
    return String(email).trim().toLowerCase();
  }

  async function create({ email, passwordHash }) {
    const id = randomUUID();
    try {
      const { rows } = await db.query(
        `INSERT INTO users (id, email, password_hash)
         VALUES ($1, $2, $3)
         RETURNING id, email, created_at`,
        [id, normalizeEmail(email), passwordHash]
      );
      return rows[0];
    } catch (err) {
      if (isUniqueViolation(err)) {
        const conflict = new Error("Email already exists");
        conflict.code = "EMAIL_TAKEN";
        throw conflict;
      }
      throw err;
    }
  }

  async function findByEmail(email) {
    const { rows } = await db.query(
      `SELECT id, email, password_hash, created_at
       FROM users
       WHERE email = $1`,
      [normalizeEmail(email)]
    );
    return rows[0] || null;
  }

  async function findById(id) {
    const { rows } = await db.query(
      `SELECT id, email, created_at FROM users WHERE id = $1`,
      [id]
    );
    return rows[0] || null;
  }

  /** Parameterised substring search. `%` `_` `\` in the user's term are
   *  escaped so they match literally (backslash is Postgres's default LIKE
   *  escape character). */
  async function searchByEmail(term, limit = 20) {
    const escaped = String(term).replace(/[\\%_]/g, (m) => "\\" + m);
    const { rows } = await db.query(
      `SELECT id, email, created_at
       FROM users
       WHERE email LIKE $1
       ORDER BY created_at DESC
       LIMIT ${clampLimit(limit, 20, 100)}`,
      [`%${escaped}%`]
    );
    return rows;
  }

  async function listAll(limit = 500) {
    const { rows } = await db.query(
      `SELECT id, email, created_at
       FROM users
       ORDER BY created_at DESC
       LIMIT ${clampLimit(limit, 500)}`,
      []
    );
    return rows;
  }

  return { create, findByEmail, findById, searchByEmail, listAll, normalizeEmail };
}

module.exports = { createUserRepo };
