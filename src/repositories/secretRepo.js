"use strict";

const { randomUUID } = require("crypto");

/**
 * All access to the `secrets` table. Rows only ever hold ciphertext, IV and
 * auth tag — plaintext never reaches this layer.
 */
function createSecretRepo(db) {
  async function insert({ userId, ciphertext_b64, iv_b64, tag_b64 }) {
    const id = randomUUID();
    const { rows } = await db.query(
      `INSERT INTO secrets (id, user_id, ciphertext_b64, iv_b64, tag_b64)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, created_at`,
      [id, userId, ciphertext_b64, iv_b64, tag_b64]
    );
    return rows[0];
  }

  async function latestForUser(userId) {
    const { rows } = await db.query(
      `SELECT id, ciphertext_b64, iv_b64, tag_b64, created_at
       FROM secrets
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 1`,
      [userId]
    );
    return rows[0] || null;
  }

  /** Latest secret per user, as a userId -> row map. Used by the admin export.
   *  Reduced in application code rather than with `DISTINCT ON` so the query
   *  stays portable. */
  async function latestByUser() {
    const { rows } = await db.query(
      `SELECT user_id, id, ciphertext_b64, iv_b64, tag_b64, created_at
       FROM secrets
       ORDER BY created_at DESC`,
      []
    );
    const map = new Map();
    for (const row of rows) {
      if (!map.has(row.user_id)) map.set(row.user_id, row);
    }
    return map;
  }

  return { insert, latestForUser, latestByUser };
}

module.exports = { createSecretRepo };
