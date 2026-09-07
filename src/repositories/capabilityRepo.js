"use strict";

const { randomUUID } = require("crypto");

/**
 * All access to the `capabilities` table. Only the SHA-256 hash of a token is
 * ever stored or queried; the raw token exists only in the client's request.
 */
function createCapabilityRepo(db) {
  async function findByHash(tokenHash) {
    const { rows } = await db.query(
      `SELECT id, token_hash, scope, expires_at, created_at
       FROM capabilities
       WHERE token_hash = $1`,
      [tokenHash]
    );
    return rows[0] || null;
  }

  /** Idempotent upsert used at boot to register the bootstrap admin token. */
  async function upsert({ tokenHash, scope, expiresAt = null }) {
    const id = randomUUID();
    const { rows } = await db.query(
      `INSERT INTO capabilities (id, token_hash, scope, expires_at)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (token_hash)
       DO UPDATE SET scope = EXCLUDED.scope, expires_at = EXCLUDED.expires_at
       RETURNING id, token_hash, scope, expires_at, created_at`,
      [id, tokenHash, scope, expiresAt]
    );
    return rows[0];
  }

  return { findByHash, upsert };
}

module.exports = { createCapabilityRepo };
