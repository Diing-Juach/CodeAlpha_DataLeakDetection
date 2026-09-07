"use strict";

/**
 * Store / retrieve a user's encrypted secret. The cipher boundary lives here:
 * plaintext comes in, ciphertext goes to the repo, and vice versa.
 */
function createSecretService({ secretRepo, cipher }) {
  async function store(userId, plaintext) {
    const enc = cipher.encrypt(plaintext);
    const saved = await secretRepo.insert({ userId, ...enc });
    return saved; // { id, created_at }
  }

  async function reveal(userId) {
    const row = await secretRepo.latestForUser(userId);
    if (!row) return null;
    const secret = cipher.decrypt(row);
    return { secret, meta: { id: row.id, created_at: row.created_at } };
  }

  return { store, reveal };
}

module.exports = { createSecretService };
