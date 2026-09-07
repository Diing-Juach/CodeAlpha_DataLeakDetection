"use strict";

const crypto = require("crypto");

/**
 * Authenticated encryption for data at rest (AES-256-GCM).
 *
 *   - 256-bit key, supplied once as base64 and validated on construction.
 *   - Fresh random 96-bit IV per message (the size NIST recommends for GCM).
 *   - 128-bit auth tag stored alongside; decryption fails closed if either the
 *     ciphertext or the tag has been altered.
 *
 * Returned as a small object of base64 strings so it maps cleanly onto three
 * TEXT columns without a bespoke serialization format.
 */
function createCipher(dataKeyBase64) {
  const key = Buffer.from(dataKeyBase64, "base64");
  if (key.length !== 32) {
    throw new Error("data key must decode to exactly 32 bytes");
  }

  function encrypt(plainText) {
    if (typeof plainText !== "string") throw new TypeError("plainText must be a string");
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(plainText, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      ciphertext_b64: ciphertext.toString("base64"),
      iv_b64: iv.toString("base64"),
      tag_b64: tag.toString("base64")
    };
  }

  function decrypt({ ciphertext_b64, iv_b64, tag_b64 }) {
    const iv = Buffer.from(iv_b64, "base64");
    const tag = Buffer.from(tag_b64, "base64");
    const ciphertext = Buffer.from(ciphertext_b64, "base64");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plain.toString("utf8");
  }

  return { encrypt, decrypt };
}

module.exports = { createCipher };
