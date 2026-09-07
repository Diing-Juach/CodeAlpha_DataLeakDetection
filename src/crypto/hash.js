"use strict";

const crypto = require("crypto");

/** SHA-256 digest, base64-encoded. Used to store capability tokens without
 *  keeping the raw secret. */
function sha256Base64(input) {
  return crypto.createHash("sha256").update(String(input), "utf8").digest("base64");
}

/**
 * Constant-time comparison of two base64 digests. Guards the capability check
 * against timing side channels even though the lookup is by hash.
 */
function timingSafeEqualB64(a, b) {
  const bufA = Buffer.from(String(a), "base64");
  const bufB = Buffer.from(String(b), "base64");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

module.exports = { sha256Base64, timingSafeEqualB64 };
