"use strict";

const crypto = require("crypto");

/** Generates a high-entropy, URL-safe capability token (default 32 bytes). */
function generateToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}

module.exports = { generateToken };
