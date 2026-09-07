"use strict";

/**
 * Prints a set of ready-to-paste secrets for a local `.env`.
 * Usage: npm run keygen
 */
const crypto = require("crypto");

const out = {
  JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
  DATA_KEY_BASE64: crypto.randomBytes(32).toString("base64"),
  ADMIN_CAPABILITY_TOKEN: crypto.randomBytes(32).toString("base64url")
};

for (const [k, v] of Object.entries(out)) {
  process.stdout.write(`${k}=${v}\n`);
}
