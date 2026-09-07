"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");

const { load } = require("../src/config");

const base = {
  NODE_ENV: "test",
  JWT_SECRET: "0123456789abcdef0123",
  DATA_KEY_BASE64: crypto.randomBytes(32).toString("base64")
};

test("parses booleans and ints, applies defaults", () => {
  const c = load({ ...base, BLOCK_SQLI: "false", RATE_LIMIT_MAX: "5" });
  assert.equal(c.blockInjection, false);
  assert.equal(c.enableVulnerableDemo, false); // default
  assert.equal(c.rateLimit.max, 5);
  assert.equal(c.jwtTtl, "2h");
  assert.equal(c.trustProxy, true);
});

test("rejects a data key that is not 32 bytes", () => {
  assert.throws(() => load({ ...base, DATA_KEY_BASE64: crypto.randomBytes(16).toString("base64") }), /32 bytes/);
});

test("rejects a short JWT secret", () => {
  assert.throws(() => load({ ...base, JWT_SECRET: "tooshort" }), /JWT_SECRET/);
});

test("requires DATABASE_URL outside test env", () => {
  assert.throws(
    () => load({ ...base, NODE_ENV: "production", DATABASE_URL: "" }),
    /DATABASE_URL/
  );
});

test("rejects an unknown boolean literal", () => {
  assert.throws(() => load({ ...base, BLOCK_SQLI: "yes" }));
});
