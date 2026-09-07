"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");

const { createCipher } = require("../src/crypto/aesGcm");
const { sha256Base64, timingSafeEqualB64 } = require("../src/crypto/hash");

const KEY = crypto.randomBytes(32).toString("base64");

test("AES-256-GCM round-trips UTF-8 text", () => {
  const c = createCipher(KEY);
  const enc = c.encrypt("hunter2 — 秘密 🕵️");
  assert.equal(typeof enc.ciphertext_b64, "string");
  assert.equal(Buffer.from(enc.iv_b64, "base64").length, 12);
  assert.equal(Buffer.from(enc.tag_b64, "base64").length, 16);
  assert.equal(c.decrypt(enc), "hunter2 — 秘密 🕵️");
});

test("each encryption uses a fresh IV", () => {
  const c = createCipher(KEY);
  const a = c.encrypt("same");
  const b = c.encrypt("same");
  assert.notEqual(a.iv_b64, b.iv_b64);
  assert.notEqual(a.ciphertext_b64, b.ciphertext_b64);
});

test("tampered ciphertext fails the auth tag check", () => {
  const c = createCipher(KEY);
  const enc = c.encrypt("do not modify");
  const bytes = Buffer.from(enc.ciphertext_b64, "base64");
  bytes[0] ^= 0x01;
  enc.ciphertext_b64 = bytes.toString("base64");
  assert.throws(() => c.decrypt(enc));
});

test("wrong key cannot decrypt", () => {
  const enc = createCipher(KEY).encrypt("secret");
  const other = createCipher(crypto.randomBytes(32).toString("base64"));
  assert.throws(() => other.decrypt(enc));
});

test("rejects a key that is not 32 bytes", () => {
  assert.throws(() => createCipher(Buffer.alloc(16).toString("base64")));
});

test("sha256Base64 is stable and timingSafeEqualB64 works", () => {
  const h1 = sha256Base64("token");
  const h2 = sha256Base64("token");
  assert.equal(h1, h2);
  assert.ok(timingSafeEqualB64(h1, h2));
  assert.ok(!timingSafeEqualB64(h1, sha256Base64("other")));
});
