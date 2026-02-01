const crypto = require("crypto");
const { config } = require("../config");

// Resolving and validating the 256-bit encryption key from base64 config
function getKey() {
  const key = Buffer.from(config.dataKeyBase64, "base64");
  if (key.length !== 32) {
    throw new Error("DATA_KEY_BASE64 must decode to 32 bytes");
  }
  return key;
}

// Encrypting a UTF-8 string using AES-256-GCM
function encryptUtf8(plainText) {
  const key = getKey();
  const iv = crypto.randomBytes(12); // using 96-bit IV as recommended for GCM
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  // Producing ciphertext while authenticating data
  const ciphertext = Buffer.concat([
    cipher.update(plainText, "utf8"),
    cipher.final()
  ]);
  const tag = cipher.getAuthTag(); // extracting authentication tag

  return {
    ciphertext_b64: ciphertext.toString("base64"),
    iv_b64: iv.toString("base64"),
    tag_b64: tag.toString("base64")
  };
}

// Decrypting AES-256-GCM payload back into UTF-8 text
function decryptUtf8({ ciphertext_b64, iv_b64, tag_b64 }) {
  const key = getKey();
  const iv = Buffer.from(iv_b64, "base64");
  const tag = Buffer.from(tag_b64, "base64");
  const ciphertext = Buffer.from(ciphertext_b64, "base64");

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag); // verifying authenticity before finalizing

  const plain = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final()
  ]);
  return plain.toString("utf8");
}

module.exports = { encryptUtf8, decryptUtf8 };
