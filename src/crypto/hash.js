const crypto = require("crypto");

function sha256Base64(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("base64");
}

module.exports = { sha256Base64 };
    