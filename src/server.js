const { app } = require("./app");
const { config } = require("./config");
const { query } = require("./db");
const { sha256Base64 } = require("./crypto/hash");

const port = config.port;

async function ensureDevCapability() {
  if (!config.adminCapabilityToken) return;

  if (config.adminCapabilityToken.length < 24) {
    console.warn(
      "[security] ADMIN_CAPABILITY_TOKEN looks short. Use a long random token (32+ bytes) for safety."
    );
  }

  const tokenHash = sha256Base64(config.adminCapabilityToken);

  await query(
    `INSERT INTO capabilities (token_hash, scope, expires_at)
     VALUES ($1, $2, NOW() + INTERVAL '7 days')
     ON CONFLICT (token_hash) DO NOTHING`,
    [tokenHash, "admin:export"]
  );
}

async function init() {
  try {
    await query("SELECT 1", []);
    await ensureDevCapability();
    console.log("Init complete (DB reachable, capability ensured if configured).");
  } catch (err) {
    console.error("Init failed (server still running):", err);
  }
}

function start() {
  //Binding to PORT immediately (required by Cloud Run)
  const server = app.listen(port, "0.0.0.0", () => {
    console.log(`Listening on ${port}`);
    init();
  });

  server.on("error", (err) => {
    console.error("Server error:", err);
    process.exit(1);
  });
}

start();
