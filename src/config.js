require("dotenv").config();

function mustGet(name) {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env var: ${name}`);
  return v;
}

const config = {
  port: Number(process.env.PORT || 8080),
  nodeEnv: process.env.NODE_ENV || "development",
  databaseUrl: mustGet("DATABASE_URL"),
  jwtSecret: mustGet("JWT_SECRET"),
  dataKeyBase64: mustGet("DATA_KEY_BASE64"),
  adminCapabilityToken: process.env.ADMIN_CAPABILITY_TOKEN || "",
  allowPlaintextExport: String(process.env.ALLOW_PLAINTEXT_EXPORT || "").toLowerCase() === "true",
  enableVulnerableDemo: String(process.env.ENABLE_VULNERABLE_DEMO || "").toLowerCase() === "true",
  blockInjection: String(process.env.BLOCK_SQLI || "true").toLowerCase() !== "false"
};

module.exports = { config };
