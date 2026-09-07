"use strict";

require("dotenv").config();

const { z } = require("zod");

/**
 * Centralised, validated configuration.
 *
 * Everything the app needs from the environment is parsed and type-checked
 * exactly once, here. If a required value is missing or malformed the process
 * fails fast with a readable message instead of blowing up deep in a request.
 */

const bool = (def) =>
  z
    .string()
    .optional()
    .transform((v) => (v === undefined || v === "" ? def : v))
    .pipe(z.enum(["true", "false"]))
    .transform((v) => v === "true");

const int = (def) =>
  z
    .string()
    .optional()
    .transform((v) => (v === undefined || v === "" ? String(def) : v))
    .pipe(z.coerce.number().int().positive());

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: int(8080),

  // Postgres connection string. Required in every environment except "test",
  // where the suite injects an in-memory database.
  DATABASE_URL: z.string().min(1).optional(),

  // 32-byte secrets. JWT_SECRET signs tokens; DATA_KEY_BASE64 is the AES key.
  JWT_SECRET: z.string().min(16, "JWT_SECRET must be at least 16 characters"),
  DATA_KEY_BASE64: z
    .string()
    .min(1, "DATA_KEY_BASE64 is required")
    .refine(
      (v) => Buffer.from(v, "base64").length === 32,
      "DATA_KEY_BASE64 must decode to exactly 32 bytes (try: npm run keygen)"
    ),

  // Optional bootstrap capability token. When set, server start-up upserts a
  // hashed `admin:export` capability so the demo has a working admin path.
  ADMIN_CAPABILITY_TOKEN: z.string().optional().default(""),

  // Feature switches.
  BLOCK_SQLI: bool("true"),
  ENABLE_VULNERABLE_DEMO: bool("false"),
  ALLOW_PLAINTEXT_EXPORT: bool("false"),

  // Behind Cloud Run / a load balancer the client IP arrives in
  // X-Forwarded-For; Express must be told to trust it or per-IP rate limiting
  // keys every request to the proxy address.
  // true / false, a hop count ("1"), or an Express preset / IP list.
  TRUST_PROXY: z
    .string()
    .optional()
    .default("true")
    .transform((v) =>
      v === "true" ? true : v === "false" ? false : /^\d+$/.test(v) ? Number(v) : v
    ),

  // Auth rate limit (per IP).
  RATE_LIMIT_WINDOW_MS: int(60_000),
  RATE_LIMIT_MAX: int(30),

  JWT_TTL: z.string().optional().default("2h")
});

function load(env = process.env) {
  const parsed = envSchema.safeParse(env);

  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `  - ${i.path.join(".") || "(root)"}: ${i.message}`)
      .join("\n");
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }

  const e = parsed.data;

  if (e.NODE_ENV !== "test" && !e.DATABASE_URL) {
    throw new Error("Invalid environment configuration:\n  - DATABASE_URL: required outside NODE_ENV=test");
  }

  return {
    env: e.NODE_ENV,
    isProd: e.NODE_ENV === "production",
    isTest: e.NODE_ENV === "test",
    port: e.PORT,
    databaseUrl: e.DATABASE_URL,
    jwtSecret: e.JWT_SECRET,
    jwtTtl: e.JWT_TTL,
    dataKeyBase64: e.DATA_KEY_BASE64,
    adminCapabilityToken: e.ADMIN_CAPABILITY_TOKEN,
    blockInjection: e.BLOCK_SQLI,
    enableVulnerableDemo: e.ENABLE_VULNERABLE_DEMO,
    allowPlaintextExport: e.ALLOW_PLAINTEXT_EXPORT,
    trustProxy: e.TRUST_PROXY,
    rateLimit: { windowMs: e.RATE_LIMIT_WINDOW_MS, max: e.RATE_LIMIT_MAX }
  };
}

module.exports = { load, envSchema };
