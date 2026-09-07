"use strict";

const { load } = require("./config");
const { createLogger } = require("./logger");
const { createPool } = require("./db/pool");
const { createDatabase } = require("./db");
const { migrate } = require("./db/migrate");
const { createContainer } = require("./container");
const { createApp } = require("./app");
const { sha256Base64 } = require("./crypto/hash");

async function main() {
  const config = load();
  const logger = createLogger({ base: { service: "dataleak-api", env: config.env } });

  const pool = createPool(config);
  const db = createDatabase(pool, logger);
  const container = createContainer({ db, config, logger });
  const app = createApp(container);

  // Bind the port first (Cloud Run health-checks it immediately), then do the
  // DB work. A DB blip must not stop the process from listening.
  const server = app.listen(config.port, "0.0.0.0", () => {
    logger.info("listening", { port: config.port });
    bootstrap(container).catch((err) =>
      logger.error("bootstrap failed (server still up)", { message: err.message })
    );
  });

  server.on("error", (err) => {
    logger.error("server error", { message: err.message });
    process.exit(1);
  });

  const shutdown = async (signal) => {
    logger.info("shutting down", { signal });
    server.close(async () => {
      try {
        await db.close();
      } catch {
        /* ignore */
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

async function bootstrap(container) {
  const { db, config, logger, repos } = container;

  await db.healthcheck();
  await migrate(db, logger);

  if (config.adminCapabilityToken) {
    if (config.adminCapabilityToken.length < 24) {
      logger.warn("ADMIN_CAPABILITY_TOKEN is short; use 32+ random bytes");
    }
    await repos.capabilityRepo.upsert({
      tokenHash: sha256Base64(config.adminCapabilityToken),
      scope: "admin:export",
      expiresAt: new Date(Date.now() + 7 * 24 * 3600 * 1000)
    });
    logger.info("bootstrap admin capability ensured", { scope: "admin:export" });
  }

  logger.info("bootstrap complete");
}

main().catch((err) => {
  // Config / startup failure: print and die.
  console.error(err.message || err);
  process.exit(1);
});
