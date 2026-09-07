"use strict";

const path = require("path");
const express = require("express");
const helmet = require("helmet");

const { requestContext } = require("./middleware/requestContext");
const { sqlInjectionDetect } = require("./middleware/sqlInjectionDetect");
const { notFound, errorHandler } = require("./middleware/error");
const { authRoutes } = require("./routes/auth");
const { meRoutes } = require("./routes/me");
const { adminRoutes } = require("./routes/admin");
const { demoRoutes } = require("./routes/demo");

const PUBLIC_DIR = path.join(__dirname, "public");

/**
 * Builds the Express app from an already-wired container. No module-level
 * singletons, no DB connection made here — that is the caller's job, which is
 * what makes the whole stack testable against an in-memory database.
 */
function createApp(container) {
  const { config, logger, db } = container;
  const app = express();

  app.disable("x-powered-by");
  // Client IP arrives via X-Forwarded-For behind Cloud Run / a load balancer;
  // rate limiting is per-IP, so this must be right.
  app.set("trust proxy", config.trustProxy);

  app.use(helmet({ contentSecurityPolicy: false })); // CSP is set explicitly below
  app.use(
    helmet.contentSecurityPolicy({
      useDefaults: true,
      directives: {
        "default-src": ["'self'"],
        // No inline scripts: the UI ships app.js as a separate file.
        "script-src": ["'self'"],
        // Google Fonts stylesheet is allowed; all app CSS is a static file.
        "style-src": ["'self'", "https://fonts.googleapis.com"],
        "font-src": ["'self'", "https://fonts.gstatic.com"],
        "img-src": ["'self'", "data:"],
        "connect-src": ["'self'"],
        "base-uri": ["'self'"],
        "form-action": ["'self'"],
        "frame-ancestors": ["'none'"],
        "object-src": ["'none'"]
      }
    })
  );

  app.use(express.json({ limit: "64kb" }));
  app.use(requestContext(logger));

  // Layer 1: WAF-style detection on every route. `BLOCK_SQLI=false` downgrades
  // it to log-only. The two /demo search endpoints opt out and run their own
  // report-only pass so a payload can actually reach the query and the
  // Layer 2 (parameterised vs. concatenated) contrast is observable.
  const demoSearchPaths = new Set(["/demo/safe-search", "/demo/vulnerable-search"]);
  app.use(
    sqlInjectionDetect({
      block: config.blockInjection,
      skip: (req) => req.method === "GET" && demoSearchPaths.has(req.path)
    })
  );

  app.get("/health", async (req, res) => {
    let dbUp = false;
    try {
      await db.healthcheck();
      dbUp = true;
    } catch {
      dbUp = false;
    }
    res.status(dbUp ? 200 : 503).json({
      ok: dbUp,
      db: dbUp ? "up" : "down",
      env: config.env,
      version: require("../package.json").version,
      // Non-sensitive switches, surfaced so the console UI can show state.
      features: {
        blockInjection: config.blockInjection,
        enableVulnerableDemo: config.enableVulnerableDemo,
        allowPlaintextExport: config.allowPlaintextExport
      }
    });
  });

  app.use("/auth", authRoutes(container));
  app.use("/me", meRoutes(container));
  app.use("/admin", adminRoutes(container));
  app.use("/demo", demoRoutes(container));

  // Static UI last so it never shadows an API route.
  app.use(express.static(PUBLIC_DIR, { extensions: ["html"], maxAge: "1h" }));

  app.use(notFound);
  app.use(errorHandler);

  return app;
}

module.exports = { createApp };
