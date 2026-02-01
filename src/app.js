const express = require("express");
const helmet = require("helmet");
const morgan = require("morgan");
const path = require("path");

const authRoutes = require("./routes/auth");
const meRoutes = require("./routes/me");
const adminRoutes = require("./routes/admin");
const demoRoutes = require("./routes/demo");

const { notFound, errorHandler } = require("./middleware/error");
const { sqlInjectionDetect } = require("./middleware/sqlInjectionDetect");
const { config } = require("./config");

const app = express();

//Serving static assets from /public
app.use(express.static(path.join(__dirname, "public")));

//Applying common security headers
app.use(helmet());

//Parsing JSON bodies with a size limit
app.use(express.json({ limit: "200kb" }));

//Logging HTTP requests
app.use(morgan("tiny"));

//Detecting and optionally blocking basic SQL injection patterns
app.use(
  sqlInjectionDetect({
    block: config.blockInjection,
    skip: (req) =>
      config.enableVulnerableDemo === true &&
      req.method === "GET" &&
      req.path === "/demo/vulnerable-search"
  })
);

//Basic health check endpoint
app.get("/health", (req, res) => res.json({ ok: true }));

//Mounting application routes
app.use("/auth", authRoutes);
app.use("/me", meRoutes);
app.use("/admin", adminRoutes);
app.use("/demo", demoRoutes);

//Handling unmatched routes and errors
app.use(notFound);
app.use(errorHandler);

module.exports = { app };
