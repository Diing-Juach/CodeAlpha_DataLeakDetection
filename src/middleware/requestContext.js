"use strict";

const { randomUUID } = require("crypto");

/**
 * Attaches a request id and a scoped logger to every request, echoes the id in
 * the `X-Request-Id` response header, and logs one line per completed request.
 */
function requestContext(logger) {
  return (req, res, next) => {
    const id = req.get("x-request-id") || randomUUID();
    req.id = id;
    req.log = logger.child({ reqId: id });
    res.setHeader("X-Request-Id", id);

    const started = process.hrtime.bigint();
    res.on("finish", () => {
      const ms = Number(process.hrtime.bigint() - started) / 1e6;
      const level = res.statusCode >= 500 ? "error" : res.statusCode >= 400 ? "warn" : "info";
      req.log[level]("request", {
        method: req.method,
        path: req.originalUrl.split("?")[0],
        status: res.statusCode,
        ms: Math.round(ms),
        ip: req.ip
      });
    });

    next();
  };
}

module.exports = { requestContext };
