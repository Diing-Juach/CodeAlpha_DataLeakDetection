"use strict";

function notFound(req, res) {
  res.status(404).json({ error: "Not found" });
}

/**
 * Terminal error handler. 5xx details are logged with the request id but never
 * sent to the client; 4xx messages are considered safe to surface.
 */
function errorHandler(err, req, res, _next) {
  const status = Number.isInteger(err.status) ? err.status : 500;

  if (status >= 500) {
    (req.log || console).error("unhandled error", {
      message: err.message,
      stack: err.stack
    });
  }

  res.status(status).json({
    error: status >= 500 ? "Internal server error" : err.message || "Request failed",
    requestId: req.id
  });
}

module.exports = { notFound, errorHandler };
