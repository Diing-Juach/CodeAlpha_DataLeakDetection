function notFound(req, res) {
  res.status(404).json({ error: "Not found" });
}

function errorHandler(err, req, res, next) {
  const status = err.statusCode || 500;
  const msg = status >= 500 ? "Internal server error" : err.message;

  if (process.env.NODE_ENV !== "production") {
    console.error(err);
  }

  res.status(status).json({ error: msg });
}

module.exports = { notFound, errorHandler };
