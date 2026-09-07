"use strict";

/**
 * Bearer-JWT authentication. Verification is delegated to authService so the
 * signing secret and algorithm live in exactly one place.
 */
function requireAuth(authService) {
  return (req, res, next) => {
    const header = req.get("authorization") || "";
    const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";

    if (!token) {
      return res.status(401).json({ error: "Missing bearer token" });
    }

    try {
      req.user = authService.verifyToken(token);
      return next();
    } catch {
      return res.status(401).json({ error: "Invalid or expired token" });
    }
  };
}

module.exports = { requireAuth };
