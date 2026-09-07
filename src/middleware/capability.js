"use strict";

const { sha256Base64 } = require("../crypto/hash");

/**
 * Capability-based authorization for privileged endpoints.
 *
 * The client presents a raw token in `X-Capability`. The server hashes it
 * (SHA-256), looks the hash up, and checks scope + expiry. A valid *user*
 * JWT is not sufficient — this is a second, independent axis of authority so
 * that "logged in" never implies "may export everyone's data".
 */
function requireCapability(capabilityRepo, requiredScope) {
  const allowed = Array.isArray(requiredScope) ? requiredScope : [requiredScope];

  function parseHeader(value) {
    const raw = String(value || "").trim();
    const m = raw.match(/^Bearer\s+(.+)$/i);
    return (m ? m[1] : raw).trim();
  }

  return async (req, res, next) => {
    try {
      const raw = parseHeader(req.get("x-capability"));
      if (!raw) {
        return res.status(403).json({ error: "Missing capability token" });
      }

      const cap = await capabilityRepo.findByHash(sha256Base64(raw));
      if (!cap) {
        return res.status(403).json({ error: "Invalid capability token" });
      }

      if (!allowed.includes(cap.scope)) {
        return res.status(403).json({ error: "Insufficient capability scope", required: allowed });
      }

      if (cap.expires_at) {
        const exp = new Date(cap.expires_at).getTime();
        if (!Number.isFinite(exp) || exp < Date.now()) {
          return res.status(403).json({ error: "Capability expired" });
        }
      }

      req.capability = { scope: cap.scope, expiresAt: cap.expires_at || null };
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

module.exports = { requireCapability };
