const { query } = require("../db");
const { sha256Base64 } = require("../crypto/hash");

// Normalizing capability header value, allowing raw token or "Bearer <token>"
function parseCapabilityHeader(value) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  const m = raw.match(/^Bearer\s+(.+)$/i);
  return (m ? m[1] : raw).trim();
}


function requireCapability(requiredScope) {
  // Normalizing required scope(s) into an array
  const required = Array.isArray(requiredScope)
    ? requiredScope
    : [requiredScope];

  return async (req, res, next) => {
    try {
      // Extracting and validating capability token
      const raw = parseCapabilityHeader(req.header("X-Capability"));
      if (!raw) {
        return res.status(403).json({ error: "Missing capability token" });
      }
      const tokenHash = sha256Base64(raw);

      //Looking up capability by token hash
      const { rows } = await query(
        `SELECT scope, expires_at
         FROM capabilities
         WHERE token_hash = $1`,
        [tokenHash]
      );

      //Rejecting unknown capability tokens
      if (rows.length === 0) {
        return res.status(403).json({ error: "Invalid capability token" });
      }

      const cap = rows[0];

      //Enforcing required scope
      if (!required.includes(cap.scope)) {
        return res.status(403).json({ error: "Insufficient capability scope" });
      }

      //Enforcing expiration if present
      if (cap.expires_at) {
        const exp = new Date(cap.expires_at).getTime();
        if (!Number.isFinite(exp) || exp < Date.now()) {
          return res.status(403).json({ error: "Capability expired" });
        }
      }

      //Attaching capability context for downstream handlers
      req.capability = {
        scope: cap.scope,
        expiresAt: cap.expires_at || null
      };

      return next();
    } catch (err) {
      return next(err);
    }
  };
}

module.exports = { requireCapability };
