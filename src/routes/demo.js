const express = require("express");
const { query } = require("../db");
const { config } = require("../config");
const { sqlInjectionDetect } = require("../middleware/sqlInjectionDetect");

const router = express.Router();

//Safe search: parameterized LIKE query
router.get("/safe-search", async (req, res, next) => {
  try {
    const q = String(req.query.q || "").trim();
    if (!q) return res.json({ results: [] });

    //Escape LIKE wildcards so users can search literal % and _
    const escaped = q.replace(/[\\%_]/g, (m) => "\\" + m);
    const like = `%${escaped}%`;

    const { rows } = await query(
      `SELECT id, email, created_at
       FROM users
       WHERE email ILIKE $1 ESCAPE '\\'
       ORDER BY created_at DESC
       LIMIT 20`,
      [like]
    );

    res.json({ results: rows });
  } catch (err) {
    next(err);
  }
});

router.get(
  "/vulnerable-search",
  sqlInjectionDetect({ block: false }),
  async (req, res, next) => {
    try {
      if (!config.enableVulnerableDemo) {
        return res.status(404).json({ error: "Demo endpoint disabled" });
      }

      const q = String(req.query.q || "");

    
      const sql = `SELECT id, email, created_at FROM users WHERE email ILIKE '%${q}%' ORDER BY created_at DESC LIMIT 20`;
      const { rows } = await query(sql, []);

      res.json({ results: rows, warning: "This endpoint is intentionally vulnerable (demo only)." });
    } catch (err) {
      next(err);
    }
  }
);

module.exports = router;
