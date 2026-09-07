"use strict";

const express = require("express");
const { z } = require("zod");

const { validate } = require("../middleware/validate");
const { sqlInjectionDetect } = require("../middleware/sqlInjectionDetect");

const searchSchema = z.object({
  q: z.string().max(200).optional().default("")
});

/**
 * Side-by-side demonstration of the two layers.
 *
 *   /demo/safe-search        Layer 1 runs in *report-only* mode here, then a
 *                            parameterised query executes. A payload is
 *                            flagged by the detector AND returns zero rows —
 *                            the query treated it as a literal string.
 *
 *   /demo/vulnerable-search  string-concatenated SQL, OFF by default. Detector
 *                            also report-only, so the payload reaches the
 *                            broken query and the leak is visible.
 *
 * Both are excluded from the global blocking detector in app.js so the request
 * is not stopped before it can illustrate the point.
 */
function demoRoutes({ repos, db, config }) {
  const router = express.Router();
  const reportOnly = sqlInjectionDetect({ block: false });

  router.get("/safe-search", reportOnly, validate(searchSchema, "query"), async (req, res, next) => {
    try {
      const q = req.query.q.trim();
      const hits = (res.locals.sqliHits || []).map((h) => h.code);
      const results = q ? await repos.userRepo.searchByEmail(q) : [];
      return res.json({
        mode: "parameterised",
        detector: { flagged: hits.length > 0, codes: hits },
        query_verdict: hits.length > 0 && results.length === 0 ? "neutralised" : "ok",
        note:
          "Input is bound as parameter $1. Even a textbook payload cannot change the " +
          "statement — it is compared as a literal string, so it matches nothing.",
        results
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get("/vulnerable-search", reportOnly, async (req, res, next) => {
    try {
      if (!config.enableVulnerableDemo) {
        return res
          .status(404)
          .json({ error: "Demo endpoint disabled", hint: "start the server with ENABLE_VULNERABLE_DEMO=true" });
      }
      const q = String(req.query.q || "");
      const hits = (res.locals.sqliHits || []).map((h) => h.code);

      // !!! INTENTIONALLY VULNERABLE — user input concatenated into SQL. !!!
      const sql =
        `SELECT id, email, created_at FROM users ` +
        `WHERE email LIKE '%${q}%' ORDER BY created_at DESC LIMIT 50`;
      const { rows } = await db.query(sql, []);

      return res.json({
        mode: "string-concatenation",
        warning: "Deliberately injectable. Never ship anything shaped like this.",
        detector: { flagged: hits.length > 0, codes: hits },
        executed_sql: sql,
        results: rows
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}

module.exports = { demoRoutes };
