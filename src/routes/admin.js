"use strict";

const express = require("express");
const { z } = require("zod");

const { validate } = require("../middleware/validate");
const { requireCapability } = require("../middleware/capability");

const exportQuerySchema = z.object({
  plaintext: z
    .enum(["true", "false"])
    .optional()
    .transform((v) => v === "true")
});

/**
 * Privileged export. Guarded by a capability token (`X-Capability`) with the
 * `admin:export` scope — a user JWT gets you nowhere here.
 *
 *   GET /admin/export-users            -> metadata + ciphertext only
 *   GET /admin/export-users?plaintext=true
 *        -> plaintext included ONLY if the server sets ALLOW_PLAINTEXT_EXPORT
 */
function adminRoutes({ services, repos }) {
  const router = express.Router();

  router.get(
    "/export-users",
    requireCapability(repos.capabilityRepo, "admin:export"),
    validate(exportQuerySchema, "query"),
    async (req, res, next) => {
      try {
        const report = await services.adminService.exportUsers({
          plaintext: req.query.plaintext === true
        });
        return res.json(report);
      } catch (err) {
        return next(err);
      }
    }
  );

  return router;
}

module.exports = { adminRoutes };
