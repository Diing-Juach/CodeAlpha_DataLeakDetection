"use strict";

const express = require("express");
const { z } = require("zod");

const { validate } = require("../middleware/validate");
const { requireAuth } = require("../middleware/auth");

const secretSchema = z.object({
  secret: z.string().min(1).max(4000)
});

function meRoutes({ services, repos }) {
  const router = express.Router();
  const auth = requireAuth(services.authService);

  router.get("/", auth, async (req, res, next) => {
    try {
      const user = await repos.userRepo.findById(req.user.id);
      if (!user) return res.status(404).json({ error: "User not found" });
      return res.json({ user });
    } catch (err) {
      return next(err);
    }
  });

  router.post("/secret", auth, validate(secretSchema), async (req, res, next) => {
    try {
      const saved = await services.secretService.store(req.user.id, req.body.secret);
      return res.status(201).json({ saved, encryption: "aes-256-gcm" });
    } catch (err) {
      return next(err);
    }
  });

  router.get("/secret", auth, async (req, res, next) => {
    try {
      const result = await services.secretService.reveal(req.user.id);
      if (!result) return res.json({ secret: null });
      return res.json(result);
    } catch (err) {
      return next(err);
    }
  });

  return router;
}

module.exports = { meRoutes };
