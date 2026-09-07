"use strict";

const express = require("express");
const { z } = require("zod");

const { validate } = require("../middleware/validate");
const { rateLimit } = require("../middleware/rateLimit");

const registerSchema = z.object({
  email: z.string().email().max(200),
  password: z.string().min(8).max(200)
});

const loginSchema = z.object({
  email: z.string().max(200),
  password: z.string().min(1).max(200)
});

function authRoutes({ services, config }) {
  const router = express.Router();
  const limiter = rateLimit(config.rateLimit);

  router.post("/register", limiter, validate(registerSchema), async (req, res, next) => {
    try {
      const user = await services.authService.register(req.body);
      return res.status(201).json({ user });
    } catch (err) {
      if (err.code === "EMAIL_TAKEN") {
        return res.status(409).json({ error: "Email already exists" });
      }
      return next(err);
    }
  });

  router.post("/login", limiter, validate(loginSchema), async (req, res, next) => {
    try {
      const { token, user } = await services.authService.login(req.body);
      return res.json({ token, user });
    } catch (err) {
      if (err.code === "BAD_CREDENTIALS") {
        return res.status(401).json({ error: "Invalid credentials" });
      }
      return next(err);
    }
  });

  return router;
}

module.exports = { authRoutes };
