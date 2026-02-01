const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { z } = require("zod");

const { query } = require("../db");
const { config } = require("../config");
const { validateBody } = require("../middleware/validate");
const { rateLimit } = require("../middleware/rateLimit");

const router = express.Router();

//Validating incoming auth payloads
const registerSchema = z.object({
  email: z.string().email().max(200),
  password: z.string().min(8).max(200)
});

const loginSchema = z.object({
  email: z.string().email().max(200),
  password: z.string().min(1).max(200)
});

router.post(
  "/register",
  rateLimit({ windowMs: 60_000, max: 20 }),
  validateBody(registerSchema),
  async (req, res, next) => {
    try {
      const { email, password } = req.body;

      //Hashing password before storing
      const pwHash = await bcrypt.hash(password, 12);

      const { rows } = await query(
        `INSERT INTO users (email, password_hash)
         VALUES ($1, $2)
         RETURNING id, email, created_at`,
        [email.toLowerCase(), pwHash]
      );

      return res.status(201).json({ user: rows[0] });
    } catch (err) {
      //Handling unique constraint violation (email already registered)
      if (err && err.code === "23505") {
        return res.status(409).json({ error: "Email already exists" });
      }
      return next(err);
    }
  }
);

router.post(
  "/login",
  rateLimit({ windowMs: 60_000, max: 30 }),
  validateBody(loginSchema),
  async (req, res, next) => {
    try {
      const { email, password } = req.body;

      //Fetching user by normalized email
      const { rows } = await query(
        `SELECT id, email, password_hash
         FROM users
         WHERE email = $1`,
        [email.toLowerCase()]
      );

      if (rows.length === 0) {
        return res.status(401).json({ error: "Invalid credentials" });
      }

      const user = rows[0];
      const ok = await bcrypt.compare(password, user.password_hash);
      if (!ok) {
        return res.status(401).json({ error: "Invalid credentials" });
      }

      //Issuing a short-lived JWT with user id in `sub`
      const token = jwt.sign({ email: user.email }, config.jwtSecret, {
        subject: String(user.id),
        expiresIn: "2h"
      });

      return res.json({ token });
    } catch (err) {
      return next(err);
    }
  }
);

module.exports = router;
