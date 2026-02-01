const express = require("express");
const { z } = require("zod");

const { requireAuth } = require("../middleware/auth");
const { validateBody } = require("../middleware/validate");
const { query } = require("../db");
const { encryptUtf8, decryptUtf8 } = require("../crypto/aesGcm");

const router = express.Router();

//Returning the authenticated user's profile
router.get("/", requireAuth, async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT id, email, created_at
       FROM users
       WHERE id = $1`,
      [req.user.id]
    );

    if (rows.length === 0) return res.status(404).json({ error: "User not found" });
    return res.json({ user: rows[0] });
  } catch (err) {
    return next(err);
  }
});

const secretSchema = z.object({
  secret: z.string().min(1).max(2000)
});

//Saving an encrypted secret for the authenticated user
router.post("/secret", requireAuth, validateBody(secretSchema), async (req, res, next) => {
  try {
    const enc = encryptUtf8(req.body.secret);

    const { rows } = await query(
      `INSERT INTO secrets (user_id, ciphertext_b64, iv_b64, tag_b64)
       VALUES ($1, $2, $3, $4)
       RETURNING id, created_at`,
      [req.user.id, enc.ciphertext_b64, enc.iv_b64, enc.tag_b64]
    );

    return res.status(201).json({ saved: rows[0] });
  } catch (err) {
    return next(err);
  }
});

//Fetching and decrypting the latest saved secret for the authenticated user
router.get("/secret", requireAuth, async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT id, ciphertext_b64, iv_b64, tag_b64, created_at
       FROM secrets
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 1`,
      [req.user.id]
    );

    if (rows.length === 0) return res.json({ secret: null });

    const row = rows[0];
    const secret = decryptUtf8({
      ciphertext_b64: row.ciphertext_b64,
      iv_b64: row.iv_b64,
      tag_b64: row.tag_b64
    });

    return res.json({ secret, meta: { id: row.id, created_at: row.created_at } });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
