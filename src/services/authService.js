"use strict";

const crypto = require("crypto");

const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const BCRYPT_COST = 12;

// A valid hash of a random value, computed once. Compared against on the
// "unknown user" path so login timing does not leak account existence.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(32).toString("hex"), BCRYPT_COST);

/**
 * Registration, login and token verification. Returns plain data / throws
 * tagged errors; HTTP concerns stay in the route layer.
 */
function createAuthService({ userRepo, config }) {
  async function register({ email, password }) {
    const passwordHash = await bcrypt.hash(password, BCRYPT_COST);
    // May throw { code: "EMAIL_TAKEN" }.
    return userRepo.create({ email, passwordHash });
  }

  async function login({ email, password }) {
    const user = await userRepo.findByEmail(email);

    // Always run a bcrypt comparison, even when the user is unknown, so the
    // response time does not reveal whether the address exists.
    const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);

    if (!user || !ok) {
      const err = new Error("Invalid credentials");
      err.code = "BAD_CREDENTIALS";
      throw err;
    }

    const token = jwt.sign({ email: user.email }, config.jwtSecret, {
      subject: String(user.id),
      expiresIn: config.jwtTtl
    });

    return { token, user: { id: user.id, email: user.email, created_at: user.created_at } };
  }

  function verifyToken(token) {
    const payload = jwt.verify(token, config.jwtSecret);
    return { id: payload.sub, email: payload.email };
  }

  return { register, login, verifyToken };
}

module.exports = { createAuthService };
