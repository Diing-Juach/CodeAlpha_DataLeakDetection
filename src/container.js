"use strict";

const { createCipher } = require("./crypto/aesGcm");
const { createUserRepo } = require("./repositories/userRepo");
const { createSecretRepo } = require("./repositories/secretRepo");
const { createCapabilityRepo } = require("./repositories/capabilityRepo");
const { createAuthService } = require("./services/authService");
const { createSecretService } = require("./services/secretService");
const { createAdminService } = require("./services/adminService");

/**
 * Composition root. Given a database and config, wire the repositories and
 * services once and hand the result to the app/route layer. Keeping this
 * explicit (rather than each module `require`-ing its own singletons) is what
 * lets the tests run the whole stack against an in-memory database.
 */
function createContainer({ db, config, logger }) {
  const cipher = createCipher(config.dataKeyBase64);

  const userRepo = createUserRepo(db);
  const secretRepo = createSecretRepo(db);
  const capabilityRepo = createCapabilityRepo(db);

  const authService = createAuthService({ userRepo, config });
  const secretService = createSecretService({ secretRepo, cipher });
  const adminService = createAdminService({ userRepo, secretRepo, cipher, config });

  return {
    db,
    config,
    logger,
    cipher,
    repos: { userRepo, secretRepo, capabilityRepo },
    services: { authService, secretService, adminService }
  };
}

module.exports = { createContainer };
