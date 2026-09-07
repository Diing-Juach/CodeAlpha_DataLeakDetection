"use strict";

/**
 * Privileged data export. Reachable only behind a valid `admin:export`
 * capability (enforced by middleware in the route).
 *
 * By default every secret is returned as ciphertext + IV + tag only. Plaintext
 * is included only when BOTH:
 *   - the deployment sets ALLOW_PLAINTEXT_EXPORT=true, and
 *   - the caller explicitly asks for it (?plaintext=true).
 * Otherwise `plaintextRequested` is reported back as "denied" so the caller
 * knows the switch is off rather than silently getting ciphertext.
 */
function createAdminService({ userRepo, secretRepo, cipher, config }) {
  async function exportUsers({ plaintext = false } = {}) {
    const [users, secretsByUser] = await Promise.all([
      userRepo.listAll(),
      secretRepo.latestByUser()
    ]);

    const includePlaintext = plaintext && config.allowPlaintextExport;

    const rows = users.map((u) => {
      const secretRow = secretsByUser.get(u.id) || null;
      const entry = {
        id: u.id,
        email: u.email,
        created_at: u.created_at,
        secret: secretRow
          ? {
              id: secretRow.id,
              created_at: secretRow.created_at,
              ciphertext_b64: secretRow.ciphertext_b64,
              iv_b64: secretRow.iv_b64,
              tag_b64: secretRow.tag_b64
            }
          : null
      };

      if (includePlaintext && secretRow) {
        entry.secret.plaintext = cipher.decrypt(secretRow);
      }

      return entry;
    });

    return {
      exported_at: new Date().toISOString(),
      count: rows.length,
      encryption: "aes-256-gcm",
      plaintext:
        !plaintext
          ? "not_requested"
          : config.allowPlaintextExport
            ? "included"
            : "denied_by_server_policy",
      users: rows
    };
  }

  return { exportUsers };
}

module.exports = { createAdminService };
