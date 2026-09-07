"use strict";

/**
 * Minimal structured logger. One JSON object per line so Cloud Logging (or
 * `jq`) can parse it, with a human-readable fallback in development.
 *
 * No dependency on purpose: the whole point of this project is to keep the
 * security-relevant surface small and auditable.
 */

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };

function createLogger(options = {}) {
  const pretty = options.pretty ?? process.env.NODE_ENV !== "production";
  const minLevel = LEVELS[options.level || process.env.LOG_LEVEL || "info"] ?? LEVELS.info;
  const base = options.base || {};
  const sink = options.sink || ((line) => process.stdout.write(line + "\n"));

  function emit(level, msg, fields) {
    if (LEVELS[level] < minLevel) return;
    const record = { ts: new Date().toISOString(), level, msg, ...base, ...fields };

    if (pretty) {
      const extra = { ...record };
      delete extra.ts;
      delete extra.level;
      delete extra.msg;
      const tail = Object.keys(extra).length ? " " + JSON.stringify(extra) : "";
      sink(`${record.ts} ${level.toUpperCase().padEnd(5)} ${msg}${tail}`);
    } else {
      sink(JSON.stringify(record));
    }
  }

  return {
    debug: (msg, fields) => emit("debug", msg, fields),
    info: (msg, fields) => emit("info", msg, fields),
    warn: (msg, fields) => emit("warn", msg, fields),
    error: (msg, fields) => emit("error", msg, fields),
    child: (childFields) => createLogger({ ...options, base: { ...base, ...childFields } })
  };
}

module.exports = { createLogger };
