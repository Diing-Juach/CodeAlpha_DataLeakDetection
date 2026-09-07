"use strict";

/**
 * Layer 1 of the "double layer" model: a lightweight, WAF-style request
 * screen. It is NOT the thing that makes the app safe — parameterised queries
 * (Layer 2) are. It exists to *detect and surface* attempts early, and,
 * optionally, to block them before they reach a handler.
 *
 * Signatures are intentionally conservative to keep false positives low:
 * the SQL line-comment rule, for example, requires `--` / `#` to sit on a
 * token boundary rather than firing on any hyphenated string.
 *
 * Order matters: `scan()` reports the first signature that matches a field, so
 * they run most-specific / highest-signal first and the generic comment rule
 * last.
 */

const SIGNATURES = [
  { code: "union_select", label: "UNION SELECT", re: /\bunion\b[\s(]+\bselect\b/i },
  {
    code: "stacked_query",
    label: "stacked statement",
    re: /;\s*(drop|alter|truncate|create|grant|delete|insert|update|exec(?:ute)?)\b/i
  },
  { code: "tautology_numeric", label: "OR/AND 1=1", re: /\b(or|and)\b\s+(\d+)\s*=\s*\2\b/i },
  {
    // Quoted-string tautology, e.g.  ' OR 'a'='a  (trailing quote optional,
    // which is how the payload usually arrives).
    code: "tautology_string",
    label: "OR 'x'='x'",
    re: /\b(or|and)\b\s+(['"])[^'"]{0,60}\2\s*=\s*(['"])[^'"]{0,60}\3?/i
  },
  { code: "time_based", label: "time-based probe", re: /\b(sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(/i },
  { code: "schema_probe", label: "schema/metadata probe", re: /\binformation_schema\b|\bpg_catalog\b|\bsqlite_master\b/i },
  { code: "file_access", label: "file primitive", re: /\b(load_file|into\s+(out|dump)file|pg_read_file|copy\b[\s\S]*\bfrom\b)\b/i },
  { code: "mssql_proc", label: "xp_/sp_ procedure", re: /\b(xp_cmdshell|xp_\w+|sp_executesql)\b/i },
  { code: "sql_block_comment", label: "/* */ comment", re: /\/\*[\s\S]*?\*\// },
  { code: "sql_line_comment", label: "-- / # comment", re: /(?:^|[\s'"`)(;])(?:--|#)(?:\s|$)/ }
];

function collectStrings(value, out, depth = 0) {
  if (value == null || depth > 6) return;
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const v of value) collectStrings(v, out, depth + 1);
  } else if (typeof value === "object") {
    for (const v of Object.values(value)) collectStrings(v, out, depth + 1);
  }
}

function scan(strings) {
  const hits = [];
  for (const raw of strings) {
    const s = String(raw).slice(0, 4000);
    for (const sig of SIGNATURES) {
      if (sig.re.test(s)) {
        hits.push({ code: sig.code, label: sig.label, sample: s.slice(0, 120) });
        break; // one hit per field is enough
      }
    }
  }
  return hits;
}

/**
 * @param {object}   opts
 * @param {boolean}  opts.block  respond 400 on a hit (default true)
 * @param {function} opts.skip   `(req) => boolean` to bypass entirely
 */
function sqlInjectionDetect({ block = true, skip } = {}) {
  return (req, res, next) => {
    if (typeof skip === "function" && skip(req)) return next();

    const strings = [];
    collectStrings(req.query, strings);
    collectStrings(req.body, strings);
    collectStrings(req.params, strings);

    const hits = scan(strings);
    if (hits.length === 0) return next();

    const detail = hits.map((h) => ({ code: h.code, label: h.label }));
    const log = req.log || console;
    log.warn("sqli signature matched", {
      ip: req.ip,
      method: req.method,
      path: req.originalUrl.split("?")[0],
      blocked: block,
      hits: detail
    });

    res.locals.sqliHits = hits;

    if (!block) return next();

    return res.status(400).json({
      error: "Potential SQL injection payload detected",
      layer: "detection",
      detected: detail
    });
  };
}

module.exports = { sqlInjectionDetect, SIGNATURES, scan };
