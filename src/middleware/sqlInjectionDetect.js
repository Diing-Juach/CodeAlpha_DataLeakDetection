
 //Lightweight SQL injection detection for demo purposes.
const DEFAULT_SIGNATURES = [
  { code: "union_select", re: /\bunion\b\s+\bselect\b/i },
  { code: "tautology_1eq1", re: /\b(or|and)\b\s+1\s*=\s*1\b/i },
  { code: "tautology_str_eq", re: /\b(or|and)\b\s+['"][^'"]+['"]\s*=\s*['"][^'"]+['"]/i },
  { code: "sql_comment_dash", re: /--/ },
  { code: "sql_comment_block", re: /\/\*/ },
  { code: "stacked_query_ddl_dml", re: /;\s*(drop|alter|truncate|delete|insert|update)\b/i },
  { code: "mssql_xp_proc", re: /\bxp_\w+/i }
];

// Recursively collecting all string values from inputs
function flattenStrings(value, out) {
  if (value == null) return;
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const v of value) flattenStrings(v, out);
    return;
  }
  if (typeof value === "object") {
    for (const v of Object.values(value)) flattenStrings(v, out);
  }
}

function sqlInjectionDetect({
  block = true,
  signatures = DEFAULT_SIGNATURES,
  scanHeaders = false,
  skip
} = {}) {
  return (req, res, next) => {
    if (typeof skip === "function" && skip(req)) return next();

    const parts = [];
    flattenStrings(req.query, parts);
    flattenStrings(req.body, parts);
    if (scanHeaders) flattenStrings(req.headers, parts);

    const hits = [];

    for (const s of parts) {
      const trimmed = String(s).slice(0, 2000);
      for (const sig of signatures) {
        const re = sig.re;
        if (re?.global) re.lastIndex = 0;

        if (re?.test(trimmed)) {
          hits.push({
            code: sig.code,
            pattern: String(re),
            sample: trimmed.slice(0, 160)
          });
          break;
        }
      }
    }

    if (hits.length === 0) return next();

    console.warn("[sql-injection-detect]", {
      ip: req.ip,
      method: req.method,
      path: req.originalUrl,
      hits: hits.map((h) => ({ code: h.code, pattern: h.pattern }))
    });

    if (!block) return next();

    return res.status(400).json({
      error: "Potential SQL injection payload detected",
      detected: hits.map((h) => ({ code: h.code, pattern: h.pattern }))
    });
  };
}

module.exports = { sqlInjectionDetect };
