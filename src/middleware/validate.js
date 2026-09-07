"use strict";

/**
 * Validates and normalises a request part against a Zod schema. On success the
 * parsed (coerced, stripped) value replaces the raw one.
 */
function validate(schema, part = "body") {
  return (req, res, next) => {
    const result = schema.safeParse(req[part]);
    if (!result.success) {
      return res.status(400).json({
        error: "Validation failed",
        details: result.error.issues.map((i) => ({
          path: i.path.join("."),
          message: i.message
        }))
      });
    }
    // req.query / req.params getters are read-only on newer Express; assign
    // defensively.
    try {
      req[part] = result.data;
    } catch {
      Object.defineProperty(req, part, { value: result.data, configurable: true });
    }
    return next();
  };
}

module.exports = { validate };
