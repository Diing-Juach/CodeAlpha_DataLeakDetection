function validateBody(schema) {
  return (req, res, next) => {
    //Validating request body against provided schema
    const parsed = schema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        error: "Validation error",
        //Returning normalized issue details for client consumption
        details: parsed.error.issues.map((i) => ({
          path: i.path.join("."),
          message: i.message
        }))
      });
    }

    //Replacing body with parsed, type-safe data
    req.body = parsed.data;
    next();
  };
}

module.exports = { validateBody };
