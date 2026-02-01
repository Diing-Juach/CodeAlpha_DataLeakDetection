const { Pool } = require("pg");
const { config } = require("./config");

const pool = new Pool({
  connectionString: config.databaseUrl
});

// Simple helper enforcing parameterized usage
async function query(text, params) {
  return pool.query(text, params);
}

module.exports = { pool, query };
