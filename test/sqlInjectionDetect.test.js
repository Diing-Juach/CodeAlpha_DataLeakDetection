"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const { scan } = require("../src/middleware/sqlInjectionDetect");

const flags = (s) => scan([s]).map((h) => h.code);

test("flags classic injection payloads", () => {
  assert.deepEqual(flags("' OR 1=1 --"), ["tautology_numeric"]);
  assert.ok(flags("admin'--").includes("sql_line_comment"));
  assert.ok(flags("1' UNION SELECT username, password FROM users").includes("union_select"));
  assert.ok(flags("x' OR 'a'='a").includes("tautology_string"));
  assert.ok(flags("'; DROP TABLE users; --").includes("stacked_query"));
  assert.ok(flags("1 AND sleep(5)").includes("time_based"));
  assert.ok(flags("' UNION SELECT * FROM information_schema.tables --").length > 0);
});

test("does not flag ordinary input (no false positives)", () => {
  for (const ok of [
    "alice@example.com",
    "O'Brien",
    "2024-01-15",
    "well-known-value",
    "some--dashed--slug",
    "The total is 1 = 1 apple", // no OR/AND keyword
    "SELECT the best plan for your team",
    "rock & roll #1 hits",
    "price: $5/month"
  ]) {
    assert.deepEqual(scan([ok]), [], `should not flag: ${ok}`);
  }
});

test("reports at most one hit per offending field", () => {
  const hits = scan(["clean value", "x' OR 1=1 -- and a comment"]);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].code, "tautology_numeric");
});
