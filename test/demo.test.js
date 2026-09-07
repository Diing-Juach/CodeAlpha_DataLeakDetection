"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");

const { buildContext } = require("./helpers/context");

async function seedUsers(ctx) {
  for (const email of ["ann@corp.com", "ben@corp.com", "cat@other.com"]) {
    await request(ctx.app).post("/auth/register").send({ email, password: "abcdefgh12" });
  }
}

test("safe-search: a plain term matches by substring", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  await seedUsers(ctx);

  const hit = await request(ctx.app).get("/demo/safe-search").query({ q: "corp.com" });
  assert.equal(hit.status, 200);
  assert.equal(hit.body.mode, "parameterised");
  assert.equal(hit.body.detector.flagged, false);
  assert.equal(hit.body.results.length, 2);
});

test("safe-search: payload is flagged by the detector AND neutralised by the query", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  await seedUsers(ctx);

  const attack = await request(ctx.app).get("/demo/safe-search").query({ q: "' OR 1=1 --" });
  assert.equal(attack.status, 200); // report-only on this endpoint
  assert.equal(attack.body.detector.flagged, true);
  assert.ok(attack.body.detector.codes.includes("tautology_numeric"));
  assert.equal(attack.body.results.length, 0);
  assert.equal(attack.body.query_verdict, "neutralised");
});

test("safe-search treats LIKE wildcards as literals", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  await seedUsers(ctx);
  const res = await request(ctx.app).get("/demo/safe-search").query({ q: "%" });
  assert.equal(res.status, 200);
  assert.equal(res.body.results.length, 0); // no address literally contains "%"
});

test("vulnerable-search is disabled by default", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const res = await request(ctx.app).get("/demo/vulnerable-search").query({ q: "ann" });
  assert.equal(res.status, 404);
});

test("vulnerable-search, when enabled, actually leaks via OR 1=1", async (t) => {
  const ctx = buildContext({ ENABLE_VULNERABLE_DEMO: "true" });
  t.after(ctx.close);
  await seedUsers(ctx);

  const normal = await request(ctx.app).get("/demo/vulnerable-search").query({ q: "ann" });
  assert.equal(normal.status, 200);
  assert.equal(normal.body.results.length, 1);

  const leak = await request(ctx.app).get("/demo/vulnerable-search").query({ q: "' OR 1=1 -- " });
  assert.equal(leak.status, 200);
  assert.equal(leak.body.results.length, 3);
  assert.equal(leak.body.detector.flagged, true);
  assert.ok(leak.body.detector.codes.includes("tautology_numeric"));
});
