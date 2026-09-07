"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");

const { buildContext } = require("./helpers/context");

test("GET /health reports db up", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const res = await request(ctx.app).get("/health");
  assert.equal(res.status, 200);
  assert.equal(res.body.ok, true);
  assert.equal(res.body.db, "up");
  assert.equal(res.body.env, "test");
});

test("unknown route returns 404 JSON", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const res = await request(ctx.app).get("/nope");
  assert.equal(res.status, 404);
  assert.equal(res.body.error, "Not found");
});

test("every response carries an X-Request-Id", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const res = await request(ctx.app).get("/health");
  assert.match(res.headers["x-request-id"], /[0-9a-f-]{36}/);
});
