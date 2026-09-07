"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");

const { buildContext } = require("./helpers/context");

test("register + login issues a working JWT", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);

  const reg = await request(ctx.app)
    .post("/auth/register")
    .send({ email: "Alice@Example.com", password: "correct horse battery" });
  assert.equal(reg.status, 201);
  assert.equal(reg.body.user.email, "alice@example.com"); // normalised
  assert.ok(!("password" in reg.body.user) && !("password_hash" in reg.body.user));

  const login = await request(ctx.app)
    .post("/auth/login")
    .send({ email: "alice@example.com", password: "correct horse battery" });
  assert.equal(login.status, 200);
  assert.match(login.body.token, /^eyJ/);

  const me = await request(ctx.app).get("/me").set("Authorization", `Bearer ${login.body.token}`);
  assert.equal(me.status, 200);
  assert.equal(me.body.user.email, "alice@example.com");
});

test("duplicate email is rejected with 409", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const body = { email: "dup@example.com", password: "abcdefgh12" };
  assert.equal((await request(ctx.app).post("/auth/register").send(body)).status, 201);
  const second = await request(ctx.app).post("/auth/register").send(body);
  assert.equal(second.status, 409);
});

test("wrong password and unknown user both return generic 401", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  await request(ctx.app).post("/auth/register").send({ email: "bob@example.com", password: "abcdefgh12" });

  const wrong = await request(ctx.app).post("/auth/login").send({ email: "bob@example.com", password: "nope" });
  const unknown = await request(ctx.app).post("/auth/login").send({ email: "ghost@example.com", password: "whatever1" });
  assert.equal(wrong.status, 401);
  assert.equal(unknown.status, 401);
  assert.equal(wrong.body.error, unknown.body.error);
});

test("weak/invalid registration input is rejected with 400", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const short = await request(ctx.app).post("/auth/register").send({ email: "x@y.com", password: "short" });
  const bad = await request(ctx.app).post("/auth/register").send({ email: "not-an-email", password: "longenough" });
  assert.equal(short.status, 400);
  assert.equal(bad.status, 400);
});

test("SQL-injection login payload is blocked by the detector (Layer 1)", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const res = await request(ctx.app)
    .post("/auth/login")
    .send({ email: "admin@test.com' OR 1=1 --", password: "x" });
  assert.equal(res.status, 400);
  assert.equal(res.body.layer, "detection");
});

test("/me without a token is 401", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  assert.equal((await request(ctx.app).get("/me")).status, 401);
  assert.equal((await request(ctx.app).get("/me").set("Authorization", "Bearer garbage")).status, 401);
});
