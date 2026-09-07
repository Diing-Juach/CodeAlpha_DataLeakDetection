"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");

const { buildContext } = require("./helpers/context");

async function registerAndLogin(app, email = "user@example.com") {
  await request(app).post("/auth/register").send({ email, password: "abcdefgh12" });
  const res = await request(app).post("/auth/login").send({ email, password: "abcdefgh12" });
  return res.body.token;
}

test("stores a secret encrypted and returns it decrypted to the owner", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const token = await registerAndLogin(ctx.app);

  const save = await request(ctx.app)
    .post("/me/secret")
    .set("Authorization", `Bearer ${token}`)
    .send({ secret: "my API key is ABC-123" });
  assert.equal(save.status, 201);
  assert.equal(save.body.encryption, "aes-256-gcm");

  // Ciphertext only in the database.
  const rows = (await ctx.db.query("SELECT ciphertext_b64 FROM secrets")).rows;
  assert.equal(rows.length, 1);
  assert.ok(!rows[0].ciphertext_b64.includes("ABC-123"));

  const read = await request(ctx.app).get("/me/secret").set("Authorization", `Bearer ${token}`);
  assert.equal(read.status, 200);
  assert.equal(read.body.secret, "my API key is ABC-123");
});

test("secrets are scoped per user", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const alice = await registerAndLogin(ctx.app, "alice@example.com");
  const bob = await registerAndLogin(ctx.app, "bob@example.com");

  await request(ctx.app).post("/me/secret").set("Authorization", `Bearer ${alice}`).send({ secret: "alice-only" });

  const bobRead = await request(ctx.app).get("/me/secret").set("Authorization", `Bearer ${bob}`);
  assert.equal(bobRead.status, 200);
  assert.equal(bobRead.body.secret, null);
});

test("GET /me/secret returns null when nothing stored", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const token = await registerAndLogin(ctx.app);
  const read = await request(ctx.app).get("/me/secret").set("Authorization", `Bearer ${token}`);
  assert.equal(read.status, 200);
  assert.equal(read.body.secret, null);
});

test("secret endpoints require auth", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  assert.equal((await request(ctx.app).post("/me/secret").send({ secret: "x" })).status, 401);
  assert.equal((await request(ctx.app).get("/me/secret")).status, 401);
});
