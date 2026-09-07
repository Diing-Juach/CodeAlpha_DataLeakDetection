"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");

const { buildContext } = require("./helpers/context");

const CAP = "capability-token-abcdefghijklmnop";

async function seedUserWithSecret(ctx, email = "victim@example.com", secret = "TOP-SECRET-VALUE") {
  await request(ctx.app).post("/auth/register").send({ email, password: "abcdefgh12" });
  const login = await request(ctx.app).post("/auth/login").send({ email, password: "abcdefgh12" });
  await request(ctx.app)
    .post("/me/secret")
    .set("Authorization", `Bearer ${login.body.token}`)
    .send({ secret });
}

test("export requires a capability token", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  const res = await request(ctx.app).get("/admin/export-users");
  assert.equal(res.status, 403);
});

test("a user JWT does NOT grant admin export", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  await request(ctx.app).post("/auth/register").send({ email: "u@example.com", password: "abcdefgh12" });
  const login = await request(ctx.app).post("/auth/login").send({ email: "u@example.com", password: "abcdefgh12" });
  const res = await request(ctx.app)
    .get("/admin/export-users")
    .set("Authorization", `Bearer ${login.body.token}`);
  assert.equal(res.status, 403);
});

test("valid capability exports metadata + ciphertext, never plaintext by default", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  await ctx.grantCapability(CAP);
  await seedUserWithSecret(ctx);

  const res = await request(ctx.app).get("/admin/export-users").set("X-Capability", CAP);
  assert.equal(res.status, 200);
  assert.equal(res.body.count, 1);
  assert.equal(res.body.plaintext, "not_requested");
  const entry = res.body.users[0];
  assert.ok(entry.secret.ciphertext_b64);
  assert.ok(!("plaintext" in entry.secret));
  assert.ok(!JSON.stringify(res.body).includes("TOP-SECRET-VALUE"));
});

test("?plaintext=true is denied unless the server allows it", async (t) => {
  const ctx = buildContext(); // ALLOW_PLAINTEXT_EXPORT defaults to false
  t.after(ctx.close);
  await ctx.grantCapability(CAP);
  await seedUserWithSecret(ctx);

  const res = await request(ctx.app).get("/admin/export-users?plaintext=true").set("X-Capability", CAP);
  assert.equal(res.status, 200);
  assert.equal(res.body.plaintext, "denied_by_server_policy");
  assert.ok(!JSON.stringify(res.body).includes("TOP-SECRET-VALUE"));
});

test("?plaintext=true decrypts when ALLOW_PLAINTEXT_EXPORT=true", async (t) => {
  const ctx = buildContext({ ALLOW_PLAINTEXT_EXPORT: "true" });
  t.after(ctx.close);
  await ctx.grantCapability(CAP);
  await seedUserWithSecret(ctx);

  const res = await request(ctx.app).get("/admin/export-users?plaintext=true").set("X-Capability", CAP);
  assert.equal(res.status, 200);
  assert.equal(res.body.plaintext, "included");
  assert.equal(res.body.users[0].secret.plaintext, "TOP-SECRET-VALUE");
});

test("wrong scope and expired capability are both rejected", async (t) => {
  const ctx = buildContext();
  t.after(ctx.close);
  await ctx.grantCapability("scoped-wrong", { scope: "reports:read" });
  await ctx.grantCapability("already-expired", { expiresAt: new Date(Date.now() - 1000) });

  assert.equal((await request(ctx.app).get("/admin/export-users").set("X-Capability", "scoped-wrong")).status, 403);
  assert.equal((await request(ctx.app).get("/admin/export-users").set("X-Capability", "already-expired")).status, 403);
  assert.equal((await request(ctx.app).get("/admin/export-users").set("X-Capability", "never-issued")).status, 403);
});
