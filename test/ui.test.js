"use strict";

/**
 * Front-end tests: the real src/public/index.html + app.js are loaded into
 * jsdom, pointed at a live in-memory-backed server, and driven by clicking the
 * actual buttons. This verifies the DOM wiring and every console action
 * end-to-end, not just the HTTP API.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

const { buildContext } = require("./helpers/context");

const HTML = fs.readFileSync(path.join(__dirname, "..", "src", "public", "index.html"), "utf8");
const APP_JS = fs.readFileSync(path.join(__dirname, "..", "src", "public", "app.js"), "utf8");

const CAP = "ui-capability-token-0123456789abcd";

async function bootConsole(t) {
  const ctx = buildContext({ ENABLE_VULNERABLE_DEMO: "true" });
  await ctx.grantCapability(CAP);
  // seed a few users so the leak lane has something to leak
  for (const e of ["ann@corp.test", "ben@corp.test", "cat@corp.test"]) {
    await ctx.db.query("INSERT INTO users (id,email,password_hash) VALUES ($1,$2,$3)", [
      require("crypto").randomUUID(),
      e,
      "$2a$12$abcdefghijklmnopqrstuvwxYZ0123456789abcdefghijklmnopqr"
    ]);
  }

  const server = await new Promise((res) => {
    const s = ctx.app.listen(0, "127.0.0.1", () => res(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;

  const dom = new JSDOM(HTML, { url: base + "/", runScripts: "outside-only", pretendToBeVisual: true });
  const { window } = dom;
  window.fetch = (input, init) => fetch(new URL(input, base), init);

  // Track the status-rail poll interval so teardown can stop it cleanly.
  const intervals = [];
  const realSetInterval = window.setInterval.bind(window);
  window.setInterval = (fn, ms, ...rest) => {
    const id = realSetInterval(fn, ms, ...rest);
    intervals.push(id);
    return id;
  };

  window.eval(APP_JS);

  t.after(async () => {
    intervals.forEach((id) => window.clearInterval(id));
    // Neutralise any late fetch so a straggler can't touch a closing DOM.
    window.fetch = () =>
      Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve("{}"), json: () => Promise.resolve({}) });
    await new Promise((r) => setTimeout(r, 250));
    try {
      window.close();
    } catch {
      /* ignore */
    }
    await new Promise((r) => server.close(r));
    await ctx.close();
  });

  return { window, doc: window.document, base, ctx };
}

function waitFor(fn, { timeout = 4000, label = "condition" } = {}) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = () => {
      let v;
      try {
        v = fn();
      } catch (e) {
        v = false;
      }
      if (v) return resolve(v);
      if (Date.now() - start > timeout) return reject(new Error("timeout waiting for " + label));
      setTimeout(tick, 15);
    };
    tick();
  });
}

const txt = (el) => (el.textContent || "").trim();

test("status rail polls /health and shows db up + detector armed", async (t) => {
  const { doc } = await bootConsole(t);
  await waitFor(() => txt(doc.getElementById("v-db")) === "up", { label: "db=up" });
  assert.equal(txt(doc.getElementById("v-waf")), "armed");
  assert.ok(doc.getElementById("dot-api").className.includes("dot--live"));
  assert.equal(txt(doc.getElementById("v-vuln")), "exposed");
});

test("register then login populates the session strip", async (t) => {
  const { doc } = await bootConsole(t);
  doc.getElementById("email").value = "pilot@lab.test";
  doc.getElementById("password").value = "abcdefgh12";

  doc.getElementById("btn-register").click();
  await waitFor(() => txt(doc.getElementById("rb-auth")).includes("pilot@lab.test"), { label: "register response" });
  assert.match(txt(doc.getElementById("rv-auth")), /created/);

  doc.getElementById("btn-login").click();
  await waitFor(() => doc.getElementById("session").hidden === false, { label: "session visible" });
  assert.equal(txt(doc.getElementById("s-email")), "pilot@lab.test");
  assert.match(txt(doc.getElementById("s-token")), /\w{20,}…$/);
  assert.match(txt(doc.getElementById("rv-auth")), /authenticated/);
});

test("vault: store shows ciphertext, retrieve returns the plaintext to the owner", async (t) => {
  const { doc } = await bootConsole(t);
  doc.getElementById("email").value = "vault@lab.test";
  doc.getElementById("password").value = "abcdefgh12";
  doc.getElementById("btn-register").click();
  await waitFor(() => txt(doc.getElementById("rb-auth")).includes("vault@lab.test"));
  doc.getElementById("btn-login").click();
  await waitFor(() => doc.getElementById("session").hidden === false);

  doc.getElementById("secret").value = "s3cr3t-launch-code";
  doc.getElementById("btn-secret-save").click();
  await waitFor(() => /sealed/.test(txt(doc.getElementById("rv-vault"))), { label: "secret saved" });
  const stored = txt(doc.getElementById("rb-vault"));
  assert.ok(!stored.includes("s3cr3t-launch-code"), "store response must not echo plaintext");

  doc.getElementById("btn-secret-read").click();
  await waitFor(() => txt(doc.getElementById("rb-vault")).includes("s3cr3t-launch-code"), { label: "secret read back" });
  assert.match(txt(doc.getElementById("rv-vault")), /decrypted/);
});

test("payload chips populate the payload input", async (t) => {
  const { doc } = await bootConsole(t);
  const chips = doc.querySelectorAll("#payload-chips .chip");
  assert.ok(chips.length >= 5);
  chips[2].click();
  assert.equal(doc.getElementById("payload").value, chips[2].textContent);
});

test("injection range: blocked / neutralised / leaked across the three lanes", async (t) => {
  const { doc } = await bootConsole(t);
  doc.getElementById("payload").value = "' OR 1=1 --";
  doc.getElementById("btn-range").click();

  // rv-range verdict is the very last thing runRange sets.
  await waitFor(() => /layer 1/.test(txt(doc.getElementById("rv-range"))), { label: "range complete" });

  assert.match(doc.getElementById("lane-waf").innerHTML, /blocked/i);
  assert.match(doc.getElementById("lane-safe").innerHTML, /neutralised/i);
  assert.match(doc.getElementById("lane-vuln").innerHTML, /leaked/i);
  assert.match(txt(doc.getElementById("rv-range")), /layer 1 held/);
  assert.ok(txt(doc.getElementById("rb-range")).includes("tautology_numeric"));
});

test("injection range with a benign term does not cry wolf", async (t) => {
  const { doc } = await bootConsole(t);
  doc.getElementById("payload").value = "corp.test";
  doc.getElementById("btn-range").click();
  await waitFor(() => /benign input/.test(txt(doc.getElementById("rv-range"))), { label: "range complete" });

  assert.match(doc.getElementById("lane-safe").innerHTML, /executed · \d+ row/i);
  assert.match(doc.getElementById("lane-waf").innerHTML, /not a payload/i);
});

test("privileged export: denied without a token, ciphertext with one", async (t) => {
  const { doc } = await bootConsole(t);

  // seed one account with a stored secret, through the UI
  doc.getElementById("email").value = "target@lab.test";
  doc.getElementById("password").value = "abcdefgh12";
  doc.getElementById("btn-register").click();
  await waitFor(() => txt(doc.getElementById("rb-auth")).includes("target@lab.test"));
  doc.getElementById("btn-login").click();
  await waitFor(() => doc.getElementById("session").hidden === false);
  doc.getElementById("secret").value = "corporate-crown-jewels";
  doc.getElementById("btn-secret-save").click();
  await waitFor(() => /sealed/.test(txt(doc.getElementById("rv-vault"))));

  doc.getElementById("btn-export-nocap").click();
  await waitFor(() => /denied/.test(txt(doc.getElementById("rv-admin"))), { label: "nocap denied" });
  assert.ok(txt(doc.getElementById("rb-admin")).includes("Missing capability token"));

  doc.getElementById("cap").value = CAP;
  doc.getElementById("btn-export").click();
  await waitFor(() => /ciphertext/.test(txt(doc.getElementById("rv-admin"))), { label: "export ok" });
  let body = txt(doc.getElementById("rb-admin"));
  assert.ok(body.includes("ciphertext_b64"), "export should carry ciphertext");
  assert.ok(body.includes("not_requested"), "plaintext not requested");
  assert.ok(!body.includes("corporate-crown-jewels"), "plaintext must not appear");

  doc.getElementById("btn-export-plain").click();
  await waitFor(() => txt(doc.getElementById("rb-admin")).includes("denied_by_server_policy"), { label: "plaintext refused" });
  assert.ok(!txt(doc.getElementById("rb-admin")).includes("corporate-crown-jewels"));
});

test("sign out clears the session", async (t) => {
  const { doc } = await bootConsole(t);
  doc.getElementById("email").value = "bye@lab.test";
  doc.getElementById("password").value = "abcdefgh12";
  doc.getElementById("btn-register").click();
  await waitFor(() => txt(doc.getElementById("rb-auth")).includes("bye@lab.test"));
  doc.getElementById("btn-login").click();
  await waitFor(() => doc.getElementById("session").hidden === false);

  doc.getElementById("btn-logout").click();
  await waitFor(() => doc.getElementById("session").hidden === true, { label: "session hidden" });
  assert.match(txt(doc.getElementById("rv-auth")), /signed out/);
});
