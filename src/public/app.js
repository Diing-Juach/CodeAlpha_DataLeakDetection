"use strict";

/* DATALEAK // DETECT console — talks to the live API on the same origin.
   Strict CSP: no inline handlers, everything wired here. */

(() => {
  const $ = (id) => document.getElementById(id);
  const state = { token: "", email: "", exp: 0 };

  /* ---------- localStorage (best-effort, per-viewer convenience) -------- */
  try {
    const saved = JSON.parse(localStorage.getItem("dld.session") || "null");
    if (saved && saved.exp > Date.now()) Object.assign(state, saved);
  } catch { /* ignore */ }

  /* ---------- console dock ------------------------------------------- */
  const dock = $("logdock");
  const dockScroll = $("logdock-scroll");
  const dockLast = $("logdock-last");
  $("logdock-bar").addEventListener("click", () => dock.classList.toggle("is-open"));

  function log(kind, method, path, status, note) {
    const t = new Date().toISOString().slice(11, 23);
    const line = document.createElement("div");
    line.className =
      "logline " +
      (kind === "note"
        ? "logline--note"
        : status >= 500 || kind === "err"
          ? "logline--err"
          : status >= 400
            ? "logline--warn"
            : "logline--ok");
    if (kind === "note") {
      line.textContent = `${t}  ${note}`;
    } else {
      line.innerHTML =
        `<span class="t">${t}</span>  ` +
        `<span class="m">${method}</span> ${esc(path)} ` +
        `<span class="s">→ ${status}</span>` +
        (note ? `  ${esc(note)}` : "");
    }
    dockScroll.appendChild(line);
    dockScroll.scrollTop = dockScroll.scrollHeight;
    dockLast.textContent = line.textContent;
  }

  /* ---------- network bar ------------------------------------------- */
  const netbar = $("netbar");
  let inflight = 0;
  function netStart() {
    inflight++;
    netbar.classList.remove("is-done");
    netbar.style.width = "70%";
  }
  function netEnd() {
    inflight = Math.max(0, inflight - 1);
    if (inflight === 0) {
      netbar.style.width = "100%";
      setTimeout(() => netbar.classList.add("is-done"), 200);
      setTimeout(() => (netbar.style.width = "0%"), 600);
    }
  }

  /* ---------- fetch wrapper --------------------------------------- */
  async function api(method, path, { body, cap } = {}) {
    const headers = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (state.token) headers.Authorization = "Bearer " + state.token;
    if (cap) headers["X-Capability"] = cap;

    netStart();
    let res, data;
    try {
      res = await fetch(path, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined
      });
      const text = await res.text();
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { raw: text };
      }
    } catch (err) {
      netEnd();
      log("err", method, path, "ERR", err.message);
      return { ok: false, status: 0, data: { error: "network error: " + err.message } };
    }
    netEnd();
    log(res.ok ? "ok" : "warn", method, path, res.status);
    return { ok: res.ok, status: res.status, data };
  }

  /* ---------- rendering helpers -------------------------------- */
  function esc(s) {
    return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  }

  function renderJSON(value, indent = 0) {
    const pad = "  ".repeat(indent);
    const pad1 = "  ".repeat(indent + 1);
    if (value === null) return `<span class="j-null">null</span>`;
    if (typeof value === "number") return `<span class="j-num">${value}</span>`;
    if (typeof value === "boolean") return `<span class="j-bool">${value}</span>`;
    if (typeof value === "string") return `<span class="j-str">"${esc(value)}"</span>`;
    if (Array.isArray(value)) {
      if (value.length === 0) return `<span class="j-punc">[]</span>`;
      const items = value.map((v) => pad1 + renderJSON(v, indent + 1));
      return `<span class="j-punc">[</span>\n${items.join(`<span class="j-punc">,</span>\n`)}\n${pad}<span class="j-punc">]</span>`;
    }
    const keys = Object.keys(value);
    if (keys.length === 0) return `<span class="j-punc">{}</span>`;
    const rows = keys.map(
      (k) => `${pad1}<span class="j-key">"${esc(k)}"</span><span class="j-punc">: </span>${renderJSON(value[k], indent + 1)}`
    );
    return `<span class="j-punc">{</span>\n${rows.join(`<span class="j-punc">,</span>\n`)}\n${pad}<span class="j-punc">}</span>`;
  }

  function show(elId, result) {
    $(elId).innerHTML = renderJSON(result.data);
  }

  function verdict(elId, label, kind) {
    const el = $(elId);
    el.className = "readout__verdict verdict verdict--" + kind;
    el.textContent = label;
  }

  function busy(roId, on) {
    $(roId).classList.toggle("is-busy", on);
  }

  /* ---------- session strip ---------------------------------- */
  function persist() {
    try {
      if (state.token) localStorage.setItem("dld.session", JSON.stringify(state));
      else localStorage.removeItem("dld.session");
    } catch { /* ignore */ }
  }

  function paintSession() {
    const s = $("session");
    if (!state.token) {
      s.hidden = true;
      return;
    }
    s.hidden = false;
    $("s-email").textContent = state.email;
    $("s-token").textContent = state.token.slice(0, 32) + "…";
    $("s-exp").textContent = state.exp ? new Date(state.exp).toLocaleTimeString() : "—";
  }

  function decodeExp(token) {
    try {
      const b64 = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
      const p = JSON.parse(atob(b64));
      return p.exp ? p.exp * 1000 : 0;
    } catch {
      return 0;
    }
  }

  /* ---------- 01 · identity --------------------------------- */
  async function register() {
    busy("ro-auth", true);
    const r = await api("POST", "/auth/register", {
      body: { email: $("email").value.trim(), password: $("password").value }
    });
    busy("ro-auth", false);
    show("rb-auth", r);
    verdict("rv-auth", r.ok ? "created" : "rejected " + r.status, r.ok ? "safe" : "blocked");
  }

  async function login() {
    busy("ro-auth", true);
    const r = await api("POST", "/auth/login", {
      body: { email: $("email").value.trim(), password: $("password").value }
    });
    busy("ro-auth", false);
    show("rb-auth", r);
    if (r.ok && r.data.token) {
      state.token = r.data.token;
      state.email = r.data.user ? r.data.user.email : $("email").value.trim();
      state.exp = decodeExp(r.data.token);
      persist();
      paintSession();
      verdict("rv-auth", "authenticated", "safe");
      log("note", "", "", "", "» JWT stored in memory; expires " + new Date(state.exp).toLocaleTimeString());
    } else {
      verdict("rv-auth", "denied " + r.status, "blocked");
    }
  }

  function logout() {
    state.token = state.email = "";
    state.exp = 0;
    persist();
    paintSession();
    verdict("rv-auth", "signed out", "info");
    log("note", "", "", "", "» session cleared");
  }

  /* ---------- 02 · vault ---------------------------------- */
  async function secretSave() {
    busy("ro-vault", true);
    const r = await api("POST", "/me/secret", { body: { secret: $("secret").value } });
    busy("ro-vault", false);
    show("rb-vault", r);
    verdict("rv-vault", r.ok ? "sealed · aes-256-gcm" : "error " + r.status, r.ok ? "safe" : "blocked");
  }

  async function secretRead() {
    busy("ro-vault", true);
    const r = await api("GET", "/me/secret");
    busy("ro-vault", false);
    show("rb-vault", r);
    if (!r.ok) verdict("rv-vault", "error " + r.status, "blocked");
    else verdict("rv-vault", r.data.secret == null ? "empty" : "decrypted", r.data.secret == null ? "info" : "safe");
  }

  /* ---------- 03 · injection range ---------------------- */
  const PAYLOADS = [
    "' OR 1=1 --",
    "admin'--",
    "' UNION SELECT id, email, password_hash FROM users --",
    "'; DROP TABLE users; --",
    "1' OR '1'='1",
    "x'/**/OR/**/1=1--",
    "corp.com"
  ];

  function buildChips() {
    const box = $("payload-chips");
    PAYLOADS.forEach((p) => {
      const c = document.createElement("button");
      c.className = "chip";
      c.type = "button";
      c.textContent = p;
      c.addEventListener("click", () => {
        $("payload").value = p;
      });
      box.appendChild(c);
    });
  }

  function laneSet(id, metaId, text, meta) {
    $(id).innerHTML = text;
    $(metaId).textContent = meta || "";
  }

  const badge = (kind, text) => `<span class="verdict verdict--${kind}">${text}</span>`;

  async function runRange() {
    const q = $("payload").value;
    $("rb-range").textContent = "";
    verdict("rv-range", "running", "info");
    busy("ro-range", true);
    ["lane-waf", "lane-safe", "lane-vuln"].forEach((id) => ($(id).textContent = "…"));

    const transcript = { payload: q, lanes: {} };

    // Lane 2 first — its detector result tells us whether q is really a payload.
    const safe = await api("GET", "/demo/safe-search?q=" + encodeURIComponent(q));
    const isPayload = safe.ok && safe.data.detector && safe.data.detector.flagged;
    const safeRows = safe.ok ? safe.data.results.length : 0;
    laneSet(
      "lane-safe",
      "lane-safe-m",
      !safe.ok
        ? badge("blocked", String(safe.status))
        : isPayload
          ? badge("safe", "neutralised · 0 rows")
          : badge("safe", `executed · ${safeRows} row(s)`),
      isPayload ? "bound as $1 — payload treated as literal text" : "ordinary substring search"
    );
    transcript.lanes.layer2_parameterised = safe.data;

    // Lane 1 — protected endpoint; Layer 1 should stop a real payload here.
    const waf = await api("POST", "/auth/login", { body: { email: q, password: "x" } });
    const wafBlocked = waf.status === 400 && waf.data && waf.data.layer === "detection";
    laneSet(
      "lane-waf",
      "lane-waf-m",
      wafBlocked
        ? badge("blocked", "blocked · 400")
        : isPayload
          ? badge("leaked", `passed through · ${waf.status}`)
          : badge("info", `not a payload · ${waf.status}`),
      wafBlocked
        ? "signatures: " + (waf.data.detected || []).map((d) => d.code).join(", ")
        : isPayload
          ? "detector missed this — investigate"
          : "benign string, correctly not blocked"
    );
    transcript.lanes.layer1_detector = waf.data;

    // Lane 3 — concatenated SQL; leaks when a payload reaches it.
    const vuln = await api("GET", "/demo/vulnerable-search?q=" + encodeURIComponent(q));
    if (vuln.status === 404) {
      laneSet("lane-vuln", "lane-vuln-m", badge("info", "disabled"), "start server with ENABLE_VULNERABLE_DEMO=true");
    } else if (vuln.ok) {
      const n = vuln.data.results.length;
      const leaked = isPayload && n > 0;
      laneSet(
        "lane-vuln",
        "lane-vuln-m",
        leaked ? badge("leaked", `leaked · ${n} row(s)`) : badge("safe", `${n} row(s)`),
        leaked ? "payload rewrote the WHERE clause" : "behaved like a normal search"
      );
    } else {
      laneSet("lane-vuln", "lane-vuln-m", badge("blocked", String(vuln.status)), "");
    }
    transcript.lanes.no_defence = vuln.data;

    busy("ro-range", false);
    $("rb-range").innerHTML = renderJSON(transcript);
    if (!isPayload) verdict("rv-range", "benign input", "info");
    else verdict("rv-range", wafBlocked ? "layer 1 held" : "layer 1 missed", wafBlocked ? "safe" : "leaked");
  }

  /* ---------- 04 · privileged export ------------------- */
  async function doExport(mode) {
    busy("ro-admin", true);
    let path = "/admin/export-users";
    let cap = $("cap").value.trim();
    if (mode === "plain") path += "?plaintext=true";
    if (mode === "nocap") cap = "";
    const r = await api("GET", path, { cap: cap || undefined });
    busy("ro-admin", false);
    show("rb-admin", r);
    if (r.ok) {
      const p = r.data.plaintext;
      verdict("rv-admin", p === "included" ? "exported · plaintext" : "exported · ciphertext", p === "included" ? "leaked" : "safe");
    } else {
      verdict("rv-admin", "denied · " + r.status, "blocked");
    }
  }

  /* ---------- status rail ----------------------------- */
  function setDot(id, cls) {
    $(id).className = "dot " + cls;
  }
  async function poll() {
    try {
      const res = await fetch("/health");
      const h = await res.json();
      setDot("dot-api", "dot--live");
      $("v-api").textContent = h.env || "up";
      setDot("dot-db", h.db === "up" ? "dot--live" : "dot--down");
      $("v-db").textContent = h.db || "?";
      $("v-ver").textContent = h.version || "?";
      $("f-ver").textContent = h.version || "2";
      const f = h.features || {};
      setDot("dot-waf", f.blockInjection ? "dot--live" : "dot--warn");
      $("v-waf").textContent = f.blockInjection ? "armed" : "log-only";
      setDot("dot-vuln", f.enableVulnerableDemo ? "dot--warn" : "dot--live");
      $("v-vuln").textContent = f.enableVulnerableDemo ? "exposed" : "off";
    } catch {
      setDot("dot-api", "dot--down");
      $("v-api").textContent = "unreachable";
    }
  }

  /* ---------- wire up -------------------------------- */
  $("btn-register").addEventListener("click", register);
  $("btn-login").addEventListener("click", login);
  $("btn-logout").addEventListener("click", logout);
  $("btn-secret-save").addEventListener("click", secretSave);
  $("btn-secret-read").addEventListener("click", secretRead);
  $("btn-range").addEventListener("click", runRange);
  $("btn-export").addEventListener("click", () => doExport("enc"));
  $("btn-export-plain").addEventListener("click", () => doExport("plain"));
  $("btn-export-nocap").addEventListener("click", () => doExport("nocap"));

  buildChips();
  paintSession();
  if (state.token) log("note", "", "", "", "» restored session for " + state.email);
  poll();
  setInterval(poll, 20000);
})();
