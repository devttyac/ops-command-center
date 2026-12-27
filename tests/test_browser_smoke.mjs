// Live headless Chromium CDP smoke test for Ops Command Center (zero external npm deps).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const PY_BIN = path.join(REPO_ROOT, ".venv/bin/python");
const CHROME_BIN = process.env.CHROME_BIN || "chromium";

async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitForHttp(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

class CDP {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.seq = 0;
    this.pending = new Map();
    this.events = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve);
      this.ws.addEventListener("error", reject);
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method && this.events.has(msg.method)) {
        for (const fn of this.events.get(msg.method)) fn(msg.params);
      }
    });
  }
  on(method, fn) {
    if (!this.events.has(method)) this.events.set(method, []);
    this.events.get(method).push(fn);
  }
  send(method, params = {}) {
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) {
      throw new Error(`JS error: ${res.exceptionDetails.text}`);
    }
    return res.result?.value;
  }
  close() {
    this.ws.close();
  }
}

function base32Decode(s) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of s.toUpperCase().replace(/=+$/, "")) {
    const idx = alphabet.indexOf(ch);
    if (idx >= 0) bits += idx.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function totp(secret) {
  const key = base32Decode(secret);
  const step = Math.floor(Date.now() / 30000);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const off = hmac[hmac.length - 1] & 0x0f;
  const code = (hmac.readUInt32BE(off) & 0x7fffffff) % 1000000;
  return String(code).padStart(6, "0");
}

async function run() {
  assert.ok(fs.existsSync(CHROME_BIN), `Missing Chromium binary: ${CHROME_BIN}`);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cc-smoke-"));
  const w1 = path.join(tmpDir, "OpsHub-PA");
  fs.mkdirSync(path.join(w1, "news"), { recursive: true });
  fs.mkdirSync(path.join(w1, "concepts"), { recursive: true });
  fs.writeFileSync(
    path.join(w1, "news", "2026-12-26 — Tech & AI Briefing.md"),
    "---\ncreated: '2026-12-26'\n---\n\n**1. Alpha Headline** · *Policy*\nSummary text.\n[Src](https://example.com/1)\n"
  );
  fs.writeFileSync(
    path.join(w1, "concepts", "2026-12-26 — Daily Gen AI Concept.md"),
    "---\ncreated: '2026-12-26'\n---\n\n# Alpha Concept\n\n## What It Is\n\nConcept body.\n"
  );

  const appPort = await freePort();
  const cdpPort = await freePort();
  const baseUrl = `http://127.0.0.1:${appPort}`;

  const server = spawn(
    PY_BIN,
    ["-c", `import uvicorn; from pathlib import Path; from hub.app import create_app; from hub.config import Settings; cfg = Settings(db_path=Path(${JSON.stringify(path.join(tmpDir, "cc.db"))}), backup_dir=Path(${JSON.stringify(path.join(tmpDir, "backups"))}), content_dir=Path(${JSON.stringify(w1)}), cookie_secure=False, session_secret='smoke-session-secret-0123456789abcdef', totp_enc_key='smoke-totp-key-0123456789abcdef'); uvicorn.run(create_app(cfg), host='127.0.0.1', port=${appPort}, log_level='warning')`],
    { cwd: REPO_ROOT, stdio: "pipe" }
  );

  const chrome = spawn(
    CHROME_BIN,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-sandbox",
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${path.join(tmpDir, "chrome")}`,
      "about:blank",
    ],
    { stdio: "pipe" }
  );

  let cdp;
  try {
    await waitForHttp(`${baseUrl}/api/v1/health`);
    await waitForHttp(`http://127.0.0.1:${cdpPort}/json/version`);
    const targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
    const pageTarget = targets.find((t) => t.type === "page") || targets[0];
    cdp = new CDP(pageTarget.webSocketDebuggerUrl);
    await cdp.ready;
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Log.enable");
    await cdp.send("Network.enable");

    const errors = [];
    cdp.on("Runtime.exceptionThrown", (p) => errors.push(`exception: ${p.exceptionDetails?.text || "unknown"}`));
    cdp.on("Runtime.consoleAPICalled", (p) => {
      if (p.type === "error") errors.push(`console.error: ${(p.args || []).map((a) => a.value || a.description).join(" ")}`);
    });
    cdp.on("Log.entryAdded", (p) => {
      if (p.entry?.level === "error" && !String(p.entry?.url || "").includes("favicon")) {
        errors.push(`log.error: ${p.entry.text} (${p.entry.url || "no-url"})`);
      }
    });
    cdp.on("Network.responseReceived", (p) => {
      if (p.response?.status >= 400 && !String(p.response.url || "").includes("favicon")) {
        errors.push(`http ${p.response.status}: ${p.response.url}`);
      }
    });

    async function nav(url) {
      await cdp.send("Page.navigate", { url });
      for (let i = 0; i < 40; i += 1) {
        const rs = await cdp.eval(`document.readyState`);
        if (rs === "complete") break;
        await new Promise((r) => setTimeout(r, 50));
      }
    }

    // 1. Setup & login via real browser
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await nav(`${baseUrl}/setup`);
    await cdp.eval(`document.querySelector('input[name="password"]').value = 'Sup3rStrongPass!'; document.querySelector('form').requestSubmit();`);
    await new Promise((r) => setTimeout(r, 500));
    const secret = await cdp.eval(`document.getElementById('setup-totp-secret')?.textContent?.trim()`);
    assert.ok(secret && /^[A-Z2-7]+$/.test(secret), "TOTP secret rendered");

    await nav(`${baseUrl}/login`);
    const code = totp(secret);
    await cdp.eval(`document.querySelector('input[name="username"]').value = 'admin'; document.querySelector('input[name="password"]').value = 'Sup3rStrongPass!'; document.querySelector('input[name="mfa_code"]').value = '${code}'; document.querySelector('form').requestSubmit();`);
    await new Promise((r) => setTimeout(r, 600));
    assert.equal(await cdp.eval(`location.pathname`), "/");

    // 2. Toggle dark mode and confirm persistence across routes
    await cdp.eval(`document.querySelector('[data-theme-toggle]').click()`);
    assert.equal(await cdp.eval(`document.documentElement.getAttribute('data-theme')`), "dark");

    // 3. Calendar opens on trigger (not on plain focus) and Escape closes
    await cdp.eval(`document.querySelector('[data-date-input]').focus()`);
    assert.equal(await cdp.eval(`document.querySelector('[data-date-popover]').classList.contains('hidden')`), true);
    await cdp.eval(`document.querySelector('[data-date-trigger]').click()`);
    assert.equal(await cdp.eval(`document.querySelector('[data-date-popover]').classList.contains('hidden')`), false);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(await cdp.eval(`document.querySelector('[data-date-popover]').classList.contains('hidden')`), true);

    // 4. Reader modal opens & closes
    await cdp.eval(`document.querySelector('[data-open-reader]').click()`);
    assert.equal(await cdp.eval(`document.getElementById('reader-dialog').open`), true);
    await cdp.eval(`document.getElementById('reader-dialog').close()`);
    assert.equal(await cdp.eval(`document.getElementById('reader-dialog').open`), false);

    // 5. Walk all routes at 1280px dark and 375px mobile (dark + light) checking theme persistence, font-size, & 0 overflow
    const routes = ["/", "/work", "/todos", "/pending", "/news", "/concepts", "/search?q=Alpha", "/admin", "/admin/maintenance"];
    for (const width of [1280, 375]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 1, mobile: width < 640 });
      for (const route of routes) {
        await nav(`${baseUrl}${route}`);
        const theme = await cdp.eval(`document.documentElement.getAttribute('data-theme')`);
        assert.equal(theme, "dark", `Theme drifted on ${route}`);
        const overflow = await cdp.eval(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
        assert.ok(overflow <= 1, `Horizontal overflow ${overflow}px on ${route} at ${width}px`);
        if (width === 375 && route === "/") {
          const minFs = await cdp.eval(`Math.min(...Array.from(document.querySelectorAll('input, select, textarea')).filter(el => el.type !== 'hidden' && el.offsetParent !== null).map(el => parseFloat(getComputedStyle(el).fontSize)))`);
          assert.ok(minFs >= 16, `Expected all visible inputs >= 16px on mobile, got ${minFs}px`);
        }
      }
    }
    // Light mode full check across mobile 375px
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 375, height: 800, deviceScaleFactor: 1, mobile: true });
    await nav(`${baseUrl}/`);
    await cdp.eval(`document.querySelector('[data-theme-toggle]').click()`);
    assert.equal(await cdp.eval(`document.documentElement.getAttribute('data-theme')`), "light");
    for (const route of routes) {
      await nav(`${baseUrl}${route}`);
      assert.equal(await cdp.eval(`document.documentElement.getAttribute('data-theme')`), "light");
      const overflow = await cdp.eval(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      assert.ok(overflow <= 1, `Light mobile overflow ${overflow}px on ${route}`);
    }

    // 6. Cards | List toggle works on /news
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await nav(`${baseUrl}/news`);
    await cdp.eval(`document.querySelector('[data-view-btn="list"]').click()`);
    assert.equal(await cdp.eval(`document.querySelector('[data-view-container]').classList.contains('view-list')`), true);

    // 7. Destructive confirm dialog opens & cancels on /admin/maintenance
    await nav(`${baseUrl}/admin/maintenance`);
    await cdp.eval(`document.querySelector('form[action="/admin/maintenance/prune-snapshots"] button[type="submit"]').click()`);
    assert.equal(await cdp.eval(`document.getElementById('confirm-dialog').open`), true);
    await cdp.eval(`document.getElementById('confirm-dialog').close()`);
    assert.equal(await cdp.eval(`document.getElementById('confirm-dialog').open`), false);

    assert.deepEqual(errors, [], `Browser errors: ${errors.join("; ")}`);
    console.log(`PASS: live Chromium smoke verified ${routes.length} routes at 1280px & 375px with 0 console errors and 0 overflow`);
  } finally {
    if (cdp) cdp.close();
    const waitExit = (proc) => new Promise((res) => {
      if (proc.exitCode !== null) return res();
      proc.once("exit", res);
      proc.kill("SIGTERM");
      setTimeout(res, 1500);
    });
    await Promise.all([waitExit(chrome), waitExit(server)]);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
