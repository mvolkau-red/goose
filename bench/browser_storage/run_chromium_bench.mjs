// Stage 47D: Zero-Dependency Headless Chromium CDP Runner for Browser Storage Benchmarks & Multi-Tab Failover.
// Serves `examples/local_first_todo_sync/` + `bench/browser_storage/` over localhost (0 COOP/COEP headers!)
// and drives real Chrome OPFS (`FileSystemSyncAccessHandle`), `navigator.locks`, `BroadcastChannel`, & IndexedDB!
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import zlib from "node:zlib";
import { spawn } from "node:child_process";

const repoRoot = path.resolve(import.meta.dirname, "../..");
const wasmPath = process.env.GFORK_TODO_WASM || path.join(repoRoot, ".work/todo_engine.wasm");
if (!fs.existsSync(wasmPath)) {
  console.error(`Missing ${wasmPath}. Build todo_engine.wasm first.`);
  process.exit(2);
}

const wasmBytes = fs.readFileSync(wasmPath);
const wasmGzip = zlib.gzipSync(wasmBytes, { level: 9 });
const wasmBrotli = zlib.brotliCompressSync(wasmBytes, {
  params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 },
});

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".wasm": "application/wasm",
};

const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  if (urlPath === "/wasm/todo_engine.wasm" || urlPath === "/examples/local_first_todo_sync/todo_engine.wasm") {
    res.writeHead(200, { "Content-Type": "application/wasm" });
    res.end(wasmBytes);
    return;
  }
  const rel = urlPath === "/" ? "bench/browser_storage/bench.html" : urlPath.replace(/^\/+/, "");
  const full = path.resolve(repoRoot, rel);
  const relCheck = path.relative(repoRoot, full);
  if (relCheck.startsWith("..") || path.isAbsolute(relCheck) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
    res.writeHead(404);
    res.end("not found");
    return;
  }
  res.writeHead(200, { "Content-Type": MIME[path.extname(full)] || "application/octet-stream" });
  fs.createReadStream(full).pipe(res);
});

await new Promise((r) => server.listen(0, "127.0.0.1", r));
const httpPort = server.address().port;
const baseUrl = `http://127.0.0.1:${httpPort}`;

function findChrome() {
  const cands = [
    process.env.CHROME_BIN,
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "/usr/bin/chromium",
    "/usr/bin/google-chrome",
  ].filter(Boolean);
  for (const c of cands) if (fs.existsSync(c)) return c;
  return null;
}

const chromeBin = findChrome();
if (!chromeBin) {
  console.error("No Chromium/Edge binary found.");
  server.close();
  process.exit(2);
}

const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "gfork_p47d_chrome_"));
const cdpPort = 9222 + Math.floor(Math.random() * 500);
const chrome = spawn(chromeBin, [
  "--headless=new",
  "--disable-gpu",
  "--no-first-run",
  "--no-default-browser-check",
  `--remote-debugging-port=${cdpPort}`,
  `--user-data-dir=${userDataDir}`,
  "about:blank",
], { stdio: "ignore" });

async function waitForCdp() {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${cdpPort}/json/version`);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("Timed out waiting for Chrome CDP");
}

class CdpSession {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.seq = 1;
    this.pend = new Map();
  }
  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((res, rej) => {
      this.ws.addEventListener("open", res, { once: true });
      this.ws.addEventListener("error", rej, { once: true });
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pend.has(msg.id)) {
        const p = this.pend.get(msg.id);
        this.pend.delete(msg.id);
        if (msg.error) p.reject(new Error(JSON.stringify(msg.error)));
        else p.resolve(msg.result);
      }
    });
  }
  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = this.seq++;
      this.pend.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evalAsync(expression) {
    const r = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (r.exceptionDetails) {
      throw new Error(`Page eval error: ${JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails)}`);
    }
    return r.result?.value;
  }
  close() { try { this.ws.close(); } catch {} }
}

async function openTab(url) {
  const r = await fetch(`http://127.0.0.1:${cdpPort}/json/new?${encodeURIComponent(url)}`, { method: "PUT" });
  const info = await r.json();
  const cdp = new CdpSession(info.webSocketDebuggerUrl);
  await cdp.connect();
  await cdp.send("Runtime.enable");
  for (let i = 0; i < 60; i++) {
    const rs = await cdp.evalAsync("document.readyState");
    if (rs === "complete") break;
    await new Promise((res) => setTimeout(res, 50));
  }
  return { id: info.id, cdp };
}

try {
  await waitForCdp();

  // 1. Run main head-to-head benchmark + crash recovery + RAM fallback + CRDT sync tab!
  const benchTab = await openTab(`${baseUrl}/bench/browser_storage/bench.html`);
  for (let i = 0; i < 40; i++) {
    if (await benchTab.cdp.evalAsync("typeof window.__runBench === 'function'")) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  const benchRes = await benchTab.cdp.evalAsync("window.__runBench()");
  benchTab.cdp.close();
  await fetch(`http://127.0.0.1:${cdpPort}/json/close/${benchTab.id}`);

  // 2. Real 2-Tab Multi-Tab Leader Election & Instant Failover (<5 ms lock handoff!)
  const lockId = `gfork_lock_${Date.now()}`;
  const busId = `gfork_bus_${Date.now()}`;
  const fileId = `gfork_tabs_${Date.now()}.img`;
  const tab1 = await openTab(`${baseUrl}/examples/local_first_todo_sync/index.html?fresh=1&lock=${lockId}&bus=${busId}&file=${fileId}`);
  for (let i = 0; i < 60; i++) {
    if (await tab1.cdp.evalAsync("Boolean(window.__gfork?.startInfo)")) break;
    await new Promise((r) => setTimeout(r, 30));
  }
  const t1Role = await tab1.cdp.evalAsync("window.__gfork.startInfo.role");

  const tab2 = await openTab(`${baseUrl}/examples/local_first_todo_sync/index.html?lock=${lockId}&bus=${busId}&file=${fileId}`);
  for (let i = 0; i < 60; i++) {
    if (await tab2.cdp.evalAsync("Boolean(window.__gfork?.startInfo)")) break;
    await new Promise((r) => setTimeout(r, 30));
  }
  const t2Role = await tab2.cdp.evalAsync("window.__gfork.startInfo.role");

  // Proxy write + read from Follower Tab 2 -> Leader Tab 1 over BroadcastChannel!
  const proxyRes = await tab2.cdp.evalAsync(`(async () => {
    const t0 = performance.now();
    await window.__gfork.client.call("put", { key: "from_tab2", val: "proxied_ok_47d" });
    const t1 = performance.now();
    const got = await window.__gfork.client.call("get", { key: "from_tab2" });
    const t2 = performance.now();
    return { putMs: t1 - t0, getMs: t2 - t1, got };
  })()`);

  // Kill Tab 1 cleanly/abruptly and measure Tab 2 auto-promotion + OPFS recovery!
  const killT0 = performance.now();
  tab1.cdp.close();
  await fetch(`http://127.0.0.1:${cdpPort}/json/close/${tab1.id}`);
  let promoted = null;
  for (let i = 0; i < 100; i++) {
    promoted = await tab2.cdp.evalAsync("window.__gfork.getPromotedAt()");
    if (promoted) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const wallFailoverMs = performance.now() - killT0;
  const afterFailoverVal = await tab2.cdp.evalAsync(`window.__gfork.client.call("get", { key: "from_tab2" })`);
  await tab2.cdp.evalAsync(`window.__gfork.client.close()`);
  tab2.cdp.close();
  await fetch(`http://127.0.0.1:${cdpPort}/json/close/${tab2.id}`);

  const report = {
    bundle: {
      rawBytes: wasmBytes.byteLength,
      gzipBytes: wasmGzip.byteLength,
      brotliBytes: wasmBrotli.byteLength,
    },
    ...benchRes,
    multiTab: {
      tab1Role: t1Role,
      tab2Role: t2Role,
      proxyPutMs: proxyRes.putMs,
      proxyGetMs: proxyRes.getMs,
      proxyGot: proxyRes.got,
      promoteInitMs: promoted?.ms ?? -1,
      wallFailoverMs,
      afterFailoverVal,
      ok: t1Role === "leader" && t2Role === "follower" && proxyRes.got === "proxied_ok_47d" && Boolean(promoted) && afterFailoverVal === "proxied_ok_47d",
    },
  };

  console.log(JSON.stringify(report, null, 2));
  const allOk =
    report.coopCoep === false &&
    report.gfork.ramFallback === false &&
    report.crashRecovery.ok &&
    report.ramFallback.ok &&
    report.crdtSync.ok &&
    report.multiTab.ok;
  if (!allOk) {
    console.error("FAIL: one or more Stage 47D browser assertions failed!");
    process.exit(1);
  }
  console.log("STAGE_47D_CHROMIUM_E2E_OK");
} finally {
  try { chrome.kill(); } catch {}
  server.close();
  await new Promise((r) => setTimeout(r, 250));
  try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
}
