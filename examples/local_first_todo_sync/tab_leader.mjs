// Stage 47D: Automatic Single-Leader Multi-Tab Election (`navigator.locks` + `BroadcastChannel`).
// Tab 1 holds the exclusive Web Lock & OPFS SyncAccessHandle Worker directly inside the lock
// callback (zero TOCTOU race!); follower tabs pre-warm WASM, proxy RPCs over BroadcastChannel
// (auto-retrying on `leader_ready`), and auto-promote cleanly when the leader closes or crashes!

export class GforkTabClient {
  constructor(opts = {}) {
    this.wasmUrl = opts.wasmUrl || "./todo_engine.wasm";
    this.workerUrl = opts.workerUrl || "./opfs_worker.mjs";
    this.lockName = opts.lockName || "gfork-opfs-leader-v1";
    this.busName = opts.busName || "gfork-opfs-bus-v1";
    this.fileName = opts.fileName || "gfork_core.img";
    this.diskCapKib = opts.diskCapKib || 4096;
    this.tabId = (typeof crypto !== "undefined" && crypto.randomUUID)
      ? `tab_${crypto.randomUUID()}`
      : `tab_${Math.random().toString(36).slice(2, 10)}`;
    this.isLeader = false;
    this.worker = null;
    this.bc = new BroadcastChannel(this.busName);
    this.reqSeq = 1;
    this.pending = new Map();
    this.workerPending = new Map();
    this.closed = false;
    this._releaseLock = null;
    this._lockDone = null;
    this._lockAbort = new AbortController();
    this._onPromote = opts.onPromote || null;

    this.bc.onmessage = (ev) => this._onBusMessage(ev.data);
  }

  _ensureWorker() {
    if (this.worker) return;
    this.worker = new Worker(this.workerUrl, { type: "module" });
    this.worker.onmessage = (ev) => {
      const { id, ok, result, error } = ev.data;
      const p = this.workerPending.get(id);
      if (!p) return;
      this.workerPending.delete(id);
      if (ok) p.resolve(result);
      else p.reject(new Error(error));
    };
    this.worker.onerror = (ev) => {
      const err = new Error(ev?.message || "gfork opfs worker error");
      for (const p of this.workerPending.values()) p.reject(err);
      this.workerPending.clear();
    };
  }

  _workerCall(op, args = {}) {
    return new Promise((resolve, reject) => {
      const id = this.reqSeq++;
      this.workerPending.set(id, { resolve, reject });
      this.worker.postMessage({ id, op, args });
    });
  }

  async _becomeLeader(createFresh) {
    this._ensureWorker();
    const t0 = performance.now();
    const initRes = await this._workerCall("init", {
      wasmUrl: this.wasmUrl,
      fileName: this.fileName,
      createFresh,
      diskCapKib: this.diskCapKib,
    });
    if (!initRes.ok) throw new Error("gfork opfs leader init failed");
    this.isLeader = true;
    const promoteMs = performance.now() - t0;
    this.bc.postMessage({ kind: "leader_ready", from: this.tabId, promoteMs });
    // Flush any RPCs queued locally during the failover window directly against our new worker!
    for (const [id, p] of Array.from(this.pending.entries())) {
      this.pending.delete(id);
      this._workerCall(p.op, p.args).then(p.resolve, p.reject);
    }
    if (this._onPromote) this._onPromote(promoteMs, initRes);
    return { initRes, promoteMs };
  }

  async _onBusMessage(msg) {
    if (!msg || msg.from === this.tabId) return;
    if (msg.kind === "leader_ready" && !this.isLeader && !this.closed) {
      // Re-dispatch in-flight follower RPCs to the newly promoted leader so zero calls time out!
      for (const [id, p] of this.pending.entries()) {
        this.bc.postMessage({ kind: "rpc_req", from: this.tabId, id, op: p.op, args: p.args });
      }
    } else if (msg.kind === "rpc_req" && this.isLeader && this.worker) {
      try {
        const result = await this._workerCall(msg.op, msg.args);
        this.bc.postMessage({ kind: "rpc_res", to: msg.from, from: this.tabId, id: msg.id, ok: true, result });
      } catch (err) {
        this.bc.postMessage({ kind: "rpc_res", to: msg.from, from: this.tabId, id: msg.id, ok: false, error: String(err) });
      }
    } else if (msg.kind === "rpc_res" && msg.to === this.tabId) {
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      if (msg.ok) p.resolve(msg.result);
      else p.reject(new Error(msg.error));
    }
  }

  async _holdLeaderLock(createFresh, onReady) {
    if (this.closed) return;
    let resolveDone;
    this._lockDone = new Promise((r) => { resolveDone = r; });
    try {
      const info = await this._becomeLeader(createFresh);
      if (onReady) onReady({ role: "leader", ...info });
      await new Promise((rel) => { this._releaseLock = rel; });
    } finally {
      if (this.worker) {
        try { await this._workerCall("close"); } catch {}
        this.worker.terminate();
        this.worker = null;
      }
      this.isLeader = false;
      resolveDone();
    }
  }

  start(createFresh = false) {
    return new Promise((resolve, reject) => {
      // Atomic non-blocking probe + hold: if lock is free, hold it immediately with ZERO TOCTOU gap!
      navigator.locks.request(this.lockName, { ifAvailable: true }, async (lock) => {
        if (lock) {
          try {
            await this._holdLeaderLock(createFresh, resolve);
          } catch (err) {
            reject(err);
          }
          return;
        }
        // Lock held by an active leader -> become follower, pre-warm WASM, and queue abortable promotion lock!
        this._ensureWorker();
        this._workerCall("prewarm", { wasmUrl: this.wasmUrl }).catch(() => {});
        resolve({ role: "follower", promoteMs: 0 });
        navigator.locks.request(this.lockName, { signal: this._lockAbort.signal }, async () => {
          await this._holdLeaderLock(false, null);
        }).catch(() => {});
      }).catch(reject);
    });
  }

  call(op, args = {}) {
    if (this.closed) return Promise.reject(new Error("gfork tab client closed"));
    if (this.isLeader && this.worker) return this._workerCall(op, args);
    return new Promise((resolve, reject) => {
      const id = this.reqSeq++;
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error(`gfork tab RPC timeout (${op})`));
      }, 5000);
      this.pending.set(id, {
        op,
        args,
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.bc.postMessage({ kind: "rpc_req", from: this.tabId, id, op, args });
    });
  }

  async close() {
    this.closed = true;
    this._lockAbort.abort();
    const err = new Error("gfork tab client closed");
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
    this.bc.close();
    if (this._releaseLock) {
      const done = this._lockDone;
      this._releaseLock();
      this._releaseLock = null;
      if (done) await done;
    } else if (this.worker) {
      this.worker.terminate();
      this.worker = null;
      for (const p of this.workerPending.values()) p.reject(err);
      this.workerPending.clear();
    }
  }
}
