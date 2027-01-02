// Stage 47D: Zero-IndexedDB Browser Dedicated Web Worker hosting GforkCore WASM32 over OPFS
// (`FileSystemSyncAccessHandle`), with automatic in-RAM `SimBlockDev` fallback in incognito mode.
// Zero IndexedDB, zero SharedArrayBuffer, zero COOP/COEP headers!

const enc = new TextEncoder();
const dec = new TextDecoder();

let mem = null;
let ex = null;
let compiledMod = null;
let compiledBytes = 0;
let syncHandle = null;
let usingRamFallback = false;
let scratchBase = 0;
let scratchCap = 0;
let lastStderr = "";
let msgQueue = Promise.resolve();

// Map temporary WASI fds opened by `path_open("/opfs/0/<offset>")` -> current byte offset
let nextFd = 10;
const openOps = new Map();

function ensureScratch(need) {
  if (need <= scratchCap) return;
  const pages = Math.max(1, Math.ceil(need / 65536));
  scratchBase = mem.grow(pages) * 65536;
  scratchCap = pages * 65536;
}

function memRangeOk(ptr, len) {
  if (!mem || !Number.isFinite(ptr) || !Number.isFinite(len) || len < 0) return false;
  const p = ptr >>> 0;
  return p + len <= mem.buffer.byteLength;
}

function parseOpfsPath(rawPath) {
  const s = rawPath.startsWith("/") ? rawPath.slice(1) : rawPath;
  if (!s.startsWith("opfs/")) return null;
  const parts = s.split("/");
  if (parts.length !== 3) return null;
  const slot = Number(parts[1]);
  if (!Number.isInteger(slot) || slot !== 0) return null; // Fail closed: single OPFS handle serves slot 0
  if (parts[2] === "size") return { kind: "size", slot };
  const off = Number(parts[2]);
  if (!Number.isInteger(off) || off < 0) return null;
  return { kind: "block", slot, offset: off };
}

function buildWasiOpfsHost() {
  return {
    proc_exit(code) { throw new Error(`gfork wasm proc_exit(${code}): ${lastStderr}`); },
    args_sizes_get(c, b) {
      if (!memRangeOk(c, 4) || !memRangeOk(b, 4)) return 21;
      const dv = new DataView(mem.buffer); dv.setUint32(c >>> 0, 0, true); dv.setUint32(b >>> 0, 0, true); return 0;
    },
    args_get() { return 0; },
    environ_sizes_get(c, b) {
      if (!memRangeOk(c, 4) || !memRangeOk(b, 4)) return 21;
      const dv = new DataView(mem.buffer); dv.setUint32(c >>> 0, 0, true); dv.setUint32(b >>> 0, 0, true); return 0;
    },
    environ_get() { return 0; },
    clock_time_get(id, prec, out) {
      if (!memRangeOk(out, 8)) return 21;
      new DataView(mem.buffer).setBigUint64(out >>> 0, BigInt(Date.now()) * 1000000n, true); return 0;
    },
    random_get(p, n) {
      const base = p >>> 0, len = n >>> 0;
      if (!memRangeOk(base, len)) return 21;
      for (let off = 0; off < len; off += 65536) {
        crypto.getRandomValues(new Uint8Array(mem.buffer, base + off, Math.min(65536, len - off)));
      }
      return 0;
    },
    fd_prestat_get(fd, buf) {
      if (fd !== 3) return 8; // EBADF -> ends preopen enumeration
      if (!memRangeOk(buf, 8)) return 21;
      const dv = new DataView(mem.buffer);
      dv.setUint8(buf >>> 0, 0); // __WASI_PREOPENTYPE_DIR
      dv.setUint32((buf >>> 0) + 4, 1, true); // "/" length = 1
      return 0;
    },
    fd_prestat_dir_name(fd, pathPtr, pathLen) {
      if (fd !== 3 || (pathLen >>> 0) < 1) return 8;
      if (!memRangeOk(pathPtr, 1)) return 21;
      new Uint8Array(mem.buffer, pathPtr >>> 0, 1)[0] = 47; // '/'
      return 0;
    },
    fd_fdstat_get(fd, buf) {
      if (!memRangeOk(buf, 24)) return 21;
      const dv = new DataView(mem.buffer);
      new Uint8Array(mem.buffer, buf >>> 0, 24).fill(0);
      dv.setUint8(buf >>> 0, fd === 3 ? 3 : 4); // DIR=3, REGULAR_FILE=4
      dv.setBigUint64((buf >>> 0) + 8, 0xFFFFFFFFn, true);
      dv.setBigUint64((buf >>> 0) + 16, 0xFFFFFFFFn, true);
      return 0;
    },
    fd_fdstat_set_flags() { return 0; },
    fd_filestat_get(fd, bufPtr) {
      if (!syncHandle) return 8;
      if (!memRangeOk(bufPtr, 64)) return 21;
      let sz;
      try {
        const st = openOps.get(fd);
        const total = syncHandle.getSize();
        sz = st ? Math.max(0, total - st.baseOffset) : total;
      } catch { return 29; }
      const base = bufPtr >>> 0;
      new Uint8Array(mem.buffer, base, 64).fill(0);
      const dv = new DataView(mem.buffer);
      dv.setUint8(base + 16, fd === 3 ? 3 : 4);
      dv.setBigUint64(base + 24, 1n, true);
      dv.setBigUint64(base + 32, BigInt(sz), true);
      return 0;
    },
    path_filestat_get(dirFd, flags, pathPtr, pathLen, bufPtr) {
      if (!syncHandle) return 44; // ENOENT -> triggers clean in-RAM fallback!
      const plen = pathLen >>> 0;
      if (!memRangeOk(pathPtr, plen) || !memRangeOk(bufPtr, 64)) return 21;
      const p = dec.decode(new Uint8Array(mem.buffer, pathPtr >>> 0, plen));
      const parsed = parseOpfsPath(p);
      if (!parsed) return 44;
      let sz;
      try { sz = syncHandle.getSize(); } catch { return 29; }
      const base = bufPtr >>> 0;
      new Uint8Array(mem.buffer, base, 64).fill(0);
      const dv = new DataView(mem.buffer);
      dv.setUint8(base + 16, 4); // REGULAR_FILE
      dv.setBigUint64(base + 24, 1n, true);
      dv.setBigUint64(base + 32, BigInt(sz), true);
      return 0;
    },
    path_open(dirFd, dirflags, pathPtr, pathLen, oflags, rBase, rInh, fdflags, openedFdOut) {
      if (!syncHandle) return 44;
      const plen = pathLen >>> 0;
      if (!memRangeOk(pathPtr, plen) || !memRangeOk(openedFdOut, 4)) return 21;
      const p = dec.decode(new Uint8Array(mem.buffer, pathPtr >>> 0, plen));
      const parsed = parseOpfsPath(p);
      if (!parsed || parsed.kind !== "block") return 44;
      const fd = nextFd++;
      openOps.set(fd, { baseOffset: parsed.offset, cursor: 0 });
      new DataView(mem.buffer).setUint32(openedFdOut >>> 0, fd, true);
      return 0;
    },
    fd_seek(fd, delta, whence, newOffOut) {
      const st = openOps.get(fd);
      if (!st) return 8;
      if (!memRangeOk(newOffOut, 8)) return 21;
      const d = Number(delta);
      let next;
      if (whence === 0) next = d;
      else if (whence === 1) next = st.cursor + d;
      else return 28;
      if (!Number.isFinite(next) || next < 0) return 28; // Reject negative seek
      st.cursor = next;
      new DataView(mem.buffer).setBigUint64(newOffOut >>> 0, BigInt(st.cursor), true);
      return 0;
    },
    fd_read(fd, iovs, iovsLen, nreadOut) {
      const st = openOps.get(fd);
      if (!st || !syncHandle) return 8;
      const cnt = iovsLen >>> 0;
      if (!memRangeOk(iovs, cnt * 8) || !memRangeOk(nreadOut, 4)) return 21;
      const dv = new DataView(mem.buffer);
      let total = 0;
      for (let i = 0; i < cnt; i++) {
        const ptr = dv.getUint32((iovs >>> 0) + i * 8, true);
        const len = dv.getUint32((iovs >>> 0) + i * 8 + 4, true);
        if (len === 0) continue;
        if (!memRangeOk(ptr, len)) return 21;
        let got;
        try {
          const view = new Uint8Array(mem.buffer, ptr, len);
          got = syncHandle.read(view, { at: st.baseOffset + st.cursor });
        } catch { return 29; }
        st.cursor += got;
        total += got;
        if (got < len) break;
      }
      dv.setUint32(nreadOut >>> 0, total >>> 0, true);
      return 0;
    },
    fd_write(fd, iovs, iovsLen, nwrittenOut) {
      const cnt = iovsLen >>> 0;
      if (!memRangeOk(iovs, cnt * 8) || !memRangeOk(nwrittenOut, 4)) return 21;
      const dv = new DataView(mem.buffer);
      if (fd === 1 || fd === 2) {
        let total = 0;
        for (let i = 0; i < cnt; i++) {
          const ptr = dv.getUint32((iovs >>> 0) + i * 8, true);
          const len = dv.getUint32((iovs >>> 0) + i * 8 + 4, true);
          if (!memRangeOk(ptr, len)) return 21;
          if (fd === 2 && len > 0) {
            const s = dec.decode(new Uint8Array(mem.buffer, ptr, len));
            lastStderr = (lastStderr + s).slice(-1024);
            console.error(s);
          }
          total += len;
        }
        dv.setUint32(nwrittenOut >>> 0, total >>> 0, true);
        return 0;
      }
      const st = openOps.get(fd);
      if (!st || !syncHandle) return 8;
      let total = 0;
      for (let i = 0; i < cnt; i++) {
        const ptr = dv.getUint32((iovs >>> 0) + i * 8, true);
        const len = dv.getUint32((iovs >>> 0) + i * 8 + 4, true);
        if (len === 0) continue;
        if (!memRangeOk(ptr, len)) return 21;
        let wrote;
        try {
          const view = new Uint8Array(mem.buffer, ptr, len);
          wrote = syncHandle.write(view, { at: st.baseOffset + st.cursor });
        } catch { return 29; }
        st.cursor += wrote;
        total += wrote;
      }
      dv.setUint32(nwrittenOut >>> 0, total >>> 0, true);
      return 0;
    },
    fd_close(fd) { openOps.delete(fd); return 0; },
    fd_datasync(fd) {
      if (!syncHandle) return 8;
      try { syncHandle.flush(); return 0; } catch { return 29; }
    },
    fd_filestat_set_size(fd, sz) {
      if (!syncHandle) return 8;
      const n = Number(sz);
      if (!Number.isFinite(n) || n < 0) return 28;
      try { syncHandle.truncate(n); return 0; } catch { return 29; }
    },
  };
}

function writeScratchBytes(bytes, off) {
  new Uint8Array(mem.buffer, off, bytes.byteLength).set(bytes);
  return (off + bytes.byteLength + 7) & ~7;
}

function toU8(v) { return typeof v === "string" ? enc.encode(v) : (v instanceof Uint8Array ? v : new Uint8Array(v)); }

async function prewarmWasm(wasmUrl) {
  if (compiledMod) return { wasmBytes: compiledBytes };
  const resp = await fetch(wasmUrl);
  if (!resp.ok) throw new Error(`fetch ${wasmUrl} failed: HTTP ${resp.status}`);
  const bytes = await resp.arrayBuffer();
  compiledBytes = bytes.byteLength;
  compiledMod = await WebAssembly.compile(bytes);
  return { wasmBytes: compiledBytes };
}

async function initEngine({ wasmUrl, fileName = "gfork_core.img", replicaId = 1, createFresh = true, forceRam = false, diskCapKib = 4096 }) {
  const t0 = performance.now();
  openOps.clear();
  nextFd = 10;
  lastStderr = "";
  if (syncHandle) { try { syncHandle.close(); } catch {} syncHandle = null; }
  usingRamFallback = forceRam;
  const modPromise = prewarmWasm(wasmUrl);
  if (!forceRam) {
    try {
      const root = await navigator.storage.getDirectory();
      const fh = await root.getFileHandle(fileName, { create: true });
      syncHandle = await fh.createSyncAccessHandle();
    } catch {
      syncHandle = null;
      usingRamFallback = true;
    }
  }
  try {
    await modPromise;
    const inst = await WebAssembly.instantiate(compiledMod, { wasi_snapshot_preview1: buildWasiOpfsHost() });
    ex = inst.exports;
    mem = ex.memory;
    scratchBase = 0;
    scratchCap = 0;
    ensureScratch(131072);
    if (typeof ex._initialize === "function") ex._initialize();
    if (typeof ex.goose_init === "function") ex.goose_init(0, 0);
    const ok = ex.db_open(replicaId >>> 0, createFresh ? 1 : 0, usingRamFallback ? 1 : 0, BigInt(diskCapKib)) !== 0;
    if (!ok) {
      if (syncHandle) { try { syncHandle.close(); } catch {} syncHandle = null; }
    }
    const bootMs = performance.now() - t0;
    return { ok, bootMs, wasmBytes: compiledBytes, ramFallback: ex.db_is_ram_fallback() !== 0, lsn: Number(ex.db_stats_lsn()) };
  } catch (err) {
    if (syncHandle) { try { syncHandle.close(); } catch {} syncHandle = null; }
    throw err;
  }
}

function callDbPut(k, v) {
  const kb = toU8(k), vb = toU8(v);
  ensureScratch(kb.length + vb.length + 32);
  const kp = scratchBase + 8;
  const vp = writeScratchBytes(kb, kp);
  writeScratchBytes(vb, vp);
  return Number(ex.db_put(kp, BigInt(kb.length), vp, BigInt(vb.length)));
}

function callDbGet(k) {
  const kb = toU8(k);
  ensureScratch(kb.length + 32);
  const outLenPtr = scratchBase + 8;
  new DataView(mem.buffer).setBigInt64(outLenPtr, 0n, true);
  const kp = outLenPtr + 8;
  writeScratchBytes(kb, kp);
  const ptr = ex.db_get(kp, BigInt(kb.length), outLenPtr);
  const n = Number(new DataView(mem.buffer).getBigInt64(outLenPtr, true));
  if (!ptr || n <= 0) return "";
  if (!memRangeOk(ptr, n)) throw new RangeError("gfork wasm db_get out of bounds");
  return dec.decode(new Uint8Array(mem.buffer, ptr >>> 0, n));
}

function callTodoUpsert(id, title, done, deleted, physMs) {
  const tb = toU8(title);
  ensureScratch(tb.length + 32);
  const tp = scratchBase + 8;
  writeScratchBytes(tb, tp);
  return Number(ex.todo_upsert(BigInt(id), tp, BigInt(tb.length), done ? 1 : 0, deleted ? 1 : 0, BigInt(physMs)));
}

function callExportDelta(sinceLsn) {
  ensureScratch(32);
  const outLenPtr = scratchBase + 8;
  new DataView(mem.buffer).setBigInt64(outLenPtr, 0n, true);
  const ptr = ex.todo_export_delta(BigInt(sinceLsn), outLenPtr);
  const n = Number(new DataView(mem.buffer).getBigInt64(outLenPtr, true));
  if (!ptr || n <= 0) return new Uint8Array(0);
  if (!memRangeOk(ptr, n)) throw new RangeError("gfork wasm export_delta out of bounds");
  return new Uint8Array(mem.buffer, ptr >>> 0, n).slice();
}

function callApplyDelta(delta, physMs) {
  const db = toU8(delta);
  ensureScratch(db.length + 32);
  const dp = scratchBase + 8;
  writeScratchBytes(db, dp);
  return Number(ex.todo_apply_delta(dp, BigInt(db.length), BigInt(physMs)));
}

async function handleMessage({ id, op, args = {} }) {
  try {
    let result;
    if (op === "prewarm") result = await prewarmWasm(args.wasmUrl);
    else if (op === "init") result = await initEngine(args);
    else if (op === "put") result = callDbPut(args.key, args.val);
    else if (op === "get") result = callDbGet(args.key);
    else if (op === "getBench") result = Number(ex.db_get_bench_n(BigInt(args.count || 0), BigInt(args.modN || 1)));
    else if (op === "setDeferFlush") { ex.db_set_defer_flush(args.on ? 1 : 0); result = true; }
    else if (op === "flush") result = ex.db_flush_now() !== 0;
    else if (op === "putBatch") result = Number(ex.db_put_batch_n(BigInt(args.baseId || 0), BigInt(args.count || 0)));
    else if (op === "scan") {
      const pb = toU8(args.prefix || "");
      ensureScratch(pb.length + 16);
      const pp = scratchBase + 8;
      if (pb.length > 0) writeScratchBytes(pb, pp);
      result = Number(ex.db_scan_count(pb.length > 0 ? pp : 0, BigInt(pb.length)));
    } else if (op === "todoUpsert") result = callTodoUpsert(args.id, args.title, args.done, args.deleted, args.physMs || Date.now());
    else if (op === "exportDelta") result = callExportDelta(args.sinceLsn || 0);
    else if (op === "applyDelta") result = callApplyDelta(args.delta, args.physMs || Date.now());
    else if (op === "view") result = { active: Number(ex.db_view_active()), done: Number(ex.db_view_done()), total: Number(ex.db_view_total()) };
    else if (op === "hash") result = ex.todo_state_hash().toString();
    else if (op === "stats") result = { lsn: Number(ex.db_stats_lsn()), writes: Number(ex.db_stats_writes()), flushes: Number(ex.db_stats_flushes()) };
    else if (op === "close") {
      if (syncHandle) { try { syncHandle.flush(); } catch {} try { syncHandle.close(); } catch {} syncHandle = null; }
      openOps.clear();
      result = true;
    } else {
      throw new Error(`unknown op: ${op}`);
    }
    self.postMessage({ id, ok: true, result });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err?.stack || err) });
  }
}

self.onmessage = (ev) => {
  msgQueue = msgQueue.then(() => handleMessage(ev.data));
};
