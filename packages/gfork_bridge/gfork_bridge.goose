// Phase 35 / Stage 35C: Opt-In External Storage C-ABI Bridge (`packages/gfork_bridge/gfork_bridge.goose`).
//
// Build as a self-contained static or shared library for Zig, Roc, C, C++, or Rust hosts:
//   goose build --release --static-lib --header gfork.h packages/gfork_bridge/gfork_bridge.goose -o libgfork.a
//
// Threading model (share-nothing + cross-ThreadPool generation-tagged handles):
//   1. Main thread calls `goose_init(0, NULL)` once before spawning workers.
//   2. Under hosted `--shared` / `--static-lib` (`H3`), foreign host threads (CLR ThreadPool,
//      JVM, Python, Go, Rust) auto-attach on first call and auto-detach on thread exit via
//      Win32 FLS / POSIX pthread destructors (manual `goose_thread_attach()`/`detach()` remain supported).
//   3. Legacy `gfork_kv_open*` returns thread-local handles `1..65535`; `gfork_kv_shared_open*`
//      returns ThreadPool-safe generation-tagged handles `(gen << 16) | slot` (`>= 65536`) usable
//      from any host thread across `async`/`await` migrations.
//   4. Main thread calls `goose_exit()` at shutdown.
import std, os, sim, storage_sim, gfork_core, gfork_kv;

const SHARED_MAX_SLOTS:   i64 = 64;
const SHARED_HANDLE_MIN:  i64 = 65536;
const KV_OP_PUT:          u8  = 1;
const KV_OP_GET:          u8  = 2;
const KV_OP_DEL:          u8  = 3;
const KV_OP_EXISTS:       u8  = 4;
const KV_OP_COUNT:        u8  = 5;
const KV_OP_LSN:          u8  = 6;
const KV_OP_CLOSE:        u8  = 7;

// H3: ThreadPool-safe generation-tagged handle table (`handle = (gen << 16) | slot`, `gen >= 1`).
// Safe across C# `async`/`await`, Java Virtual Threads, Go goroutines, and opening-thread exit.
struct SharedKvTable {
    tids:     i64[64]  = [-1; 64],
    gens:     u32[64]  = [0; 64],
    alive:    bool[64] = [false; 64],
    next_gen: u32      = 1,
}

struct SharedKvReq {
    op:  u8   = 0,
    key: u8[] = [],
    val: u8[] = [],
}

struct SharedKvResp {
    ok:    bool = false,
    found: bool = false,
    num:   u64  = 0,
    val:   u8[] = [],
}

fn main() {
    // Seed the cross-thread handle table token once during `goose_init()`.
    let _ = qput(SharedKvTable { next_gen: 1, .. });
}

thread_fn shared_kv_actor(n_shards: i64, is_file: bool, path: u8[]) {
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var ddev = storage_sim::DirectIoRing {};
    var s = sim::Sim {};
    let shards = clamp(n_shards, 1, 16);
    var opened = false;
    if is_file {
        var sl: i64 = path.len - 1;
        while sl >= 0 && path[sl] != '/' && path[sl] != '\\' { sl -= 1; }
        let dir_path: const u8[:] = if sl == 0 { "/" }
                                    else if sl == 2 && path[1] == ':' { path[..3] }
                                    else if sl > 0 { path[..sl] }
                                    else { "." };
        sim::init_seed(s, 35302, 1000000);
        s.buggify_on = false;
        s.check_cov = false;
        let cfg = gfork_kv::KvConfig {
            n_shards:       shards,
            durability:     gfork_kv::Durability.QuorumSync,
            ordered:        true,
            wal_zone_bytes: 16777216,
            ..
        };
        let create_fresh = !file_exists(path[..]);
        opened = gfork_kv::kv_open_direct(kv, core, ddev, s, cfg, dir_path, path[..], create_fresh);
    } else {
        sim::init_seed(s, 35301, 1000000);
        let cfg = gfork_kv::KvConfig {
            n_shards:       shards,
            durability:     gfork_kv::Durability.Volatile,
            ordered:        true,
            wal_zone_bytes: 131072,
            ..
        };
        opened = gfork_kv::kv_open_sim(kv, core, dev, s, cfg);
    }
    let _ = qput(SharedKvResp { ok: opened, .. });
    if !opened { return; }

    var out: u8[>..] = [];
    while true {
        let req = mget<SharedKvReq>();
        if req.op == KV_OP_CLOSE {
            if is_file { storage_sim::direct_close(ddev); }
            let _ = qput(SharedKvResp { ok: true, .. });
            return;
        }
        if req.op == KV_OP_PUT {
            var lsn: u64 = 0;
            var ok = false;
            if is_file {
                let l, o = gfork_kv::kv_put(kv, core, ddev, s, req.key[..], req.val[..]);
                lsn = l;
                ok = o;
            } else {
                let l, o = gfork_kv::kv_put(kv, core, dev, s, req.key[..], req.val[..]);
                lsn = l;
                ok = o;
            }
            let _ = qput(SharedKvResp { ok: ok, num: if ok { lsn } else { 0 }, .. });
        } else if req.op == KV_OP_GET {
            out.clear();
            let view, vhit = gfork_kv::kv_get_view(kv, req.key[..]);
            if vhit {
                let _ = qput(SharedKvResp { ok: true, found: true, val: view, .. });
            } else {
                var found = false;
                var ok = false;
                if is_file {
                    let f, o = gfork_kv::kv_get(kv, core, ddev, s, req.key[..], out);
                    found = f;
                    ok = o;
                } else {
                    let f, o = gfork_kv::kv_get(kv, core, dev, s, req.key[..], out);
                    found = f;
                    ok = o;
                }
                let _ = qput(SharedKvResp { ok: ok, found: ok && found, val: out[..], .. });
            }
        } else if req.op == KV_OP_DEL {
            if !gfork_kv::kv_exists(kv, req.key[..]) {
                let _ = qput(SharedKvResp { ok: true, num: 0, .. });
            } else {
                var lsn: u64 = 0;
                var ok = false;
                if is_file {
                    let l, o = gfork_kv::kv_del(kv, core, ddev, s, req.key[..]);
                    lsn = l;
                    ok = o;
                } else {
                    let l, o = gfork_kv::kv_del(kv, core, dev, s, req.key[..]);
                    lsn = l;
                    ok = o;
                }
                let _ = qput(SharedKvResp { ok: ok, num: if ok { lsn } else { 0 }, .. });
            }
        } else if req.op == KV_OP_EXISTS {
            let ex = gfork_kv::kv_exists(kv, req.key[..]);
            let _ = qput(SharedKvResp { ok: true, found: ex, .. });
        } else if req.op == KV_OP_COUNT {
            var n: u64 = 0;
            for i in 0..kv.ents.len {
                if !kv.ents[i].tomb { n += 1; }
            }
            let _ = qput(SharedKvResp { ok: true, num: n, .. });
        } else if req.op == KV_OP_LSN {
            let _ = qput(SharedKvResp { ok: true, num: kv.global_lsn, .. });
        } else {
            let _ = qput(SharedKvResp { ok: false, .. });
        }
    }
}

fn shared_rpc(handle: i64, op: u8, key: const u8[:], val: const u8[:]) -> SharedKvResp {
    if handle < SHARED_HANDLE_MIN { return SharedKvResp {}; }
    let slot = handle & 0xFFFF;
    let gen64 = (handle as! u64) >> 16;
    if slot < 0 || slot >= SHARED_MAX_SLOTS || gen64 == 0 || gen64 > 0xFFFFFFFF { return SharedKvResp {}; }
    let gen = gen64 as! u32;
    var tbl = qget<SharedKvTable>();
    if !tbl.alive[slot] || tbl.gens[slot] != gen || tbl.tids[slot] < 0 {
        let _ = qput(tbl);
        return SharedKvResp {};
    }
    let tid = tbl.tids[slot];
    let sent = mput(tid, SharedKvReq { op: op, key: key, val: val });
    if sent {
        let resp = qget<SharedKvResp>();
        if op == KV_OP_CLOSE && resp.ok {
            var emsg: u8[>..] = [];
            let _ = thread_wait(tid, emsg);
            tbl.alive[slot] = false;
            tbl.tids[slot] = -1;
        }
        let _ = qput(tbl);
        return resp;
    }
    let _ = qput(tbl);
    return SharedKvResp {};
}

fn shared_open_impl(n_shards: i64, is_file: bool, path: const u8[:]) -> i64 {
    if is_file && path.len == 0 { return 0; }
    // Pre-allocate path copy BEFORE taking the sole SharedKvTable token so no allocation can trap while holding it.
    var pcopy: u8[>..] = [];
    pcopy.append(path);
    var tbl = qget<SharedKvTable>();
    var free_slot: i64 = -1;
    for i in 0..SHARED_MAX_SLOTS {
        if !tbl.alive[i] { free_slot = i; break; }
    }
    if free_slot < 0 {
        let _ = qput(tbl);
        return 0;
    }
    let tid = thread_spawn_contained(shared_kv_actor, n_shards, is_file, pcopy[..]);
    let resp = qget<SharedKvResp>();
    if !resp.ok {
        var emsg: u8[>..] = [];
        let _ = thread_wait(tid, emsg);
        let _ = qput(tbl);
        return 0;
    }
    let gen = tbl.next_gen;
    tbl.next_gen += 1;
    if tbl.next_gen == 0 { tbl.next_gen = 1; }
    tbl.tids[free_slot] = tid;
    tbl.gens[free_slot] = gen;
    tbl.alive[free_slot] = true;
    let h = (((gen as u64) << 16) | (free_slot as! u64)) as! i64;
    let _ = qput(tbl);
    G_LAST_FOUND = false;
    return h;
}

// Opens a ThreadPool-safe generation-tagged `GforkKV` handle usable from ANY foreign thread.
export fn gfork_kv_shared_open(n_shards: i64) -> i64 {
    return shared_open_impl(n_shards, false, "");
}

// Opens a durable `DirectIoRing` ThreadPool-safe generation-tagged `GforkKV` handle.
export fn gfork_kv_shared_open_file(path: const u8[:], n_shards: i64) -> i64 {
    return shared_open_impl(n_shards, true, path);
}

var G_ACTIVE_HANDLE: i64                        = 0;
var G_NEXT_HANDLE:   i64                        = 1;
var G_KV:            gfork_kv::GforkKV          = gfork_kv::GforkKV {};
var G_CORE:          gfork_core::GforkCore      = gfork_core::GforkCore {};
var G_DEV:           storage_sim::SimBlockDev   = storage_sim::SimBlockDev {};
var G_DIRECT_DEV:    storage_sim::DirectIoRing  = storage_sim::DirectIoRing {};
var G_IS_DIRECT:     bool                       = false;
var G_SIM:           sim::Sim                   = sim::Sim {};
var G_OUT:           u8[>..]                    = [];
var G_LAST_FOUND:    bool                       = false;

fn valid_handle(handle: i64) -> bool {
    return handle > 0 && handle == G_ACTIVE_HANDLE;
}

// Opens a thread-local `GforkKV` instance with a unique monotonic handle (`> 0`).
// Returns `0` on failure or if an instance is already open on this thread.
export fn gfork_kv_open(n_shards: i64) -> i64 {
    if G_ACTIVE_HANDLE != 0 { return 0; }
    let shards = clamp(n_shards, 1, 16);
    sim::init_seed(G_SIM, 35301, 1000000);
    let cfg = gfork_kv::KvConfig {
        n_shards:       shards,
        durability:     gfork_kv::Durability.Volatile,
        ordered:        true,
        wal_zone_bytes: 131072,
        ..
    };
    if !gfork_kv::kv_open_sim(G_KV, G_CORE, G_DEV, G_SIM, cfg) {
        G_LAST_FOUND = false;
        return 0;
    }
    G_IS_DIRECT = false;
    let h = G_NEXT_HANDLE;
    G_NEXT_HANDLE += 1;
    if G_NEXT_HANDLE >= SHARED_HANDLE_MIN { G_NEXT_HANDLE = 1; }
    G_ACTIVE_HANDLE = h;
    G_LAST_FOUND = false;
    return h;
}

// Opens a durable `DirectIoRing` (`O_DIRECT` + `fdatasync`) file-backed `GforkKV` instance!
// Auto-creates if `path` does not exist; recovers crash-atomically (failing closed on corruption) otherwise.
export fn gfork_kv_open_file(path: const u8[:], n_shards: i64) -> i64 {
    if G_ACTIVE_HANDLE != 0 || path.len == 0 { return 0; }
    let shards = clamp(n_shards, 1, 16);
    var sl: i64 = path.len - 1;
    while sl >= 0 && path[sl] != '/' && path[sl] != '\\' { sl -= 1; }
    let dir_path: const u8[:] = if sl == 0 { "/" }
                                else if sl == 2 && path[1] == ':' { path[..3] }
                                else if sl > 0 { path[..sl] }
                                else { "." };
    sim::init_seed(G_SIM, 35302, 1000000);
    G_SIM.buggify_on = false;
    G_SIM.check_cov = false;
    let cfg = gfork_kv::KvConfig {
        n_shards:       shards,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        wal_zone_bytes: 16777216,
        ..
    };
    let create_fresh = !file_exists(path);
    if !gfork_kv::kv_open_direct(G_KV, G_CORE, G_DIRECT_DEV, G_SIM, cfg, dir_path, path, create_fresh) {
        G_LAST_FOUND = false;
        return 0;
    }
    G_IS_DIRECT = true;
    let h = G_NEXT_HANDLE;
    G_NEXT_HANDLE += 1;
    if G_NEXT_HANDLE >= SHARED_HANDLE_MIN { G_NEXT_HANDLE = 1; }
    G_ACTIVE_HANDLE = h;
    G_LAST_FOUND = false;
    return h;
}

export fn gfork_kv_close(handle: i64) {
    if handle >= SHARED_HANDLE_MIN {
        let _ = shared_rpc(handle, KV_OP_CLOSE, "", "");
        G_OUT.clear();
        G_LAST_FOUND = false;
        return;
    }
    if !valid_handle(handle) { return; }
    G_ACTIVE_HANDLE = 0;
    if G_IS_DIRECT {
        storage_sim::direct_close(G_DIRECT_DEV);
        G_IS_DIRECT = false;
    }
    gfork_kv::kv_reset_mem(G_KV, gfork_kv::KvConfig { .. }, 64);
    gfork_core::reset_core_state(G_CORE, gfork_core::CoreConfig { .. });
    G_DEV.open = false;
    G_DEV.durable.clear();
    G_DEV.prev_sectors.clear();
    G_DEV.has_prev.clear();
    G_DEV.lse_bad.clear();
    G_DEV.stale_pinned.clear();
    G_DEV.pending.clear();
    G_DEV.pending_data.clear();
    G_OUT.clear();
    G_LAST_FOUND = false;
}

// Inserts or updates `(key, val)`. Returns committed `lsn` (`> 0`) on success, `0` on error.
export fn gfork_kv_put(handle: i64, key: const u8[:], val: const u8[:]) -> u64 {
    if handle >= SHARED_HANDLE_MIN {
        if key.len < 0 || val.len < 0 { return 0; }
        let r = shared_rpc(handle, KV_OP_PUT, key, val);
        return if r.ok { r.num } else { 0 };
    }
    if !valid_handle(handle) || key.len < 0 || val.len < 0 { return 0; }
    if G_IS_DIRECT {
        let lsn, ok = gfork_kv::kv_put(G_KV, G_CORE, G_DIRECT_DEV, G_SIM, key, val);
        return if ok { lsn } else { 0 };
    }
    let lsn, ok = gfork_kv::kv_put(G_KV, G_CORE, G_DEV, G_SIM, key, val);
    return if ok { lsn } else { 0 };
}

// Deletes `key`. Returns committed `lsn` (`> 0`) if deleted, `0` if absent or error.
export fn gfork_kv_del(handle: i64, key: const u8[:]) -> u64 {
    if handle >= SHARED_HANDLE_MIN {
        if key.len < 0 { return 0; }
        let r = shared_rpc(handle, KV_OP_DEL, key, "");
        return if r.ok { r.num } else { 0 };
    }
    if !valid_handle(handle) || key.len < 0 { return 0; }
    if !gfork_kv::kv_exists(G_KV, key) { return 0; }
    if G_IS_DIRECT {
        let lsn, ok = gfork_kv::kv_del(G_KV, G_CORE, G_DIRECT_DEV, G_SIM, key);
        return if ok { lsn } else { 0 };
    }
    let lsn, ok = gfork_kv::kv_del(G_KV, G_CORE, G_DEV, G_SIM, key);
    return if ok { lsn } else { 0 };
}

export fn gfork_kv_exists(handle: i64, key: const u8[:]) -> bool {
    if handle >= SHARED_HANDLE_MIN {
        if key.len < 0 { return false; }
        let r = shared_rpc(handle, KV_OP_EXISTS, key, "");
        return r.ok && r.found;
    }
    if !valid_handle(handle) || key.len < 0 { return false; }
    return gfork_kv::kv_exists(G_KV, key);
}

// Zero-copy 1-call point read: returns a slice into the Hot arena (or thread-local `G_OUT` for Cold).
// Check `gfork_kv_last_found()` to distinguish missing key from empty value.
// Only `gfork_kv_get` and `gfork_kv_get_into` (plus open/close reset) modify `gfork_kv_last_found()`.
export fn gfork_kv_get(handle: i64, key: const u8[:]) -> const u8[:] {
    G_OUT.clear();
    if handle >= SHARED_HANDLE_MIN {
        if key.len < 0 { G_LAST_FOUND = false; return G_OUT[..]; }
        let r = shared_rpc(handle, KV_OP_GET, key, "");
        G_LAST_FOUND = r.ok && r.found;
        if G_LAST_FOUND { G_OUT.append(r.val[..]); }
        return G_OUT[..];
    }
    if !valid_handle(handle) || key.len < 0 { G_LAST_FOUND = false; return G_OUT[..]; }
    let view, vhit = gfork_kv::kv_get_view(G_KV, key);
    if vhit {
        G_LAST_FOUND = true;
        return view;
    }
    if G_IS_DIRECT {
        let found, ok = gfork_kv::kv_get(G_KV, G_CORE, G_DIRECT_DEV, G_SIM, key, G_OUT);
        G_LAST_FOUND = ok && found;
        return G_OUT[..];
    }
    let found, ok = gfork_kv::kv_get(G_KV, G_CORE, G_DEV, G_SIM, key, G_OUT);
    G_LAST_FOUND = ok && found;
    return G_OUT[..];
}

export fn gfork_kv_last_found() -> bool { return G_LAST_FOUND; }

// `53B-FOURNEAU-GFORK-CABI`: Zero-copy `direct_into` C-ABI point read!
// Writes value directly into caller-owned `out` buffer (eliminates intermediate copy for Zig/Roc/C hosts).
// Returns: `>= 0` bytes written (`gfork_kv_last_found() == true`), `-1` not found (`false`),
// or `-2` on overflow (`gfork_kv_last_found() == true`) or invalid handle/error (`false`).
export fn gfork_kv_get_into(handle: i64, key: const u8[:], out: u8[:]) -> i64 {
    if key.len < 0 || out.len < 0 { G_LAST_FOUND = false; return -2; }
    if handle >= SHARED_HANDLE_MIN {
        let r = shared_rpc(handle, KV_OP_GET, key, "");
        if !r.ok { G_LAST_FOUND = false; return -2; }
        if !r.found { G_LAST_FOUND = false; return -1; }
        G_LAST_FOUND = true;
        if r.val.len > out.len { return -2; }
        if r.val.len > 0 { copy_from(out[..r.val.len], r.val[..]); }
        return r.val.len;
    }
    if !valid_handle(handle) { G_LAST_FOUND = false; return -2; }
    let view, vhit = gfork_kv::kv_get_view(G_KV, key);
    if vhit {
        G_LAST_FOUND = true;
        if view.len > out.len { return -2; }
        if view.len > 0 { copy_from(out[..view.len], view); }
        return view.len;
    }
    G_OUT.clear();
    var found = false;
    var ok = false;
    if G_IS_DIRECT {
        let f, o = gfork_kv::kv_get(G_KV, G_CORE, G_DIRECT_DEV, G_SIM, key, G_OUT);
        found = f; ok = o;
    } else {
        let f, o = gfork_kv::kv_get(G_KV, G_CORE, G_DEV, G_SIM, key, G_OUT);
        found = f; ok = o;
    }
    if !ok { G_LAST_FOUND = false; return -2; }
    if !found { G_LAST_FOUND = false; return -1; }
    G_LAST_FOUND = true;
    if G_OUT.len > out.len { return -2; }
    if G_OUT.len > 0 { copy_from(out[..G_OUT.len], G_OUT[..]); }
    return G_OUT.len;
}

export fn gfork_kv_count(handle: i64) -> i64 {
    if handle >= SHARED_HANDLE_MIN {
        let r = shared_rpc(handle, KV_OP_COUNT, "", "");
        return if r.ok { r.num as! i64 } else { 0 };
    }
    if !valid_handle(handle) { return 0; }
    var n: i64 = 0;
    for i in 0..G_KV.ents.len {
        if !G_KV.ents[i].tomb { n += 1; }
    }
    return n;
}

export fn gfork_kv_lsn(handle: i64) -> u64 {
    if handle >= SHARED_HANDLE_MIN {
        let r = shared_rpc(handle, KV_OP_LSN, "", "");
        return if r.ok { r.num } else { 0 };
    }
    if !valid_handle(handle) { return 0; }
    return G_KV.global_lsn;
}

export fn gfork_bridge_version() -> i64 { return 3503; }

// Pure Axiom A3 `!EF_ABORT` checkfree export (`0 ns` setjmp-elided fast path).
export fn gfork_hash_u64(x: u64) -> u64 {
    var h = x ^ (x >> 30);
    h = h * 0xbf58476d1ce4e5b9;
    h = h ^ (h >> 27);
    h = h * 0x94d049bb133111eb;
    return h ^ (h >> 31);
}
