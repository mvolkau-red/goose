// Phase 35 / Stage 35C: Opt-In External Storage C-ABI Bridge (`packages/gfork_bridge/gfork_bridge.goose`).
//
// Build as a self-contained static or shared library for Zig, Roc, C, C++, or Rust hosts:
//   goose build --release --static-lib --header gfork.h packages/gfork_bridge/gfork_bridge.goose -o libgfork.a
//
// Threading model (share-nothing, zero global mutexes):
//   1. Main thread calls `goose_init(0, NULL)` once before spawning workers.
//   2. Each foreign worker thread calls `goose_thread_attach()` once to allocate its own
//      per-thread Goose data stacks and isolated `gs_globals_t` shard state.
//   3. Exported `gfork_kv_*` calls operate directly on thread-local `GforkKV` instances with
//      1-call zero-copy `const u8[:]` returns (`const uint8_t *` + `*len` in C).
//   4. Each attached foreign worker calls `goose_thread_detach()` before exiting, and main
//      calls `goose_exit()` at shutdown.
import std, sim, storage_sim, gfork_core, gfork_kv;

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
        wal_zone_bytes: 131072,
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
    G_ACTIVE_HANDLE = h;
    G_LAST_FOUND = false;
    return h;
}

export fn gfork_kv_close(handle: i64) {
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
    if !valid_handle(handle) || key.len < 0 { return false; }
    return gfork_kv::kv_exists(G_KV, key);
}

// Zero-copy 1-call point read: returns a slice into the Hot arena (or thread-local `G_OUT` for Cold).
// Check `gfork_kv_last_found()` to distinguish missing key from empty value.
// Only `gfork_kv_get` (and open/close reset) modifies `gfork_kv_last_found()`.
export fn gfork_kv_get(handle: i64, key: const u8[:]) -> const u8[:] {
    G_OUT.clear();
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

export fn gfork_kv_count(handle: i64) -> i64 {
    if !valid_handle(handle) { return 0; }
    var n: i64 = 0;
    for i in 0..G_KV.ents.len {
        if !G_KV.ents[i].tomb { n += 1; }
    }
    return n;
}

export fn gfork_kv_lsn(handle: i64) -> u64 {
    if !valid_handle(handle) { return 0; }
    return G_KV.global_lsn;
}

export fn gfork_bridge_version() -> i64 { return 3503; }
