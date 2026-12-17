// Stage 34B Dogfood #2: Crash-Safe `GforkKV` Checkpoint & Out-of-Core Spill Store
// (`stdlib/gfork_ckpt.goose`).
//
// Replaces ad-hoc flat out-of-core spill / checkpoint files in `stdlib/gpu_bfs.goose`
// and `comptime::checkpoint_dir()` consumers with a durable `GforkKV` (`DirectIoRing` +
// CRC32C WAL + BLAKE3 Cold segments) store.
// Automatically chunks large values (> 3072 B) into WAL-safe parts with an atomic manifest
// key and fails closed on recovery failure (never wipes an existing corrupt DB).
import std, os, fs, sim, storage_sim, gfork_core, gfork_kv, comptime;

namespace gfork_ckpt;

const CKPT_CHUNK_BYTES: i64 = 3072; // Safely below GforkCore 4044 B single-record WAL limit
const CKPT_DISK_CAP:    i64 = 4194304; // 4 MiB default spill/checkpoint image cap

fn ckpt_cfg() -> gfork_kv::KvConfig {
    return gfork_kv::KvConfig {
        n_shards:       1,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        false,
        tamper_evident: false,
        wal_zone_bytes: 262144,
        disk_cap_bytes: CKPT_DISK_CAP,
    };
}

// Parses `"<gen>:<n_chunks>"` chunked manifest value. Returns `(gen, n_chunks, ok)`.
pure fn parse_chunk_manifest(mval: const u8[:]) -> i64, i64, bool {
    let colon = find_byte(mval, ':');
    if colon <= 0 || colon + 1 >= mval.len { return 0, 0, false; }
    let gen, gok = parse_int(mval[0..colon]);
    let n_chunks, nok = parse_int(mval[colon + 1..]);
    if !gok || !nok || gen <= 0 || n_chunks <= 0 { return 0, 0, false; }
    return gen, n_chunks, true;
}

// Opens/recovers `<dir>/<name>.gforkkv`, durably stores `(key, val)` (crash-atomic versioned
// chunking if > 3072 B), and closes cleanly. Fails closed on recovery failure.
fn ckpt_put_at(dir: const u8[:], name: const u8[:], key: const u8[:], val: const u8[:]) -> bool {
    if dir.len == 0 || name.len == 0 || key.len == 0 || key.len > 256 { return false; }
    if !fs::make_dirs(dir) { return false; }
    let path = str(dir, "/", name, ".gforkkv");
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10000);
    var dev = storage_sim::DirectIoRing {};
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    let cfg = ckpt_cfg();
    let existed = file_exists(path[..]);
    let ok_open = gfork_kv::kv_open_direct(kv, core, dev, s, cfg, dir, path[..], !existed);
    if !ok_open {
        storage_sim::direct_close(dev);
        return false;
    }
    let mkey = str(key, ".__chunks");
    var old_mval: u8[>..] = [];
    let had_old, hok = gfork_kv::kv_get(kv, core, dev, s, mkey[..], old_mval);
    if !hok {
        storage_sim::direct_close(dev);
        return false;
    }
    var old_gen: i64 = 0;
    var old_n: i64 = 0;
    if had_old {
        let g, nc, pok = parse_chunk_manifest(old_mval[..]);
        if pok { old_gen = g; old_n = nc; }
    }
    var ok = true;
    if val.len <= CKPT_CHUNK_BYTES {
        let _, pok = gfork_kv::kv_put(kv, core, dev, s, key, val);
        ok = pok;
        if ok && had_old {
            let _, dok = gfork_kv::kv_del(kv, core, dev, s, mkey[..]);
            ok = dok;
        }
    } else {
        // Crash-atomic overwrite: batch up to 32 chunks per WAL `kv_batch_commit` BEFORE flipping `.__chunks`!
        let new_gen = old_gen + 1;
        let n_chunks = (val.len + CKPT_CHUNK_BYTES - 1) / CKPT_CHUNK_BYTES;
        var ci: i64 = 0;
        while ci < n_chunks && ok {
            var batch = gfork_kv::KvBatch {};
            let end_ci = min(ci + 32, n_chunks);
            for k in ci..end_ci {
                let lo = k * CKPT_CHUNK_BYTES;
                let hi = min(lo + CKPT_CHUNK_BYTES, val.len);
                let ckey = str(key, ".__c/", new_gen, "/", k);
                gfork_kv::batch_put(batch, ckey[..], val[lo..hi]);
            }
            let _, pok = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
            if !pok { ok = false; break; }
            ci = end_ci;
        }
        if ok {
            let mval = str(new_gen, ":", n_chunks);
            let _, mok = gfork_kv::kv_put(kv, core, dev, s, mkey[..], mval[..]);
            ok = mok;
        }
    }
    // Best-effort batched cleanup of superseded chunk generation after atomic manifest flip.
    if ok && old_gen > 0 && old_n > 0 {
        var ci: i64 = 0;
        while ci < old_n {
            var dbatch = gfork_kv::KvBatch {};
            let end_ci = min(ci + 32, old_n);
            for k in ci..end_ci {
                let old_ckey = str(key, ".__c/", old_gen, "/", k);
                gfork_kv::batch_del(dbatch, old_ckey[..]);
            }
            let _, _ = gfork_kv::kv_batch_commit(kv, core, dev, s, dbatch);
            ci = end_ci;
        }
    }
    storage_sim::direct_close(dev);
    return ok;
}

// Recovers and reads `key` (reassembling versioned chunks if chunked) from `<dir>/<name>.gforkkv`.
fn ckpt_get_at(dir: const u8[:], name: const u8[:], key: const u8[:], out: u8[>..]&) -> bool, bool {
    out.clear();
    if dir.len == 0 || name.len == 0 || key.len == 0 { return false, false; }
    let path = str(dir, "/", name, ".gforkkv");
    if !file_exists(path[..]) { return false, true; }
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10000);
    var dev = storage_sim::DirectIoRing {};
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    let cfg = ckpt_cfg();
    if !gfork_kv::kv_open_direct(kv, core, dev, s, cfg, dir, path[..], false) {
        storage_sim::direct_close(dev);
        return false, false;
    }
    let mkey = str(key, ".__chunks");
    var mval: u8[>..] = [];
    let has_manifest, mok = gfork_kv::kv_get(kv, core, dev, s, mkey[..], mval);
    if !mok {
        storage_sim::direct_close(dev);
        return false, false;
    }
    if has_manifest {
        let gen, n_chunks, pok = parse_chunk_manifest(mval[..]);
        if !pok {
            storage_sim::direct_close(dev);
            return false, false;
        }
        var part: u8[>..] = [];
        for ci in 0..n_chunks {
            let ckey = str(key, ".__c/", gen, "/", ci);
            part.clear();
            let cf, cok = gfork_kv::kv_get(kv, core, dev, s, ckey[..], part);
            if !cok || !cf {
                storage_sim::direct_close(dev);
                return false, false;
            }
            out.append(part[..]);
        }
        storage_sim::direct_close(dev);
        return true, true;
    }
    let found, ok = gfork_kv::kv_get(kv, core, dev, s, key, out);
    storage_sim::direct_close(dev);
    return found, ok;
}

// Convenience wrappers backed by `comptime::checkpoint_dir()` for `#comptime(native)` checks.
fn ckpt_put_comptime(name: const u8[:], key: const u8[:], val: const u8[:]) -> bool {
    let dir = comptime::checkpoint_dir();
    if dir.len == 0 { return false; }
    return ckpt_put_at(dir[..], name, key, val);
}

fn ckpt_get_comptime(name: const u8[:], key: const u8[:], out: u8[>..]&) -> bool, bool {
    let dir = comptime::checkpoint_dir();
    if dir.len == 0 { return false, false; }
    return ckpt_get_at(dir[..], name, key, out);
}
