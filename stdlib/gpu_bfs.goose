// Verified GPU-Resident Exact Frontier BFS Engine (Phase 31C).
//
// Keeps the open-addressed exact `u64` seen-set hash table and both double-buffered
// frontiers strictly resident in VRAM (0 per-level PCIe state copies; only a 16-byte
// `meta` status vector is read back per BFS level). Supports automatic out-of-core
// partitioned disk spill when VRAM load exceeds threshold or frontier capacity overflows.
//
// Kernels are compiled directly through Goose's Z3-proved abortfree + race-free
// `#gpu::kernel` PTX 6.0 emitter (`gpu::atomic_load_u64`, `gpu::atomic_cas_u64`,
// `gpu::atomic_add_u32`, `gpu::atomic_or_u32`).
namespace gpu_bfs;

import std, fs, os, gpu, bits, gfork_kv;

struct GpuBfsCfg {
    table_bits:    i64           = 22,     // 2^22 = 4,194,304 exact u64 slots (32 MiB VRAM)
    frontier_cap:  i64           = 2097152,// max states per level frontier (16 MiB each x 2)
    block_x:       u32           = 256,
    max_levels:    i64           = 0,      // 0 = unlimited
    spill_dir:     const u8[:]   = "",     // non-empty enables out-of-core disk spill on overflow/high load
    spill_load_pc: i64           = 75,     // trigger disk spill when VRAM table exceeds this % load
}

root struct GpuBfsReport {
    ok:            bool    = true,
    states:        i64     = 0,
    levels:        i64     = 0,
    violation:     bool    = false,
    viol_key:      u64     = 0,
    spills:        i64     = 0,
    spill_bytes:   i64     = 0,
    overflowed:    bool    = false,
    kernel_ms:     f64     = 0.0,
    total_ms:      f64     = 0.0,
    states_per_s:  f64     = 0.0,
    err:           u8[>..] = [],
}

// ---- Out-of-core exact spill store (crash-safe GforkKV Hybrid-Log + open-addressed host merge) ----
root struct DiskSpill {
    dir:       u8[>..]  = [],
    n_files:   i64      = 0,
    ht:        u64[>..] = [],
    count:     i64      = 0,
    bytes_io:  i64      = 0,
}

fn reset_report(rep: GpuBfsReport&) {
    rep.ok = true;
    rep.states = 0;
    rep.levels = 0;
    rep.violation = false;
    rep.viol_key = 0;
    rep.spills = 0;
    rep.spill_bytes = 0;
    rep.overflowed = false;
    rep.kernel_ms = 0.0;
    rep.total_ms = 0.0;
    rep.states_per_s = 0.0;
    rep.err.clear();
}

// Zero-host-table scatter of sparse `(slot, u32_val)` initial entries into an even-length `u32` GPU buffer
// by combining adjacent `(2k, 2k+1)` lanes into single 64-bit little-endian writes (`O(init_keys.len)` host RAM).
fn scatter_u32_pairs(ctx: const gpu::DeviceContext&, raw: const gpu::RawBuf&,
                     slots: const i64[:], vals: const u32[:]) {
    var done: bool[>..] = [];
    done.resize(slots.len, false);
    for i in 0..slots.len {
        if done[i] { continue; }
        let pair_idx = slots[i] >> 1;
        var lo: u32 = 0;
        var hi: u32 = 0;
        for j in i..slots.len {
            if !done[j] && (slots[j] >> 1) == pair_idx {
                if (slots[j] & 1) == 0 { lo = vals[j]; } else { hi = vals[j]; }
                done[j] = true;
            }
        }
        let packed: u64 = lo | ((hi as u64) << 32);
        gpu::write_raw_u64_at(ctx, raw, pair_idx, packed);
    }
}

fn spill_init(ds: DiskSpill&, dir: const u8[:]) -> bool {
    ds.dir.clear();
    ds.dir.append(dir);
    ds.n_files = 0;
    ds.count = 0;
    ds.bytes_io = 0;
    ds.ht.clear();
    ds.ht.resize(4096, 0);
    if dir.len > 0 {
        if !fs::make_dirs(dir) { return false; }
        let stale = str(dir, "/gpu_bfs_spill.gforkkv");
        if file_exists(stale[..]) { let _ = delete_file(stale[..]); }
        return true;
    }
    return true;
}

fn spill_rehash(ds: DiskSpill&) {
    let ncap = ds.ht.len * 2;
    var nht: u64[>..] = [];
    nht.resize(ncap, 0);
    let mask = (ncap - 1) as u64;
    for k in ds.ht {
        if k == 0 { continue; }
        var slot = (mix64(k) & mask) as i64;
        while nht[slot] != 0 { slot = (slot + 1) & (ncap - 1); }
        nht[slot] = k;
    }
    ds.ht.clear();
    ds.ht.append(nht[..]);
}

fn spill_insert(ds: DiskSpill&, k: u64) -> bool {
    if k == 0 { return false; }
    if (ds.count + 1) * 10 >= ds.ht.len * 7 { spill_rehash(ds); }
    let ncap = ds.ht.len;
    let mask = (ncap - 1) as u64;
    var slot = (mix64(k) & mask) as i64;
    while true {
        let e = ds.ht[slot];
        if e == 0 {
            ds.ht[slot] = k;
            ds.count += 1;
            return true;
        }
        if e == k { return false; }
        slot = (slot + 1) & (ncap - 1);
    }
    return false;
}

fn spill_contains(ds: const DiskSpill&, k: u64) -> bool {
    if k == 0 || ds.count == 0 { return false; }
    let ncap = ds.ht.len;
    let mask = (ncap - 1) as u64;
    var slot = (mix64(k) & mask) as i64;
    while true {
        let e = ds.ht[slot];
        if e == 0 { return false; }
        if e == k { return true; }
        slot = (slot + 1) & (ncap - 1);
    }
    return false;
}

fn spill_write_chunk(ds: DiskSpill&, keys: const u64[:]) -> bool {
    if ds.dir.len == 0 || keys.len == 0 { return true; }
    let raw_b = bytes_of(keys);
    let kname = str("spill/", ds.n_files);
    if !gfork_kv::kv_ckpt_put_at(ds.dir[..], "gpu_bfs_spill", kname[..], raw_b) { return false; }
    ds.n_files += 1;
    ds.bytes_io += raw_b.len;
    return true;
}

// Persists a frozen VRAM seen-table chunk to disk (exact little-endian u64 records) and merges it.
// Appends any newly discovered keys into `out_new` when `collect_new` is true.
fn spill_flush_chunk(ds: DiskSpill&, raw: const u64[:], out_new: u64[>..]&, collect_new: bool) -> i64, bool {
    var newly: u64[>..] = [];
    for k in raw {
        if k != 0 && spill_insert(ds, k) {
            newly.push(k);
            if collect_new { out_new.push(k); }
        }
    }
    let ok = spill_write_chunk(ds, newly[..]);
    return newly.len, ok;
}

// ---- GPU-Resident Exact Frontier BFS Driver ----
//
// Kernel signature contract for `k`:
//   #gpu::kernel(256)
//   fn bfs_step(cur_front: const u64[:], cur_len: u32,
//               nxt_front: u64[:],
//               seen: u64[:], table_mask: u32,
//               meta: u32[:], viol: u64[:])
//
// `meta` layout (16 bytes read back per BFS level):
//   meta[0] = next_frontier_len (atomic_add_u32)
//   meta[1] = violation_flag    (atomic_or_u32 with 1)
//   meta[2] = overflow_flag     (atomic_or_u32 with 1 on frontier/probe overflow)
//   meta[3] = reserved / new_seen_count
//
// `viol[0]` = first violating exact state key (`atomic_cas_u64(viol, 0, 0, key)`).
//
// NOTE: Initial keys in `init_keys` must be non-zero (`key = packed_state + 1`).
fn run_exact_bfs(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                 init_keys: const u64[:], cfg: GpuBfsCfg, rep: GpuBfsReport&) {
    let t0 = clock();
    reset_report(rep);

    if init_keys.len == 0 { return; }
    if cfg.table_bits < 6 || cfg.table_bits > 29 {
        rep.ok = false;
        rep.err.append("table_bits must be in 6..29");
        return;
    }
    let table_cap: i64 = 1 << cfg.table_bits;
    let table_mask: u32 = (table_cap - 1) as u32;
    let fcap = if cfg.frontier_cap < init_keys.len { init_keys.len } else { cfg.frontier_cap };
    if fcap > 0xffffffff {
        rep.ok = false;
        rep.err.append("frontier_cap exceeds u32 GPU index range");
        return;
    }
    var load_pc = cfg.spill_load_pc;
    if load_pc < 1 { load_pc = 1; }
    if load_pc > 95 { load_pc = 95; }

    // Validate & deduplicate `init_keys` before allocating VRAM (0 is the empty sentinel!).
    var uniq_init: u64[>..] = [];
    for ik in init_keys {
        if ik == 0 {
            rep.ok = false;
            rep.err.append("init_keys contains reserved 0 sentinel (use packed_state + 1)");
            return;
        }
        var dup = false;
        for uk in uniq_init { if uk == ik { dup = true; break; } }
        if !dup { uniq_init.push(ik); }
    }
    if uniq_init.len >= table_cap {
        rep.ok = false;
        rep.err.append("init_keys count exceeds VRAM seen-table capacity");
        return;
    }

    let bsz = if cfg.block_x == 0 { 256 as u32 } else { cfg.block_x };
    let d_seen, ok_s = gpu::alloc<u64>(ctx, table_cap);
    let d_fa, ok_a = gpu::alloc<u64>(ctx, fcap);
    let d_fb, ok_b = gpu::alloc<u64>(ctx, fcap);
    let d_meta_a, ok_ma = gpu::alloc<u32>(ctx, 4);
    let d_meta_b, ok_mb = gpu::alloc<u32>(ctx, 4);
    let d_viol, ok_v = gpu::alloc<u64>(ctx, 1);
    if !ok_s || !ok_a || !ok_b || !ok_ma || !ok_mb || !ok_v {
        gpu::free<u64>(d_seen);
        gpu::free<u64>(d_fa);
        gpu::free<u64>(d_fb);
        gpu::free<u32>(d_meta_a);
        gpu::free<u32>(d_meta_b);
        gpu::free<u64>(d_viol);
        rep.ok = false;
        rep.err.append("VRAM allocation failed: ");
        rep.err.append(gpu::last_error()[..]);
        return;
    }

    // Clear seen table & viol buffer strictly on GPU (zero host allocation!).
    gpu::memset_u32<u64>(ctx, d_seen, 0);
    gpu::memset_u32<u64>(ctx, d_viol, 0);
    gpu::memset_u32<u32>(ctx, d_meta_a, 0);
    gpu::memset_u32<u32>(ctx, d_meta_b, 0);

    var ds = DiskSpill {};
    let spill_enabled = cfg.spill_dir.len > 0;
    if spill_enabled {
        if !spill_init(ds, cfg.spill_dir) {
            gpu::free<u64>(d_seen);
            gpu::free<u64>(d_fa);
            gpu::free<u64>(d_fb);
            gpu::free<u32>(d_meta_a);
            gpu::free<u32>(d_meta_b);
            gpu::free<u64>(d_viol);
            rep.ok = false;
            format(rep.err, "disk spill failed to create directory `", cfg.spill_dir, "`");
            return;
        }
        for ik in uniq_init { let _ = spill_insert(ds, ik); }
        if !spill_write_chunk(ds, uniq_init[..]) {
            gpu::free<u64>(d_seen);
            gpu::free<u64>(d_fa);
            gpu::free<u64>(d_fb);
            gpu::free<u32>(d_meta_a);
            gpu::free<u32>(d_meta_b);
            gpu::free<u64>(d_viol);
            rep.ok = false;
            format(rep.err, "disk spill failed to write initial chunk in `", cfg.spill_dir, "`");
            return;
        }
    }

    // Upload initial keys to `d_fa` and place them into `d_seen` (handling collisions cleanly on host).
    gpu::upload_slice<u64>(ctx, d_fa, uniq_init[..]);
    var init_slots: i64[>..] = [];
    for ik in uniq_init {
        var slot = (mix64(ik) & table_mask) as i64;
        while true {
            var clash = false;
            for ps in init_slots { if ps == slot { clash = true; break; } }
            if !clash { break; }
            slot = (slot + 1) & (table_cap - 1);
        }
        init_slots.push(slot);
        gpu::write_u64_at(ctx, d_seen, slot, ik);
    }

    var cur_len: u32 = uniq_init.len as u32;
    var use_a = true;
    var use_meta_a = true;
    var vram_live: i64 = uniq_init.len;
    var total_unique: i64 = uniq_init.len;
    var pending_chunks: u64[>..] = []; // host queue used ONLY when out-of-core disk spill engages
    var h_meta: u32[4] = [0, 0, 0, 0];
    var h_viol: u64[1] = [0];

    let load_limit = (table_cap * load_pc) / 100;
    var max_spill_batch: i64 = table_cap / 8;
    if max_spill_batch < 64 { max_spill_batch = 64; }
    if max_spill_batch > fcap { max_spill_batch = fcap; }
    var spill_batch: i64 = max_spill_batch;

    while cur_len > 0 {
        if cfg.max_levels > 0 && rep.levels >= cfg.max_levels { break; }
        // Ping-pong `d_meta_a`/`d_meta_b`: clear active meta cleanly without reusing prior slot mid-readback.
        let meta_ptr = if use_meta_a {
            gpu::memset_u32<u32>(ctx, d_meta_a, 0);
            gpu::buf_ptr<u32>(d_meta_a)
        } else {
            gpu::memset_u32<u32>(ctx, d_meta_b, 0);
            gpu::buf_ptr<u32>(d_meta_b)
        };

        let cur_ptr = if use_a { gpu::buf_ptr<u64>(d_fa) } else { gpu::buf_ptr<u64>(d_fb) };
        let nxt_ptr = if use_a { gpu::buf_ptr<u64>(d_fb) } else { gpu::buf_ptr<u64>(d_fa) };
        let args: u64[12] = [
            cur_ptr, gpu::arg_u32(fcap as u32),
            gpu::arg_u32(cur_len),
            nxt_ptr, gpu::arg_u32(fcap as u32),
            gpu::buf_ptr<u64>(d_seen), gpu::arg_u32(table_cap as u32),
            gpu::arg_u32(table_mask),
            meta_ptr, gpu::arg_u32(4),
            gpu::buf_ptr<u64>(d_viol), gpu::arg_u32(1),
        ];
        var pass = gpu::begin_compute(ctx);
        gpu::dispatch(pass, k, gpu::grid_1d(cur_len, bsz), 1, 1, bsz, 1, 1, 0, args[..]);
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        rep.levels += 1;

        // Read back ONLY 16 bytes (`meta`)! Zero state PCIe transfer in the steady state!
        if use_meta_a { gpu::readback_u32s(ctx, d_meta_a, h_meta[..]); }
        else { gpu::readback_u32s(ctx, d_meta_b, h_meta[..]); }
        use_meta_a = !use_meta_a;

        if h_meta[1] != 0 {
            gpu::readback_u64s(ctx, d_viol, h_viol[..]);
            rep.ok = false;
            rep.violation = true;
            rep.viol_key = h_viol[0];
            let new_cnt = if h_meta[0] > fcap { fcap } else { h_meta[0] as i64 };
            total_unique += new_cnt;
            break;
        }

        let raw_next = h_meta[0] as i64;
        let clamped_next = if raw_next > fcap { fcap } else { raw_next };
        let hit_ovf = h_meta[2] != 0 || raw_next > fcap;

        if !hit_ovf && rep.spills == 0 && (!spill_enabled || (vram_live + clamped_next < load_limit)) {
            // Fast path: 100% GPU-resident! Zero state copies across PCIe!
            vram_live += clamped_next;
            total_unique += clamped_next;
            cur_len = clamped_next as u32;
            use_a = !use_a;
            continue;
        }

        if !spill_enabled {
            rep.overflowed = true;
            rep.ok = false;
            format(rep.err, "VRAM seen-table or frontier overflow at level ", rep.levels,
                   " (set spill_dir or increase table_bits/frontier_cap)");
            total_unique += clamped_next;
            break;
        }

        // ---- Out-of-Core Spill Path (100% exact, frontier-overflow-safe & cycle-terminating) ----
        // 1. Download `nxt_front[0..clamped_next]` and accept only states not yet in `ds`
        //    (writing newly discovered keys directly to disk spill files on every spill pass!).
        var h_nxt: u64[>..] = [];
        if clamped_next > 0 {
            h_nxt.resize(clamped_next, 0);
            if use_a { gpu::readback_u64s(ctx, d_fb, h_nxt[..]); }
            else { gpu::readback_u64s(ctx, d_fa, h_nxt[..]); }
        }
        var fresh_nxt: u64[>..] = [];
        for nk in h_nxt {
            if nk != 0 && !spill_contains(ds, nk) {
                let _ = spill_insert(ds, nk);
                fresh_nxt.push(nk);
            }
        }
        if !spill_write_chunk(ds, fresh_nxt[..]) {
            rep.ok = false;
            format(rep.err, "disk spill failed to write chunk at level ", rep.levels);
            break;
        }
        for fk in fresh_nxt { pending_chunks.push(fk); }

        // 2. On first spill only, flush prior VRAM seen-table `d_seen` into `ds` (so levels 0..L
        //    are persisted & never re-expanded). If frontier overflow (`raw_next > fcap`) occurred
        //    on this first spill, any key inserted into `d_seen` that overflowed `nxt_front` is
        //    also queued into `pending_chunks` so zero states are dropped!
        //    On subsequent spills (`rep.spills > 0`), `ds` is already authoritative: NEVER flush
        //    `d_seen` into `ds` (which would poison `ds` with dropped frontier-overflow keys) —
        //    just clear `d_seen` when load/overflow triggers.
        let was_empty = vram_live == 0;
        let need_clear = rep.spills == 0 || hit_ovf || (vram_live + clamped_next >= load_limit);
        if rep.spills == 0 {
            rep.spills += 1;
            var h_seen: u64[>..] = [];
            h_seen.resize(table_cap, 0);
            gpu::readback_u64s(ctx, d_seen, h_seen[..]);
            let _, ok_fl = spill_flush_chunk(ds, h_seen[..], pending_chunks, raw_next > fcap);
            if !ok_fl {
                rep.ok = false;
                format(rep.err, "disk spill failed to flush VRAM table at level ", rep.levels);
                break;
            }
            gpu::memset_u32<u64>(ctx, d_seen, 0);
            vram_live = 0;
        } else if need_clear {
            rep.spills += 1;
            gpu::memset_u32<u64>(ctx, d_seen, 0);
            vram_live = 0;
        } else {
            vram_live += clamped_next;
        }

        if hit_ovf {
            // If even a 1-state batch overflows `fcap` or probe cap on an empty `d_seen`, fail cleanly instead of looping forever.
            if cur_len <= 1 && (raw_next > fcap || was_empty) {
                rep.overflowed = true;
                rep.ok = false;
                format(rep.err, "single state exceeds frontier_cap (", fcap, ") or VRAM probe limit at level ", rep.levels);
                break;
            }
            if spill_batch > 1 { spill_batch = spill_batch / 2; }
            var h_cur: u64[>..] = [];
            h_cur.resize(cur_len as i64, 0);
            if use_a { gpu::readback_u64s(ctx, d_fa, h_cur[..]); }
            else { gpu::readback_u64s(ctx, d_fb, h_cur[..]); }
            for ck in h_cur {
                if ck != 0 { pending_chunks.push(ck); }
            }
        } else if spill_batch < max_spill_batch {
            spill_batch = spill_batch * 2;
            if spill_batch > max_spill_batch { spill_batch = max_spill_batch; }
        }

        total_unique = ds.count;
        if pending_chunks.len == 0 {
            cur_len = 0;
        } else {
            let take = if pending_chunks.len > spill_batch { spill_batch } else { pending_chunks.len };
            var batch: u64[>..] = [];
            for bi in 0..take { batch.push(pending_chunks[pending_chunks.len - 1 - bi]); }
            pending_chunks.resize(pending_chunks.len - take, 0);
            use_a = true;
            gpu::upload_slice<u64>(ctx, d_fa, batch[..]);
            cur_len = take as u32;
        }
    }

    if spill_enabled && rep.spills > 0 {
        rep.states = ds.count;
        rep.spill_bytes = ds.bytes_io;
    } else {
        rep.states = total_unique;
    }

    gpu::free<u64>(d_seen);
    gpu::free<u64>(d_fa);
    gpu::free<u64>(d_fb);
    gpu::free<u32>(d_meta_a);
    gpu::free<u32>(d_meta_b);
    gpu::free<u64>(d_viol);

    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 {
        rep.states_per_s = rep.states / (rep.kernel_ms / 1000.0);
    }
}

// Stage 44B (`CP-154a`): Portable 32-bit exact GPU BFS over `u32` SSBOs & `atomic_cas_u32`!
// Runs identically via `gpu_bundle` SPIR-V/PTX on Intel UHD/Iris/Arc iGPUs, AMD RDNA, NVIDIA CUDA & CpuEmu
// for any finite state space fitting in `<= 31` bits (`2.14B` distinct states, `key = packed + 1`).
pure inline fn mix32(x: u32) -> u32 {
    var h = x;
    h ^= h >> 16;
    h *= 0x85ebca6b;
    h ^= h >> 13;
    h *= 0xc2b2ae35;
    h ^= h >> 16;
    return h;
}

fn run_exact_bfs_u32(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                     init_keys: const u32[:], cfg: GpuBfsCfg, rep: GpuBfsReport&) {
    let t0 = clock();
    reset_report(rep);

    if init_keys.len == 0 { return; }
    if cfg.table_bits < 6 || cfg.table_bits > 29 {
        rep.ok = false;
        rep.err.append("table_bits must be in 6..29");
        return;
    }
    let table_cap: i64 = 1 << cfg.table_bits;
    let table_mask: u32 = (table_cap - 1) as! u32;
    let fcap = if cfg.frontier_cap < init_keys.len { init_keys.len } else { cfg.frontier_cap };
    if fcap > 0x7fffffff {
        rep.ok = false;
        rep.err.append("frontier_cap exceeds u32 GPU index range");
        return;
    }

    var uniq_init: u32[>..] = [];
    for ik in init_keys {
        if ik == 0 {
            rep.ok = false;
            rep.err.append("init_keys contains reserved 0 sentinel (use packed_state + 1)");
            return;
        }
        var dup = false;
        for uk in uniq_init { if uk == ik { dup = true; break; } }
        if !dup { uniq_init.push(ik); }
    }
    if uniq_init.len >= table_cap {
        rep.ok = false;
        rep.err.append("init_keys count exceeds VRAM seen-table capacity");
        return;
    }

    let d_seen, ok_s = gpu::alloc<u32>(ctx, table_cap);
    let d_fa,   ok_a = gpu::alloc<u32>(ctx, fcap);
    let d_fb,   ok_b = gpu::alloc<u32>(ctx, fcap);
    let d_meta_a, ok_ma = gpu::alloc<u32>(ctx, 4);
    let d_meta_b, ok_mb = gpu::alloc<u32>(ctx, 4);
    let d_viol, ok_v = gpu::alloc<u32>(ctx, 2);
    if !ok_s || !ok_a || !ok_b || !ok_ma || !ok_mb || !ok_v {
        gpu::free<u32>(d_seen);
        gpu::free<u32>(d_fa);
        gpu::free<u32>(d_fb);
        gpu::free<u32>(d_meta_a);
        gpu::free<u32>(d_meta_b);
        gpu::free<u32>(d_viol);
        rep.ok = false;
        rep.err.append("VRAM allocation failed: ");
        rep.err.append(gpu::last_error()[..]);
        return;
    }

    var raw_seen = gpu::into_raw<u32>(d_seen);
    gpu::memset_raw_u32(ctx, raw_seen, 0);
    // Zero host seen-table allocation: scatter sparse `uniq_init` keys directly into VRAM!
    var init_slots: i64[>..] = [];
    for ik in uniq_init {
        var sl = (mix32(ik) & table_mask) as i64;
        while true {
            var clash = false;
            for ps in init_slots { if ps == sl { clash = true; break; } }
            if !clash { break; }
            sl = (sl + 1) & (table_cap - 1);
        }
        init_slots.push(sl);
    }
    scatter_u32_pairs(ctx, raw_seen, init_slots[..], uniq_init[..]);

    gpu::upload_slice<u32>(ctx, d_fa, uniq_init[..]);
    gpu::memset_u32<u32>(ctx, d_viol, 0);
    gpu::memset_u32<u32>(ctx, d_meta_a, 0);
    gpu::memset_u32<u32>(ctx, d_meta_b, 0);

    var cur_len: u32 = uniq_init.len as! u32;
    var total_unique: i64 = uniq_init.len;
    var use_a = true;
    var use_meta_a = true;
    var h_meta: u32[4] = [0, 0, 0, 0];
    var h_viol: u32[2] = [0, 0];
    let bx: u32 = if cfg.block_x > 0 { cfg.block_x } else { 256 };

    while cur_len > 0 {
        if cfg.max_levels > 0 && rep.levels >= cfg.max_levels { break; }
        let meta_ptr = if use_meta_a {
            gpu::memset_u32<u32>(ctx, d_meta_a, 0);
            gpu::buf_ptr<u32>(d_meta_a)
        } else {
            gpu::memset_u32<u32>(ctx, d_meta_b, 0);
            gpu::buf_ptr<u32>(d_meta_b)
        };
        let cur_ptr = if use_a { gpu::buf_ptr<u32>(d_fa) } else { gpu::buf_ptr<u32>(d_fb) };
        let nxt_ptr = if use_a { gpu::buf_ptr<u32>(d_fb) } else { gpu::buf_ptr<u32>(d_fa) };
        let args: u64[12] = [
            cur_ptr, gpu::arg_u32(fcap as! u32),
            gpu::arg_u32(cur_len),
            nxt_ptr, gpu::arg_u32(fcap as! u32),
            gpu::raw_ptr(raw_seen), gpu::arg_u32(table_cap as! u32),
            gpu::arg_u32(table_mask),
            meta_ptr, gpu::arg_u32(4),
            gpu::buf_ptr<u32>(d_viol), gpu::arg_u32(2),
        ];
        var pass = gpu::begin_compute(ctx);
        gpu::dispatch(pass, k, gpu::grid_1d(cur_len, bx), 1, 1, bx, 1, 1, 0, args[..]);
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        if use_meta_a { gpu::readback_u32s(ctx, d_meta_a, h_meta[..]); }
        else { gpu::readback_u32s(ctx, d_meta_b, h_meta[..]); }
        use_meta_a = !use_meta_a;
        rep.levels += 1;
        if h_meta[1] != 0 {
            gpu::readback_u32s(ctx, d_viol, h_viol[..]);
            rep.ok = false;
            rep.violation = true;
            rep.viol_key = h_viol[0];
            let raw_n: i64 = h_meta[0];
            total_unique += if raw_n > fcap { fcap } else { raw_n };
            break;
        }
        let raw_next: i64 = h_meta[0];
        if h_meta[2] != 0 || raw_next > fcap {
            rep.overflowed = true;
            rep.ok = false;
            rep.err.append("u32 GPU seen-table or frontier overflow (increase --table-bits / --frontier-cap)");
            total_unique += if raw_next > fcap { fcap } else { raw_next };
            break;
        }
        total_unique += raw_next;
        cur_len = h_meta[0];
        use_a = !use_a;
    }

    rep.states = total_unique;
    gpu::free_raw(raw_seen);
    gpu::free<u32>(d_fa);
    gpu::free<u32>(d_fb);
    gpu::free<u32>(d_meta_a);
    gpu::free<u32>(d_meta_b);
    gpu::free<u32>(d_viol);

    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 {
        rep.states_per_s = rep.states / (rep.kernel_ms / 1000.0);
    }
}

// Stage 44D (`CP-154b`): True when the active GPU context supports 64-bit atomic exact BFS.
fn supports_exact_bfs_64(ctx: const gpu::DeviceContext&) -> bool {
    return gpu::has_atomic_int64(ctx);
}

// ---- Stage 53B (`53B-TLA-GPU1`): Tier-A 1-Bit Direct-Mapped VRAM Bitmap (`<= 28b`, `0.125 B/st`) ----
// Kernel contract:
//   #gpu::kernel(256)
//   fn bfs_step(cur_front: const u32[:], cur_len: u32,
//               nxt_front: distinct u32[:], seen_bm: distinct u32[:],
//               meta: distinct u32[:], viol: distinct u32[:])
// State keys are 1-based (`key = packed_state + 1`, `1 <= key <= space_size`).
fn run_exact_bfs_bitmap(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                        init_keys: const u32[:], space_size: i64,
                        cfg: GpuBfsCfg, rep: GpuBfsReport&) {
    let t0 = clock();
    reset_report(rep);

    if init_keys.len == 0 { return; }
    if space_size <= 0 || space_size > (1 << 28) {
        rep.ok = false;
        rep.err.append("Tier-A 1-bit bitmap requires 1 <= space_size <= 2^28");
        return;
    }
    // Round up to an even u32 word count (multiples of 64 bits) for zero-host-RAM 64-bit pair seeding.
    let bm_words: i64 = ((space_size + 63) / 64) * 2;
    let fcap = if cfg.frontier_cap < init_keys.len { init_keys.len } else { cfg.frontier_cap };
    if fcap > 0x7fffffff {
        rep.ok = false;
        rep.err.append("frontier_cap exceeds u32 GPU index range");
        return;
    }

    var uniq_init: u32[>..] = [];
    for ik in init_keys {
        if ik == 0 || ik > space_size {
            rep.ok = false;
            rep.err.append("init_keys out of 1..space_size Tier-A bitmap range");
            return;
        }
        var dup = false;
        for uk in uniq_init { if uk == ik { dup = true; break; } }
        if !dup { uniq_init.push(ik); }
    }

    let d_bm, ok_bm = gpu::alloc<u32>(ctx, bm_words);
    let d_fa, ok_a  = gpu::alloc<u32>(ctx, fcap);
    let d_fb, ok_b  = gpu::alloc<u32>(ctx, fcap);
    let d_meta_a, ok_ma = gpu::alloc<u32>(ctx, 4);
    let d_meta_b, ok_mb = gpu::alloc<u32>(ctx, 4);
    let d_viol, ok_v = gpu::alloc<u32>(ctx, 2);
    if !ok_bm || !ok_a || !ok_b || !ok_ma || !ok_mb || !ok_v {
        gpu::free<u32>(d_bm);
        gpu::free<u32>(d_fa);
        gpu::free<u32>(d_fb);
        gpu::free<u32>(d_meta_a);
        gpu::free<u32>(d_meta_b);
        gpu::free<u32>(d_viol);
        rep.ok = false;
        rep.err.append("VRAM allocation failed: ");
        rep.err.append(gpu::last_error()[..]);
        return;
    }

    var raw_bm = gpu::into_raw<u32>(d_bm);
    gpu::memset_raw_u32(ctx, raw_bm, 0);
    // Seed initial bitmap bits directly in VRAM via 64-bit chunks (`0` host bitmap allocation!).
    var seeded: bool[>..] = [];
    seeded.resize(uniq_init.len, false);
    for i in 0..uniq_init.len {
        if seeded[i] { continue; }
        let chunk = ((uniq_init[i] - 1) >> 6) as i64;
        var bits64: u64 = 0;
        for j in i..uniq_init.len {
            if !seeded[j] && ((uniq_init[j] - 1) >> 6) == chunk {
                bits64 |= (1 as u64) << ((uniq_init[j] - 1) & 63);
                seeded[j] = true;
            }
        }
        gpu::write_raw_u64_at(ctx, raw_bm, chunk, bits64);
    }

    gpu::upload_slice<u32>(ctx, d_fa, uniq_init[..]);
    gpu::memset_u32<u32>(ctx, d_viol, 0);
    gpu::memset_u32<u32>(ctx, d_meta_a, 0);
    gpu::memset_u32<u32>(ctx, d_meta_b, 0);

    var cur_len: u32 = uniq_init.len as! u32;
    var total_unique: i64 = uniq_init.len;
    var use_a = true;
    var use_meta_a = true;
    var h_meta: u32[4] = [0, 0, 0, 0];
    var h_viol: u32[2] = [0, 0];
    let bx: u32 = if cfg.block_x > 0 { cfg.block_x } else { 256 };

    while cur_len > 0 {
        if cfg.max_levels > 0 && rep.levels >= cfg.max_levels { break; }
        let meta_ptr = if use_meta_a {
            gpu::memset_u32<u32>(ctx, d_meta_a, 0);
            gpu::buf_ptr<u32>(d_meta_a)
        } else {
            gpu::memset_u32<u32>(ctx, d_meta_b, 0);
            gpu::buf_ptr<u32>(d_meta_b)
        };
        let cur_ptr = if use_a { gpu::buf_ptr<u32>(d_fa) } else { gpu::buf_ptr<u32>(d_fb) };
        let nxt_ptr = if use_a { gpu::buf_ptr<u32>(d_fb) } else { gpu::buf_ptr<u32>(d_fa) };
        let args: u64[11] = [
            cur_ptr, gpu::arg_u32(fcap as! u32),
            gpu::arg_u32(cur_len),
            nxt_ptr, gpu::arg_u32(fcap as! u32),
            gpu::raw_ptr(raw_bm), gpu::arg_u32(bm_words as! u32),
            meta_ptr, gpu::arg_u32(4),
            gpu::buf_ptr<u32>(d_viol), gpu::arg_u32(2),
        ];
        var pass = gpu::begin_compute(ctx);
        gpu::dispatch(pass, k, gpu::grid_1d(cur_len, bx), 1, 1, bx, 1, 1, 0, args[..]);
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        if use_meta_a { gpu::readback_u32s(ctx, d_meta_a, h_meta[..]); }
        else { gpu::readback_u32s(ctx, d_meta_b, h_meta[..]); }
        use_meta_a = !use_meta_a;
        rep.levels += 1;
        if h_meta[1] != 0 {
            gpu::readback_u32s(ctx, d_viol, h_viol[..]);
            rep.ok = false;
            rep.violation = true;
            rep.viol_key = h_viol[0];
            let raw_n: i64 = h_meta[0];
            total_unique += if raw_n > fcap { fcap } else { raw_n };
            break;
        }
        let raw_next: i64 = h_meta[0];
        if h_meta[2] != 0 || raw_next > fcap {
            rep.overflowed = true;
            rep.ok = false;
            rep.err.append("Tier-A bitmap frontier overflow (increase --frontier-cap)");
            total_unique += if raw_next > fcap { fcap } else { raw_next };
            break;
        }
        total_unique += raw_next;
        cur_len = h_meta[0];
        use_a = !use_a;
    }

    rep.states = total_unique;
    gpu::free_raw(raw_bm);
    gpu::free<u32>(d_fa);
    gpu::free<u32>(d_fb);
    gpu::free<u32>(d_meta_a);
    gpu::free<u32>(d_meta_b);
    gpu::free<u32>(d_viol);

    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 {
        rep.states_per_s = rep.states / (rep.kernel_ms / 1000.0);
    }
}

// ---- Stage 53B (`53B-TLA-GPU1`): Tier-C Multi-Word `StateNW` GPU BFS Runner (`65..512b`, `2..8` words) ----
// `init_words` is flattened as `n_inits * nw` `u64` words (row-major); uploaded column-major into `soa struct StateNW`.
fn run_fp_bfs_nw(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&, nw: i64,
                 init_words: const u64[:], cfg: GpuBfsCfg, rep: GpuBfsReport&) {
    let t0 = clock();
    reset_report(rep);
    if nw < 2 || nw > 8 || init_words.len == 0 || (init_words.len % nw) != 0 {
        rep.ok = false;
        rep.err.append("Tier-C StateNW requires 2 <= nw <= 8 and init_words.len % nw == 0");
        return;
    }
    if cfg.table_bits < 6 || cfg.table_bits > 29 {
        rep.ok = false;
        rep.err.append("table_bits must be in 6..29");
        return;
    }
    let n_inits = init_words.len / nw;
    let table_cap: i64 = 1 << cfg.table_bits;
    let table_mask: u32 = (table_cap - 1) as! u32;
    let fcap = if cfg.frontier_cap < n_inits { n_inits } else { cfg.frontier_cap };
    if fcap > 0x7fffffff || n_inits >= table_cap {
        rep.ok = false;
        rep.err.append("Tier-C StateNW frontier_cap or table_cap exceeded");
        return;
    }

    var fa_cols: gpu::RawBuf[>..] = [];
    var fb_cols: gpu::RawBuf[>..] = [];
    var alloc_ok = true;
    for _ in 0..nw {
        let ba, oka = gpu::alloc<u64>(ctx, fcap);
        let bb, okb = gpu::alloc<u64>(ctx, fcap);
        fa_cols.push(gpu::into_raw<u64>(ba));
        fb_cols.push(gpu::into_raw<u64>(bb));
        if !oka || !okb { alloc_ok = false; }
    }
    let d_seen, ok_s = gpu::alloc<u64>(ctx, table_cap);
    let d_meta_a, ok_ma = gpu::alloc<u32>(ctx, 4);
    let d_meta_b, ok_mb = gpu::alloc<u32>(ctx, 4);
    let d_viol, ok_v = gpu::alloc<u64>(ctx, 1);
    if !alloc_ok || !ok_s || !ok_ma || !ok_mb || !ok_v {
        for i in 0..fa_cols.len { gpu::free_raw(fa_cols[i]); }
        for i in 0..fb_cols.len { gpu::free_raw(fb_cols[i]); }
        gpu::free<u64>(d_seen);
        gpu::free<u32>(d_meta_a);
        gpu::free<u32>(d_meta_b);
        gpu::free<u64>(d_viol);
        rep.ok = false;
        rep.err.append("VRAM allocation failed for Tier-C StateNW");
        return;
    }

    gpu::memset_u32<u64>(ctx, d_seen, 0);
    gpu::memset_u32<u64>(ctx, d_viol, 0);
    gpu::memset_u32<u32>(ctx, d_meta_a, 0);
    gpu::memset_u32<u32>(ctx, d_meta_b, 0);

    // Deduplicate initial multi-word states by fingerprint and seed both `fa_cols` and `d_seen`.
    var uniq_idx: i64[>..] = [];
    var init_slots: i64[>..] = [];
    for ii in 0..n_inits {
        var fp: u64 = 0x9e3779b97f4a7c15;
        for wi in 0..nw { fp = mix64(fp ^ init_words[ii * nw + wi]); }
        if fp == 0 { fp = 1; }
        var dup = false;
        for ui in uniq_idx {
            var same = true;
            for wi in 0..nw { if init_words[ui * nw + wi] != init_words[ii * nw + wi] { same = false; break; } }
            if same { dup = true; break; }
        }
        if dup { continue; }
        uniq_idx.push(ii);
        var sl = ((fp as! u32) & table_mask) as i64;
        while true {
            var clash = false;
            for ps in init_slots { if ps == sl { clash = true; break; } }
            if !clash { break; }
            sl = (sl + 1) & (table_cap - 1);
        }
        init_slots.push(sl);
        gpu::write_u64_at(ctx, d_seen, sl, fp);
    }
    var col_buf: u64[>..] = [];
    for wi in 0..nw {
        col_buf.clear();
        for ui in uniq_idx { col_buf.push(init_words[ui * nw + wi]); }
        gpu::upload_raw_u64s(ctx, fa_cols[wi], col_buf[..]);
    }

    var cur_len: u32 = uniq_idx.len as! u32;
    var total_unique: i64 = uniq_idx.len;
    var use_a = true;
    var use_meta_a = true;
    var h_meta: u32[4] = [0, 0, 0, 0];
    var h_viol: u64[1] = [0];
    let bx: u32 = if cfg.block_x > 0 { cfg.block_x } else { 256 };
    var args: u64[>..] = [];

    while cur_len > 0 {
        if cfg.max_levels > 0 && rep.levels >= cfg.max_levels { break; }
        let meta_ptr = if use_meta_a {
            gpu::memset_u32<u32>(ctx, d_meta_a, 0);
            gpu::buf_ptr<u32>(d_meta_a)
        } else {
            gpu::memset_u32<u32>(ctx, d_meta_b, 0);
            gpu::buf_ptr<u32>(d_meta_b)
        };
        args.clear();
        for wi in 0..nw { args.push(if use_a { gpu::raw_ptr(fa_cols[wi]) } else { gpu::raw_ptr(fb_cols[wi]) }); }
        args.push(gpu::arg_u32(fcap as! u32));
        args.push(gpu::arg_u32(cur_len));
        for wi in 0..nw { args.push(if use_a { gpu::raw_ptr(fb_cols[wi]) } else { gpu::raw_ptr(fa_cols[wi]) }); }
        args.push(gpu::arg_u32(fcap as! u32));
        args.push(gpu::buf_ptr<u64>(d_seen));
        args.push(gpu::arg_u32(table_cap as! u32));
        args.push(gpu::arg_u32(table_mask));
        args.push(meta_ptr);
        args.push(gpu::arg_u32(4));
        args.push(gpu::buf_ptr<u64>(d_viol));
        args.push(gpu::arg_u32(1));

        var pass = gpu::begin_compute(ctx);
        gpu::dispatch(pass, k, gpu::grid_1d(cur_len, bx), 1, 1, bx, 1, 1, 0, args[..]);
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        if use_meta_a { gpu::readback_u32s(ctx, d_meta_a, h_meta[..]); }
        else { gpu::readback_u32s(ctx, d_meta_b, h_meta[..]); }
        use_meta_a = !use_meta_a;
        rep.levels += 1;
        if h_meta[1] != 0 {
            gpu::readback_u64s(ctx, d_viol, h_viol[..]);
            rep.ok = false;
            rep.violation = true;
            rep.viol_key = h_viol[0];
            let raw_n: i64 = h_meta[0];
            total_unique += if raw_n > fcap { fcap } else { raw_n };
            break;
        }
        let raw_next: i64 = h_meta[0];
        if h_meta[2] != 0 || raw_next > fcap {
            rep.overflowed = true;
            rep.ok = false;
            rep.err.append("Tier-C StateNW seen-table or frontier overflow");
            total_unique += if raw_next > fcap { fcap } else { raw_next };
            break;
        }
        total_unique += raw_next;
        cur_len = h_meta[0];
        use_a = !use_a;
    }

    rep.states = total_unique;
    for i in 0..fa_cols.len { gpu::free_raw(fa_cols[i]); }
    for i in 0..fb_cols.len { gpu::free_raw(fb_cols[i]); }
    gpu::free<u64>(d_seen);
    gpu::free<u32>(d_meta_a);
    gpu::free<u32>(d_meta_b);
    gpu::free<u64>(d_viol);

    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 {
        rep.states_per_s = rep.states / (rep.kernel_ms / 1000.0);
    }
}

// ---- Stage 50B (`CP-176`): Arm E1 Lossless Quotiented 32B-Bucket (`5.69 B/st`), 0.0 ms Epoch Reset, ----
// ---- 2-Level Quotiented GPU TreeDB (`3-6 B/st` >64b `--exact`), Bucketed 64b FP, & TSTS2 Reuse ----

// Bijective Murmur3 finalizer on full `u64` (every step is invertible mod 2^64).
pure fn q32_mix64(x: u64) -> u64 {
    var z = x;
    z ^= z >> 33;
    z *= 0xff51afd7ed558ccd;
    z ^= z >> 33;
    z *= 0xc4ceb9fe1a85ec53;
    return z ^ (z >> 33);
}

// Exact lossless bijection on W-bit keys (`1 <= W <= 63`): 3-round odd-mult + xorshift masked to `W` bits.
// Because `(z ^ (z >> s))` (for `s >= 1`) and `(z * odd) mod 2^W` are strictly bijective on `[0, 2^W)`,
// two distinct W-bit keys NEVER map to the same W-bit output -> 0 birthday collisions!
pure fn q32_biject_w(key: u64, w_bits: u32) -> u64 {
    let mask: u64 = if w_bits >= 64 { 0xffffffffffffffff } else { ((1 as u64) << w_bits) - 1 };
    let sh: u64 = if w_bits >= 4 { w_bits / 2 } else { 1 };
    var z = key & mask;
    z = (z ^ (z >> sh)) & mask;
    z = (z * 0x9e3779b97f4a7c15) & mask;
    z = (z ^ (z >> sh)) & mask;
    z = (z * 0xbf58476d1ce4e5b9) & mask;
    z = (z ^ (z >> sh)) & mask;
    return z;
}

// Packs a 32-bit Arm E1 Quotiented 32B-Bucket slot:
//   [31..28] = run_epoch (1..15; 0 = empty, allowing 0.0 ms epoch-increment table reset!)
//   [27..24] = probe_step (0..15; exact linear bucket offset from home bucket)
//   [23..0]  = 24-bit lossless quotient tag (`h >> bucket_bits`)
pure fn q32_pack_entry(epoch: u32, step: u32, tag24: u32) -> u32 {
    return ((epoch & 0xF) << 28) | ((step & 0xF) << 24) | (tag24 & 0x00ffffff);
}

pure fn q32_entry_epoch(e: u32) -> u32 = (e >> 28) & 0xF
pure fn q32_entry_step(e: u32) -> u32 = (e >> 24) & 0xF
pure fn q32_entry_tag(e: u32) -> u32 = e & 0x00ffffff

// Lossless quotiented capacity: `bucket_bits + 24` bits exact with 0 collisions at 4 B/slot (`5.69 B/st` @ 70% load).
pure fn q32_max_exact_bits(bucket_bits: i64) -> i64 = bucket_bits + 24

// ---- `GpuEpochArena`: 0.0 ms Epoch-Reset GPU VRAM Arena + `TSTS2` Incremental Metadata ----
struct GpuEpochArena {
    d_q32:       gpu::RawBuf,  // Arm E1 32B-Bucket u32 slots (8 slots/bucket)
    d_fa:        gpu::RawBuf,
    d_fb:        gpu::RawBuf,
    d_meta:      gpu::RawBuf,
    d_meta_b:    gpu::RawBuf,  // ping-pong meta slot
    d_viol:      gpu::RawBuf,
    d_all_seen:  gpu::RawBuf,  // dense packed reachable states for <2 ms GPU inv-rescan (TSTS2)
    bucket_bits: i64 = 0,
    fcap:        i64 = 0,
    all_cap:     i64 = 0,
    last_states: i64 = 0,
    run_epoch:   u32 = 1,
    runs:        i64 = 0,
    memsets:     i64 = 0,
    valid:       bool = false,
}

trusted fn epoch_arena_create(ctx: const gpu::DeviceContext&, bucket_bits: i64, fcap: i64, all_cap: i64) -> linear GpuEpochArena, bool {
    let bb = if bucket_bits < 6 { 6 } else if bucket_bits > 24 { 24 } else { bucket_bits };
    let nslots: i64 = ((1 as i64) << bb) * 8;
    let fc = if fcap < 1024 { 1024 } else { fcap };
    let ac = if all_cap < fc { fc } else { all_cap };
    if fc > 0x7fffffff || ac > 0x7fffffff {
        return GpuEpochArena {
            d_q32: gpu::raw_empty(), d_fa: gpu::raw_empty(), d_fb: gpu::raw_empty(),
            d_meta: gpu::raw_empty(), d_meta_b: gpu::raw_empty(),
            d_viol: gpu::raw_empty(), d_all_seen: gpu::raw_empty(),
            bucket_bits: bb, fcap: 0, all_cap: 0, last_states: 0, run_epoch: 1, runs: 0, memsets: 0, valid: false,
        }, false;
    }
    let d_q, ok_q = gpu::alloc<u32>(ctx, nslots);
    let d_fa, ok_a = gpu::alloc<u64>(ctx, fc);
    let d_fb, ok_b = gpu::alloc<u64>(ctx, fc);
    let d_m, ok_m = gpu::alloc<u32>(ctx, 4);
    let d_mb, ok_mb = gpu::alloc<u32>(ctx, 4);
    let d_v, ok_v = gpu::alloc<u64>(ctx, 1);
    let d_all, ok_all = gpu::alloc<u64>(ctx, ac);
    let ok = ok_q && ok_a && ok_b && ok_m && ok_mb && ok_v && ok_all;
    var rq = gpu::into_raw<u32>(d_q);
    if ok { gpu::memset_raw_u32(ctx, rq, 0); }
    return GpuEpochArena {
        d_q32: rq,
        d_fa: gpu::into_raw<u64>(d_fa),
        d_fb: gpu::into_raw<u64>(d_fb),
        d_meta: gpu::into_raw<u32>(d_m),
        d_meta_b: gpu::into_raw<u32>(d_mb),
        d_viol: gpu::into_raw<u64>(d_v),
        d_all_seen: gpu::into_raw<u64>(d_all),
        bucket_bits: bb,
        fcap: fc,
        all_cap: ac,
        last_states: 0,
        run_epoch: 1,
        runs: 0,
        memsets: if ok { 1 } else { 0 },
        valid: ok,
    }, ok;
}

trusted fn epoch_arena_free(a: linear GpuEpochArena) {
    var rq = a.d_q32; gpu::free_raw(rq);
    var ra = a.d_fa; gpu::free_raw(ra);
    var rb = a.d_fb; gpu::free_raw(rb);
    var rm = a.d_meta; gpu::free_raw(rm);
    var rmb = a.d_meta_b; gpu::free_raw(rmb);
    var rv = a.d_viol; gpu::free_raw(rv);
    var rall = a.d_all_seen; gpu::free_raw(rall);
    let _ .= a;
}

// Advances the 4-bit `run_epoch` in 0.0 ms (0 VRAM memset on runs 2..15; wraps with 1 memset on run 16).
fn epoch_arena_begin_run(ctx: const gpu::DeviceContext&, a: GpuEpochArena&) -> u32, bool {
    if a.runs == 0 {
        a.runs = 1;
        return a.run_epoch, false;
    }
    a.runs += 1;
    if a.run_epoch < 15 {
        a.run_epoch += 1;
        return a.run_epoch, false;
    }
    gpu::memset_raw_u32(ctx, a.d_q32, 0);
    a.run_epoch = 1;
    a.memsets += 1;
    return a.run_epoch, true;
}

// Shared Tier-B Arm E1 GPU `Quotient32BTable` exact BFS core (`5.46 B/st` lossless, 0ms 4-bit epoch reset).
// Kernel contract:
//   #gpu::kernel(256)
//   fn bfs_step(cur_front: const u64[:], cur_len: u32,
//               nxt_front: distinct u64[:], seen: distinct u32[:],
//               bucket_bits: u32, w_bits: u32, epoch: u32,
//               meta: distinct u32[:], viol: distinct u64[:])
fn run_q32_core(ctx: const gpu::DeviceContext&,
                d_q32: const gpu::RawBuf&, d_fa: const gpu::RawBuf&, d_fb: const gpu::RawBuf&,
                d_meta_a: const gpu::RawBuf&, d_meta_b: const gpu::RawBuf&, d_viol: const gpu::RawBuf&,
                d_all_seen: const gpu::RawBuf&, record_all: bool, all_cap: i64,
                bucket_bits: i64, fcap: i64, epoch: u32,
                k: const gpu::Kernel&, init_keys: const u64[:], w_bits: i64,
                cfg: GpuBfsCfg, rep: GpuBfsReport&) -> i64 {
    let t0 = clock();
    reset_report(rep);
    if init_keys.len == 0 { return 0; }
    if epoch < 1 || epoch > 15 {
        rep.ok = false;
        rep.err.append("Tier-B Q32 requires epoch in 1..15");
        return 0;
    }
    if bucket_bits < 4 || bucket_bits > 24 || w_bits < 1 || w_bits > bucket_bits + 24 {
        rep.ok = false;
        rep.err.append("Tier-B Q32 requires 4 <= bucket_bits <= 24 and 1 <= w_bits <= bucket_bits + 24");
        return 0;
    }
    let nbuckets: i64 = (1 as i64) << bucket_bits;
    let nslots: i64 = nbuckets * 8;
    let bmask: u64 = (nbuckets - 1) as u64;
    let wb32: u32 = w_bits as! u32;
    let max_raw: u64 = if w_bits >= 64 { 0xffffffffffffffff } else { ((1 as u64) << (w_bits as u64)) - 1 };

    var uniq_init: u64[>..] = [];
    for ik in init_keys {
        if ik == 0 || (ik - 1) > max_raw {
            rep.ok = false;
            rep.err.append("Tier-B Q32 init_keys out of 1..2^w_bits range");
            return 0;
        }
        var dup = false;
        for uk in uniq_init { if uk == ik { dup = true; break; } }
        if !dup { uniq_init.push(ik); }
    }
    if uniq_init.len > fcap || uniq_init.len >= nslots {
        rep.overflowed = true;
        rep.ok = false;
        rep.err.append("Tier-B Q32 init_keys exceeds frontier or Q32 capacity");
        return 0;
    }

    // Seed initial keys into `d_q32` directly in VRAM (0 host seen-table allocation!).
    // Overwriting an untouched sibling slot in the 64-bit pair with 0 (stale epoch 0 != epoch) is 100% sound.
    var init_slots: i64[>..] = [];
    var init_vals: u32[>..] = [];
    for ik in uniq_init {
        let h = q32_biject_w(ik - 1, wb32);
        let home = h & bmask;
        let tag24: u32 = ((h >> (bucket_bits as u64)) & 0x00ffffff) as! u32;
        var placed = false;
        var step: u32 = 0;
        while step < 16 && !placed {
            let b = ((home + step) & bmask) as i64;
            let want = q32_pack_entry(epoch, step, tag24);
            for j in 0..8 {
                let sl = b * 8 + j;
                var clash = false;
                for ps in init_slots { if ps == sl { clash = true; break; } }
                if !clash {
                    init_slots.push(sl);
                    init_vals.push(want);
                    placed = true;
                    break;
                }
            }
            step += 1;
        }
        if !placed {
            rep.overflowed = true;
            rep.ok = false;
            rep.err.append("Tier-B Q32 initial bucket probe overflow");
            return 0;
        }
    }
    scatter_u32_pairs(ctx, d_q32, init_slots[..], init_vals[..]);

    gpu::upload_raw_u64s(ctx, d_fa, uniq_init[..]);
    gpu::memset_raw_u32(ctx, d_viol, 0);
    gpu::memset_raw_u32(ctx, d_meta_a, 0);
    gpu::memset_raw_u32(ctx, d_meta_b, 0);

    var recorded: u64[>..] = [];
    var record_complete = record_all && uniq_init.len <= all_cap;
    if record_complete {
        for ik in uniq_init { recorded.push(ik); }
    }

    var cur_len: u32 = uniq_init.len as! u32;
    var total_unique: i64 = uniq_init.len;
    var use_a = true;
    var use_meta_a = true;
    var h_meta: u32[4] = [0, 0, 0, 0];
    var h_viol: u64[1] = [0];
    let bx: u32 = if cfg.block_x > 0 { cfg.block_x } else { 256 };

    while cur_len > 0 {
        if cfg.max_levels > 0 && rep.levels >= cfg.max_levels { break; }
        let meta_ptr = if use_meta_a {
            gpu::memset_raw_u32(ctx, d_meta_a, 0);
            gpu::raw_ptr(d_meta_a)
        } else {
            gpu::memset_raw_u32(ctx, d_meta_b, 0);
            gpu::raw_ptr(d_meta_b)
        };
        let cur_ptr = if use_a { gpu::raw_ptr(d_fa) } else { gpu::raw_ptr(d_fb) };
        let nxt_ptr = if use_a { gpu::raw_ptr(d_fb) } else { gpu::raw_ptr(d_fa) };
        let args: u64[14] = [
            cur_ptr, gpu::arg_u32(fcap as! u32),
            gpu::arg_u32(cur_len),
            nxt_ptr, gpu::arg_u32(fcap as! u32),
            gpu::raw_ptr(d_q32), gpu::arg_u32(nslots as! u32),
            gpu::arg_u32(bucket_bits as! u32),
            gpu::arg_u32(wb32),
            gpu::arg_u32(epoch),
            meta_ptr, gpu::arg_u32(4),
            gpu::raw_ptr(d_viol), gpu::arg_u32(1),
        ];
        var pass = gpu::begin_compute(ctx);
        gpu::dispatch(pass, k, gpu::grid_1d(cur_len, bx), 1, 1, bx, 1, 1, 0, args[..]);
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        if use_meta_a { gpu::readback_raw_u32s(ctx, d_meta_a, h_meta[..]); }
        else { gpu::readback_raw_u32s(ctx, d_meta_b, h_meta[..]); }
        use_meta_a = !use_meta_a;
        rep.levels += 1;
        if h_meta[1] != 0 {
            gpu::readback_raw_u64s(ctx, d_viol, h_viol[..]);
            rep.ok = false;
            rep.violation = true;
            rep.viol_key = h_viol[0];
            let raw_n: i64 = h_meta[0];
            total_unique += if raw_n > fcap { fcap } else { raw_n };
            break;
        }
        let raw_next: i64 = h_meta[0];
        if h_meta[2] != 0 || raw_next > fcap {
            rep.overflowed = true;
            rep.ok = false;
            rep.err.append("Tier-B Q32 seen-table or frontier overflow (increase --table-bits / --frontier-cap)");
            total_unique += if raw_next > fcap { fcap } else { raw_next };
            break;
        }
        if record_complete && raw_next > 0 {
            if recorded.len + raw_next <= all_cap {
                var tmp_f: u64[>..] = [];
                tmp_f.resize(raw_next, 0);
                if use_a { gpu::readback_raw_u64s(ctx, d_fb, tmp_f[..]); }
                else { gpu::readback_raw_u64s(ctx, d_fa, tmp_f[..]); }
                for x in tmp_f { recorded.push(x); }
            } else {
                record_complete = false;
                recorded.clear();
            }
        }
        total_unique += raw_next;
        cur_len = h_meta[0];
        use_a = !use_a;
    }

    // Fail-closed: only populate `d_all_seen` when BFS exhausted all states without truncation/violation/overflow!
    var n_rec: i64 = 0;
    if record_complete && rep.ok && cur_len == 0 && recorded.len > 0 && recorded.len <= all_cap {
        gpu::upload_raw_u64s(ctx, d_all_seen, recorded[..]);
        n_rec = recorded.len;
    }

    rep.states = total_unique;
    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 {
        rep.states_per_s = rep.states / (rep.kernel_ms / 1000.0);
    }
    return n_rec;
}

// Standalone Tier-B Arm E1 GPU `Quotient32BTable` exact BFS (`29..48b`, `5.46 B/st` lossless).
fn run_exact_bfs_q32(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                     init_keys: const u64[:], w_bits: i64,
                     cfg: GpuBfsCfg, rep: GpuBfsReport&) {
    if init_keys.len == 0 { reset_report(rep); return; }
    var bb = cfg.table_bits - 3;
    if bb < w_bits - 24 { bb = w_bits - 24; }
    if bb < 6 { bb = 6; }
    if bb > 24 {
        reset_report(rep);
        rep.ok = false;
        rep.err.append("Tier-B Q32 exceeds 48-bit lossless limit (use 64-bit exact BFS)");
        return;
    }
    let fcap = if cfg.frontier_cap < init_keys.len { init_keys.len } else { cfg.frontier_cap };
    var arena, ok_a = epoch_arena_create(ctx, bb, fcap, 1024);
    if !ok_a {
        epoch_arena_free(arena);
        reset_report(rep);
        rep.ok = false;
        rep.err.append("VRAM allocation failed for Tier-B Q32");
        return;
    }
    let _ = run_q32_core(ctx, arena.d_q32, arena.d_fa, arena.d_fb, arena.d_meta, arena.d_meta_b, arena.d_viol,
                         arena.d_all_seen, false, 0, arena.bucket_bits, arena.fcap, 1, k, init_keys, w_bits, cfg, rep);
    epoch_arena_free(arena);
}

// Resident `GpuEpochArena` Tier-B Q32 BFS with 0.0 ms 4-bit epoch reset & optional `d_all_seen` capture for `<2 ms` `inv_rescan`!
fn run_exact_bfs_epoch_q32(ctx: const gpu::DeviceContext&, arena: GpuEpochArena&,
                           k: const gpu::Kernel&, init_keys: const u64[:], w_bits: i64,
                           record_all: bool, cfg: GpuBfsCfg, rep: GpuBfsReport&) -> u32, bool {
    if !arena.valid || init_keys.len == 0 || w_bits < 1 || w_bits > arena.bucket_bits + 24 {
        reset_report(rep);
        rep.ok = false;
        rep.err.append(if !arena.valid { "invalid GpuEpochArena" }
                       else if init_keys.len == 0 { "empty init_keys" }
                       else { "w_bits exceeds arena bucket_bits + 24 lossless limit" });
        return arena.run_epoch, false;
    }
    let ep, did_memset = epoch_arena_begin_run(ctx, arena);
    let n_rec = run_q32_core(ctx, arena.d_q32, arena.d_fa, arena.d_fb, arena.d_meta, arena.d_meta_b, arena.d_viol,
                             arena.d_all_seen, record_all, arena.all_cap, arena.bucket_bits, arena.fcap, ep,
                             k, init_keys, w_bits, cfg, rep);
    arena.last_states = n_rec;
    return ep, did_memset;
}

// ---- `TSTS2` Action-Hash & BFS-Level Merkle Incremental Reuse (100% Sound, Fail-Closed!) ----
root struct Tsts2Snapshot {
    init_hash:       u64      = 0,  // content hash H(Init) — mismatch forces FullBfs
    level_off:       i64[>..] = [], // level_off[d]..level_off[d+1] slice into `states`
    level_act_mask:  u64[>..] = [], // bitmask of actions fired when expanding level d -> d+1
    action_hashes:   u64[>..] = [], // content hash H(A_j) of each action j
    states:          u64[>..] = [], // dense reachable state keys ordered by BFS level
    n_actions:       i64      = 0,
    has_liveness:    bool     = false,
}

enum Tsts2Plan {
    FullBfs,
    InvRescanOnly,   // 0 Init/action changes -> <2 ms GPU-resident inv scan over `d_all_seen`!
    MonotoneDelta,   // strictly added actions + has_liveness == false -> fire A_new on R(M), then BFS!
    PrefixResume,    // strictly removed action(s) + !has_liveness -> reuse levels 0..d* before first removed action!
}

// Canonical sound TSTS2 planner up to 2,048 actions (100% fail-closed):
//   - Any Init hash mismatch -> FullBfs.
//   - If `has_liveness` is true and any action changed/added/removed -> FullBfs.
//   - Modified existing action -> FullBfs (guard-weakening could fire at level 0).
//   - Strictly removed trailing action(s) + !has_liveness -> PrefixResume at first level where removed action fired
//     (fail-closed to FullBfs if diverge_lvl <= 0 or removed action >= 64 outside level_act_mask).
fn tsts2_plan_2048(prev: const Tsts2Snapshot&, new_hashes: const u64[:],
                   has_liveness: bool, new_init_hash: u64 = 0) -> Tsts2Plan, i64, bits::Mask2048 {
    let empty_m = bits::mask2048_empty(2048);
    if prev.states.len == 0 || prev.level_off.len < 2 || prev.init_hash != new_init_hash {
        return Tsts2Plan.FullBfs, 0, empty_m;
    }
    let old_n = prev.action_hashes.len;
    let new_n = new_hashes.len;
    if old_n > 2048 || new_n > 2048 { return Tsts2Plan.FullBfs, 0, empty_m; }
    var changed = bits::mask2048_empty(max(old_n, new_n));
    let min_n = if old_n < new_n { old_n } else { new_n };
    for j in 0..min_n {
        if prev.action_hashes[j] != new_hashes[j] { bits::mask2048_set(changed, j); }
    }
    let any_changed = bits::mask2048_count(changed) > 0;
    if !any_changed && old_n == new_n {
        return Tsts2Plan.InvRescanOnly, prev.level_off.len - 1, empty_m;
    }
    if has_liveness || any_changed {
        return Tsts2Plan.FullBfs, 0, changed;
    }
    if new_n > old_n {
        var added = bits::mask2048_empty(new_n);
        for j in old_n..new_n { bits::mask2048_set(added, j); }
        return Tsts2Plan.MonotoneDelta, prev.level_off.len - 1, added;
    }
    var removed = bits::mask2048_empty(old_n);
    for j in new_n..old_n { bits::mask2048_set(removed, j); }
    // `level_act_mask` tracks 64-bit action masks across `level_off.len - 1` levels; fail closed on mismatch or >= 64!
    if old_n > 64 || prev.level_act_mask.len != prev.level_off.len - 1 {
        return Tsts2Plan.FullBfs, 0, removed;
    }
    let rem_u64 = removed.words[0];
    var diverge_lvl: i64 = 0;
    while diverge_lvl < prev.level_act_mask.len {
        if (prev.level_act_mask[diverge_lvl] & rem_u64) != 0 { break; }
        diverge_lvl += 1;
    }
    if diverge_lvl <= 0 {
        return Tsts2Plan.FullBfs, 0, removed;
    }
    return Tsts2Plan.PrefixResume, diverge_lvl, removed;
}

// GPU-resident invariant-only rescan over `arena.d_all_seen[0..n_states]` (`<2 ms` for 12M states!).
// Kernel contract: `fn inv_rescan(states: const u64[:], n_states: u32, meta: u32[:], viol: u64[:])`.
fn run_inv_rescan_gpu(ctx: const gpu::DeviceContext&, arena: GpuEpochArena&,
                      k_inv: const gpu::Kernel&, n_states: i64, bx: u32, rep: GpuBfsReport&) {
    let t0 = clock();
    reset_report(rep);
    rep.states = n_states;
    if !arena.valid || n_states <= 0 || n_states > arena.all_cap {
        rep.ok = false; rep.err.append("invalid GPU inv-rescan arena or state count");
        return;
    }
    gpu::memset_raw_u32(ctx, arena.d_meta, 0);
    gpu::memset_raw_u32(ctx, arena.d_viol, 0);
    let bsz = if bx > 0 { bx } else { 256 as u32 };
    let n32 = n_states as! u32;
    let args: u64[7] = [
        gpu::raw_ptr(arena.d_all_seen), gpu::arg_u32(arena.all_cap as! u32),
        gpu::arg_u32(n32),
        gpu::raw_ptr(arena.d_meta), gpu::arg_u32(4),
        gpu::raw_ptr(arena.d_viol), gpu::arg_u32(1),
    ];
    var pass = gpu::begin_compute(ctx);
    gpu::dispatch(pass, k_inv, gpu::grid_1d(n32, bsz), 1, 1, bsz, 1, 1, 0, args[..]);
    let _, kms = gpu::end_compute(pass);
    rep.kernel_ms = kms;
    var h_meta: u32[4] = [0, 0, 0, 0];
    gpu::readback_raw_u32s(ctx, arena.d_meta, h_meta[..]);
    if h_meta[1] != 0 {
        var h_viol: u64[1] = [0];
        gpu::readback_raw_u64s(ctx, arena.d_viol, h_viol[..]);
        rep.ok = false; rep.violation = true; rep.viol_key = h_viol[0];
    }
    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 { rep.states_per_s = n_states / (rep.kernel_ms / 1000.0); }
}

// ============================================================================
// 53C-CROSS-PILLAR-TRANSPLANTS (T1): Portable Slot-Relative `2×u32` CAS 64-Bit
// GPU Seen Table + On-GPU `ws_rehash` + 16-Level `ws_step` Compute-Pass Batching
// (0 `u64`, 0 `atomic_cas_u64` inside kernels -> 100% CUDA + Vulkan + WGSL + CpuEmu!)
// ============================================================================

// Pure-`u32` bijective Murmur3 finalizer (exact inverse via 2-round Feistel).
pure inline fn ws_mix32(x: u32) -> u32 {
    var z = x;
    z ^= z >> 16;
    z *= 0x7feb352d;
    z ^= z >> 15;
    z *= 0x846ca68b;
    return z ^ (z >> 16);
}

pure inline fn ws_feistel_fwd(k_lo: u32, k_hi: u32) -> u32, u32 {
    let h_hi = k_hi ^ ws_mix32(k_lo);
    let h_lo = k_lo ^ ws_mix32(h_hi);
    return h_lo, h_hi;
}

pure inline fn ws_feistel_inv(h_lo: u32, h_hi: u32) -> u32, u32 {
    let k_lo = h_lo ^ ws_mix32(h_hi);
    let k_hi = h_hi ^ ws_mix32(k_lo);
    return k_lo, k_hi;
}

// Slot-relative `2×u32` encoding (`6 <= table_bits <= 29`, `probe_dist in 0..61`):
//   `home = h_lo & ((1 << B) - 1)` is implicit in `(slot - probe_dist) & mask`.
//   `w1 = (h_lo >> B) | (h_hi << (32 - B))`
//   `w0 = ((probe_dist + 1) << 26) | ((h_hi >> B) & 0x03FFFFFF)` (`!= 0` and `!= 0xFFFFFFFF`).
pure inline fn ws_encode_2x32(h_lo: u32, h_hi: u32, table_bits: u32, probe_dist: u32) -> u32, u32 {
    let rem_hi = (h_hi >> table_bits) & 0x03FFFFFF;
    let w0 = ((probe_dist + 1) << 26) | rem_hi;
    let w1 = (h_lo >> table_bits) | (h_hi << (32 - table_bits));
    return w0, w1;
}

pure inline fn ws_decode_2x32(slot: u32, w0: u32, w1: u32, table_bits: u32) -> u32, u32 {
    let mask: u32 = (1 << table_bits) - 1;
    let p = (w0 >> 26) - 1;
    let home = (slot - p) & mask;
    let h_lo = home | (w1 << table_bits);
    let h_hi = (w1 >> (32 - table_bits)) | ((w0 & 0x03FFFFFF) << table_bits);
    return h_lo, h_hi;
}

// On-GPU `ws_rehash` kernel: doubles slot-relative `2×u32` table from `old_bits` to `new_bits`
// directly in VRAM (0 host copy, 0 `u64` atomics, `ctrl[0]` = moved count, `ctrl[1]` = overflow).
// Every occupied slot in `old_w0` is already unique, so a direct `CAS(new_w0, 0 -> w0)` claim
// followed by `new_w1` publish requires zero lock-sentinel spin and is 100% PTX+SPIR-V portable.
#gpu::kernel(256)
fn k_ws_rehash_2x32(old_w0: const u32[:], old_w1: const u32[:], old_bits: u32,
                    new_w0: distinct u32[:], new_w1: distinct u32[:], new_bits: u32, ctrl: distinct u32[:]) {
    let gid = gpu::gid_x();
    if gid >= old_w0.len || gid >= old_w1.len { return; }
    if old_bits < 6 || old_bits > 28 || new_bits < 6 || new_bits > 29 { return; }
    let ow0 = old_w0[gid];
    if ow0 == 0 || ow0 == 0xFFFFFFFF { return; }
    let ow1 = old_w1[gid];

    let old_mask: u32 = (1 << old_bits) - 1;
    let op = (ow0 >> 26) - 1;
    let ohome = (gid - op) & old_mask;
    let h_lo = ohome | (ow1 << old_bits);
    let h_hi = (ow1 >> (32 - old_bits)) | ((ow0 & 0x03FFFFFF) << old_bits);

    let new_mask: u32 = (1 << new_bits) - 1;
    let ncap: u32 = 1 << new_bits;
    if new_w0.len < ncap || new_w1.len < ncap { return; }
    let w1 = (h_lo >> new_bits) | (h_hi << (32 - new_bits));
    let rem_hi = (h_hi >> new_bits) & 0x03FFFFFF;
    var slot = h_lo & new_mask;
    var inserted = false;
    for p_i in 0..62 {
        let p = p_i as! u32;
        let w0 = ((p + 1) << 26) | rem_hi;
        if slot < new_w0.len && slot < new_w1.len {
            if gpu::atomic_cas_u32(new_w0, slot, 0, w0) == 0 {
                let _ = gpu::atomic_cas_u32(new_w1, slot, 0, w1);
                inserted = true;
                break;
            }
        }
        slot = (slot + 1) & new_mask;
    }
    if ctrl.len >= 2 {
        if inserted {
            let _ = gpu::atomic_add_u32(ctrl, 0, 1);
        } else {
            let _ = gpu::atomic_cas_u32(ctrl, 1, 0, 1);
        }
    }
}

// On-GPU initial-state seeder for `2×u32` BFS tables (0 host table allocation/upload even at `2^24`!).
#gpu::kernel(64)
fn k_ws_seed_2x32(init_lo: const u32[:], init_hi: const u32[:],
                  fa_lo: distinct u32[:], fa_hi: distinct u32[:],
                  tab_w0: distinct u32[:], tab_w1: distinct u32[:], table_bits: u32, ctrl: distinct u32[:]) {
    let gid = gpu::gid_x();
    if gid >= init_lo.len || gid >= init_hi.len || ctrl.len < 8 { return; }
    if table_bits < 6 || table_bits > 28 { return; }
    let cap: u32 = 1 << table_bits;
    if tab_w0.len < cap || tab_w1.len < cap { return; }
    let kl = init_lo[gid];
    let kh = init_hi[gid];
    let h_hi = kh ^ ws_mix32(kl);
    let h_lo = kl ^ ws_mix32(h_hi);
    let mask = cap - 1;
    let w1 = (h_lo >> table_bits) | (h_hi << (32 - table_bits));
    let rem_hi = (h_hi >> table_bits) & 0x03FFFFFF;
    var slot = h_lo & mask;
    var is_new = false;
    var ok_ins = false;
    for p_i in 0..62 {
        let p = p_i as! u32;
        let w0 = ((p + 1) << 26) | rem_hi;
        if slot < tab_w0.len && slot < tab_w1.len {
            var cur0 = gpu::atomic_load_u32(tab_w0, slot);
            if cur0 == 0 {
                let prev = gpu::atomic_cas_u32(tab_w0, slot, 0, 0xFFFFFFFF);
                if prev == 0 {
                    let _ = gpu::atomic_cas_u32(tab_w1, slot, 0, w1);
                    let _ = gpu::atomic_cas_u32(tab_w0, slot, 0xFFFFFFFF, w0);
                    is_new = true;
                    ok_ins = true;
                } else {
                    cur0 = prev;
                }
            }
            if ok_ins { break; }
            for _ in 0..1024 {
                if cur0 != 0xFFFFFFFF { break; }
                cur0 = gpu::atomic_load_u32(tab_w0, slot);
            }
            if cur0 == 0xFFFFFFFF { break; }
            if cur0 == w0 {
                let cur1 = gpu::atomic_or_u32(tab_w1, slot, 0);
                if cur1 == w1 {
                    ok_ins = true;
                    break;
                }
            }
        }
        slot = (slot + 1) & mask;
    }
    if !ok_ins {
        let _ = gpu::atomic_cas_u32(ctrl, 3, 0, 1);
    } else if is_new {
        let idx = gpu::atomic_add_u32(ctrl, 0, 1);
        let _ = gpu::atomic_add_u32(ctrl, 4, 1);
        if idx < fa_lo.len && idx < fa_hi.len {
            fa_lo[idx] = kl;
            fa_hi[idx] = kh;
        } else {
            let _ = gpu::atomic_cas_u32(ctrl, 3, 0, 1);
        }
    }
}

// 1-thread device control advance between batched ping-pong BFS levels inside ONE compute pass.
// `ctrl`: `[0]=cur_len, [1]=nxt_len, [2]=viol_flag, [3]=ovf_flag, [4]=total_new, [5]=levels_done`.
#gpu::kernel(64)
fn k_ws_advance_ctrl(ctrl: u32[:]) {
    if gpu::gid_x() != 0 || ctrl.len < 6 { return; }
    let cur = gpu::atomic_load_u32(ctrl, 0);
    let viol = gpu::atomic_load_u32(ctrl, 2);
    let ovf = gpu::atomic_load_u32(ctrl, 3);
    if cur == 0 || viol != 0 || ovf != 0 { return; }
    let nxt = gpu::atomic_load_u32(ctrl, 1);
    let _ = gpu::atomic_add_u32(ctrl, 4, nxt);
    let _ = gpu::atomic_cas_u32(ctrl, 0, cur, nxt);
    let _ = gpu::atomic_cas_u32(ctrl, 1, nxt, 0);
    let _ = gpu::atomic_add_u32(ctrl, 5, 1);
}

// Host driver for on-GPU `ws_rehash` (`old_bits -> new_bits`, 0 host state readback on GPU;
// exact CPU fallback on `Backend.CpuEmu`).
fn run_ws_rehash_2x32_gpu(ctx: const gpu::DeviceContext&,
                          old_w0: const gpu::GpuBuf<u32>&, old_w1: const gpu::GpuBuf<u32>&, old_bits: u32,
                          new_w0: const gpu::GpuBuf<u32>&, new_w1: const gpu::GpuBuf<u32>&, new_bits: u32) -> i64, bool {
    if old_bits < 6 || old_bits > 28 || new_bits <= old_bits || new_bits > 29 { return 0, false; }
    let old_cap: u32 = 1 << old_bits;
    let new_cap: u32 = 1 << new_bits;
    if gpu::buf_len<u32>(old_w0) < old_cap || gpu::buf_len<u32>(old_w1) < old_cap ||
       gpu::buf_len<u32>(new_w0) < new_cap || gpu::buf_len<u32>(new_w1) < new_cap {
        return 0, false;
    }
    if gpu::backend(ctx) == gpu::Backend.CpuEmu {
        var h_ow0: u32[>..] = []; h_ow0.resize(old_cap as i64, 0);
        var h_ow1: u32[>..] = []; h_ow1.resize(old_cap as i64, 0);
        var h_nw0: u32[>..] = []; h_nw0.resize(new_cap as i64, 0);
        var h_nw1: u32[>..] = []; h_nw1.resize(new_cap as i64, 0);
        gpu::readback_u32s(ctx, old_w0, h_ow0[..]);
        gpu::readback_u32s(ctx, old_w1, h_ow1[..]);
        let nmask = new_cap - 1;
        var moved: i64 = 0;
        for s in 0..(old_cap as i64) {
            let ow0 = h_ow0[s];
            if ow0 == 0 || ow0 == 0xFFFFFFFF { continue; }
            let hl, hh = ws_decode_2x32(s as! u32, ow0, h_ow1[s], old_bits);
            var slot = hl & nmask;
            var ok = false;
            for p_i in 0..62 {
                let p = p_i as! u32;
                let w0, w1 = ws_encode_2x32(hl, hh, new_bits, p);
                if h_nw0[slot as i64] == 0 {
                    h_nw0[slot as i64] = w0;
                    h_nw1[slot as i64] = w1;
                    moved += 1;
                    ok = true;
                    break;
                }
                slot = (slot + 1) & nmask;
            }
            if !ok { return moved, false; }
        }
        gpu::upload_slice<u32>(ctx, new_w0, h_nw0[..]);
        gpu::upload_slice<u32>(ctx, new_w1, h_nw1[..]);
        return moved, true;
    }
    let bdl = gpu_bundle(k_ws_rehash_2x32);
    let k, ok_k = gpu::load_bundle(ctx, bdl, "k_ws_rehash_2x32");
    if !ok_k { gpu::unload(k); return 0, false; }
    let d_ctrl, ok_c = gpu::alloc_shared<u32>(ctx, 4);
    if !ok_c { gpu::free<u32>(d_ctrl); gpu::unload(k); return 0, false; }
    gpu::memset_u32<u32>(ctx, new_w0, 0);
    gpu::memset_u32<u32>(ctx, new_w1, 0);
    gpu::memset_u32<u32>(ctx, d_ctrl, 0);
    var pass = gpu::begin_compute(ctx);
    let args: u64[12] = [
        gpu::buf_ptr<u32>(old_w0), gpu::arg_u32(old_cap),
        gpu::buf_ptr<u32>(old_w1), gpu::arg_u32(old_cap),
        gpu::arg_u32(old_bits),
        gpu::buf_ptr<u32>(new_w0), gpu::arg_u32(new_cap),
        gpu::buf_ptr<u32>(new_w1), gpu::arg_u32(new_cap),
        gpu::arg_u32(new_bits),
        gpu::buf_ptr<u32>(d_ctrl), gpu::arg_u32(4),
    ];
    gpu::dispatch(pass, k, gpu::grid_1d(old_cap, 256), 1, 1, 256, 1, 1, 0, args[..]);
    let _ = gpu::end_compute(pass);
    var h_ctrl: u32[4] = [0, 0, 0, 0];
    gpu::readback_u32s(ctx, d_ctrl, h_ctrl[..]);
    gpu::free<u32>(d_ctrl);
    gpu::unload(k);
    return h_ctrl[0], h_ctrl[1] == 0;
}

// 16-Level `ws_step` Batched 64-Bit BFS Runner (`2×u32` CAS table, 16x fewer host syncs!).
// Step kernel signature (`15` u64 ABI slots):
//   `(fa_lo, fa_hi, fb_lo, fb_hi, tab_w0, tab_w1, table_bits: u32, ctrl: u32[:])`
//   where `ctrl[0]=cur_len, [1]=nxt_len, [2]=viol, [3]=ovf, [4]=total_new, [5]=levels_done, [6]=viol_lo, [7]=viol_hi`.
fn run_exact_bfs_2x32_batched(ctx: const gpu::DeviceContext&, k_step: const gpu::Kernel&,
                              init_lo: const u32[:], init_hi: const u32[:],
                              init_bits: u32, frontier_cap: u32,
                              batch_levels: i64, max_levels: i64, rep: GpuBfsReport&) {
    let t0 = clock();
    reset_report(rep);
    if init_lo.len == 0 || init_lo.len != init_hi.len || init_lo.len > 0xFFFFFFFF ||
       init_bits < 6 || init_bits > 28 || frontier_cap == 0 {
        rep.ok = false; rep.err.append("invalid 2x32 batched BFS parameters");
        return;
    }
    if gpu::backend(ctx) == gpu::Backend.CpuEmu {
        rep.ok = false; rep.err.append("2x32 batched BFS requires a hardware GPU backend");
        return;
    }
    let blvls = if batch_levels < 1 { 1 } else if batch_levels > 16 { 16 } else { batch_levels };
    let adv_bdl = gpu_bundle(k_ws_advance_ctrl);
    let seed_bdl = gpu_bundle(k_ws_seed_2x32);
    let k_adv, ok_adv = gpu::load_bundle(ctx, adv_bdl, "k_ws_advance_ctrl");
    let k_seed, ok_seed = gpu::load_bundle(ctx, seed_bdl, "k_ws_seed_2x32");
    if !ok_adv || !ok_seed {
        gpu::unload(k_adv); gpu::unload(k_seed);
        rep.ok = false; rep.err.append("failed to load 2x32 batched BFS support kernels");
        return;
    }
    let bsz: u32 = 256;
    let grid_f = gpu::grid_1d(frontier_cap, bsz);
    let cur_bits = init_bits;
    let tab_cap: u32 = 1 << cur_bits;

    let d_w0, o1 = gpu::alloc_shared<u32>(ctx, tab_cap);
    let d_w1, o2 = gpu::alloc_shared<u32>(ctx, tab_cap);
    let d_fa_lo, o3 = gpu::alloc_shared<u32>(ctx, frontier_cap);
    let d_fa_hi, o4 = gpu::alloc_shared<u32>(ctx, frontier_cap);
    let d_fb_lo, o5 = gpu::alloc_shared<u32>(ctx, frontier_cap);
    let d_fb_hi, o6 = gpu::alloc_shared<u32>(ctx, frontier_cap);
    let d_ctrl, o7 = gpu::alloc_shared<u32>(ctx, 8);
    let d_ilo, o8 = gpu::alloc_shared<u32>(ctx, init_lo.len);
    let d_ihi, o9 = gpu::alloc_shared<u32>(ctx, init_hi.len);
    if !(o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8 && o9) {
        gpu::free<u32>(d_w0); gpu::free<u32>(d_w1);
        gpu::free<u32>(d_fa_lo); gpu::free<u32>(d_fa_hi);
        gpu::free<u32>(d_fb_lo); gpu::free<u32>(d_fb_hi);
        gpu::free<u32>(d_ctrl); gpu::free<u32>(d_ilo); gpu::free<u32>(d_ihi);
        gpu::unload(k_adv); gpu::unload(k_seed);
        rep.ok = false; rep.err.append("VRAM alloc failed for 2x32 batched BFS");
        return;
    }

    // Zero VRAM table + seed initial frontier directly on GPU (0 host table alloc/upload!).
    gpu::memset_u32<u32>(ctx, d_w0, 0);
    gpu::memset_u32<u32>(ctx, d_w1, 0);
    gpu::memset_u32<u32>(ctx, d_ctrl, 0);
    gpu::upload_slice<u32>(ctx, d_ilo, init_lo);
    gpu::upload_slice<u32>(ctx, d_ihi, init_hi);
    let n_init_u = init_lo.len as! u32;
    var spass = gpu::begin_compute(ctx);
    let seed_args: u64[15] = [
        gpu::buf_ptr<u32>(d_ilo), gpu::arg_u32(n_init_u),
        gpu::buf_ptr<u32>(d_ihi), gpu::arg_u32(n_init_u),
        gpu::buf_ptr<u32>(d_fa_lo), gpu::arg_u32(frontier_cap),
        gpu::buf_ptr<u32>(d_fa_hi), gpu::arg_u32(frontier_cap),
        gpu::buf_ptr<u32>(d_w0), gpu::arg_u32(tab_cap),
        gpu::buf_ptr<u32>(d_w1), gpu::arg_u32(tab_cap),
        gpu::arg_u32(cur_bits),
        gpu::buf_ptr<u32>(d_ctrl), gpu::arg_u32(8),
    ];
    gpu::dispatch(spass, k_seed, gpu::grid_1d(n_init_u, 64), 1, 1, 64, 1, 1, 0, seed_args[..]);
    let _, sms = gpu::end_compute(spass);
    rep.kernel_ms += sms;
    gpu::free<u32>(d_ilo); gpu::free<u32>(d_ihi);
    gpu::unload(k_seed);

    var h_ctrl: u32[8] = [0; 8];
    gpu::readback_u32s(ctx, d_ctrl, h_ctrl[..]);
    if h_ctrl[3] != 0 {
        rep.overflowed = true;
        rep.ok = false;
        rep.err.append("2x32 batched BFS overflowed during initial seeding");
        h_ctrl[0] = 0;
    }

    var use_a = true;
    var levels_done: i64 = 0;
    while h_ctrl[0] > 0 && h_ctrl[2] == 0 && (max_levels <= 0 || levels_done < max_levels) {
        let prev_levels = levels_done;
        let rem_lvls = if max_levels > 0 { max_levels - levels_done } else { blvls };
        let steps_now = if rem_lvls < blvls { rem_lvls } else { blvls };
        // Ensure even parity of `use_a` tracking across batched dispatches inside ONE pass.
        var pass = gpu::begin_compute(ctx);
        for _ in 0..steps_now {
            let ca_lo = if use_a { gpu::buf_ptr<u32>(d_fa_lo) } else { gpu::buf_ptr<u32>(d_fb_lo) };
            let ca_hi = if use_a { gpu::buf_ptr<u32>(d_fa_hi) } else { gpu::buf_ptr<u32>(d_fb_hi) };
            let cb_lo = if use_a { gpu::buf_ptr<u32>(d_fb_lo) } else { gpu::buf_ptr<u32>(d_fa_lo) };
            let cb_hi = if use_a { gpu::buf_ptr<u32>(d_fb_hi) } else { gpu::buf_ptr<u32>(d_fa_hi) };
            let sargs: u64[15] = [
                ca_lo, gpu::arg_u32(frontier_cap),
                ca_hi, gpu::arg_u32(frontier_cap),
                cb_lo, gpu::arg_u32(frontier_cap),
                cb_hi, gpu::arg_u32(frontier_cap),
                gpu::buf_ptr<u32>(d_w0), gpu::arg_u32(tab_cap),
                gpu::buf_ptr<u32>(d_w1), gpu::arg_u32(tab_cap),
                gpu::arg_u32(cur_bits),
                gpu::buf_ptr<u32>(d_ctrl), gpu::arg_u32(8),
            ];
            gpu::dispatch(pass, k_step, grid_f, 1, 1, bsz, 1, 1, 0, sargs[..]);
            let aargs: u64[2] = [gpu::buf_ptr<u32>(d_ctrl), gpu::arg_u32(8)];
            gpu::dispatch(pass, k_adv, 1, 1, 1, 64, 1, 1, 0, aargs[..]);
            use_a = !use_a;
        }
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        gpu::readback_u32s(ctx, d_ctrl, h_ctrl[..]);
        levels_done = h_ctrl[5];
        if h_ctrl[3] != 0 {
            rep.overflowed = true;
            rep.ok = false;
            format(rep.err, "2x32 batched BFS overflowed at level ", levels_done);
            break;
        }
        if levels_done == prev_levels && h_ctrl[0] > 0 && h_ctrl[2] == 0 {
            rep.ok = false;
            rep.err.append("2x32 batched BFS stalled with no level progress");
            break;
        }
    }

    rep.states = h_ctrl[4];
    rep.levels = levels_done;
    if h_ctrl[2] != 0 {
        rep.ok = false;
        rep.violation = true;
        rep.viol_key = ((h_ctrl[7] as u64) << 32) | h_ctrl[6];
    }
    gpu::free<u32>(d_w0); gpu::free<u32>(d_w1);
    gpu::free<u32>(d_fa_lo); gpu::free<u32>(d_fa_hi);
    gpu::free<u32>(d_fb_lo); gpu::free<u32>(d_fb_hi);
    gpu::free<u32>(d_ctrl); gpu::unload(k_adv);
    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 { rep.states_per_s = rep.states / (rep.kernel_ms / 1000.0); }
}
