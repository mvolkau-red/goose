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

import std, fs, os, gpu, gfork_ckpt;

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

pure fn mix64(x: u64) -> u64 {
    var z = x * 0x9e3779b97f4a7c15;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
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
    if !gfork_ckpt::ckpt_put_at(ds.dir[..], "gpu_bfs_spill", kname[..], raw_b) { return false; }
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
    let d_meta, ok_m = gpu::alloc<u32>(ctx, 4);
    let d_viol, ok_v = gpu::alloc<u64>(ctx, 1);
    if !ok_s || !ok_a || !ok_b || !ok_m || !ok_v {
        gpu::free<u64>(d_seen);
        gpu::free<u64>(d_fa);
        gpu::free<u64>(d_fb);
        gpu::free<u32>(d_meta);
        gpu::free<u64>(d_viol);
        rep.ok = false;
        rep.err.append("VRAM allocation failed: ");
        rep.err.append(gpu::last_error()[..]);
        return;
    }

    // Clear seen table & viol buffer strictly on GPU (zero host allocation!).
    gpu::memset_u32<u64>(ctx, d_seen, 0);
    gpu::memset_u32<u64>(ctx, d_viol, 0);
    gpu::memset_u32<u32>(ctx, d_meta, 0);

    var ds = DiskSpill {};
    let spill_enabled = cfg.spill_dir.len > 0;
    if spill_enabled {
        if !spill_init(ds, cfg.spill_dir) {
            gpu::free<u64>(d_seen);
            gpu::free<u64>(d_fa);
            gpu::free<u64>(d_fb);
            gpu::free<u32>(d_meta);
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
            gpu::free<u32>(d_meta);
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
        // Reset 16-byte `meta` strictly on GPU stream (zero host staging allocation!).
        gpu::memset_u32<u32>(ctx, d_meta, 0);

        let cur_ptr = if use_a { gpu::buf_ptr<u64>(d_fa) } else { gpu::buf_ptr<u64>(d_fb) };
        let nxt_ptr = if use_a { gpu::buf_ptr<u64>(d_fb) } else { gpu::buf_ptr<u64>(d_fa) };
        let args: u64[12] = [
            cur_ptr, gpu::arg_u32(fcap as u32),
            gpu::arg_u32(cur_len),
            nxt_ptr, gpu::arg_u32(fcap as u32),
            gpu::buf_ptr<u64>(d_seen), gpu::arg_u32(table_cap as u32),
            gpu::arg_u32(table_mask),
            gpu::buf_ptr<u32>(d_meta), gpu::arg_u32(4),
            gpu::buf_ptr<u64>(d_viol), gpu::arg_u32(1),
        ];
        var pass = gpu::begin_compute(ctx);
        gpu::dispatch(pass, k, gpu::grid_1d(cur_len, bsz), 1, 1, bsz, 1, 1, 0, args[..]);
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        rep.levels += 1;

        // Read back ONLY 16 bytes (`meta`)! Zero state PCIe transfer in the steady state!
        gpu::readback_u32s(ctx, d_meta, h_meta[..]);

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
    gpu::free<u32>(d_meta);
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

    var h_seen: u32[>..] = [];
    h_seen.resize(table_cap, 0);
    for ik in uniq_init {
        let h = mix32(ik);
        var placed = false;
        for p in 0..table_cap {
            let sl = ((h + (p as! u32)) & table_mask) as i64;
            if h_seen[sl] == 0 { h_seen[sl] = ik; placed = true; break; }
            if h_seen[sl] == ik { placed = true; break; }
        }
        if !placed {
            rep.ok = false;
            rep.err.append("init_keys failed to insert into seen table");
            return;
        }
    }

    let d_seen, ok_s = gpu::alloc<u32>(ctx, table_cap);
    let d_fa,   ok_a = gpu::alloc<u32>(ctx, fcap);
    let d_fb,   ok_b = gpu::alloc<u32>(ctx, fcap);
    let d_meta, ok_m = gpu::alloc<u32>(ctx, 4);
    let d_viol, ok_v = gpu::alloc<u32>(ctx, 2);
    if !ok_s || !ok_a || !ok_b || !ok_m || !ok_v {
        gpu::free<u32>(d_seen);
        gpu::free<u32>(d_fa);
        gpu::free<u32>(d_fb);
        gpu::free<u32>(d_meta);
        gpu::free<u32>(d_viol);
        rep.ok = false;
        rep.err.append("VRAM allocation failed: ");
        rep.err.append(gpu::last_error()[..]);
        return;
    }

    gpu::upload_slice<u32>(ctx, d_seen, h_seen[..]);
    gpu::upload_slice<u32>(ctx, d_fa, uniq_init[..]);
    gpu::memset_u32<u32>(ctx, d_viol, 0);
    gpu::memset_u32<u32>(ctx, d_meta, 0);

    var cur_len: u32 = uniq_init.len as! u32;
    var total_unique: i64 = uniq_init.len;
    var use_a = true;
    var h_meta: u32[4] = [0, 0, 0, 0];
    var h_viol: u32[2] = [0, 0];
    let bx: u32 = if cfg.block_x > 0 { cfg.block_x } else { 256 };

    while cur_len > 0 {
        if cfg.max_levels > 0 && rep.levels >= cfg.max_levels { break; }
        gpu::memset_u32<u32>(ctx, d_meta, 0);
        let cur_ptr = if use_a { gpu::buf_ptr<u32>(d_fa) } else { gpu::buf_ptr<u32>(d_fb) };
        let nxt_ptr = if use_a { gpu::buf_ptr<u32>(d_fb) } else { gpu::buf_ptr<u32>(d_fa) };
        let args: u64[12] = [
            cur_ptr, gpu::arg_u32(fcap as! u32),
            gpu::arg_u32(cur_len),
            nxt_ptr, gpu::arg_u32(fcap as! u32),
            gpu::buf_ptr<u32>(d_seen), gpu::arg_u32(table_cap as! u32),
            gpu::arg_u32(table_mask),
            gpu::buf_ptr<u32>(d_meta), gpu::arg_u32(4),
            gpu::buf_ptr<u32>(d_viol), gpu::arg_u32(2),
        ];
        var pass = gpu::begin_compute(ctx);
        gpu::dispatch(pass, k, gpu::grid_1d(cur_len, bx), 1, 1, bx, 1, 1, 0, args[..]);
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        gpu::readback_u32s(ctx, d_meta, h_meta[..]);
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
    gpu::free<u32>(d_seen);
    gpu::free<u32>(d_fa);
    gpu::free<u32>(d_fb);
    gpu::free<u32>(d_meta);
    gpu::free<u32>(d_viol);

    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 {
        rep.states_per_s = rep.states / (rep.kernel_ms / 1000.0);
    }
}

// Stage 44D (`CP-154b`): True when the active GPU context supports 64-bit atomic exact BFS
// (`CUDA` or `Vulkan` with `VK_KHR_shader_atomic_int64` `shaderBufferInt64Atomics`).
fn supports_exact_bfs_64(ctx: const gpu::DeviceContext&) -> bool {
    return gpu::has_atomic_int64(ctx);
}

// Stage 44D (`CP-154b`): Adaptive Exact BFS dispatch selecting 64-bit (`run_exact_bfs`) when hardware
// advertises 64-bit buffer atomics and a 64-bit kernel is loaded, or portable 32-bit (`run_exact_bfs_u32`)
// on iGPUs / Vulkan devices without 64-bit atomics!
fn run_exact_bfs_adaptive(ctx: const gpu::DeviceContext&, k64: const gpu::Kernel&, k32: const gpu::Kernel&,
                          has_k64: bool, init_keys_u64: const u64[:], init_keys_u32: const u32[:],
                          cfg: GpuBfsCfg, rep: GpuBfsReport&) {
    if has_k64 && supports_exact_bfs_64(ctx) && init_keys_u64.len > 0 {
        run_exact_bfs(ctx, k64, init_keys_u64, cfg, rep);
    } else {
        run_exact_bfs_u32(ctx, k32, init_keys_u32, cfg, rep);
    }
}

// Stage 50A-1 (`CP-175a`): Persistent reusable VRAM arena eliminating per-run GPU alloc/free overhead
// (`418 ms -> ~135 ms` E2E on repeated BFS invocations).
struct GpuBfsArena {
    d_seen:     gpu::RawBuf,
    d_fa:       gpu::RawBuf,
    d_fb:       gpu::RawBuf,
    d_meta:     gpu::RawBuf,
    d_viol:     gpu::RawBuf,
    table_cap:  i64 = 0,
    fcap:       i64 = 0,
    runs:       i64 = 0,
    valid:      bool = false,
}

fn arena_create(ctx: const gpu::DeviceContext&, cfg: GpuBfsCfg) -> linear GpuBfsArena, bool {
    let tbits = if cfg.table_bits < 10 { 10 } else if cfg.table_bits > 28 { 28 } else { cfg.table_bits };
    let table_cap: i64 = (1 as i64) << tbits;
    let fcap = if cfg.frontier_cap < 1024 { 1024 } else { cfg.frontier_cap };
    if fcap > 0x7fffffff || fcap > table_cap {
        return GpuBfsArena {
            d_seen: gpu::raw_empty(), d_fa: gpu::raw_empty(), d_fb: gpu::raw_empty(),
            d_meta: gpu::raw_empty(), d_viol: gpu::raw_empty(),
            table_cap: 0, fcap: 0, runs: 0, valid: false,
        }, false;
    }
    let d_seen, ok_s = gpu::alloc<u64>(ctx, table_cap);
    let d_fa, ok_a = gpu::alloc<u64>(ctx, fcap);
    let d_fb, ok_b = gpu::alloc<u64>(ctx, fcap);
    let d_meta, ok_m = gpu::alloc<u32>(ctx, 4);
    let d_viol, ok_v = gpu::alloc<u64>(ctx, 1);
    let ok = ok_s && ok_a && ok_b && ok_m && ok_v;
    return GpuBfsArena {
        d_seen: gpu::into_raw<u64>(d_seen), d_fa: gpu::into_raw<u64>(d_fa),
        d_fb: gpu::into_raw<u64>(d_fb), d_meta: gpu::into_raw<u32>(d_meta),
        d_viol: gpu::into_raw<u64>(d_viol),
        table_cap: table_cap, fcap: fcap, runs: 0, valid: ok,
    }, ok;
}

fn arena_free(a: linear GpuBfsArena) {
    var rs = a.d_seen; gpu::free_raw(rs);
    var ra = a.d_fa; gpu::free_raw(ra);
    var rb = a.d_fb; gpu::free_raw(rb);
    var rm = a.d_meta; gpu::free_raw(rm);
    var rv = a.d_viol; gpu::free_raw(rv);
    let _ .= a;
}

fn run_exact_bfs_arena(ctx: const gpu::DeviceContext&, arena: GpuBfsArena&,
                       k: const gpu::Kernel&, init_keys: const u64[:],
                       cfg: GpuBfsCfg, rep: GpuBfsReport&) {
    let t0 = clock();
    rep.ok = true; rep.states = 0; rep.levels = 0;
    rep.violation = false; rep.viol_key = 0;
    rep.spills = 0; rep.spill_bytes = 0; rep.overflowed = false;
    rep.kernel_ms = 0.0; rep.total_ms = 0.0; rep.states_per_s = 0.0;
    rep.err.clear();
    if !arena.valid || init_keys.len == 0 {
        rep.ok = false;
        rep.err.append(if !arena.valid { "invalid GpuBfsArena" } else { "no initial states" });
        return;
    }
    let table_cap = arena.table_cap;
    let table_mask: u32 = (table_cap - 1) as! u32;
    let fcap = arena.fcap;
    gpu::memset_raw_u32(ctx, arena.d_seen, 0);
    gpu::memset_raw_u32(ctx, arena.d_viol, 0);
    gpu::memset_raw_u32(ctx, arena.d_meta, 0);

    var uniq_init: u64[>..] = [];
    for raw_k in init_keys {
        if raw_k == 0 {
            rep.ok = false;
            rep.err.append("init_keys contains reserved 0 sentinel (use packed_state + 1)");
            return;
        }
        var dup = false;
        for u in uniq_init { if u == raw_k { dup = true; break; } }
        if !dup { uniq_init.push(raw_k); }
    }
    if uniq_init.len == 0 { rep.ok = false; rep.err.append("no valid non-zero initial states"); return; }
    if uniq_init.len > fcap || uniq_init.len >= table_cap {
        rep.overflowed = true;
        rep.ok = false;
        rep.err.append("init_keys count exceeds GpuBfsArena frontier or seen-table capacity");
        return;
    }
    // Upload initial frontier & scatter into VRAM seen-table (0 host seen-table allocation!).
    gpu::upload_raw_u64s(ctx, arena.d_fa, uniq_init[..]);
    var init_slots: i64[>..] = [];
    for uk in uniq_init {
        var sl = (mix64(uk) & (table_mask as u64)) as i64;
        while true {
            var clash = false;
            for ps in init_slots { if ps == sl { clash = true; break; } }
            if !clash { break; }
            sl = (sl + 1) & (table_cap - 1);
        }
        init_slots.push(sl);
        gpu::write_raw_u64_at(ctx, arena.d_seen, sl, uk);
    }

    var cur_len: u32 = uniq_init.len as! u32;
    var total_unique: i64 = uniq_init.len;
    var use_a = true;
    var h_meta: u32[4] = [0, 0, 0, 0];
    var h_viol: u64[1] = [0];
    let bx: u32 = if cfg.block_x > 0 { cfg.block_x } else { 256 };
    while cur_len > 0 {
        if cfg.max_levels > 0 && rep.levels >= cfg.max_levels { break; }
        gpu::memset_raw_u32(ctx, arena.d_meta, 0);
        let cur_ptr = if use_a { gpu::raw_ptr(arena.d_fa) } else { gpu::raw_ptr(arena.d_fb) };
        let nxt_ptr = if use_a { gpu::raw_ptr(arena.d_fb) } else { gpu::raw_ptr(arena.d_fa) };
        let args: u64[12] = [
            cur_ptr, gpu::arg_u32(fcap as! u32),
            gpu::arg_u32(cur_len),
            nxt_ptr, gpu::arg_u32(fcap as! u32),
            gpu::raw_ptr(arena.d_seen), gpu::arg_u32(table_cap as! u32),
            gpu::arg_u32(table_mask),
            gpu::raw_ptr(arena.d_meta), gpu::arg_u32(4),
            gpu::raw_ptr(arena.d_viol), gpu::arg_u32(1),
        ];
        var pass = gpu::begin_compute(ctx);
        gpu::dispatch(pass, k, gpu::grid_1d(cur_len, bx), 1, 1, bx, 1, 1, 0, args[..]);
        let _, kms = gpu::end_compute(pass);
        rep.kernel_ms += kms;
        gpu::readback_raw_u32s(ctx, arena.d_meta, h_meta[..]);
        rep.levels += 1;
        if h_meta[1] != 0 {
            gpu::readback_raw_u64s(ctx, arena.d_viol, h_viol[..]);
            rep.ok = false; rep.violation = true; rep.viol_key = h_viol[0];
            let raw_n: i64 = h_meta[0];
            total_unique += if raw_n > fcap { fcap } else { raw_n };
            break;
        }
        let raw_next: i64 = h_meta[0];
        if h_meta[2] != 0 || raw_next > fcap {
            rep.overflowed = true; rep.ok = false;
            rep.err.append("GpuBfsArena seen-table or frontier overflow");
            total_unique += if raw_next > fcap { fcap } else { raw_next };
            break;
        }
        total_unique += raw_next;
        cur_len = h_meta[0];
        use_a = !use_a;
    }
    arena.runs += 1;
    rep.states = total_unique;
    rep.total_ms = (clock() - t0) * 1000.0;
    if rep.kernel_ms > 0.0 { rep.states_per_s = rep.states / (rep.kernel_ms / 1000.0); }
}
