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

import std, fs, os, gpu, bits, gfork_ckpt;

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

// CPU/GPU-twin Lossless Quotiented 32B-Bucket table (8 x u32 = 32B L2 cache sector per bucket).
struct Quotient32BTable {
    bucket_bits: i64      = 0,
    w_bits:      u32      = 0,
    epoch:       u32      = 1,
    count:       i64      = 0,
    overflowed:  bool     = false,
    slots:       u32[>..] = [],
}

fn q32_init(t: Quotient32BTable&, bucket_bits: i64, key_bits: i64) -> bool {
    if bucket_bits < 4 || bucket_bits > 24 || key_bits < 1 || key_bits > bucket_bits + 24 { return false; }
    let nbuckets: i64 = (1 as i64) << bucket_bits;
    t.slots.clear();
    t.slots.resize(nbuckets * 8, 0);
    t.bucket_bits = bucket_bits;
    t.w_bits = key_bits as! u32;
    t.epoch = 1;
    t.count = 0;
    t.overflowed = false;
    return true;
}

// 0.0 ms epoch reset (only zeroes backing memory every 15 runs when 4-bit epoch wraps 15 -> 1!).
fn q32_reset_epoch(t: Quotient32BTable&) -> bool {
    t.count = 0;
    t.overflowed = false;
    if t.epoch < 15 {
        t.epoch += 1;
        return false; // zero-memset fast reset!
    }
    for i in 0..t.slots.len { t.slots[i] = 0; }
    t.epoch = 1;
    return true; // full memset on wrap
}

// Inserts `key` (`0 <= key < 2^w_bits`) into Arm E1 32B-Bucket table.
// Returns `(is_new, ok)`. `ok == false` strictly signals bucket/probe overflow (fail-closed, never silent collision).
fn q32_insert(t: Quotient32BTable&, key: u64) -> bool, bool {
    if t.slots.len == 0 || t.w_bits <= 0 || t.w_bits > 64 || (t.w_bits < 64 && (key >> t.w_bits) != 0) {
        t.overflowed = true;
        return false, false;
    }
    let h = q32_biject_w(key, t.w_bits);
    let bmask: u64 = ((1 as u64) << (t.bucket_bits as u64)) - 1;
    let home = h & bmask;
    let tag24: u32 = ((h >> (t.bucket_bits as u64)) & 0x00ffffff) as! u32;
    let ep = t.epoch;
    var step: u32 = 0;
    while step < 16 {
        let b = ((home + step) & bmask) as i64;
        let base = b * 8;
        let want = q32_pack_entry(ep, step, tag24);
        var free_slot: i64 = -1;
        for j in 0..8 {
            let e = t.slots[base + j];
            if e == want { return false, true; }
            if q32_entry_epoch(e) != ep && free_slot < 0 { free_slot = base + j; }
        }
        if free_slot >= 0 {
            t.slots[free_slot] = want;
            t.count += 1;
            return true, true;
        }
        step += 1;
    }
    t.overflowed = true;
    return false, false;
}

fn q32_bytes_per_state(t: const Quotient32BTable&) -> f64 {
    if t.count <= 0 { return 0.0; }
    return ((t.slots.len * 4) as f64) / t.count;
}

// ---- 2-Level Quotiented GPU TreeDB (`>64b && --exact`, 3-6 B/st lossless, strictly 2 hops, 0 Cuckoo evictions!) ----
// Interns `lo` half (128b..256b) -> `lo_id: u32` and `hi` half -> `hi_id: u32` in linear-probed leaf tables,
// then stores `root = (hi_id << 32) | lo_id` in an Arm E1 Quotient32BTable (or exact u64 root table).
root struct GpuTreeDb2L {
    leaf_w0:    u64[>..] = [],
    leaf_w1:    u64[>..] = [],
    leaf_used:  u8[>..]  = [],
    leaf_ids:   u32[>..] = [],
    leaf_mask:  i64      = 0,
    next_id:    u32      = 1,
    root_q32:   Quotient32BTable = Quotient32BTable {},
    root_u64:   u64[>..] = [],
    use_q32:    bool     = true,
    states:     i64      = 0,
    overflowed: bool     = false,
}

fn treedb2l_init(db: GpuTreeDb2L&, leaf_bits: i64, root_bucket_bits: i64) -> bool {
    if leaf_bits < 6 || leaf_bits > 22 || root_bucket_bits < 4 || root_bucket_bits > 24 { return false; }
    let lcap: i64 = (1 as i64) << leaf_bits;
    db.leaf_w0.clear(); db.leaf_w0.resize(lcap, 0);
    db.leaf_w1.clear(); db.leaf_w1.resize(lcap, 0);
    db.leaf_used.clear(); db.leaf_used.resize(lcap, 0);
    db.leaf_ids.clear(); db.leaf_ids.resize(lcap, 0);
    db.leaf_mask = lcap - 1;
    db.next_id = 1;
    db.states = 0;
    db.overflowed = false;
    // Two leaf IDs fit in `2 * leaf_bits` bits; when `2 * leaf_bits <= root_bucket_bits + 24`, Arm E1 is 100% lossless!
    let root_bits = leaf_bits * 2;
    if root_bits <= root_bucket_bits + 24 {
        db.use_q32 = true;
        return q32_init(db.root_q32, root_bucket_bits, root_bits);
    }
    db.use_q32 = false;
    let rcap: i64 = (1 as i64) << (root_bucket_bits + 3);
    db.root_u64.clear();
    db.root_u64.resize(rcap, 0);
    return true;
}

fn treedb2l_intern_leaf(db: GpuTreeDb2L&, w0: u64, w1: u64) -> u32, bool {
    if db.leaf_used.len == 0 || db.leaf_mask <= 0 {
        db.overflowed = true;
        return 0, false;
    }
    let h = q32_mix64(w0 ^ q32_mix64(w1 + 0x9e3779b97f4a7c15));
    var slot = (h & (db.leaf_mask as u64)) as i64;
    var probes: i64 = 0;
    while probes < 64 {
        if db.leaf_used[slot] == 0 {
            if db.next_id >= db.leaf_mask {
                db.overflowed = true;
                return 0, false;
            }
            let id = db.next_id;
            db.next_id += 1;
            db.leaf_w0[slot] = w0;
            db.leaf_w1[slot] = w1;
            db.leaf_ids[slot] = id;
            db.leaf_used[slot] = 1;
            return id, true;
        }
        if db.leaf_w0[slot] == w0 && db.leaf_w1[slot] == w1 {
            return db.leaf_ids[slot], true;
        }
        slot = (slot + 1) & db.leaf_mask;
        probes += 1;
    }
    db.overflowed = true;
    return 0, false;
}

// Lossless 2-hop insert for 256-bit (`4 x u64`) states (or 128/192-bit with 0-padded high words).
fn treedb2l_insert4(db: GpuTreeDb2L&, w0: u64, w1: u64, w2: u64, w3: u64) -> bool, bool {
    let lo_id, ok1 = treedb2l_intern_leaf(db, w0, w1);
    if !ok1 { return false, false; }
    let hi_id, ok2 = treedb2l_intern_leaf(db, w2, w3);
    if !ok2 { return false, false; }
    let lbits: u64 = db.root_q32.w_bits / 2;
    if db.use_q32 {
        let rkey: u64 = ((hi_id as u64) << lbits) | lo_id;
        let is_new, ok3 = q32_insert(db.root_q32, rkey);
        if !ok3 { db.overflowed = true; return false, false; }
        if is_new { db.states += 1; }
        return is_new, true;
    }
    let rkey64: u64 = ((hi_id as u64) << 32) | lo_id;
    let rmask: i64 = db.root_u64.len - 1;
    var sl = (q32_mix64(rkey64) & (rmask as u64)) as i64;
    var pr: i64 = 0;
    while pr < 64 {
        let e = db.root_u64[sl];
        if e == 0 {
            db.root_u64[sl] = rkey64;
            db.states += 1;
            return true, true;
        }
        if e == rkey64 { return false, true; }
        sl = (sl + 1) & rmask;
        pr += 1;
    }
    db.overflowed = true;
    return false, false;
}

fn treedb2l_bytes_per_state(db: const GpuTreeDb2L&) -> f64 {
    if db.states <= 0 { return 0.0; }
    // Actual allocated leaf backing store (`leaf_w0 + leaf_w1 + leaf_used + leaf_ids = 21 B/slot`) + root table.
    let alloc_leaf_bytes: i64 = db.leaf_w0.len * 21;
    let root_bytes: i64 = if db.use_q32 { db.root_q32.slots.len * 4 } else { db.root_u64.len * 8 };
    return ((alloc_leaf_bytes + root_bytes) as f64) / db.states;
}

// ---- In-Kernel `SYMMETRY` Canonicalization (4-op sorting network on packed k-bit lanes) ----
pure fn sym_swap_u64(a: u64, b: u64) -> u64, u64 {
    return if a <= b { a } else { b }, if a <= b { b } else { a };
}

pure fn sym_canon3(a0: u64, a1: u64, a2: u64) -> u64, u64, u64 {
    let x0, x1 = sym_swap_u64(a0, a1);
    let y1, y2 = sym_swap_u64(x1, a2);
    let z0, z1 = sym_swap_u64(x0, y1);
    return z0, z1, y2;
}

// ---- `GpuEpochArena`: 0.0 ms Epoch-Reset GPU VRAM Arena + `TSTS2` Incremental Metadata ----
struct GpuEpochArena {
    d_q32:       gpu::RawBuf,  // Arm E1 32B-Bucket u32 slots (8 slots/bucket)
    d_fa:        gpu::RawBuf,
    d_fb:        gpu::RawBuf,
    d_meta:      gpu::RawBuf,
    d_viol:      gpu::RawBuf,
    d_all_seen:  gpu::RawBuf,  // dense packed reachable states for <2 ms GPU inv-rescan (TSTS2)
    bucket_bits: i64 = 0,
    fcap:        i64 = 0,
    all_cap:     i64 = 0,
    run_epoch:   u32 = 1,
    runs:        i64 = 0,
    memsets:     i64 = 0,
    valid:       bool = false,
}

trusted fn epoch_arena_create(ctx: const gpu::DeviceContext&, bucket_bits: i64, fcap: i64, all_cap: i64) -> linear GpuEpochArena, bool {
    let bb = if bucket_bits < 6 { 6 } else if bucket_bits > 23 { 23 } else { bucket_bits };
    let nslots: i64 = ((1 as i64) << bb) * 8;
    let fc = if fcap < 1024 { 1024 } else { fcap };
    let ac = if all_cap < fc { fc } else { all_cap };
    if fc > 0x7fffffff || ac > 0x7fffffff {
        return GpuEpochArena {
            d_q32: gpu::raw_empty(), d_fa: gpu::raw_empty(), d_fb: gpu::raw_empty(),
            d_meta: gpu::raw_empty(), d_viol: gpu::raw_empty(), d_all_seen: gpu::raw_empty(),
            bucket_bits: bb, fcap: 0, all_cap: 0, run_epoch: 1, runs: 0, memsets: 0, valid: false,
        }, false;
    }
    let d_q, ok_q = gpu::alloc<u32>(ctx, nslots);
    let d_fa, ok_a = gpu::alloc<u64>(ctx, fc);
    let d_fb, ok_b = gpu::alloc<u64>(ctx, fc);
    let d_m, ok_m = gpu::alloc<u32>(ctx, 4);
    let d_v, ok_v = gpu::alloc<u64>(ctx, 1);
    let d_all, ok_all = gpu::alloc<u64>(ctx, ac);
    let ok = ok_q && ok_a && ok_b && ok_m && ok_v && ok_all;
    var rq = gpu::into_raw<u32>(d_q);
    if ok { gpu::memset_raw_u32(ctx, rq, 0); }
    return GpuEpochArena {
        d_q32: rq,
        d_fa: gpu::into_raw<u64>(d_fa),
        d_fb: gpu::into_raw<u64>(d_fb),
        d_meta: gpu::into_raw<u32>(d_m),
        d_viol: gpu::into_raw<u64>(d_v),
        d_all_seen: gpu::into_raw<u64>(d_all),
        bucket_bits: bb,
        fcap: fc,
        all_cap: ac,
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

// Sound planner for TSTS2 incremental reuse (100% fail-closed):
//   - Any Init hash mismatch -> FullBfs.
//   - If `has_liveness` is true and any action changed/added/removed -> FullBfs (strictly fail-closed!).
//   - Modified existing action -> FullBfs (guard-weakening could fire at level 0, invalidating prefix!).
//   - Strictly removed action(s) + !has_liveness -> PrefixResume at first level where a removed action fired.
//   - Returns `(plan, reuse_level, delta_act_mask)`.
fn tsts2_plan(prev: const Tsts2Snapshot&, new_hashes: const u64[:], has_liveness: bool, new_init_hash: u64 = 0) -> Tsts2Plan, i64, u64 {
    if prev.states.len == 0 || prev.level_off.len < 2 || prev.init_hash != new_init_hash {
        return Tsts2Plan.FullBfs, 0, 0;
    }
    let old_n = prev.action_hashes.len;
    let new_n = new_hashes.len;
    var changed_mask: u64 = 0;
    let min_n = if old_n < new_n { old_n } else { new_n };
    for j in 0..min_n {
        if prev.action_hashes[j] != new_hashes[j] {
            if j < 64 { changed_mask |= (1 as u64) << (j as u64); }
            else { return Tsts2Plan.FullBfs, 0, 0; }
        }
    }
    // Pure invariant edit: exact same Init & actions -> <2 ms GPU-resident invariant rescan!
    if changed_mask == 0 && old_n == new_n {
        return Tsts2Plan.InvRescanOnly, prev.level_off.len - 1, 0;
    }
    // Under liveness, any action addition, removal, or modification can break fairness/SCCs -> FullBfs.
    if has_liveness {
        return Tsts2Plan.FullBfs, 0, changed_mask;
    }
    // Strictly monotone action addition (`Next' >= Next`): sound ONLY for safety (`!has_liveness`)!
    if changed_mask == 0 && new_n > old_n && new_n <= 64 {
        var added_mask: u64 = 0;
        for j in old_n..new_n { added_mask |= (1 as u64) << (j as u64); }
        return Tsts2Plan.MonotoneDelta, prev.level_off.len - 1, added_mask;
    }
    // Modified existing action: guard-weakening may enable it at level 0 -> fail closed to FullBfs.
    if changed_mask != 0 {
        return Tsts2Plan.FullBfs, 0, changed_mask;
    }
    // Strictly removed trailing action(s) (`changed_mask == 0 && new_n < old_n`): safe prefix reuse before first removed action!
    var removed_mask: u64 = 0;
    for j in new_n..old_n {
        if j < 64 { removed_mask |= (1 as u64) << (j as u64); }
        else { return Tsts2Plan.FullBfs, 0, 0; }
    }
    var diverge_lvl: i64 = 0;
    while diverge_lvl < prev.level_act_mask.len {
        if (prev.level_act_mask[diverge_lvl] & removed_mask) != 0 { break; }
        diverge_lvl += 1;
    }
    if diverge_lvl <= 0 {
        return Tsts2Plan.FullBfs, 0, removed_mask;
    }
    return Tsts2Plan.PrefixResume, diverge_lvl, removed_mask;
}

// Stage 52B (`CP-205`): Lifts the 64-action cap in `tsts2_plan` to 2,048 actions using Cone-0 `bits::Mask2048`!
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
    return Tsts2Plan.PrefixResume, 0, removed;
}

// GPU-resident invariant-only rescan over `arena.d_all_seen[0..n_states]` (`<2 ms` for 12M states!).
// Kernel contract: `fn inv_rescan(states: const u64[:], n_states: u32, meta: u32[:], viol: u64[:])`.
fn run_inv_rescan_gpu(ctx: const gpu::DeviceContext&, arena: GpuEpochArena&,
                      k_inv: const gpu::Kernel&, n_states: i64, bx: u32, rep: GpuBfsReport&) {
    let t0 = clock();
    rep.ok = true; rep.states = n_states; rep.levels = 0;
    rep.violation = false; rep.viol_key = 0;
    rep.kernel_ms = 0.0; rep.total_ms = 0.0; rep.err.clear();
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
