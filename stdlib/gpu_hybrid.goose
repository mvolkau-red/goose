// Pure-Goose Hybrid CPU+GPU Work-Stealing Scheduler over 2,048-row `GforkColumns` morsels (Stage 36C).
// Grounded in `docs/design/gpu_hybrid.tla` and `docs/design/research_gpu_portability_hybrid_and_scale.md`:
//   - 50 ns bypass gate when GPU is unavailable, emulated, or `M < min_gpu_morsels` (16 UMA / 64 Discrete).
//   - `#align(128)` `CachePadded<u64>` double-ended atomic deque (`head` = CPU AVX2, `tail` = GPU EWMA feeder).
//   - Anti-straggler shrink (`b_gpu <= max(1, rem / 2)`) + throughput backoff (`gpu_mpms < 0.25 * cpu_mpms`).
//   - Non-blocking `gpu::submit_compute` / `poll_compute` / `await_compute` overlapped with CPU `par for` waves.
//   - Portable 32-bit-ABI `gpu_bundle(...)` kernels running identically on CUDA, Vulkan (Intel UHD 630 UMA + dGPU),
//     and `Backend.CpuEmu`, folded deterministically with Z3-verified `@monoid(0)` `gfork_columns::agg_add_u64`.
namespace gpu_hybrid;

import std, os, math, binary, gpu, gfork_columns, gfork_core, sort_simd, prof, ilp;

// Portable 32-bit-ABI grid-stride Filter+Sum kernel (`val > thresh` -> exact 64-bit sum via split lo/hi u32
// + carry + hit count): caps grid at <=256 blocks (3 KB total readback!) so every thread amortizes
// SMEM barriers across coalesced loads. Compiles via `gpu_bundle` to BOTH PTX 6.0 (CUDA) & SPIR-V 1.3 (Vulkan)!
#gpu::kernel(256)
fn k_hybrid_filter_sum_u32(vals: const u32[:], thresh: u32,
                           blk_lo: distinct u32[:], blk_hi: distinct u32[:], blk_cnt: distinct u32[:]) {
    let i = gpu::gid_x()
    let tid = gpu::tid_x()
    let bid = gpu::bid_x()
    var s_lo: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_hi: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_cnt: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }

    var acc_lo: u32 = 0
    var acc_hi: u32 = 0
    var acc_cnt: u32 = 0
    let n = vals.len as! u32
    let nblks = blk_lo.len as! u32
    // Contract: caller launches `grid_x == blk_lo.len <= 256` (`<= 0x00ffffff` prevents `nblks * 256` wrap).
    if nblks > 0 && nblks <= 0x00ffffff {
        let gstride = nblks * 256
        var idx = i
        while idx < n && idx < vals.len {
            let x = vals[idx]
            let hit = x > thresh
            let add_v = select(hit, x, 0 as u32)
            let next_lo = acc_lo + add_v
            let carry = select(next_lo < acc_lo, 1 as u32, 0 as u32)
            acc_lo = next_lo
            acc_hi = acc_hi + carry
            acc_cnt = acc_cnt + select(hit, 1 as u32, 0 as u32)
            if n - idx <= gstride { break }
            idx += gstride
        }
    }
    s_lo.data[tid] = acc_lo
    s_hi.data[tid] = acc_hi
    s_cnt.data[tid] = acc_cnt
    gpu::workgroup_barrier()

    var stride: u32 = 128
    while stride > 0 {
        var next_lo: u32 = 0
        var next_hi: u32 = 0
        var next_cnt: u32 = 0
        let partner = tid + stride
        if tid < stride && partner < 256 {
            let a_lo = s_lo.data[tid]
            let b_lo = s_lo.data[partner]
            let sum_lo = a_lo + b_lo
            let carry = select(sum_lo < a_lo, 1 as u32, 0 as u32)
            next_lo = sum_lo
            next_hi = s_hi.data[tid] + s_hi.data[partner] + carry
            next_cnt = s_cnt.data[tid] + s_cnt.data[partner]
        }
        gpu::workgroup_barrier()
        if tid < stride && partner < 256 {
            s_lo.data[tid] = next_lo
            s_hi.data[tid] = next_hi
            s_cnt.data[tid] = next_cnt
        }
        gpu::workgroup_barrier()
        stride >>= 1
    }
    if tid == 0 {
        if bid < blk_lo.len && bid < blk_hi.len && bid < blk_cnt.len {
            blk_lo[bid] = s_lo.data[0]
            blk_hi[bid] = s_hi.data[0]
            blk_cnt[bid] = s_cnt.data[0]
        }
    }
}

// 53C-CROSS-PILLAR-TRANSPLANTS (T1): Packed 3->1 Readback Filter+Sum kernel (`out_lhc[0..3] = lo/hi/cnt` via device atomics):
// Consolidates 3 separate PCIe/Vulkan readbacks (`d_lo`, `d_hi`, `d_cnt`) into 1 single 12-byte readback!
// (`k_hybrid_filter_sum_u32` above is kept intact for external callers such as `parquet_gpu_showcase.goose`.)
#gpu::kernel(256)
fn k_hybrid_filter_sum_packed_u32(vals: const u32[:], thresh: u32, out_lhc: distinct u32[:], nblks: u32) {
    let i = gpu::gid_x()
    let tid = gpu::tid_x()
    var s_lo: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_hi: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_cnt: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }

    var acc_lo: u32 = 0
    var acc_hi: u32 = 0
    var acc_cnt: u32 = 0
    let n = vals.len as! u32
    if nblks > 0 && nblks <= 0x00ffffff {
        let gstride = nblks * 256
        var idx = i
        while idx < n && idx < vals.len {
            let x = vals[idx]
            let hit = x > thresh
            let add_v = select(hit, x, 0 as u32)
            let next_lo = acc_lo + add_v
            let carry = select(next_lo < acc_lo, 1 as u32, 0 as u32)
            acc_lo = next_lo
            acc_hi = acc_hi + carry
            acc_cnt = acc_cnt + select(hit, 1 as u32, 0 as u32)
            if n - idx <= gstride { break }
            idx += gstride
        }
    }
    s_lo.data[tid] = acc_lo
    s_hi.data[tid] = acc_hi
    s_cnt.data[tid] = acc_cnt
    gpu::workgroup_barrier()

    var stride: u32 = 128
    while stride > 0 {
        var next_lo: u32 = 0
        var next_hi: u32 = 0
        var next_cnt: u32 = 0
        let partner = tid + stride
        if tid < stride && partner < 256 {
            let a_lo = s_lo.data[tid]
            let b_lo = s_lo.data[partner]
            let sum_lo = a_lo + b_lo
            let carry = select(sum_lo < a_lo, 1 as u32, 0 as u32)
            next_lo = sum_lo
            next_hi = s_hi.data[tid] + s_hi.data[partner] + carry
            next_cnt = s_cnt.data[tid] + s_cnt.data[partner]
        }
        gpu::workgroup_barrier()
        if tid < stride && partner < 256 {
            s_lo.data[tid] = next_lo
            s_hi.data[tid] = next_hi
            s_cnt.data[tid] = next_cnt
        }
        gpu::workgroup_barrier()
        stride >>= 1
    }
    if tid == 0 && out_lhc.len >= 3 {
        let blo = s_lo.data[0]
        let bhi = s_hi.data[0]
        let bcn = s_cnt.data[0]
        if blo != 0 || bhi != 0 || bcn != 0 {
            let old_lo = gpu::atomic_add_u32(out_lhc, 0, blo)
            let carry: u32 = select(old_lo + blo < old_lo, 1 as u32, 0 as u32)
            let _ = gpu::atomic_add_u32(out_lhc, 1, bhi + carry)
            let _ = gpu::atomic_add_u32(out_lhc, 2, bcn)
        }
    }
}

// Portable 32-bit-ABI SMEM-reduced Filter+GroupBy(8) kernel (`vals[i] > thresh`, group = `keys[i] & 7`):
// Reduces each of the 8 groups across the 256-thread workgroup in `SharedTile<u32, 256>` (3 KiB SMEM)
// and emits ONLY 1 global `atomic_add_u32` per non-zero group per block (256x fewer global atomics!),
// with exact carry propagation into `out_hi[g]` on BOTH CUDA (PTX) & Vulkan (SPIR-V)!
#gpu::kernel(256)
fn k_hybrid_filter_gb8_u32(keys: const u32[:], vals: const u32[:], thresh: u32,
                           out_lo: distinct u32[:], out_hi: distinct u32[:], out_cnt: distinct u32[:]) {
    let i = gpu::gid_x()
    let tid = gpu::tid_x()
    var s_lo: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_hi: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_cnt: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }

    var hit: u32 = 0
    var mv: u32 = 0
    var mg: u32 = 8
    if i < keys.len && i < vals.len {
        let v = vals[i]
        if v > thresh {
            hit = 1
            mv = v
            mg = keys[i] & 7
        }
    }
    var g: u32 = 0
    while g < 8 {
        var lo: u32 = 0
        var hi: u32 = 0
        var cn: u32 = 0
        if hit != 0 && mg == g {
            lo = mv
            cn = 1
        }
        if tid < 256 {
            s_lo.data[tid] = lo
            s_hi.data[tid] = hi
            s_cnt.data[tid] = cn
        }
        gpu::workgroup_barrier()
        var stride: u32 = 128
        while stride > 0 {
            var n_lo = lo
            var n_hi = hi
            var n_cn = cn
            let partner = tid + stride
            if tid < stride && tid < 256 && partner < 256 {
                let o_lo = s_lo.data[partner]
                let o_hi = s_hi.data[partner]
                let o_cn = s_cnt.data[partner]
                let sum_lo = n_lo + o_lo
                let carry: u32 = select(sum_lo < n_lo, 1 as u32, 0 as u32)
                n_lo = sum_lo
                n_hi = n_hi + o_hi + carry
                n_cn = n_cn + o_cn
            }
            gpu::workgroup_barrier()
            lo = n_lo
            hi = n_hi
            cn = n_cn
            if tid < 256 {
                s_lo.data[tid] = lo
                s_hi.data[tid] = hi
                s_cnt.data[tid] = cn
            }
            gpu::workgroup_barrier()
            stride = stride >> 1
        }
        if tid == 0 && cn > 0 && g < out_lo.len && g < out_hi.len && g < out_cnt.len {
            let prev = gpu::atomic_add_u32(out_lo, g, lo)
            let carry: u32 = select(prev + lo < prev, 1 as u32, 0 as u32)
            let tot_hi = hi + carry
            if tot_hi > 0 {
                let _ = gpu::atomic_add_u32(out_hi, g, tot_hi)
            }
            let _ = gpu::atomic_add_u32(out_cnt, g, cn)
        }
        g += 1
    }
}

// Portable 32-bit-ABI Filter+Compact kernel using `gpu::warp_alloc_u32`
// (PTX `shfl.sync` on CUDA; zero-subgroup-extension workgroup SMEM compaction on Vulkan!).
#gpu::kernel(256)
fn k_hybrid_filter_compact_u32(vals: const u32[:], thresh: u32,
                               out_vals: distinct u32[:], out_cnt: distinct u32[:]) {
    let i = gpu::gid_x()
    var active = false
    var v: u32 = 0
    if i < vals.len {
        v = vals[i]
        active = v > thresh
    }
    if out_cnt.len > 0 {
        let slot = gpu::warp_alloc_u32(out_cnt, 0, active)
        if active && slot < out_vals.len {
            out_vals[slot] = v
        }
    }
}

enum HybridOp {
    Scan,
    FmaScore,
    GroupBy,
    HashProbe,
}

enum Residency {
    Resident,
    ColdUpload,
}

// Caller-owned persistent 5 ns deterministic EWMA state carried across queries
// (eliminates per-call cold-start mis-sizing and self-corrects within 1-2 calls under thermal/PCIe shifts).
struct HybridState {
    cpu_mpms:         f64  = 0.0,
    gpu_mpms:         f64  = 0.0,
    ewma_batch:       i64  = 0,
    backoff_cooldown: i32  = 0,
    backed_off:       bool = false,
    calls:            i64  = 0,
}

const MIN_GPU_ANALYTICAL_ROWS: i64 = 131072; // 64 x 2,048-row morsels (blocks <128k / OLTP!)

struct HybridConfig {
    min_gpu_morsels_uma:  i64  = 64,
    min_gpu_morsels_disc: i64  = 64,
    cpu_wave_morsels:     i64  = 16,
    init_gpu_batch:       i64  = 32,
    max_gpu_batch:        i64  = 256,
    backoff_ratio:        f64  = 0.25,
    timeout_ms:           i64  = 1500, // bounded GPU TDR wait before CPU AVX2 fallback
    force_hybrid:         bool = false, // for tests on small datasets
    is_oltp:              bool = false, // strictly blocks GPU on OLTP point/short queries
}

// Portable warm-start prior table indexed by `(HybridOp x MemoryTier x Residency)` —
// enforces `>= 64` morsels (`>= 128k` rows) analytical floor while tuning batch sizes per tier.
pure fn default_config_for(op: HybridOp, tier: gpu::MemoryTier, res: Residency) -> HybridConfig {
    let is_disc = tier == gpu::MemoryTier.Discrete;
    let is_res = res == Residency.Resident;
    var min_uma: i64 = 64;
    var min_disc: i64 = 64;
    var init_b: i64 = 32;
    match op {
        .Scan => {
            min_uma = if is_res { 64 } else { 96 };
            min_disc = if is_res { 64 } else { 128 };
            init_b = if is_disc { 48 } else { 24 };
        },
        .FmaScore => {
            min_uma = if is_res { 64 } else { 96 };
            min_disc = if is_res { 64 } else { 96 };
            init_b = if is_disc { 32 } else { 16 };
        },
        .GroupBy => {
            min_uma = if is_res { 64 } else { 96 };
            min_disc = if is_res { 64 } else { 128 };
            init_b = if is_disc { 48 } else { 24 };
        },
        .HashProbe => {
            min_uma = if is_res { 64 } else { 96 };
            min_disc = if is_res { 64 } else { 128 };
            init_b = if is_disc { 64 } else { 32 };
        },
    };
    return HybridConfig {
        min_gpu_morsels_uma:  min_uma,
        min_gpu_morsels_disc: min_disc,
        cpu_wave_morsels:     16,
        init_gpu_batch:       init_b,
        max_gpu_batch:        256,
        backoff_ratio:        0.25,
        timeout_ms:           1500,
        force_hybrid:         false,
        is_oltp:              false,
    };
}

pure fn should_use_gpu(ctx: const gpu::DeviceContext&, n_elems: i64, morsel_rows: i64,
                       cfg: const HybridConfig&, st: const HybridState&) -> bool {
    if gpu::backend(ctx) == gpu::Backend.CpuEmu || n_elems <= 0 || morsel_rows <= 0 { return false; }
    if cfg.force_hybrid { return true; }
    if cfg.is_oltp || n_elems < MIN_GPU_ANALYTICAL_ROWS { return false; }
    if st.backed_off && st.backoff_cooldown > 0 { return false; }
    let m_total = (n_elems + morsel_rows - 1) / morsel_rows;
    let min_m = if gpu::memory_tier(ctx) == gpu::MemoryTier.Discrete {
        cfg.min_gpu_morsels_disc
    } else {
        cfg.min_gpu_morsels_uma
    };
    return m_total >= min_m;
}

// Consumes one cooldown tick when backed off and reports whether this call should attempt GPU.
fn hybrid_try_gpu(ctx: const gpu::DeviceContext&, n_elems: i64, morsel_rows: i64,
                  cfg: const HybridConfig&, st: HybridState&) -> bool {
    if !cfg.force_hybrid && st.backed_off && st.backoff_cooldown > 0 {
        st.backoff_cooldown -= 1;
        if st.backoff_cooldown == 0 {
            st.backed_off = false;
            st.gpu_mpms = 0.0;
        }
        return false;
    }
    return should_use_gpu(ctx, n_elems, morsel_rows, cfg, st);
}

fn hybrid_record_gpu_fault(st: HybridState&) {
    st.backed_off = true;
    st.backoff_cooldown = 4;
}

// Phase 43B (`CP-018`): Records per-call `cpu_mpms`/`gpu_mpms` EWMA throughput across ALL GPU drivers
// so `hybrid_gpu_speedup(st)` is live and auto-backs off when GPU regresses below `backoff_ratio * cpu_mpms`.
fn hybrid_record_throughput(st: HybridState&, ran_gpu: bool, n_elems: i64, dt_ns: i64, cfg: const HybridConfig&) {
    let dt_ms = max(dt_ns / 1e6, 1e-4);
    let morsels = max(1.0, (n_elems as f64) / gfork_columns::RG_ROWS);
    let rate = morsels / dt_ms;
    if ran_gpu {
        st.gpu_mpms = ewma_update(st.gpu_mpms, rate);
        if !cfg.force_hybrid && st.cpu_mpms > 0.0 && st.gpu_mpms < cfg.backoff_ratio * st.cpu_mpms {
            hybrid_record_gpu_fault(st);
        }
    } else {
        st.cpu_mpms = ewma_update(st.cpu_mpms, rate);
    }
}

// Phase 43B (`CP-015`): Shared pure-stdlib `prof::proxy_gate_eval` calibration for GPU roofline models.
fn hybrid_calibrate_proxy(st: HybridState&, sim_ms: const f64[:], live_ms: const f64[:],
                          min_rho: f64 = 0.6, max_rel_err: f64 = 0.25) -> bool, f64, f64 {
    let ok, rho, worst = prof::proxy_gate_eval(sim_ms, live_ms, min_rho, max_rel_err);
    if !ok { hybrid_record_gpu_fault(st); }
    return ok, rho, worst;
}

struct HybridStats {
    total_morsels:    i64  = 0,
    cpu_morsels:      i64  = 0,
    gpu_morsels:      i64  = 0,
    gpu_batches:      i64  = 0,
    gpu_faults:       i64  = 0,
    overlap_waves:    i64  = 0,
    bypassed:         bool = false,
    backed_off:       bool = false,
    cpu_ms:           f64  = 0.0,
    gpu_ms:           f64  = 0.0,
    host_overhead_us: f64  = 0.0,
    total_ms:         f64  = 0.0,
}

struct FilterSumResult {
    sum:   u64 = 0,
    hits:  u64 = 0,
    stats: HybridStats = HybridStats {},
}

// Single-atomic `#align(128)` `CachePadded<u64>` work-stealing deque (mirrors `docs/design/gpu_hybrid.tla`).
// Packs `(head: u32, tail: u32)` into one atomic `u64` (`(head << 32) | tail`) for single-CAS
// linearizability across concurrent head & tail claims with zero ABA (`head` up, `tail` down).
struct WorkDeque {
    bounds: CachePadded<u64>,
}

fn deque_init(n_morsels: i64) -> WorkDeque {
    assert(n_morsels >= 0 && n_morsels <= 0xffffffff)
    return WorkDeque {
        bounds: CachePadded<u64> { val: n_morsels as u64 },
    }
}

// Atomically claim up to `want` morsels from `head` (returns `[lo, hi)`, `lo == hi` when empty).
fn deque_claim_head(dq: WorkDeque&, want: i64) -> i64, i64 {
    if want <= 0 { return 0, 0 }
    loop {
        let cur = atomic_detail::load_u64(dq.bounds.val)
        let h = (cur >> 32) as i64
        let t = (cur & 0xffffffff) as i64
        if h >= t { return 0, 0 }
        let rem = t - h
        let k = if want < rem { want } else { rem }
        let nh = h + k
        let next = ((nh as u64) << 32) | (t as u64)
        if atomic_detail::cas_u64(dq.bounds.val, cur, next) == cur {
            return h, nh
        }
    }
}

// Atomically claim up to `want` morsels from `tail` with anti-straggler shrink (`<= max(1, rem / 2)`).
fn deque_claim_tail(dq: WorkDeque&, want: i64) -> i64, i64 {
    if want <= 0 { return 0, 0 }
    loop {
        let cur = atomic_detail::load_u64(dq.bounds.val)
        let h = (cur >> 32) as i64
        let t = (cur & 0xffffffff) as i64
        if h >= t { return 0, 0 }
        let rem = t - h
        let half = if (rem / 2) >= 1 { rem / 2 } else { 1 }
        var k = if want < half { want } else { half }
        if k > rem { k = rem }
        if k <= 0 { return 0, 0 }
        let nt = t - k
        let next = ((h as u64) << 32) | (nt as u64)
        if atomic_detail::cas_u64(dq.bounds.val, cur, next) == cur {
            return nt, t
        }
    }
}

#align(128)
struct CpuMorselSlot {
    sum:  u64 = 0,
    hits: u64 = 0,
}

pure fn eval_morsel_u32_simd(vals: const u32[:], start: i64, end: i64, thresh: u32) -> u64, u64 {
    var stot: u64 = 0
    var ctot: u64 = 0
    var i = start
    while i + 8 <= end {
        let v0 = vals[i];     let h0 = v0 > thresh
        let v1 = vals[i + 1]; let h1 = v1 > thresh
        let v2 = vals[i + 2]; let h2 = v2 > thresh
        let v3 = vals[i + 3]; let h3 = v3 > thresh
        let v4 = vals[i + 4]; let h4 = v4 > thresh
        let v5 = vals[i + 5]; let h5 = v5 > thresh
        let v6 = vals[i + 6]; let h6 = v6 > thresh
        let v7 = vals[i + 7]; let h7 = v7 > thresh
        stot += (if h0 { v0 as u64 } else { 0 }) + (if h1 { v1 as u64 } else { 0 })
              + (if h2 { v2 as u64 } else { 0 }) + (if h3 { v3 as u64 } else { 0 })
              + (if h4 { v4 as u64 } else { 0 }) + (if h5 { v5 as u64 } else { 0 })
              + (if h6 { v6 as u64 } else { 0 }) + (if h7 { v7 as u64 } else { 0 })
        ctot += (if h0 { 1 as u64 } else { 0 }) + (if h1 { 1 as u64 } else { 0 })
              + (if h2 { 1 as u64 } else { 0 }) + (if h3 { 1 as u64 } else { 0 })
              + (if h4 { 1 as u64 } else { 0 }) + (if h5 { 1 as u64 } else { 0 })
              + (if h6 { 1 as u64 } else { 0 }) + (if h7 { 1 as u64 } else { 0 })
        i += 8
    }
    while i < end {
        let v = vals[i]
        if v > thresh { stot += v; ctot += 1 }
        i += 1
    }
    return stot, ctot
}

// CPU AVX2 morsel evaluator over `[m_lo, m_hi)` (`morsel_rows = 2048`), folded with Z3 `@monoid(0)` `agg_add_u64`.
fn cpu_eval_morsels_u32(vals: const u32[:], thresh: u32, m_lo: i64, m_hi: i64,
                        morsel_rows: i64) -> u64, u64 {
    let nm = m_hi - m_lo
    if nm <= 0 { return 0, 0 }
    var slots: CpuMorselSlot[>..] = []
    slots.resize(nm, CpuMorselSlot {})
    let n = vals.len
    par for mi in 0..nm {
        let start = (m_lo + mi) * morsel_rows
        var end = start + morsel_rows
        if end > n { end = n }
        let stot, ctot = eval_morsel_u32_simd(vals, start, end, thresh)
        slots[mi].sum = stot
        slots[mi].hits = ctot
    }
    var sum: u64 = 0
    var hits: u64 = 0
    for mi in 0..nm {
        sum = gfork_columns::agg_add_u64(sum, slots[mi].sum)
        hits = gfork_columns::agg_add_u64(hits, slots[mi].hits)
    }
    return sum, hits
}

// Track 39B-F*: NaN/Inf/non-positive-safe EWMA rate update (prevents NaN poisoning of GPU batch sizing).
pure fn ewma_update(prev: f64, rate: f64) -> f64 {
    let base = if (prev - prev == 0.0) && prev > 0.0 { prev } else { 0.0 }
    if (rate - rate != 0.0) || rate <= 0.0 { return base }
    return if base == 0.0 { rate } else { 0.75 * base + 0.25 * rate }
}

// Cached compiled pipeline handle + caller-owned persistent EWMA state (`HybridState`).
fn filter_sum_u32_stateful(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&,
                           vals: const u32[:], thresh: u32,
                           cfg: HybridConfig, st: HybridState&) -> FilterSumResult {
    let t_all0 = clock_ns()
    let morsel_rows: i64 = gfork_columns::RG_ROWS
    let n = vals.len
    if n <= 0 { return FilterSumResult {} }
    let m_total = (n + morsel_rows - 1) / morsel_rows
    var res = FilterSumResult {}
    res.stats.total_morsels = m_total

    // Decay backoff cooldown across queries so transient PCIe/thermal stalls re-probe automatically.
    var cooled_bypass = false
    if !cfg.force_hybrid && st.backed_off && st.backoff_cooldown > 0 {
        st.backoff_cooldown -= 1
        if st.backoff_cooldown == 0 {
            st.backed_off = false
            st.gpu_mpms = 0.0
        }
        cooled_bypass = true
    }

    let min_m = if gpu::memory_tier(ctx) == gpu::MemoryTier.Discrete {
        cfg.min_gpu_morsels_disc
    } else {
        cfg.min_gpu_morsels_uma
    }
    if !gpu::kernel_valid(kern) || gpu::backend(ctx) == gpu::Backend.CpuEmu || cooled_bypass || (!cfg.force_hybrid && m_total < min_m) {
        res.stats.bypassed = true
        res.stats.backed_off = cooled_bypass
        let c0 = clock_ns()
        let s, h = cpu_eval_morsels_u32(vals, thresh, 0, m_total, morsel_rows)
        let cdt = (clock_ns() - c0) / 1e6
        res.stats.cpu_ms = cdt
        res.stats.cpu_morsels = m_total
        res.stats.total_ms = (clock_ns() - t_all0) / 1e6
        if cdt > 0.001 {
            let crate = m_total / cdt
            st.cpu_mpms = ewma_update(st.cpu_mpms, crate)
        }
        st.calls += 1
        res.sum = s
        res.hits = h
        return res
    }

    let max_morsels_u32: i64 = 0xffffffff / morsel_rows
    var max_batch = cfg.max_gpu_batch
    if max_batch > m_total { max_batch = m_total }
    if max_batch > max_morsels_u32 { max_batch = max_morsels_u32 }
    if max_batch < 1 { max_batch = 1 }
    let max_elems = max_batch * morsel_rows

    let d_in, ok_in = gpu::alloc_shared<u32>(ctx, max_elems)
    let d_lhc, ok_lhc = gpu::alloc_shared<u32>(ctx, 4)
    if !(ok_in && ok_lhc) {
        gpu::free<u32>(d_in); gpu::free<u32>(d_lhc)
        res.stats.bypassed = true
        let c0 = clock_ns()
        let s, h = cpu_eval_morsels_u32(vals, thresh, 0, m_total, morsel_rows)
        res.stats.cpu_ms = (clock_ns() - c0) / 1e6
        res.sum = s; res.hits = h
        res.stats.cpu_morsels = m_total
        res.stats.total_ms = (clock_ns() - t_all0) / 1e6
        st.calls += 1
        return res
    }

    var h_lhc: u32[4] = [0, 0, 0, 0]

    var dq = deque_init(m_total)
    var total_sum: u64 = 0
    var total_hits: u64 = 0
    var ewma_batch = if st.ewma_batch > 0 { st.ewma_batch } else { cfg.init_gpu_batch }
    if ewma_batch > max_batch { ewma_batch = max_batch }
    if ewma_batch < 1 { ewma_batch = 1 }
    var cpu_mpms: f64 = if is_finite(st.cpu_mpms) && st.cpu_mpms > 0.0 { st.cpu_mpms } else { 0.0 }
    var gpu_mpms: f64 = if is_finite(st.gpu_mpms) && st.gpu_mpms > 0.0 { st.gpu_mpms } else { 0.0 }
    var backed_off = false

    loop {
        let cur_b = atomic_detail::load_u64(dq.bounds.val)
        if (cur_b >> 32) >= (cur_b & 0xffffffff) { break }

        var g_lo: i64 = 0
        var g_hi: i64 = 0
        if !backed_off {
            let a, b = deque_claim_tail(dq, ewma_batch)
            g_lo = a; g_hi = b
        }

        if g_hi > g_lo {
            let row_lo = g_lo * morsel_rows
            var row_hi = g_hi * morsel_rows
            if row_hi > n { row_hi = n }
            let cnt_el = row_hi - row_lo
            let raw_nb = gpu::grid_1d(cnt_el as u32, 256)
            let nblks: u32 = if raw_nb > 256 { 256 } else { raw_nb }

            let gt0 = clock_ns()
            gpu::upload_slice<u32>(ctx, d_in, vals[row_lo..row_hi])
            gpu::memset_u32<u32>(ctx, d_lhc, 0)
            var pass = gpu::begin_compute(ctx)
            let kargs: u64[6] = [
                gpu::buf_ptr<u32>(d_in), gpu::arg_u32(cnt_el as u32),
                gpu::arg_u32(thresh),
                gpu::buf_ptr<u32>(d_lhc), gpu::arg_u32(4),
                gpu::arg_u32(nblks),
            ]
            gpu::dispatch(pass, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
            let pc = gpu::submit_compute(pass)
            let g_upload_ms = (clock_ns() - gt0) / 1e6

            // TRUE CPU AVX2 + GPU OVERLAP: while GPU runs asynchronously, CPU steals from `head`!
            var c_overlap_ms: f64 = 0.0
            while true {
                let cl, ch = deque_claim_head(dq, cfg.cpu_wave_morsels)
                if ch <= cl { break }
                let ct0 = clock_ns()
                let cs, ccnt = cpu_eval_morsels_u32(vals, thresh, cl, ch, morsel_rows)
                let cdt = (clock_ns() - ct0) / 1e6
                res.stats.cpu_ms += cdt
                c_overlap_ms += cdt
                total_sum = gfork_columns::agg_add_u64(total_sum, cs)
                total_hits = gfork_columns::agg_add_u64(total_hits, ccnt)
                let got = ch - cl
                res.stats.cpu_morsels += got
                res.stats.overlap_waves += 1
                if cdt > 0.001 {
                    let rate = got / cdt
                    cpu_mpms = ewma_update(cpu_mpms, rate)
                }
                if gpu::poll_compute(pc) { break }
            }

            // Bounded-timeout recoverable await: on GPU TDR / DeviceLost, latch backoff and
            // replay the in-flight batch on CPU AVX2 so 100% of morsels still complete!
            let dst, kms = gpu::try_await_compute(pc, cfg.timeout_ms)
            if dst != gpu::DeviceStatus.Ok {
                backed_off = true
                res.stats.backed_off = true
                res.stats.gpu_faults += 1
                let ct0 = clock_ns()
                let cs, ccnt = cpu_eval_morsels_u32(vals, thresh, g_lo, g_hi, morsel_rows)
                res.stats.cpu_ms += (clock_ns() - ct0) / 1e6
                total_sum = gfork_columns::agg_add_u64(total_sum, cs)
                total_hits = gfork_columns::agg_add_u64(total_hits, ccnt)
                res.stats.cpu_morsels += (g_hi - g_lo)
                continue
            }

            let gt_rb0 = clock_ns()
            gpu::readback_u32s(ctx, d_lhc, h_lhc[..])
            let g_readback_ms = (clock_ns() - gt_rb0) / 1e6
            let gdt_wall = (clock_ns() - gt0) / 1e6
            // Fix EWMA double-count: `g_readback_ms` excludes `await_compute` blocking time!
            let gdt = if kms > 0.0 { g_upload_ms + kms + g_readback_ms } else if gdt_wall > c_overlap_ms { gdt_wall - c_overlap_ms } else { gdt_wall }
            res.stats.gpu_ms += if kms > 0.0 { kms } else { gdt }
            res.stats.host_overhead_us += (g_upload_ms + g_readback_ms) * 1000.0

            let gsum: u64 = ((h_lhc[1] as u64) << 32) | h_lhc[0]
            let ghits: u64 = h_lhc[2]
            total_sum = gfork_columns::agg_add_u64(total_sum, gsum)
            total_hits = gfork_columns::agg_add_u64(total_hits, ghits)

            let gm = g_hi - g_lo
            res.stats.gpu_morsels += gm
            res.stats.gpu_batches += 1
            if gdt > 0.001 {
                let grate = gm / gdt
                gpu_mpms = ewma_update(gpu_mpms, grate)
                if !cfg.force_hybrid && cpu_mpms > 0.0 && gpu_mpms > 0.0 && gpu_mpms < cfg.backoff_ratio * cpu_mpms {
                    backed_off = true
                    res.stats.backed_off = true
                } else if cpu_mpms > 0.0 && gpu_mpms > 0.0 {
                    let ratio = gpu_mpms / cpu_mpms
                    if is_finite(ratio) && ratio > 0.0 {
                        var nb_f = cfg.cpu_wave_morsels * ratio
                        if nb_f < 4.0 { nb_f = 4.0 }
                        if nb_f > max_batch { nb_f = max_batch }
                        ewma_batch = nb_f as i64
                    }
                }
            }
        } else {
            // Drain any remaining morsels on CPU `par for`.
            let cl, ch = deque_claim_head(dq, m_total)
            if ch <= cl { break }
            let ct0 = clock_ns()
            let cs, ccnt = cpu_eval_morsels_u32(vals, thresh, cl, ch, morsel_rows)
            res.stats.cpu_ms += (clock_ns() - ct0) / 1e6
            total_sum = gfork_columns::agg_add_u64(total_sum, cs)
            total_hits = gfork_columns::agg_add_u64(total_hits, ccnt)
            res.stats.cpu_morsels += ch - cl
        }
    }

    gpu::free<u32>(d_in)
    gpu::free<u32>(d_lhc)
    st.cpu_mpms = cpu_mpms
    st.gpu_mpms = gpu_mpms
    st.ewma_batch = ewma_batch
    st.backed_off = backed_off
    st.backoff_cooldown = if backed_off { 4 } else { 0 }
    st.calls += 1
    res.sum = total_sum
    res.hits = total_hits
    res.stats.total_ms = (clock_ns() - t_all0) / 1e6
    return res
}

fn filter_sum_u32_with_kernel(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&,
                              vals: const u32[:], thresh: u32,
                              cfg: HybridConfig = HybridConfig {}) -> FilterSumResult {
    var st = HybridState {}
    return filter_sum_u32_stateful(ctx, kern, vals, thresh, cfg, st)
}

// Load reusable compiled pipeline once for repeated `filter_sum_u32_with_kernel` calls (packed 3->1 readback).
fn load_filter_sum_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_hybrid_filter_sum_packed_u32)
    return gpu::load_bundle(ctx, bdl, "k_hybrid_filter_sum_packed_u32")
}

// Pure-Goose Hybrid CPU+GPU Filter+Sum over flat `vals: const u32[:]` in 2,048-row morsels.
// Runs identically on CUDA, Vulkan (Intel UHD 630 UMA + GTX 1050 Ti), or CpuEmu (50 ns bypass).
fn filter_sum_u32(ctx: const gpu::DeviceContext&, gpu_ok: bool,
                  vals: const u32[:], thresh: u32,
                  cfg: HybridConfig = HybridConfig {}) -> FilterSumResult {
    let t_all0 = clock_ns()
    let morsel_rows: i64 = gfork_columns::RG_ROWS
    let n = vals.len
    if n <= 0 { return FilterSumResult {} }
    let m_total = (n + morsel_rows - 1) / morsel_rows
    let min_m = if gpu::memory_tier(ctx) == gpu::MemoryTier.Discrete {
        cfg.min_gpu_morsels_disc
    } else {
        cfg.min_gpu_morsels_uma
    }
    if !gpu_ok || gpu::backend(ctx) == gpu::Backend.CpuEmu ||
       (!cfg.force_hybrid && (cfg.is_oltp || n < MIN_GPU_ANALYTICAL_ROWS || m_total < min_m)) {
        var res = FilterSumResult {}
        res.stats.total_morsels = m_total
        res.stats.bypassed = true
        let c0 = clock_ns()
        let s, h = cpu_eval_morsels_u32(vals, thresh, 0, m_total, morsel_rows)
        res.stats.cpu_ms = (clock_ns() - c0) / 1e6
        res.stats.cpu_morsels = m_total
        res.stats.total_ms = (clock_ns() - t_all0) / 1e6
        res.sum = s
        res.hits = h
        return res
    }
    let kern, kok = load_filter_sum_kernel(ctx)
    if !kok {
        gpu::unload(kern)
        var res = FilterSumResult {}
        res.stats.total_morsels = m_total
        res.stats.bypassed = true
        let c0 = clock_ns()
        let s, h = cpu_eval_morsels_u32(vals, thresh, 0, m_total, morsel_rows)
        res.stats.cpu_ms = (clock_ns() - c0) / 1e6
        res.stats.cpu_morsels = m_total
        res.stats.total_ms = (clock_ns() - t_all0) / 1e6
        res.sum = s
        res.hits = h
        return res
    }
    let res = filter_sum_u32_with_kernel(ctx, kern, vals, thresh, cfg)
    gpu::unload(kern)
    return res
}

// Static multi-GPU sharding: splits `vals` cleanly across two GPU contexts (e.g. Intel UHD 630 UMA
// + GTX 1050 Ti discrete, weighted by `split_pct_a` in 1..99), submits both asynchronously in parallel,
// and folds with Z3 `@monoid(0)` `gfork_columns::agg_add_u64`.
fn dual_gpu_filter_sum_u32(ctx_a: const gpu::DeviceContext&, ctx_b: const gpu::DeviceContext&,
                           vals: const u32[:], thresh: u32, split_pct_a: i64 = 25) -> u64, u64, f64 {
    let t0 = clock_ns()
    let n = vals.len
    if n <= 0 { return 0, 0, 0.0 }
    if gpu::backend(ctx_a) == gpu::Backend.CpuEmu || gpu::backend(ctx_b) == gpu::Backend.CpuEmu {
        let nm = (n + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS
        let cs, ch = cpu_eval_morsels_u32(vals, thresh, 0, nm, gfork_columns::RG_ROWS)
        return cs, ch, (clock_ns() - t0) / 1e6
    }
    var pct = split_pct_a
    if pct < 1 { pct = 1 }
    if pct > 99 { pct = 99 }
    let n_a = (n / 100) * pct + ((n % 100) * pct) / 100
    let n_b = n - n_a
    assert(n_a <= 0xffffffff && n_b <= 0xffffffff)
    let bdl = gpu_bundle(k_hybrid_filter_sum_packed_u32)
    let ka, oka = gpu::load_bundle(ctx_a, bdl, "k_hybrid_filter_sum_packed_u32")
    let kb, okb = gpu::load_bundle(ctx_b, bdl, "k_hybrid_filter_sum_packed_u32")
    if !oka || !okb {
        gpu::unload(ka); gpu::unload(kb)
        let nm = (n + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS
        let cs, ch = cpu_eval_morsels_u32(vals, thresh, 0, nm, gfork_columns::RG_ROWS)
        return cs, ch, (clock_ns() - t0) / 1e6
    }

    let raw_ba = gpu::grid_1d(n_a as u32, 256)
    let raw_bb = gpu::grid_1d(n_b as u32, 256)
    let blks_a: u32 = if raw_ba > 256 { 256 } else { raw_ba }
    let blks_b: u32 = if raw_bb > 256 { 256 } else { raw_bb }
    let in_a, o1 = gpu::alloc_shared<u32>(ctx_a, if n_a > 0 { n_a } else { 1 })
    let lhc_a, o2 = gpu::alloc_shared<u32>(ctx_a, 4)
    let in_b, o3 = gpu::alloc_shared<u32>(ctx_b, if n_b > 0 { n_b } else { 1 })
    let lhc_b, o4 = gpu::alloc_shared<u32>(ctx_b, 4)
    if !(o1 && o2 && o3 && o4) {
        gpu::free<u32>(in_a); gpu::free<u32>(lhc_a)
        gpu::free<u32>(in_b); gpu::free<u32>(lhc_b)
        gpu::unload(ka); gpu::unload(kb)
        let nm = (n + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS
        let cs, ch = cpu_eval_morsels_u32(vals, thresh, 0, nm, gfork_columns::RG_ROWS)
        return cs, ch, (clock_ns() - t0) / 1e6
    }

    if n_a > 0 { gpu::upload_slice<u32>(ctx_a, in_a, vals[0..n_a]); gpu::memset_u32<u32>(ctx_a, lhc_a, 0) }
    if n_b > 0 { gpu::upload_slice<u32>(ctx_b, in_b, vals[n_a..n]); gpu::memset_u32<u32>(ctx_b, lhc_b, 0) }

    var pa = gpu::begin_compute(ctx_a)
    if n_a > 0 {
        let aa: u64[6] = [
            gpu::buf_ptr<u32>(in_a), gpu::arg_u32(n_a as u32), gpu::arg_u32(thresh),
            gpu::buf_ptr<u32>(lhc_a), gpu::arg_u32(4), gpu::arg_u32(blks_a),
        ]
        gpu::dispatch(pa, ka, blks_a, 1, 1, 256, 1, 1, 0, aa[..])
    }
    let pca = gpu::submit_compute(pa)

    var pb = gpu::begin_compute(ctx_b)
    if n_b > 0 {
        let ab: u64[6] = [
            gpu::buf_ptr<u32>(in_b), gpu::arg_u32(n_b as u32), gpu::arg_u32(thresh),
            gpu::buf_ptr<u32>(lhc_b), gpu::arg_u32(4), gpu::arg_u32(blks_b),
        ]
        gpu::dispatch(pb, kb, blks_b, 1, 1, 256, 1, 1, 0, ab[..])
    }
    let pcb = gpu::submit_compute(pb)

    let sta, _ = gpu::try_await_compute(pca, 1500)
    let stb, _ = gpu::try_await_compute(pcb, 1500)

    var sum: u64 = 0
    var hits: u64 = 0
    if blks_a > 0 {
        if sta != gpu::DeviceStatus.Ok {
            let nm_a = (n_a + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS
            let cs, ch = cpu_eval_morsels_u32(vals[0..n_a], thresh, 0, nm_a, gfork_columns::RG_ROWS)
            sum = gfork_columns::agg_add_u64(sum, cs)
            hits = gfork_columns::agg_add_u64(hits, ch)
        } else {
            var rlhc: u32[4] = [0, 0, 0, 0]
            gpu::readback_u32s(ctx_a, lhc_a, rlhc[..])
            sum = gfork_columns::agg_add_u64(sum, ((rlhc[1] as u64) << 32) | rlhc[0])
            hits = gfork_columns::agg_add_u64(hits, rlhc[2])
        }
    }
    if blks_b > 0 {
        if stb != gpu::DeviceStatus.Ok {
            let nm_b = (n_b + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS
            let cs, ch = cpu_eval_morsels_u32(vals[n_a..n], thresh, 0, nm_b, gfork_columns::RG_ROWS)
            sum = gfork_columns::agg_add_u64(sum, cs)
            hits = gfork_columns::agg_add_u64(hits, ch)
        } else {
            var rlhc: u32[4] = [0, 0, 0, 0]
            gpu::readback_u32s(ctx_b, lhc_b, rlhc[..])
            sum = gfork_columns::agg_add_u64(sum, ((rlhc[1] as u64) << 32) | rlhc[0])
            hits = gfork_columns::agg_add_u64(hits, rlhc[2])
        }
    }

    gpu::free<u32>(in_a); gpu::free<u32>(lhc_a)
    gpu::free<u32>(in_b); gpu::free<u32>(lhc_b)
    gpu::unload(ka); gpu::unload(kb)
    return sum, hits, (clock_ns() - t0) / 1e6
}

// Pennycook, Sewall & Lee (P3HPC '16 / FGCS '19) harmonic-mean performance portability metric:
//   Phi(a, p, H) = |H| / sum_{i in H} (1 / e_i), collapsing to 0.0 if any platform has e_i <= 0.
pure fn pennycook_phi(effs: const f64[:]) -> f64 {
    if effs.len == 0 { return 0.0 }
    var inv_sum: f64 = 0.0
    for i in 0..effs.len {
        let e = effs[i]
        if !(e > 0.0) { return 0.0 }
        inv_sum += 1.0 / e
    }
    if !(inv_sum > 0.0) { return 0.0 }
    return effs.len / inv_sum
}

// ============================================================================
// Track 37C-Perf-3: Portable 32-Bit `gpu_bundle` Kernels + `GpuSharedRo<T>`
// Drivers for `GforkRecords`, `GforkColumns`, and `GforkKV`
// ============================================================================

const SCORE_MISS_F32: f32 = -3.4e38;
const PROBE_MISS_U32: u32 = 0xFFFFFFFF;
const PROBE_OVERFLOW_U32: u32 = 0xFFFFFFFE;
const MAX_DIRECT_GRID_ELEMS: i64 = 65535 * 256;

// 1. Portable Fused Filter + `fma.rn.f32` Linear Score Kernel (`GforkRecords` & `GforkColumns`).
//    Tags are packed 4x `u8` per `u32` (4x bandwidth win, 100% Vulkan 32-bit + CUDA + CpuEmu safe!).
#gpu::kernel(256)
fn k_hybrid_fma_score_f32(f0: const f32[:], f1: const f32[:], f2: const f32[:],
                          packed_tags: const u32[:],
                          want_tag: u32, min_f0: f32,
                          w0: f32, w1: f32, w2: f32, bias: f32,
                          out_scores: f32[:]) {
    let i = gpu::gid_x()
    if i < f0.len && i < f1.len && i < f2.len && i < out_scores.len && (i >> 2) < packed_tags.len {
        let word = packed_tags[i >> 2]
        let shift = (i & 3) * 8
        let tag = (word >> shift) & 255
        let v0 = f0[i]
        if tag == want_tag && v0 >= min_f0 {
            let s0 = v0 * w0 + bias
            let s1 = f1[i] * w1 + s0
            let sc = f2[i] * w2 + s1
            // Sanitize NaN / sub-sentinel so `argtopk_desc`'s min-heap is never frozen by NaN!
            out_scores[i] = if sc > -3.0e38 { sc } else { -3.4e38 }
        } else {
            out_scores[i] = -3.4e38
        }
    }
}

// 2. Portable Workgroup `SharedTile<u32, 128>` (512 B = 4096-bit) Dictionary Bitmask Filter (`GforkColumns`).
#gpu::kernel(256)
fn k_hybrid_dict_mask_filter_u32(codes: const u32[:], dict_mask: const u32[:],
                                 dict_count: u32, blk_cnt: distinct u32[:]) {
    let i = gpu::gid_x()
    let tid = gpu::tid_x()
    let bid = gpu::bid_x()
    var sm_mask: gpu::SharedTile<u32, 128> = gpu::SharedTile<u32, 128> { data: [0; 128] }
    var sm_cnt:  gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    if tid < 128 {
        sm_mask.data[tid] = if tid < dict_mask.len { dict_mask[tid] } else { 0 }
    }
    gpu::workgroup_barrier()
    let nblks = blk_cnt.len as! u32
    var acc: u32 = 0
    if nblks > 0 && nblks <= 0x00ffffff {
        let gstride = nblks * 256
        var idx = i
        while idx < codes.len {
            let c = codes[idx]
            if c < dict_count && c < 4096 {
                let w = sm_mask.data[c >> 5]
                if ((w >> (c & 31)) & 1) != 0 { acc += 1 }
            }
            if codes.len - idx <= gstride { break }
            idx += gstride
        }
    }
    sm_cnt.data[tid] = acc
    gpu::workgroup_barrier()
    var s: u32 = 128
    while s > 0 {
        var next_v: u32 = 0
        if tid < s && tid + s < 256 { next_v = sm_cnt.data[tid] + sm_cnt.data[tid + s] }
        gpu::workgroup_barrier()
        if tid < s { sm_cnt.data[tid] = next_v }
        gpu::workgroup_barrier()
        s >>= 1
    }
    if tid == 0 {
        if bid < blk_cnt.len { blk_cnt[bid] = sm_cnt.data[0] }
    }
}

// 3. Portable Packed 4x`i8` (`const u32[:]`) Quantized Column Scan (4x VRAM bandwidth win!).
#gpu::kernel(256)
fn k_hybrid_quant_scan_u32(packed_q: const u32[:], w_packed: u32, min_dot: i32, blk_cnt: distinct u32[:]) {
    let i = gpu::gid_x()
    let tid = gpu::tid_x()
    let bid = gpu::bid_x()
    var sm_cnt: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    let w0: i32 = ((w_packed << 24) as! i32) >> 24
    let w1: i32 = ((w_packed << 16) as! i32) >> 24
    let w2: i32 = ((w_packed << 8) as! i32) >> 24
    let w3: i32 = (w_packed as! i32) >> 24
    let nblks = blk_cnt.len as! u32
    var acc: u32 = 0
    if nblks > 0 && nblks <= 0x00ffffff {
        let gstride = nblks * 256
        var idx = i
        while idx < packed_q.len {
            let q = packed_q[idx]
            let q0: i32 = ((q << 24) as! i32) >> 24
            let q1: i32 = ((q << 16) as! i32) >> 24
            let q2: i32 = ((q << 8) as! i32) >> 24
            let q3: i32 = (q as! i32) >> 24
            let dot = q0 * w0 + q1 * w1 + q2 * w2 + q3 * w3
            if dot >= min_dot { acc += 1 }
            if packed_q.len - idx <= gstride { break }
            idx += gstride
        }
    }
    sm_cnt.data[tid] = acc
    gpu::workgroup_barrier()
    var s: u32 = 128
    while s > 0 {
        var next_v: u32 = 0
        if tid < s && tid + s < 256 { next_v = sm_cnt.data[tid] + sm_cnt.data[tid + s] }
        gpu::workgroup_barrier()
        if tid < s { sm_cnt.data[tid] = next_v }
        gpu::workgroup_barrier()
        s >>= 1
    }
    if tid == 0 {
        if bid < blk_cnt.len { blk_cnt[bid] = sm_cnt.data[0] }
    }
}

// 4. Portable Split-32-Bit Bulk Hash Probe (`GforkKV` analytical `mget_bulk_gpu`, 0 `u64[:]` on Vulkan!).
//    Probes `(tab_hi, tab_lo)` linearly for `(q_hi[i], q_lo[i])` returning candidate `tab_ent` (CPU verifies key!).
//    Returns `PROBE_MISS_U32` (0xFFFFFFFF) ONLY on a proven empty slot `(0, 0)`, and `PROBE_OVERFLOW_U32`
//    (0xFFFFFFFE) if probe cap (64) is reached without seeing empty so CPU performs exact full-chain probe!
#gpu::kernel(256)
fn k_hybrid_hash_probe_u32(tab_hi: const u32[:], tab_lo: const u32[:], tab_ent: const u32[:],
                           mask: u32, q_hi: const u32[:], q_lo: const u32[:],
                           out_ent: distinct u32[:]) {
    let i = gpu::gid_x()
    if i < q_lo.len && i < q_hi.len && i < out_ent.len {
        let target_hi = q_hi[i]
        let target_lo = q_lo[i]
        var slot = target_lo & mask
        var hit: u32 = 0xFFFFFFFE
        var probes: u32 = 0
        let max_probes = if mask < 64 { mask + 1 } else { 64 }
        while probes < max_probes {
            if slot < tab_hi.len && slot < tab_lo.len && slot < tab_ent.len {
                let thi = tab_hi[slot]
                let tlo = tab_lo[slot]
                if thi == 0 && tlo == 0 {
                    hit = 0xFFFFFFFF
                    break
                }
                if thi == target_hi && tlo == target_lo {
                    hit = tab_ent[slot]
                    break
                }
            } else {
                break
            }
            slot = (slot + 1) & mask
            probes += 1
        }
        out_ent[i] = hit
    }
}

// ---- Phase 43B: Cached Kernel Loaders, SMEM Top-K (`<64 KB` PCIe Readback), & SMEM 4b LUT Top-M ----

fn load_fma_score_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_hybrid_fma_score_f32)
    return gpu::load_bundle(ctx, bdl, "k_hybrid_fma_score_f32")
}

fn load_dict_mask_filter_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_hybrid_dict_mask_filter_u32)
    return gpu::load_bundle(ctx, bdl, "k_hybrid_dict_mask_filter_u32")
}

fn load_quant_scan_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_hybrid_quant_scan_u32)
    return gpu::load_bundle(ctx, bdl, "k_hybrid_quant_scan_u32")
}

fn load_hash_probe_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_hybrid_hash_probe_u32)
    return gpu::load_bundle(ctx, bdl, "k_hybrid_hash_probe_u32")
}

// Portable workgroup SMEM Top-K kernel (`<= 256` blocks, `<= 32` candidates/block -> `<64 KB` PCIe readback!).
// Each thread keeps Top-2 `(sc0, id0)` + `(sc1, id1)` over grid-stride rows, runs in-SMEM descending
// bitonic-256 sort on `(sc0, id0)` (strictly `IK_TID_X` writes), emits block Top-`k_blk` via `warp_alloc_u32`,
// and writes `blk_max_sc1[bid]` so host certifies 100% mathematical exactness in 1 pass!
#gpu::kernel(256)
fn k_hybrid_fma_score_topk_f32(f0: const f32[:], f1: const f32[:], f2: const f32[:],
                               tags_u32: const u32[:], want_tag: u32, min_f0: f32,
                               w0: f32, w1: f32, w2: f32, bias: f32, k_blk: u32, nblks: u32,
                               out_scores: distinct f32[:], out_rows: distinct u32[:],
                               out_cnt: distinct u32[:], blk_max_sc1: distinct f32[:]) {
    let tid = gpu::tid_x()
    let bid = gpu::bid_x()
    let n = f0.len as! u32
    var s_sc: gpu::SharedTile<f32, 256> = gpu::SharedTile<f32, 256> { data: [SCORE_MISS_F32; 256] }
    var s_id: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_c1: gpu::SharedTile<f32, 256> = gpu::SharedTile<f32, 256> { data: [SCORE_MISS_F32; 256] }

    var sc0: f32 = SCORE_MISS_F32
    var id0: u32 = 0
    var sc1: f32 = SCORE_MISS_F32
    if nblks > 0 && nblks <= 0x00ffffff {
        let gstride = nblks * 256
        var idx = gpu::gid_x()
        while idx < n && idx < f0.len && idx < f1.len && idx < f2.len {
            let tw_idx = idx >> 2
            if tw_idx < tags_u32.len {
                let tag = (tags_u32[tw_idx] >> ((idx & 3) * 8)) & 255
                let v0 = f0[idx]
                if tag == want_tag && v0 >= min_f0 {
                    let s0 = v0 * w0 + bias
                    let s1 = f1[idx] * w1 + s0
                    let sc = f2[idx] * w2 + s1
                    if sc > -3.0e38 {
                        if sc > sc0 || (sc == sc0 && idx < id0) {
                            sc1 = sc0
                            sc0 = sc
                            id0 = idx
                        } else if sc > sc1 {
                            sc1 = sc
                        }
                    }
                }
            }
            idx += gstride
        }
    }
    if tid < 256 {
        s_sc.data[tid] = sc0
        s_id.data[tid] = id0
        s_c1.data[tid] = sc1
    }
    gpu::workgroup_barrier()

    // In-SMEM bitonic-256 sort descending by `(score desc, row asc)` (strictly `IK_TID_X` writes).
    var klen: u32 = 2
    while klen <= 256 {
        var j: u32 = klen >> 1
        while j > 0 {
            let ixj = tid ^ j
            var take_other = false
            var ot_s: f32 = SCORE_MISS_F32
            var ot_i: u32 = 0
            if tid < 256 && ixj < 256 {
                let asc = (tid & klen) != 0
                let my_s = s_sc.data[tid]
                let my_i = s_id.data[tid]
                ot_s = s_sc.data[ixj]
                ot_i = s_id.data[ixj]
                let my_better = (my_s > ot_s) || (my_s == ot_s && my_i < ot_i)
                take_other = if ixj > tid {
                    if asc { my_better } else { !my_better }
                } else {
                    if asc { !my_better } else { my_better }
                }
            }
            gpu::workgroup_barrier()
            if take_other && tid < 256 {
                s_sc.data[tid] = ot_s
                s_id.data[tid] = ot_i
            }
            gpu::workgroup_barrier()
            j = j >> 1
        }
        klen = klen << 1
    }

    // Reduce `sc1` max per block into `blk_max_sc1[bid]` for host exactness certification.
    var st_r: u32 = 128
    while st_r > 0 {
        var cur: f32 = SCORE_MISS_F32
        let p_r = tid + st_r
        if tid < 256 {
            cur = s_c1.data[tid]
            if tid < st_r && p_r < 256 {
                let oth = s_c1.data[p_r]
                if oth > cur { cur = oth }
            }
        }
        gpu::workgroup_barrier()
        if tid < 256 { s_c1.data[tid] = cur }
        gpu::workgroup_barrier()
        st_r = st_r >> 1
    }
    if tid == 0 {
        if bid < blk_max_sc1.len {
            blk_max_sc1[bid] = s_c1.data[0]
        }
    }
    let active = tid < 256 && tid < k_blk && s_sc.data[tid] > -3.0e38
    if out_cnt.len > 0 {
        let slot = gpu::warp_alloc_u32(out_cnt, 0, active)
        if active && tid < 256 && slot < out_scores.len && slot < out_rows.len {
            out_scores[slot] = s_sc.data[tid]
            out_rows[slot] = s_id.data[tid]
        }
    }
}

fn load_fma_score_topk_smem_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_hybrid_fma_score_topk_f32)
    return gpu::load_bundle(ctx, bdl, "k_hybrid_fma_score_topk_f32")
}

// Portable workgroup SMEM 4-bit RaBitQ LUT Top-M kernel (`GforkSearch` `>= 1M` resident vecs, `<64 KB` PCIe readback!).
// Stages `lut_u32` in 1 KiB `SharedTile<u32, 256>` tiles (256 dims/tile, supports arbitrary `dim in 64..4096`),
// computes exact RaBitQ L2 distance, skips ACL-masked docs, and returns certified Top-M via SMEM bitonic-256!
#gpu::kernel(256)
fn k_hybrid_lut4_topm_f32(codes_u32: const u32[:], f_add: const f32[:], f_rescale: const f32[:],
                          pop_cnt: const u32[:], acl_bits: const u32[:], lut_u32: const u32[:],
                          n_vecs: u32, words_per_vec: u32, q_norm_sq: f32, q_sum_rot: f32,
                          vl: f32, delta: f32, m_blk: u32, nblks: u32,
                          out_scores: distinct f32[:], out_rows: distinct u32[:],
                          out_cnt: distinct u32[:], blk_max_sc1: distinct f32[:]) {
    let tid = gpu::tid_x()
    let bid = gpu::bid_x()
    var sm_lut: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_sc: gpu::SharedTile<f32, 256> = gpu::SharedTile<f32, 256> { data: [SCORE_MISS_F32; 256] }
    var s_id: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_c1: gpu::SharedTile<f32, 256> = gpu::SharedTile<f32, 256> { data: [SCORE_MISS_F32; 256] }

    var sc0: f32 = SCORE_MISS_F32
    var id0: u32 = 0
    var sc1: f32 = SCORE_MISS_F32
    let use_acl = acl_bits.len > 0
    let total_lut_words = words_per_vec * 32 // 8 nibbles/word * 4 u32 LUT words/nibble
    if nblks > 0 && nblks <= 0x00ffffff && words_per_vec > 0 {
        let gstride = nblks * 256
        // Process in grid-stride waves so every thread participates symmetrically in SMEM LUT tile loads!
        var base_v: u32 = bid * 256
        while base_v < n_vecs {
            let v = base_v + tid
            var allowed = v < n_vecs && v < f_add.len && v < f_rescale.len && v < pop_cnt.len
            if allowed && use_acl {
                let aw = v >> 5
                allowed = aw < acl_bits.len && ((acl_bits[aw] >> (v & 31)) & 1) != 0
            }
            var acc: u32 = 0
            var tile_base: u32 = 0
            while tile_base < total_lut_words {
                let li = tile_base + tid
                if tid < 256 { sm_lut.data[tid] = if li < lut_u32.len { lut_u32[li] } else { 0 } }
                gpu::workgroup_barrier()
                if allowed {
                    let w_start = tile_base >> 5
                    let w_end0 = w_start + 8
                    let w_end = if w_end0 < words_per_vec { w_end0 } else { words_per_vec }
                    var w = w_start
                    while w < w_end {
                        let cidx = v * words_per_vec + w
                        if cidx < codes_u32.len {
                            let cw = codes_u32[cidx]
                            let local_w = w - w_start
                            var nb: u32 = 0
                            while nb < 8 {
                                let nib = (cw >> (nb * 4)) & 15
                                let sm_i = (local_w * 8 + nb) * 4 + (nib >> 2)
                                if sm_i < 256 {
                                    let lut_w = sm_lut.data[sm_i]
                                    acc += (lut_w >> ((nib & 3) * 8)) & 255
                                }
                                nb += 1
                            }
                        }
                        w += 1
                    }
                }
                gpu::workgroup_barrier()
                tile_base += 256
            }
            if allowed {
                let sum_pos = vl * (pop_cnt[v] as f32) + delta * (acc as f32)
                let sdot = 2.0 * sum_pos - q_sum_rot
                let d2_raw = f_add[v] + q_norm_sq - 2.0 * f_rescale[v] * sdot
                let d2 = if d2_raw > 0.0 { d2_raw } else { 0.0 }
                let sc = -d2 // maximize `-d2` == minimize L2^2 distance
                if sc > -3.0e38 {
                    if sc > sc0 || (sc == sc0 && v < id0) {
                        sc1 = sc0; sc0 = sc; id0 = v
                    } else if sc > sc1 {
                        sc1 = sc
                    }
                }
            }
            base_v += gstride
        }
    }
    if tid < 256 {
        s_sc.data[tid] = sc0
        s_id.data[tid] = id0
        s_c1.data[tid] = sc1
    }
    gpu::workgroup_barrier()

    var klen: u32 = 2
    while klen <= 256 {
        var j: u32 = klen >> 1
        while j > 0 {
            let ixj = tid ^ j
            var take_other = false
            var ot_s: f32 = SCORE_MISS_F32
            var ot_i: u32 = 0
            if tid < 256 && ixj < 256 {
                let asc = (tid & klen) != 0
                let my_s = s_sc.data[tid]
                let my_i = s_id.data[tid]
                ot_s = s_sc.data[ixj]
                ot_i = s_id.data[ixj]
                let my_better = (my_s > ot_s) || (my_s == ot_s && my_i < ot_i)
                take_other = if ixj > tid {
                    if asc { my_better } else { !my_better }
                } else {
                    if asc { !my_better } else { my_better }
                }
            }
            gpu::workgroup_barrier()
            if take_other && tid < 256 { s_sc.data[tid] = ot_s; s_id.data[tid] = ot_i }
            gpu::workgroup_barrier()
            j = j >> 1
        }
        klen = klen << 1
    }
    var st_r: u32 = 128
    while st_r > 0 {
        var cur: f32 = SCORE_MISS_F32
        let p_r = tid + st_r
        if tid < 256 {
            cur = s_c1.data[tid]
            if tid < st_r && p_r < 256 {
                let oth = s_c1.data[p_r]
                if oth > cur { cur = oth }
            }
        }
        gpu::workgroup_barrier()
        if tid < 256 { s_c1.data[tid] = cur }
        gpu::workgroup_barrier()
        st_r = st_r >> 1
    }
    if tid == 0 {
        if bid < blk_max_sc1.len { blk_max_sc1[bid] = s_c1.data[0] }
    }
    let active = tid < 256 && tid < m_blk && s_sc.data[tid] > -3.0e38
    if out_cnt.len > 0 {
        let slot = gpu::warp_alloc_u32(out_cnt, 0, active)
        if active && tid < 256 && slot < out_scores.len && slot < out_rows.len {
            out_scores[slot] = s_sc.data[tid]
            out_rows[slot] = s_id.data[tid]
        }
    }
}

fn load_lut4_topm_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_hybrid_lut4_topm_f32)
    return gpu::load_bundle(ctx, bdl, "k_hybrid_lut4_topm_f32")
}

// Cached-kernel Host driver: GPU/CPU Hybrid Fused Filter + `fma.rn.f32` Score + Top-K (`CP-018` EWMA recorded!).
fn filter_score_topk_with_kernel(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&, kern_ok: bool,
                                 f0_ro: const gpu::GpuSharedRo<f32>&, f1_ro: const gpu::GpuSharedRo<f32>&,
                                 f2_ro: const gpu::GpuSharedRo<f32>&, tags_ro: const gpu::GpuSharedRo<u32>&,
                                 f0_cpu: const f32[:], f1_cpu: const f32[:], f2_cpu: const f32[:], tags_cpu: const u32[:],
                                 want_tag: u8, min_f0: f32,
                                 w0: f32, w1: f32, w2: f32, bias: f32,
                                 k: i64, cfg: HybridConfig, st: HybridState&,
                                 out_rows: i64[>..]&, out_scores: f32[>..]&) -> bool {
    out_rows.clear()
    out_scores.clear()
    let n = f0_cpu.len
    let need_tags = (n + 3) >> 2
    if n <= 0 || k <= 0 || f1_cpu.len != n || f2_cpu.len != n || tags_cpu.len < need_tags { return false }
    let use_gpu = kern_ok && n <= MAX_DIRECT_GRID_ELEMS &&
                  hybrid_try_gpu(ctx, n, gfork_columns::RG_ROWS, cfg, st) &&
                  gpu::shared_ro_len<f32>(f0_ro) == n &&
                  gpu::shared_ro_len<f32>(f1_ro) == n &&
                  gpu::shared_ro_len<f32>(f2_ro) == n &&
                  gpu::shared_ro_len<u32>(tags_ro) >= need_tags
    var scores: f32[>..] = []
    scores.resize(n, SCORE_MISS_F32)
    var ran_gpu = false
    if use_gpu {
        let t0 = clock_ns()
        let d_out, dok = gpu::alloc_shared<f32>(ctx, n)
        if dok {
            let nblks = gpu::grid_1d(n as! u32, 256)
            var pass = gpu::begin_compute(ctx)
            let kargs: u64[16] = [
                gpu::shared_ro_ptr<f32>(f0_ro), gpu::arg_u32(n as! u32),
                gpu::shared_ro_ptr<f32>(f1_ro), gpu::arg_u32(n as! u32),
                gpu::shared_ro_ptr<f32>(f2_ro), gpu::arg_u32(n as! u32),
                gpu::shared_ro_ptr<u32>(tags_ro), gpu::arg_u32(need_tags as! u32),
                gpu::arg_u32(want_tag), gpu::arg_f32(min_f0),
                gpu::arg_f32(w0), gpu::arg_f32(w1), gpu::arg_f32(w2), gpu::arg_f32(bias),
                gpu::buf_ptr<f32>(d_out), gpu::arg_u32(n as! u32),
            ]
            gpu::dispatch(pass, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
            let pc = gpu::submit_compute(pass)
            let gstat, _ = gpu::try_await_compute(pc, cfg.timeout_ms)
            if gstat == gpu::DeviceStatus.Ok {
                gpu::readback_f32s(ctx, d_out, scores[..])
                ran_gpu = true
                hybrid_record_throughput(st, true, n, clock_ns() - t0, cfg)
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<f32>(d_out)
    }
    if !ran_gpu {
        let t0 = clock_ns()
        for i in 0..n {
            let tag = ((tags_cpu[i >> 2] >> (((i & 3) * 8) as! u32)) & 255) as! u8
            if tag == want_tag && f0_cpu[i] >= min_f0 {
                let s0 = mul_add(f0_cpu[i], w0, bias)
                let s1 = mul_add(f1_cpu[i], w1, s0)
                let sc = mul_add(f2_cpu[i], w2, s1)
                scores[i] = if sc > -3.0e38 { sc } else { SCORE_MISS_F32 }
            }
        }
        hybrid_record_throughput(st, false, n, clock_ns() - t0, cfg)
    }
    var top_idx: i64[>..] = []
    sort_simd::argtopk_desc(scores[..], min(k, n), top_idx)
    for idx in top_idx {
        if !(scores[idx] > -3.0e38) { break }
        out_rows.push(idx)
        out_scores.push(scores[idx])
    }
    st.calls += 1
    return ran_gpu
}

// Host driver: GPU/CPU Hybrid Fused Filter + `fma.rn.f32` Score + Top-K over zero-copy `GpuSharedRo` slabs.
fn filter_score_topk_gpu(ctx: const gpu::DeviceContext&,
                         f0_ro: const gpu::GpuSharedRo<f32>&, f1_ro: const gpu::GpuSharedRo<f32>&,
                         f2_ro: const gpu::GpuSharedRo<f32>&, tags_ro: const gpu::GpuSharedRo<u32>&,
                         f0_cpu: const f32[:], f1_cpu: const f32[:], f2_cpu: const f32[:], tags_cpu: const u32[:],
                         want_tag: u8, min_f0: f32,
                         w0: f32, w1: f32, w2: f32, bias: f32,
                         k: i64, cfg: HybridConfig, st: HybridState&,
                         out_rows: i64[>..]&, out_scores: f32[>..]&) -> bool {
    let kern, kok = load_fma_score_kernel(ctx)
    let ran = filter_score_topk_with_kernel(ctx, kern, kok, f0_ro, f1_ro, f2_ro, tags_ro,
                                            f0_cpu, f1_cpu, f2_cpu, tags_cpu,
                                            want_tag, min_f0, w0, w1, w2, bias, k, cfg, st, out_rows, out_scores)
    gpu::unload(kern)
    return ran
}

// Exact deterministic `(score desc, row asc)` top-k selector across all GPU workgroup candidates
// (immune to nondeterministic `warp_alloc_u32` block append order when scores tie at the k-th boundary!).
fn select_topk_desc_tiebreak(h_sc: const f32[:], h_rw: const u32[:], k: i64, out_idx: i64[>..]&) {
    out_idx.clear()
    if k <= 0 || h_sc.len == 0 || h_rw.len < h_sc.len { return }
    for i in 0..h_sc.len {
        let sc = h_sc[i]
        if !(sc > -3.0e38) { continue }
        let rw = h_rw[i]
        let cur_n = out_idx.len
        if cur_n == k {
            let last = out_idx[k - 1]
            let lsc = h_sc[last]
            if sc < lsc || (sc == lsc && rw >= h_rw[last]) { continue }
            out_idx[k - 1] = i
        } else {
            out_idx.push(i)
        }
        var p = out_idx.len - 1
        while p > 0 {
            let prev = out_idx[p - 1]
            let psc = h_sc[prev]
            if sc > psc || (sc == psc && rw < h_rw[prev]) {
                out_idx[p] = prev
                out_idx[p - 1] = i
                p -= 1
            } else {
                break
            }
        }
    }
}

// SMEM Top-K Driver (`<64 KB` PCIe readback, exactness-certified via `blk_max_sc1`, cached kernel!).
fn filter_score_topk_smem_with_kernel(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&, kern_ok: bool,
                                      f0_ro: const gpu::GpuSharedRo<f32>&, f1_ro: const gpu::GpuSharedRo<f32>&,
                                      f2_ro: const gpu::GpuSharedRo<f32>&, tags_ro: const gpu::GpuSharedRo<u32>&,
                                      f0_cpu: const f32[:], f1_cpu: const f32[:], f2_cpu: const f32[:], tags_cpu: const u32[:],
                                      want_tag: u8, min_f0: f32,
                                      w0: f32, w1: f32, w2: f32, bias: f32,
                                      k: i64, cfg: HybridConfig, st: HybridState&,
                                      out_rows: i64[>..]&, out_scores: f32[>..]&) -> bool {
    out_rows.clear()
    out_scores.clear()
    let n = f0_cpu.len
    let need_tags = (n + 3) >> 2
    if n <= 0 || k <= 0 || f1_cpu.len != n || f2_cpu.len != n || tags_cpu.len < need_tags { return false }
    let use_gpu = kern_ok && k <= 32 && n <= MAX_DIRECT_GRID_ELEMS &&
                  hybrid_try_gpu(ctx, n, gfork_columns::RG_ROWS, cfg, st) &&
                  gpu::shared_ro_len<f32>(f0_ro) == n &&
                  gpu::shared_ro_len<f32>(f1_ro) == n &&
                  gpu::shared_ro_len<f32>(f2_ro) == n &&
                  gpu::shared_ro_len<u32>(tags_ro) >= need_tags
    if use_gpu {
        let t0 = clock_ns()
        let raw_nb = gpu::grid_1d(n as! u32, 256)
        let nblks: u32 = if raw_nb > 256 { 256 } else { raw_nb }
        let k_blk: u32 = min(k, 32) as! u32
        let max_cands: i64 = (nblks as i64) * k_blk
        let d_sc, ok1 = gpu::alloc_shared<f32>(ctx, max_cands)
        let d_rw, ok2 = gpu::alloc_shared<u32>(ctx, max_cands)
        let d_cn, ok3 = gpu::alloc_shared<u32>(ctx, 1)
        let d_c1, ok4 = gpu::alloc_shared<f32>(ctx, nblks)
        var exact_ok = false
        if ok1 && ok2 && ok3 && ok4 {
            let z1: u32[1] = [0]
            gpu::upload_slice<u32>(ctx, d_cn, z1[..])
            var pass = gpu::begin_compute(ctx)
            let kargs: u64[24] = [
                gpu::shared_ro_ptr<f32>(f0_ro), gpu::arg_u32(n as! u32),
                gpu::shared_ro_ptr<f32>(f1_ro), gpu::arg_u32(n as! u32),
                gpu::shared_ro_ptr<f32>(f2_ro), gpu::arg_u32(n as! u32),
                gpu::shared_ro_ptr<u32>(tags_ro), gpu::arg_u32(need_tags as! u32),
                gpu::arg_u32(want_tag), gpu::arg_f32(min_f0),
                gpu::arg_f32(w0), gpu::arg_f32(w1), gpu::arg_f32(w2), gpu::arg_f32(bias),
                gpu::arg_u32(k_blk), gpu::arg_u32(nblks),
                gpu::buf_ptr<f32>(d_sc), gpu::arg_u32(max_cands as! u32),
                gpu::buf_ptr<u32>(d_rw), gpu::arg_u32(max_cands as! u32),
                gpu::buf_ptr<u32>(d_cn), gpu::arg_u32(1),
                gpu::buf_ptr<f32>(d_c1), gpu::arg_u32(nblks),
            ]
            gpu::dispatch(pass, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
            let pc = gpu::submit_compute(pass)
            let gstat, _ = gpu::try_await_compute(pc, cfg.timeout_ms)
            if gstat == gpu::DeviceStatus.Ok {
                var h_cn: u32[1] = [0]
                gpu::readback_u32s(ctx, d_cn, h_cn[..])
                let got = min(h_cn[0] as i64, max_cands)
                var h_c1: f32[>..] = []
                h_c1.resize(nblks as i64, SCORE_MISS_F32)
                gpu::readback_f32s(ctx, d_c1, h_c1[..])
                var max_sc1: f32 = SCORE_MISS_F32
                for b in 0..(nblks as i64) { if h_c1[b] > max_sc1 { max_sc1 = h_c1[b] } }
                var h_sc: f32[>..] = []
                var h_rw: u32[>..] = []
                if got > 0 {
                    h_sc.resize(got, SCORE_MISS_F32)
                    h_rw.resize(got, 0)
                    gpu::readback_f32s(ctx, d_sc, h_sc[..])
                    gpu::readback_u32s(ctx, d_rw, h_rw[..])
                    var top_i: i64[>..] = []
                    select_topk_desc_tiebreak(h_sc[..], h_rw[..], k, top_i)
                    let kth = if top_i.len >= k { h_sc[top_i[k - 1]] } else { SCORE_MISS_F32 }
                    if max_sc1 < kth || (got < k && !(max_sc1 > -3.0e38)) {
                        for ti in top_i {
                            if !(h_sc[ti] > -3.0e38) { break }
                            out_rows.push(h_rw[ti])
                            out_scores.push(h_sc[ti])
                        }
                        exact_ok = true
                    }
                } else if !(max_sc1 > -3.0e38) {
                    exact_ok = true
                }
                if exact_ok { hybrid_record_throughput(st, true, n, clock_ns() - t0, cfg) }
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<f32>(d_sc); gpu::free<u32>(d_rw); gpu::free<u32>(d_cn); gpu::free<f32>(d_c1)
        if exact_ok { st.calls += 1; return true }
    }
    // Exact CPU fallback (also handles adversarial stride-collision where `max_sc1 >= kth`)
    let t0 = clock_ns()
    var scores: f32[>..] = []
    scores.resize(n, SCORE_MISS_F32)
    for i in 0..n {
        let tag = ((tags_cpu[i >> 2] >> (((i & 3) * 8) as! u32)) & 255) as! u8
        if tag == want_tag && f0_cpu[i] >= min_f0 {
            let s0 = f0_cpu[i] * w0 + bias
            let s1 = f1_cpu[i] * w1 + s0
            let sc = f2_cpu[i] * w2 + s1
            scores[i] = if sc > -3.0e38 { sc } else { SCORE_MISS_F32 }
        }
    }
    var top_idx: i64[>..] = []
    sort_simd::argtopk_desc(scores[..], min(k, n), top_idx)
    for idx in top_idx {
        if !(scores[idx] > -3.0e38) { break }
        out_rows.push(idx)
        out_scores.push(scores[idx])
    }
    hybrid_record_throughput(st, false, n, clock_ns() - t0, cfg)
    st.calls += 1
    return false
}

// Host driver: GPU/CPU Hybrid SMEM 4-bit RaBitQ LUT Top-M (`GforkSearch` `>= 1M` resident vecs, `<64 KB` readback!).
fn lut4_topm_gpu_with_kernel(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&, kern_ok: bool,
                             codes_ro: const gpu::GpuSharedRo<u32>&, f_add_ro: const gpu::GpuSharedRo<f32>&,
                             f_res_ro: const gpu::GpuSharedRo<f32>&, pop_ro: const gpu::GpuSharedRo<u32>&,
                             codes_cpu: const u32[:], f_add_cpu: const f32[:], f_res_cpu: const f32[:],
                             pop_cpu: const u32[:], acl_bits: const u32[:], lut_u32: const u32[:],
                             n_vecs: i64, words_per_vec: i64, q_norm_sq: f32, q_sum_rot: f32,
                             vl: f32, delta: f32, top_m: i64, cfg: HybridConfig, st: HybridState&,
                             out_rows: i64[>..]&, out_dists: f32[>..]&) -> bool {
    out_rows.clear()
    out_dists.clear()
    if n_vecs <= 0 || words_per_vec <= 0 || top_m <= 0 ||
       f_add_cpu.len < n_vecs || f_res_cpu.len < n_vecs || pop_cpu.len < n_vecs ||
       codes_cpu.len < n_vecs * words_per_vec || lut_u32.len < words_per_vec * 32 {
        return false
    }
    let use_gpu = kern_ok && top_m <= 32 && n_vecs <= MAX_DIRECT_GRID_ELEMS &&
                  words_per_vec <= 0xFFFFFFFF / n_vecs &&
                  hybrid_try_gpu(ctx, n_vecs, gfork_columns::RG_ROWS, cfg, st) &&
                  gpu::shared_ro_len<u32>(codes_ro) >= n_vecs * words_per_vec &&
                  gpu::shared_ro_len<f32>(f_add_ro) >= n_vecs &&
                  gpu::shared_ro_len<f32>(f_res_ro) >= n_vecs &&
                  gpu::shared_ro_len<u32>(pop_ro) >= n_vecs
    if use_gpu {
        let t0 = clock_ns()
        let raw_nb = gpu::grid_1d(n_vecs as! u32, 256)
        let nblks: u32 = if raw_nb > 256 { 256 } else { raw_nb }
        let m_blk: u32 = min(top_m, 32) as! u32
        let max_cands = (nblks as i64) * (m_blk as i64)
        let d_acl, ok0 = gpu::alloc_shared<u32>(ctx, max(acl_bits.len, 1))
        let d_lut, ok1 = gpu::alloc_shared<u32>(ctx, lut_u32.len)
        let d_sc,  ok2 = gpu::alloc_shared<f32>(ctx, max_cands)
        let d_rw,  ok3 = gpu::alloc_shared<u32>(ctx, max_cands)
        let d_cn,  ok4 = gpu::alloc_shared<u32>(ctx, 1)
        let d_c1,  ok5 = gpu::alloc_shared<f32>(ctx, nblks as i64)
        var exact_ok = false
        if ok0 && ok1 && ok2 && ok3 && ok4 && ok5 {
            if acl_bits.len > 0 { gpu::upload_slice<u32>(ctx, d_acl, acl_bits) }
            gpu::upload_slice<u32>(ctx, d_lut, lut_u32)
            let z1: u32[1] = [0]
            gpu::upload_slice<u32>(ctx, d_cn, z1[..])
            var pass = gpu::begin_compute(ctx)
            let kargs: u64[28] = [
                gpu::shared_ro_ptr<u32>(codes_ro), gpu::arg_u32((n_vecs * words_per_vec) as! u32),
                gpu::shared_ro_ptr<f32>(f_add_ro), gpu::arg_u32(n_vecs as! u32),
                gpu::shared_ro_ptr<f32>(f_res_ro), gpu::arg_u32(n_vecs as! u32),
                gpu::shared_ro_ptr<u32>(pop_ro),   gpu::arg_u32(n_vecs as! u32),
                gpu::buf_ptr<u32>(d_acl),          gpu::arg_u32(acl_bits.len as! u32),
                gpu::buf_ptr<u32>(d_lut),          gpu::arg_u32(lut_u32.len as! u32),
                gpu::arg_u32(n_vecs as! u32),      gpu::arg_u32(words_per_vec as! u32),
                gpu::arg_f32(q_norm_sq),           gpu::arg_f32(q_sum_rot),
                gpu::arg_f32(vl),                  gpu::arg_f32(delta),
                gpu::arg_u32(m_blk),               gpu::arg_u32(nblks),
                gpu::buf_ptr<f32>(d_sc),           gpu::arg_u32(max_cands as! u32),
                gpu::buf_ptr<u32>(d_rw),           gpu::arg_u32(max_cands as! u32),
                gpu::buf_ptr<u32>(d_cn),           gpu::arg_u32(1),
                gpu::buf_ptr<f32>(d_c1),           gpu::arg_u32(nblks),
            ]
            gpu::dispatch(pass, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
            let pc = gpu::submit_compute(pass)
            let gstat, _ = gpu::try_await_compute(pc, cfg.timeout_ms)
            if gstat == gpu::DeviceStatus.Ok {
                var h_cn: u32[1] = [0]
                gpu::readback_u32s(ctx, d_cn, h_cn[..])
                let got = min(h_cn[0] as i64, max_cands)
                var h_c1: f32[>..] = []
                h_c1.resize(nblks as i64, SCORE_MISS_F32)
                gpu::readback_f32s(ctx, d_c1, h_c1[..])
                var max_sc1: f32 = SCORE_MISS_F32
                for b in 0..(nblks as i64) { if h_c1[b] > max_sc1 { max_sc1 = h_c1[b] } }
                if got > 0 {
                    var h_sc: f32[>..] = []
                    var h_rw: u32[>..] = []
                    h_sc.resize(got, SCORE_MISS_F32)
                    h_rw.resize(got, 0)
                    gpu::readback_f32s(ctx, d_sc, h_sc[..])
                    gpu::readback_u32s(ctx, d_rw, h_rw[..])
                    var top_i: i64[>..] = []
                    select_topk_desc_tiebreak(h_sc[..], h_rw[..], top_m, top_i)
                    let kth = if top_i.len >= top_m { h_sc[top_i[top_m - 1]] } else { SCORE_MISS_F32 }
                    if max_sc1 < kth || (got < top_m && !(max_sc1 > -3.0e38)) {
                        for ti in top_i {
                            if !(h_sc[ti] > -3.0e38) { break }
                            out_rows.push(h_rw[ti])
                            out_dists.push(-h_sc[ti])
                        }
                        exact_ok = true
                    }
                } else if !(max_sc1 > -3.0e38) {
                    exact_ok = true
                }
                if exact_ok { hybrid_record_throughput(st, true, n_vecs, clock_ns() - t0, cfg) }
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<u32>(d_acl); gpu::free<u32>(d_lut)
        gpu::free<f32>(d_sc);  gpu::free<u32>(d_rw); gpu::free<u32>(d_cn); gpu::free<f32>(d_c1)
        if exact_ok { st.calls += 1; return true }
    }
    let t0 = clock_ns()
    let use_acl = acl_bits.len > 0
    var neg_d: f32[>..] = []
    neg_d.resize(n_vecs, SCORE_MISS_F32)
    for v in 0..n_vecs {
        if use_acl {
            let aw = v >> 5
            if aw >= acl_bits.len || ((acl_bits[aw] >> ((v & 31) as! u32)) & 1) == 0 { continue }
        }
        var acc: u32 = 0
        for w in 0..words_per_vec {
            let cw = codes_cpu[v * words_per_vec + w]
            for nb in 0..8 {
                let nib = (cw >> ((nb * 4) as! u32)) & 15
                let lw = lut_u32[(w * 8 + nb) * 4 + ((nib >> 2) as i64)]
                acc += (lw >> ((nib & 3) * 8)) & 255
            }
        }
        let sum_pos = vl * (pop_cpu[v] as f32) + delta * (acc as f32)
        let sdot = 2.0 * sum_pos - q_sum_rot
        let d2_raw = f_add_cpu[v] + q_norm_sq - 2.0 * f_res_cpu[v] * sdot
        let d2 = if d2_raw > 0.0 { d2_raw } else { 0.0 }
        neg_d[v] = -d2
    }
    var top_i: i64[>..] = []
    sort_simd::argtopk_desc(neg_d[..], min(top_m, n_vecs), top_i)
    for ti in top_i {
        if !(neg_d[ti] > -3.0e38) { break }
        out_rows.push(ti)
        out_dists.push(-neg_d[ti])
    }
    hybrid_record_throughput(st, false, n_vecs, clock_ns() - t0, cfg)
    st.calls += 1
    return false
}

// Cached-kernel Host driver: GPU/CPU Hybrid Workgroup `SharedTile` 4096-bit Dict-Mask Filter (`CP-018` EWMA!).
fn dict_mask_filter_with_kernel(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&, kern_ok: bool,
                                codes_ro: const gpu::GpuSharedRo<u32>&, codes_cpu: const u32[:],
                                dict_mask: const u32[:], dict_count: i64,
                                cfg: HybridConfig, st: HybridState&) -> i64, bool {
    let n = codes_cpu.len
    if n <= 0 || dict_count <= 0 { return 0, false }
    if kern_ok && n <= 0xFFFFFFFF && dict_count <= 4096 &&
       hybrid_try_gpu(ctx, n, gfork_columns::RG_ROWS, cfg, st) &&
       gpu::shared_ro_len<u32>(codes_ro) == n {
        let t0 = clock_ns()
        let raw_nb = gpu::grid_1d(n as! u32, 256)
        let nblks: u32 = if raw_nb > 256 { 256 } else { raw_nb }
        let d_mask, mok = gpu::alloc_shared<u32>(ctx, max(dict_mask.len, 1))
        let d_cnt, cok = gpu::alloc_shared<u32>(ctx, nblks)
        var ran = false
        var hits: i64 = 0
        if mok && cok {
            if dict_mask.len > 0 { gpu::upload_slice<u32>(ctx, d_mask, dict_mask) }
            var pass = gpu::begin_compute(ctx)
            let kargs: u64[7] = [
                gpu::shared_ro_ptr<u32>(codes_ro), gpu::arg_u32(n as! u32),
                gpu::buf_ptr<u32>(d_mask), gpu::arg_u32(dict_mask.len as! u32),
                gpu::arg_u32(dict_count as! u32),
                gpu::buf_ptr<u32>(d_cnt), gpu::arg_u32(nblks),
            ]
            gpu::dispatch(pass, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
            let pc = gpu::submit_compute(pass)
            let gstat, _ = gpu::try_await_compute(pc, cfg.timeout_ms)
            if gstat == gpu::DeviceStatus.Ok {
                var h_cnt: u32[>..] = []
                h_cnt.resize(nblks as i64, 0)
                gpu::readback_u32s(ctx, d_cnt, h_cnt[..])
                for b in 0..(nblks as i64) { hits += h_cnt[b] }
                ran = true
                hybrid_record_throughput(st, true, n, clock_ns() - t0, cfg)
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<u32>(d_mask)
        gpu::free<u32>(d_cnt)
        if ran { st.calls += 1; return hits, true }
    }
    let t0 = clock_ns()
    var hits: i64 = 0
    for c in codes_cpu {
        let ci: i64 = c
        if ci < dict_count && (ci >> 5) < dict_mask.len {
            if ((dict_mask[ci >> 5] >> ((ci & 31) as! u32)) & 1) != 0 { hits += 1 }
        }
    }
    hybrid_record_throughput(st, false, n, clock_ns() - t0, cfg)
    st.calls += 1
    return hits, false
}

fn dict_mask_filter_gpu(ctx: const gpu::DeviceContext&,
                        codes_ro: const gpu::GpuSharedRo<u32>&, codes_cpu: const u32[:],
                        dict_mask: const u32[:], dict_count: i64,
                        cfg: HybridConfig, st: HybridState&) -> i64, bool {
    let kern, kok = load_dict_mask_filter_kernel(ctx)
    let hits, ran = dict_mask_filter_with_kernel(ctx, kern, kok, codes_ro, codes_cpu, dict_mask, dict_count, cfg, st)
    gpu::unload(kern)
    return hits, ran
}

// Cached-kernel Host driver: GPU/CPU Hybrid Packed 4x`i8` Quantized Column Scan (`CP-018` EWMA!).
fn quant_scan_i8x4_with_kernel(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&, kern_ok: bool,
                               q_ro: const gpu::GpuSharedRo<u32>&, q_cpu: const u32[:],
                               w_packed: u32, min_dot: i32,
                               cfg: HybridConfig, st: HybridState&) -> i64, bool {
    let n = q_cpu.len
    if n <= 0 { return 0, false }
    if kern_ok && n <= 0xFFFFFFFF && hybrid_try_gpu(ctx, n, gfork_columns::RG_ROWS, cfg, st) &&
       gpu::shared_ro_len<u32>(q_ro) == n {
        let t0 = clock_ns()
        let raw_nb = gpu::grid_1d(n as! u32, 256)
        let nblks: u32 = if raw_nb > 256 { 256 } else { raw_nb }
        let d_cnt, cok = gpu::alloc_shared<u32>(ctx, nblks)
        var ran = false
        var hits: i64 = 0
        if cok {
            var pass = gpu::begin_compute(ctx)
            let kargs: u64[6] = [
                gpu::shared_ro_ptr<u32>(q_ro), gpu::arg_u32(n as! u32),
                gpu::arg_u32(w_packed), gpu::arg_i32(min_dot),
                gpu::buf_ptr<u32>(d_cnt), gpu::arg_u32(nblks),
            ]
            gpu::dispatch(pass, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
            let pc = gpu::submit_compute(pass)
            let gstat, _ = gpu::try_await_compute(pc, cfg.timeout_ms)
            if gstat == gpu::DeviceStatus.Ok {
                var h_cnt: u32[>..] = []
                h_cnt.resize(nblks as i64, 0)
                gpu::readback_u32s(ctx, d_cnt, h_cnt[..])
                for b in 0..(nblks as i64) { hits += h_cnt[b] }
                ran = true
                hybrid_record_throughput(st, true, n, clock_ns() - t0, cfg)
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<u32>(d_cnt)
        if ran { st.calls += 1; return hits, true }
    }
    let t0 = clock_ns()
    let hits = gfork_columns::quant_scan_i8x4_cpu(q_cpu, w_packed, min_dot)
    hybrid_record_throughput(st, false, n, clock_ns() - t0, cfg)
    st.calls += 1
    return hits, false
}

fn quant_scan_i8x4_gpu(ctx: const gpu::DeviceContext&,
                       q_ro: const gpu::GpuSharedRo<u32>&, q_cpu: const u32[:],
                       w_packed: u32, min_dot: i32,
                       cfg: HybridConfig, st: HybridState&) -> i64, bool {
    let kern, kok = load_quant_scan_kernel(ctx)
    let hits, ran = quant_scan_i8x4_with_kernel(ctx, kern, kok, q_ro, q_cpu, w_packed, min_dot, cfg, st)
    gpu::unload(kern)
    return hits, ran
}

// Cached-kernel Host driver: GPU/CPU Hybrid Split-32-Bit Bulk Hash Probe (`CP-018` EWMA!).
fn hash_probe_bulk_with_kernel(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&, kern_ok: bool,
                               tab_hi_ro: const gpu::GpuSharedRo<u32>&, tab_lo_ro: const gpu::GpuSharedRo<u32>&,
                               tab_ent_ro: const gpu::GpuSharedRo<u32>&,
                               tab_hi_cpu: const u32[:], tab_lo_cpu: const u32[:], tab_ent_cpu: const u32[:],
                               mask: u32, q_hi: const u32[:], q_lo: const u32[:],
                               cfg: HybridConfig, st: HybridState&, out_ent: u32[>..]&) -> bool {
    let nq = q_lo.len
    out_ent.clear()
    out_ent.resize(nq, PROBE_OVERFLOW_U32)
    let tlen = tab_lo_cpu.len
    if nq <= 0 || q_hi.len != nq || tlen <= 0 ||
       tab_hi_cpu.len != tlen || tab_ent_cpu.len != tlen || mask >= tlen {
        for i in 0..nq { out_ent[i] = PROBE_MISS_U32 }
        return false
    }
    if kern_ok && nq <= MAX_DIRECT_GRID_ELEMS && tlen <= 0xFFFFFFFF &&
       hybrid_try_gpu(ctx, nq, gfork_columns::RG_ROWS, cfg, st) &&
       gpu::shared_ro_len<u32>(tab_hi_ro) == tlen &&
       gpu::shared_ro_len<u32>(tab_lo_ro) == tlen &&
       gpu::shared_ro_len<u32>(tab_ent_ro) == tlen {
        let t0 = clock_ns()
        let d_qhi, ok1 = gpu::alloc_shared<u32>(ctx, nq)
        let d_qlo, ok2 = gpu::alloc_shared<u32>(ctx, nq)
        let d_out, ok3 = gpu::alloc_shared<u32>(ctx, nq)
        var ran = false
        if ok1 && ok2 && ok3 {
            gpu::upload_slice<u32>(ctx, d_qhi, q_hi)
            gpu::upload_slice<u32>(ctx, d_qlo, q_lo)
            let nblks = gpu::grid_1d(nq as! u32, 256)
            var pass = gpu::begin_compute(ctx)
            let kargs: u64[13] = [
                gpu::shared_ro_ptr<u32>(tab_hi_ro), gpu::arg_u32(tlen as! u32),
                gpu::shared_ro_ptr<u32>(tab_lo_ro), gpu::arg_u32(tlen as! u32),
                gpu::shared_ro_ptr<u32>(tab_ent_ro), gpu::arg_u32(tlen as! u32),
                gpu::arg_u32(mask),
                gpu::buf_ptr<u32>(d_qhi), gpu::arg_u32(nq as! u32),
                gpu::buf_ptr<u32>(d_qlo), gpu::arg_u32(nq as! u32),
                gpu::buf_ptr<u32>(d_out), gpu::arg_u32(nq as! u32),
            ]
            gpu::dispatch(pass, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
            let pc = gpu::submit_compute(pass)
            let gstat, _ = gpu::try_await_compute(pc, cfg.timeout_ms)
            if gstat == gpu::DeviceStatus.Ok {
                gpu::readback_u32s(ctx, d_out, out_ent[..])
                ran = true
                hybrid_record_throughput(st, true, nq, clock_ns() - t0, cfg)
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<u32>(d_qhi); gpu::free<u32>(d_qlo); gpu::free<u32>(d_out)
        if ran { st.calls += 1; return true }
    }
    let t0 = clock_ns()
    let max_probes: i64 = if mask < 64 { (mask as i64) + 1 } else { 64 }
    for i in 0..nq {
        let thi = q_hi[i]
        let tlo = q_lo[i]
        var slot = (tlo & mask) as i64
        var probes: i64 = 0
        var res = PROBE_OVERFLOW_U32
        while probes < max_probes {
            let chi = tab_hi_cpu[slot]
            let clo = tab_lo_cpu[slot]
            if chi == 0 && clo == 0 {
                res = PROBE_MISS_U32
                break
            }
            if chi == thi && clo == tlo {
                res = tab_ent_cpu[slot]
                break
            }
            slot = ((slot + 1) as! u32) & mask
            probes += 1
        }
        out_ent[i] = res
    }
    hybrid_record_throughput(st, false, nq, clock_ns() - t0, cfg)
    st.calls += 1
    return false
}

fn hash_probe_bulk_gpu(ctx: const gpu::DeviceContext&,
                       tab_hi_ro: const gpu::GpuSharedRo<u32>&, tab_lo_ro: const gpu::GpuSharedRo<u32>&,
                       tab_ent_ro: const gpu::GpuSharedRo<u32>&,
                       tab_hi_cpu: const u32[:], tab_lo_cpu: const u32[:], tab_ent_cpu: const u32[:],
                       mask: u32, q_hi: const u32[:], q_lo: const u32[:],
                       cfg: HybridConfig, st: HybridState&, out_ent: u32[>..]&) -> bool {
    let kern, kok = load_hash_probe_kernel(ctx)
    let ran = hash_probe_bulk_with_kernel(ctx, kern, kok, tab_hi_ro, tab_lo_ro, tab_ent_ro,
                                          tab_hi_cpu, tab_lo_cpu, tab_ent_cpu, mask, q_hi, q_lo,
                                          cfg, st, out_ent)
    gpu::unload(kern)
    return ran
}

// Stage 40C: Safe finite GPU/CPU throughput ratio (`gpu_mpms / cpu_mpms`) for unified `SmoothE` CostModel calibration.
pure fn hybrid_gpu_speedup(st: const HybridState&) -> f64 {
    if st.backed_off || st.cpu_mpms <= 0.0 || st.gpu_mpms <= 0.0 { return 1.0 }
    if st.cpu_mpms != st.cpu_mpms || st.gpu_mpms != st.gpu_mpms { return 1.0 }
    if st.cpu_mpms > 1.0e100 || st.gpu_mpms > 1.0e100 { return 1.0 }
    let r = st.gpu_mpms / st.cpu_mpms
    if r != r || r <= 0.0 { return 1.0 }
    if r < 0.05 { return 0.05 }
    if r > 100.0 { return 100.0 }
    return r
}

// ---- Stage 44D (`CP-147a`) + Stage 54B (`54B-GPU-PACKED-UPLOAD-AND-RETIRE-GPUCOL`):
//      Zero-Copy UMA `HostView<T>` Upload, Warp-Aligned Bitpacked & FastLanesDict `u8` PCIe Upload,
//      Persistent Bundle Reuse, & N-GPU Dynamic WorkDeque ----

// Zero-copy Axiom A1 UMA `HostView<T>` upload on `UnifiedCoherent`/`UnifiedZeroCopy` (iGPU/APU/CpuEmu),
// with automatic async DMA staging fallback on `Discrete` GPUs. Statically leak-free via `linear` types!
// Returns `(buf, used_uma_zero_copy)`.
fn upload_shared_uma_or_dma<T>(ctx: const gpu::DeviceContext&, buf: linear gpu::GpuBuf<T>,
                               src: const T[:]) -> linear gpu::GpuBuf<T>, bool {
    assert(src.len == gpu::buf_len<T>(buf))
    if gpu::memory_tier(ctx) != gpu::MemoryTier.Discrete && gpu::buf_is_shared<T>(buf) {
        var hv = gpu::acquire_host<T>(ctx, buf)
        gpu::host_write<T>(hv, src)
        let buf2, _ = gpu::release_to_gpu<T>(ctx, hv)
        return buf2, true
    }
    let up = gpu::upload_async<T>(ctx, buf, src)
    let buf2, _ = gpu::await_upload<T>(up)
    return buf2, false
}

// Exact required packed `u32` word count for sequential `bw`-bit packing (`-1` on invalid `n_vals`/`bw`).
pure fn bitpacked_required_words(n_vals: i64, bw: u32) -> i64 {
    if n_vals < 0 || bw == 0 || bw > 32 { return -1 }
    if n_vals == 0 { return 0 }
    let vpw: i64 = 32 / bw
    return (n_vals - 1) / vpw + 1
}

// Exact required packed `u32` word count for 32-lane warp-aligned `bw`-bit packing (`-1` on invalid/overflow).
pure fn warp_bitpacked_required_words(n_vals: i64, bw: u32) -> i64 {
    if n_vals < 0 || bw == 0 || bw > 32 { return -1 }
    if n_vals == 0 { return 0 }
    let vpw: i64 = 32 / bw
    let tile_vals: i64 = 32 * vpw
    let n_tiles = (n_vals - 1) / tile_vals + 1
    if n_tiles > (0xFFFFFFFF / 32) { return -1 }
    return n_tiles * 32
}

// Packs `vals` into 32-lane warp-coalesced `u32` tiles (`32 * (32 / bw)` values per 128-byte tile):
// lane `tid & 31` reads `out_packed[tile * 32 + lane]` in ONE 128B coalesced warp transaction and
// unpacks `32 / bw` values in registers with zero intra-warp word contention (`4x-32x` PCIe cut!).
fn pack_warp_aligned_u32(vals: const u32[:], bw: u32, out_packed: u32[>..]&) -> bool {
    out_packed.clear()
    let n = vals.len
    let req = warp_bitpacked_required_words(n, bw)
    if req < 0 { return false }
    if req == 0 { return true }
    out_packed.resize(req, 0)
    let vpw: i64 = 32 / bw
    let tile_vals: i64 = 32 * vpw
    let mask: u32 = if bw >= 32 { 0xFFFFFFFF } else { (1 << bw) - 1 }
    for i in 0..n {
        let tile = i / tile_vals
        let rem = i - tile * tile_vals
        let slot = rem / 32
        let lane = rem & 31
        let widx = tile * 32 + lane
        let shift = (slot * bw) as! u32
        out_packed[widx] |= (vals[i] & mask) << shift
    }
    return true
}

// Packs `FastLanesDict` `u8` dictionary codes 4-per-`u32` LE (`4x` PCIe/VRAM cut vs `u32` codes).
fn pack_u8_codes_to_u32(codes_u8: const u8[:], out_u32: u32[>..]&) {
    out_u32.clear()
    let n = codes_u8.len
    if n <= 0 { return }
    let nw = (n - 1) / 4 + 1
    out_u32.resize(nw, 0)
    for w in 0..nw {
        let base = w * 4
        var v: u32 = codes_u8[base]
        if base + 1 < n { v |= (codes_u8[base + 1] as u32) << 8 }
        if base + 2 < n { v |= (codes_u8[base + 2] as u32) << 16 }
        if base + 3 < n { v |= (codes_u8[base + 3] as u32) << 24 }
        out_u32[w] = v
    }
}

// Unpacks `bw`-bit packed `u32` words (`vals_per_word = 32 / bw`, `1..32` bits/val) directly inside
// GPU registers/SMEM (`3-6x` smaller PCIe upload payload than uncompressed `u32`!), filters `v >= thresh`,
// and reduces sum/count in `SharedTile<u32, 256>`.
#gpu::kernel(256)
fn k_bitpacked_filter_sum_u32(packed: const u32[:], n_vals: u32, bw: u32, thresh: u32,
                              out_lhc: distinct u32[:], nblks: u32) {
    let i = gpu::gid_x()
    let tid = gpu::tid_x()
    var s_lo: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_hi: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_cn: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }

    var sl: u32 = 0
    var sh: u32 = 0
    var cn: u32 = 0
    if bw > 0 && bw <= 32 && nblks > 0 && nblks <= 0x00ffffff {
        let mask: u32 = if bw >= 32 { 0xFFFFFFFF } else { (1 << bw) - 1 }
        let vpw: u32 = 32 / bw
        if vpw > 0 {
            let gstride = nblks * 256
            var idx = i
            while idx < n_vals {
                let widx = idx / vpw
                let lane = idx - widx * vpw
                if widx < packed.len {
                    let v = (packed[widx] >> (lane * bw)) & mask
                    let hit = v >= thresh
                    let add_v = select(hit, v, 0 as u32)
                    let ns = sl + add_v
                    let carry = select(ns < sl, 1 as u32, 0 as u32)
                    sl = ns
                    sh = sh + carry
                    cn = cn + select(hit, 1 as u32, 0 as u32)
                }
                if n_vals - idx <= gstride { break }
                idx += gstride
            }
        }
    }
    s_lo.data[tid] = sl
    s_hi.data[tid] = sh
    s_cn.data[tid] = cn
    gpu::workgroup_barrier()

    var step: u32 = 128
    while step > 0 {
        var next_lo: u32 = 0
        var next_hi: u32 = 0
        var next_cn: u32 = 0
        let partner = tid + step
        if tid < step && partner < 256 {
            let a_lo = s_lo.data[tid]
            let b_lo = s_lo.data[partner]
            let ns = a_lo + b_lo
            let carry = select(ns < a_lo, 1 as u32, 0 as u32)
            next_lo = ns
            next_hi = s_hi.data[tid] + s_hi.data[partner] + carry
            next_cn = s_cn.data[tid] + s_cn.data[partner]
        }
        gpu::workgroup_barrier()
        if tid < step && partner < 256 {
            s_lo.data[tid] = next_lo
            s_hi.data[tid] = next_hi
            s_cn.data[tid] = next_cn
        }
        gpu::workgroup_barrier()
        step >>= 1
    }
    if tid == 0 && out_lhc.len >= 3 {
        let blo = s_lo.data[0]
        let bhi = s_hi.data[0]
        let bcn = s_cn.data[0]
        if blo != 0 || bhi != 0 || bcn != 0 {
            let old_lo = gpu::atomic_add_u32(out_lhc, 0, blo)
            let carry: u32 = select(old_lo + blo < old_lo, 1 as u32, 0 as u32)
            let _ = gpu::atomic_add_u32(out_lhc, 1, bhi + carry)
            let _ = gpu::atomic_add_u32(out_lhc, 2, bcn)
        }
    }
}

// 32-lane warp-coalesced bitpacked Filter+Sum kernel (PTX 6.0 + SPIR-V 1.3):
// Each warp loads 32 contiguous `u32` words in 1 coalesced 128B transaction, unpacks `vpw = 32 / bw`
// values per lane with exact tail masking (`row < n_vals`), and emits 12B `out_lhc[0..3]`.
#gpu::kernel(256)
fn k_warp_bitpacked_filter_sum_u32(packed: const u32[:], n_vals: u32, bw: u32, thresh: u32,
                                   out_lhc: distinct u32[:], nblks: u32) {
    let tid = gpu::tid_x()
    let bid = gpu::bid_x()
    var s_lo: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_hi: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_cn: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }

    var sl: u32 = 0
    var sh: u32 = 0
    var cn: u32 = 0
    if bw > 0 && bw <= 32 && n_vals > 0 && nblks > 0 && nblks <= 0x00ffffff {
        let mask: u32 = if bw >= 32 { 0xFFFFFFFF } else { (1 << bw) - 1 }
        let vpw: u32 = 32 / bw
        let tile_vals: u32 = 32 * vpw
        if vpw > 0 && tile_vals > 0 {
            let n_tiles: u32 = (n_vals - 1) / tile_vals + 1
            let lane: u32 = tid & 31
            let warp_in_blk: u32 = tid >> 5
            let nwarps: u32 = nblks * 8
            var tile: u32 = bid * 8 + warp_in_blk
            while tile < n_tiles {
                let widx = tile * 32 + lane
                if widx < packed.len {
                    let word = packed[widx]
                    let tile_base = tile * tile_vals
                    let rem_vals = n_vals - tile_base
                    var slot: u32 = 0
                    while slot < vpw {
                        let off = slot * 32 + lane
                        if off < rem_vals {
                            let v = (word >> (slot * bw)) & mask
                            let hit = v >= thresh
                            let add_v = select(hit, v, 0 as u32)
                            let ns = sl + add_v
                            let carry = select(ns < sl, 1 as u32, 0 as u32)
                            sl = ns
                            sh = sh + carry
                            cn = cn + select(hit, 1 as u32, 0 as u32)
                        }
                        slot += 1
                    }
                }
                if n_tiles - tile <= nwarps { break }
                tile += nwarps
            }
        }
    }
    s_lo.data[tid] = sl
    s_hi.data[tid] = sh
    s_cn.data[tid] = cn
    gpu::workgroup_barrier()

    var step: u32 = 128
    while step > 0 {
        var next_lo: u32 = 0
        var next_hi: u32 = 0
        var next_cn: u32 = 0
        let partner = tid + step
        if tid < step && partner < 256 {
            let a_lo = s_lo.data[tid]
            let b_lo = s_lo.data[partner]
            let ns = a_lo + b_lo
            let carry = select(ns < a_lo, 1 as u32, 0 as u32)
            next_lo = ns
            next_hi = s_hi.data[tid] + s_hi.data[partner] + carry
            next_cn = s_cn.data[tid] + s_cn.data[partner]
        }
        gpu::workgroup_barrier()
        if tid < step && partner < 256 {
            s_lo.data[tid] = next_lo
            s_hi.data[tid] = next_hi
            s_cn.data[tid] = next_cn
        }
        gpu::workgroup_barrier()
        step >>= 1
    }
    if tid == 0 && out_lhc.len >= 3 {
        let blo = s_lo.data[0]
        let bhi = s_hi.data[0]
        let bcn = s_cn.data[0]
        if blo != 0 || bhi != 0 || bcn != 0 {
            let old_lo = gpu::atomic_add_u32(out_lhc, 0, blo)
            let carry: u32 = select(old_lo + blo < old_lo, 1 as u32, 0 as u32)
            let _ = gpu::atomic_add_u32(out_lhc, 1, bhi + carry)
            let _ = gpu::atomic_add_u32(out_lhc, 2, bcn)
        }
    }
}

// FastLanesDict `u8` 4-codes-per-`u32` GPU Filter+Sum kernel (PTX 6.0 + SPIR-V 1.3, 4x PCIe cut!):
// Caches 256-bit `dict_mask[0..8]` & 256-entry `dict_vals[0..256]` in SMEM, unpacks 4 `u8` codes per
// coalesced `u32` load with exact tail masking (`base + b < n_vals`), and emits 12B `out_lhc[0..3]`.
#gpu::kernel(256)
fn k_fastlanes_dict_u8_filter_sum_u32(packed_u8: const u32[:], n_vals: u32,
                                      dict_mask: const u32[:], dict_vals: const u32[:],
                                      out_lhc: distinct u32[:], nblks: u32) {
    let i = gpu::gid_x()
    let tid = gpu::tid_x()
    var s_mask: gpu::SharedTile<u32, 8>   = gpu::SharedTile<u32, 8> { data: [0; 8] }
    var s_dval: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_lo:   gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_hi:   gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    var s_cn:   gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }

    if tid < 8 && tid < dict_mask.len { s_mask.data[tid] = dict_mask[tid] }
    if tid < 256 && tid < dict_vals.len { s_dval.data[tid] = dict_vals[tid] }
    gpu::workgroup_barrier()

    var sl: u32 = 0
    var sh: u32 = 0
    var cn: u32 = 0
    if n_vals > 0 && nblks > 0 && nblks <= 0x00ffffff && dict_mask.len >= 8 && dict_vals.len >= 256 {
        let n_words: u32 = (n_vals - 1) / 4 + 1
        let gstride = nblks * 256
        var widx = i
        while widx < n_words && widx < packed_u8.len {
            let word = packed_u8[widx]
            let base = widx * 4
            let rem = n_vals - base
            var b: u32 = 0
            while b < 4 {
                if b < rem {
                    let code = (word >> (b * 8)) & 255
                    let mw = s_mask.data[code >> 5]
                    let hit = ((mw >> (code & 31)) & 1) != 0
                    let dv = s_dval.data[code]
                    let add_v = select(hit, dv, 0 as u32)
                    let ns = sl + add_v
                    let carry = select(ns < sl, 1 as u32, 0 as u32)
                    sl = ns
                    sh = sh + carry
                    cn = cn + select(hit, 1 as u32, 0 as u32)
                }
                b += 1
            }
            if n_words - widx <= gstride { break }
            widx += gstride
        }
    }
    s_lo.data[tid] = sl
    s_hi.data[tid] = sh
    s_cn.data[tid] = cn
    gpu::workgroup_barrier()

    var step: u32 = 128
    while step > 0 {
        var next_lo: u32 = 0
        var next_hi: u32 = 0
        var next_cn: u32 = 0
        let partner = tid + step
        if tid < step && partner < 256 {
            let a_lo = s_lo.data[tid]
            let b_lo = s_lo.data[partner]
            let ns = a_lo + b_lo
            let carry = select(ns < a_lo, 1 as u32, 0 as u32)
            next_lo = ns
            next_hi = s_hi.data[tid] + s_hi.data[partner] + carry
            next_cn = s_cn.data[tid] + s_cn.data[partner]
        }
        gpu::workgroup_barrier()
        if tid < step && partner < 256 {
            s_lo.data[tid] = next_lo
            s_hi.data[tid] = next_hi
            s_cn.data[tid] = next_cn
        }
        gpu::workgroup_barrier()
        step >>= 1
    }
    if tid == 0 && out_lhc.len >= 3 {
        let blo = s_lo.data[0]
        let bhi = s_hi.data[0]
        let bcn = s_cn.data[0]
        if blo != 0 || bhi != 0 || bcn != 0 {
            let old_lo = gpu::atomic_add_u32(out_lhc, 0, blo)
            let carry: u32 = select(old_lo + blo < old_lo, 1 as u32, 0 as u32)
            let _ = gpu::atomic_add_u32(out_lhc, 1, bhi + carry)
            let _ = gpu::atomic_add_u32(out_lhc, 2, bcn)
        }
    }
}

pure fn cpu_bitpacked_filter_sum_u32(packed: const u32[:], n_vals: i64, bw: u32, thresh: u32) -> u64, u64 {
    let req = bitpacked_required_words(n_vals, bw)
    if req <= 0 || packed.len < req { return 0, 0 }
    let vpw: i64 = 32 / bw
    let mask: u32 = if bw >= 32 { 0xFFFFFFFF } else { (1 << bw) - 1 }
    var sum: u64 = 0
    var hits: u64 = 0
    for i in 0..n_vals {
        let widx = i / vpw
        let lane = (i - widx * vpw) as! u32
        let v = (packed[widx] >> (lane * bw)) & mask
        if v >= thresh {
            sum += v
            hits += 1
        }
    }
    return sum, hits
}

pure fn cpu_warp_bitpacked_filter_sum_u32(packed: const u32[:], n_vals: i64, bw: u32, thresh: u32) -> u64, u64, bool {
    let req = warp_bitpacked_required_words(n_vals, bw)
    if req < 0 || packed.len < req { return 0, 0, false }
    if n_vals == 0 { return 0, 0, true }
    let vpw: i64 = 32 / bw
    let tile_vals: i64 = 32 * vpw
    let mask: u32 = if bw >= 32 { 0xFFFFFFFF } else { (1 << bw) - 1 }
    var sum: u64 = 0
    var hits: u64 = 0
    for i in 0..n_vals {
        let tile = i / tile_vals
        let rem = i - tile * tile_vals
        let slot = rem / 32
        let lane = rem & 31
        let widx = tile * 32 + lane
        let v = (packed[widx] >> ((slot * bw) as! u32)) & mask
        if v >= thresh {
            sum += v
            hits += 1
        }
    }
    return sum, hits, true
}

pure fn cpu_fastlanes_dict_u8_filter_sum(packed_u8: const u32[:], n_vals: i64,
                                         dict_mask: const u32[:], dict_vals: const u32[:]) -> u64, u64, bool {
    if n_vals < 0 || dict_mask.len < 8 || dict_vals.len < 256 { return 0, 0, false }
    if n_vals == 0 { return 0, 0, true }
    let req = (n_vals - 1) / 4 + 1
    if packed_u8.len < req { return 0, 0, false }
    var sum: u64 = 0
    var hits: u64 = 0
    for i in 0..n_vals {
        let w = packed_u8[i >> 2]
        let code = ((w >> (((i & 3) * 8) as! u32)) & 255) as i64
        if ((dict_mask[code >> 5] >> ((code & 31) as! u32)) & 1) != 0 {
            sum += dict_vals[code]
            hits += 1
        }
    }
    return sum, hits, true
}

fn load_bitpacked_filter_sum_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_bitpacked_filter_sum_u32)
    return gpu::load_bundle(ctx, bdl, "k_bitpacked_filter_sum_u32")
}

fn load_warp_bitpacked_filter_sum_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_warp_bitpacked_filter_sum_u32)
    return gpu::load_bundle(ctx, bdl, "k_warp_bitpacked_filter_sum_u32")
}

fn load_fastlanes_dict_u8_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_fastlanes_dict_u8_filter_sum_u32)
    return gpu::load_bundle(ctx, bdl, "k_fastlanes_dict_u8_filter_sum_u32")
}

// Shared persistent-kernel GPU dispatch helper for 8-arg `(packed, n_vals, bw, thresh, out_lhc, blks)` kernels
// (`k_bitpacked_filter_sum_u32` and `k_warp_bitpacked_filter_sum_u32`) with UMA HostView / DMA fallback.
fn dispatch_bitpacked_lhc_u32(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                              packed_req: const u32[:], n_vals: i64, bw: u32,
                              thresh: u32, blks: u32) -> u64, u64, bool {
    let req = packed_req.len
    let d_in, o1 = gpu::alloc_shared<u32>(ctx, req)
    let d_lhc, o2 = gpu::alloc_shared<u32>(ctx, 4)
    if !(o1 && o2) {
        gpu::free<u32>(d_in); gpu::free<u32>(d_lhc)
        return 0, 0, false
    }
    let d_in2, _ = upload_shared_uma_or_dma<u32>(ctx, d_in, packed_req)
    gpu::memset_u32<u32>(ctx, d_lhc, 0)
    var pass = gpu::begin_compute(ctx)
    let args: u64[8] = [
        gpu::buf_ptr<u32>(d_in2), gpu::arg_u32(req as! u32),
        gpu::arg_u32(n_vals as! u32), gpu::arg_u32(bw), gpu::arg_u32(thresh),
        gpu::buf_ptr<u32>(d_lhc), gpu::arg_u32(4), gpu::arg_u32(blks),
    ]
    gpu::dispatch(pass, k, blks, 1, 1, 256, 1, 1, 0, args[..])
    let pc = gpu::submit_compute(pass)
    let st, _ = gpu::try_await_compute(pc, 1500)
    var sum: u64 = 0
    var hits: u64 = 0
    let ok = st == gpu::DeviceStatus.Ok
    if ok {
        var rlhc: u32[4] = [0, 0, 0, 0]
        gpu::readback_u32s(ctx, d_lhc, rlhc[..])
        sum = ((rlhc[1] as u64) << 32) | rlhc[0]
        hits = rlhc[2]
    }
    gpu::free<u32>(d_in2); gpu::free<u32>(d_lhc)
    return sum, hits, ok
}

// Persistent-kernel sequential bitpacked Filter+Sum with UMA `HostView<u32>` / DMA fallback + fail-closed checks.
fn stream_bitpacked_filter_sum_u32_with_kernel(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                                               packed: const u32[:], n_vals: i64, bw: u32,
                                               thresh: u32) -> u64, u64, f64, bool {
    let t0 = clock_ns()
    let req = bitpacked_required_words(n_vals, bw)
    if req < 0 || packed.len < req { return 0, 0, 0.0, false }
    if n_vals == 0 { return 0, 0, 0.0, true }
    if !gpu::kernel_valid(k) || gpu::backend(ctx) == gpu::Backend.CpuEmu || n_vals > 0xFFFFFFFF || req > 0xFFFFFFFF {
        let cs, ch = cpu_bitpacked_filter_sum_u32(packed[..req], n_vals, bw, thresh)
        return cs, ch, (clock_ns() - t0) / 1e6, true
    }
    let raw_b = gpu::grid_1d(n_vals as! u32, 256)
    let blks: u32 = if raw_b > 256 { 256 } else if raw_b == 0 { 1 } else { raw_b }
    let gs, gh, ok_g = dispatch_bitpacked_lhc_u32(ctx, k, packed[..req], n_vals, bw, thresh, blks)
    if !ok_g {
        let cs, ch = cpu_bitpacked_filter_sum_u32(packed[..req], n_vals, bw, thresh)
        return cs, ch, (clock_ns() - t0) / 1e6, true
    }
    return gs, gh, (clock_ns() - t0) / 1e6, true
}

fn stream_bitpacked_filter_sum_u32(ctx: const gpu::DeviceContext&, packed: const u32[:],
                                   n_vals: i64, bw: u32, thresh: u32) -> u64, u64, f64 {
    let t0 = clock_ns()
    let req = bitpacked_required_words(n_vals, bw)
    if req <= 0 || packed.len < req { return 0, 0, 0.0 }
    if gpu::backend(ctx) == gpu::Backend.CpuEmu || n_vals > 0xFFFFFFFF || req > 0xFFFFFFFF {
        let cs, ch = cpu_bitpacked_filter_sum_u32(packed[..req], n_vals, bw, thresh)
        return cs, ch, (clock_ns() - t0) / 1e6
    }
    let k, kok = load_bitpacked_filter_sum_kernel(ctx)
    if !kok {
        gpu::unload(k)
        let cs, ch = cpu_bitpacked_filter_sum_u32(packed[..req], n_vals, bw, thresh)
        return cs, ch, (clock_ns() - t0) / 1e6
    }
    let s, h, ms, _ = stream_bitpacked_filter_sum_u32_with_kernel(ctx, k, packed, n_vals, bw, thresh)
    gpu::unload(k)
    return s, h, ms
}

// Persistent-kernel 32-lane warp-aligned bitpacked Filter+Sum with zero-copy UMA `HostView<u32>` / DMA fallback.
fn stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                                                    packed: const u32[:], n_vals: i64, bw: u32,
                                                    thresh: u32) -> u64, u64, f64, bool {
    let t0 = clock_ns()
    let req = warp_bitpacked_required_words(n_vals, bw)
    if req < 0 || packed.len < req { return 0, 0, 0.0, false }
    if n_vals == 0 { return 0, 0, 0.0, true }
    if !gpu::kernel_valid(k) || gpu::backend(ctx) == gpu::Backend.CpuEmu || n_vals > 0xFFFFFC00 || req > 0xFFFFFFFF {
        let cs, ch, ok_c = cpu_warp_bitpacked_filter_sum_u32(packed[..req], n_vals, bw, thresh)
        return cs, ch, (clock_ns() - t0) / 1e6, ok_c
    }
    let n_tiles = req / 32
    let raw_b = gpu::grid_1d(n_tiles as! u32, 8)
    let blks: u32 = if raw_b > 256 { 256 } else if raw_b == 0 { 1 } else { raw_b }
    let gs, gh, ok_g = dispatch_bitpacked_lhc_u32(ctx, k, packed[..req], n_vals, bw, thresh, blks)
    if !ok_g {
        let cs, ch, ok_c = cpu_warp_bitpacked_filter_sum_u32(packed[..req], n_vals, bw, thresh)
        return cs, ch, (clock_ns() - t0) / 1e6, ok_c
    }
    return gs, gh, (clock_ns() - t0) / 1e6, true
}

fn stream_warp_bitpacked_filter_sum_u32(ctx: const gpu::DeviceContext&, packed: const u32[:],
                                        n_vals: i64, bw: u32, thresh: u32) -> u64, u64, f64, bool {
    let t0 = clock_ns()
    let req = warp_bitpacked_required_words(n_vals, bw)
    if req < 0 || packed.len < req { return 0, 0, 0.0, false }
    if n_vals == 0 { return 0, 0, 0.0, true }
    if gpu::backend(ctx) == gpu::Backend.CpuEmu || n_vals > 0xFFFFFC00 || req > 0xFFFFFFFF {
        let cs, ch, ok_c = cpu_warp_bitpacked_filter_sum_u32(packed[..req], n_vals, bw, thresh)
        return cs, ch, (clock_ns() - t0) / 1e6, ok_c
    }
    let k, kok = load_warp_bitpacked_filter_sum_kernel(ctx)
    if !kok {
        gpu::unload(k)
        let cs, ch, ok_c = cpu_warp_bitpacked_filter_sum_u32(packed[..req], n_vals, bw, thresh)
        return cs, ch, (clock_ns() - t0) / 1e6, ok_c
    }
    let s, h, ms, ok = stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k, packed, n_vals, bw, thresh)
    gpu::unload(k)
    return s, h, ms, ok
}

// Persistent-kernel FastLanesDict `u8` 4x-compressed Filter+Sum with UMA `HostView<u32>` / DMA fallback.
fn stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                                                   packed_u8: const u32[:], n_vals: i64,
                                                   dict_mask: const u32[:], dict_vals: const u32[:]) -> u64, u64, f64, bool {
    let t0 = clock_ns()
    if n_vals < 0 || dict_mask.len < 8 || dict_vals.len < 256 { return 0, 0, 0.0, false }
    if n_vals == 0 { return 0, 0, 0.0, true }
    let req = (n_vals - 1) / 4 + 1
    if packed_u8.len < req { return 0, 0, 0.0, false }
    if !gpu::kernel_valid(k) || gpu::backend(ctx) == gpu::Backend.CpuEmu || n_vals > 0xFFFFFFFC {
        let cs, ch, ok_c = cpu_fastlanes_dict_u8_filter_sum(packed_u8[..req], n_vals, dict_mask, dict_vals)
        return cs, ch, (clock_ns() - t0) / 1e6, ok_c
    }
    let raw_b = gpu::grid_1d(req as! u32, 256)
    let blks: u32 = if raw_b > 256 { 256 } else if raw_b == 0 { 1 } else { raw_b }
    let d_in, o1 = gpu::alloc_shared<u32>(ctx, req)
    let d_mk, o2 = gpu::alloc_shared<u32>(ctx, 8)
    let d_dv, o3 = gpu::alloc_shared<u32>(ctx, 256)
    let d_lhc, o4 = gpu::alloc_shared<u32>(ctx, 4)
    if !(o1 && o2 && o3 && o4) {
        gpu::free<u32>(d_in); gpu::free<u32>(d_mk); gpu::free<u32>(d_dv); gpu::free<u32>(d_lhc)
        let cs, ch, ok_c = cpu_fastlanes_dict_u8_filter_sum(packed_u8[..req], n_vals, dict_mask, dict_vals)
        return cs, ch, (clock_ns() - t0) / 1e6, ok_c
    }
    let d_in2, _ = upload_shared_uma_or_dma<u32>(ctx, d_in, packed_u8[..req])
    let d_mk2, _ = upload_shared_uma_or_dma<u32>(ctx, d_mk, dict_mask[..8])
    let d_dv2, _ = upload_shared_uma_or_dma<u32>(ctx, d_dv, dict_vals[..256])
    gpu::memset_u32<u32>(ctx, d_lhc, 0)
    var pass = gpu::begin_compute(ctx)
    let args: u64[10] = [
        gpu::buf_ptr<u32>(d_in2), gpu::arg_u32(req as! u32),
        gpu::arg_u32(n_vals as! u32),
        gpu::buf_ptr<u32>(d_mk2), gpu::arg_u32(8),
        gpu::buf_ptr<u32>(d_dv2), gpu::arg_u32(256),
        gpu::buf_ptr<u32>(d_lhc), gpu::arg_u32(4), gpu::arg_u32(blks),
    ]
    gpu::dispatch(pass, k, blks, 1, 1, 256, 1, 1, 0, args[..])
    let pc = gpu::submit_compute(pass)
    let st, _ = gpu::try_await_compute(pc, 1500)
    var sum: u64 = 0
    var hits: u64 = 0
    if st != gpu::DeviceStatus.Ok {
        let cs, ch, _ = cpu_fastlanes_dict_u8_filter_sum(packed_u8[..req], n_vals, dict_mask, dict_vals)
        sum = cs; hits = ch
    } else {
        var rlhc: u32[4] = [0, 0, 0, 0]
        gpu::readback_u32s(ctx, d_lhc, rlhc[..])
        sum = ((rlhc[1] as u64) << 32) | rlhc[0]
        hits = rlhc[2]
    }
    gpu::free<u32>(d_in2); gpu::free<u32>(d_mk2); gpu::free<u32>(d_dv2); gpu::free<u32>(d_lhc)
    return sum, hits, (clock_ns() - t0) / 1e6, true
}

fn stream_fastlanes_dict_u8_filter_sum(ctx: const gpu::DeviceContext&, codes_u8: const u8[:],
                                       dict_mask: const u32[:], dict_vals: const u32[:]) -> u64, u64, f64, bool {
    let t0 = clock_ns()
    let n_vals = codes_u8.len
    if n_vals < 0 || dict_mask.len < 8 || dict_vals.len < 256 { return 0, 0, 0.0, false }
    if n_vals == 0 { return 0, 0, 0.0, true }
    var packed: u32[>..] = []
    pack_u8_codes_to_u32(codes_u8, packed)
    if gpu::backend(ctx) == gpu::Backend.CpuEmu || n_vals > 0xFFFFFFFC {
        let cs, ch, ok_c = cpu_fastlanes_dict_u8_filter_sum(packed[..], n_vals, dict_mask, dict_vals)
        return cs, ch, (clock_ns() - t0) / 1e6, ok_c
    }
    let k, kok = load_fastlanes_dict_u8_kernel(ctx)
    if !kok {
        gpu::unload(k)
        let cs, ch, ok_c = cpu_fastlanes_dict_u8_filter_sum(packed[..], n_vals, dict_mask, dict_vals)
        return cs, ch, (clock_ns() - t0) / 1e6, ok_c
    }
    let s, h, ms, ok = stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k, packed[..], n_vals, dict_mask, dict_vals)
    gpu::unload(k)
    return s, h, ms, ok
}

// Dynamic N-GPU (iGPU + dGPU) + CPU stealing work-queue over morsels!
fn ngpu_workdeque_filter_sum_u32(ctx_a: const gpu::DeviceContext&, ctx_b: const gpu::DeviceContext&,
                                 vals: const u32[:], thresh: u32, morsel_rows: i64 = 262144) -> u64, u64, f64 {
    let t0 = clock_ns()
    let n = vals.len
    if n <= 0 { return 0, 0, 0.0 }
    let mr = if morsel_rows > 0 { morsel_rows } else { 262144 }
    let nm = (n + mr - 1) / mr
    var next_morsel: i64 = 0
    var sum: u64 = 0
    var hits: u64 = 0
    let a_hw = gpu::backend(ctx_a) != gpu::Backend.CpuEmu
    let b_hw = gpu::backend(ctx_b) != gpu::Backend.CpuEmu
    // Dynamic stealing rounds: overlap GPU A + GPU B when both are HW, use single live HW GPU
    // when only one is HW, and fold remainder/fallback morsels on CPU!
    while next_morsel < nm {
        if a_hw && b_hw && next_morsel + 1 < nm {
            let m0 = next_morsel
            let m1 = m0 + 1
            next_morsel += 2
            let s0 = m0 * mr
            let e0 = if s0 + mr > n { n } else { s0 + mr }
            let s1 = m1 * mr
            let e1 = if s1 + mr > n { n } else { s1 + mr }
            let span_len = e1 - s0
            let pct_a = ((e0 - s0) * 100) / span_len
            let ds, dh, _ = dual_gpu_filter_sum_u32(ctx_a, ctx_b, vals[s0..e1], thresh, pct_a)
            sum = gfork_columns::agg_add_u64(sum, ds)
            hits = gfork_columns::agg_add_u64(hits, dh)
        } else if a_hw != b_hw {
            let m = next_morsel
            next_morsel += 1
            let s0 = m * mr
            let e0 = if s0 + mr > n { n } else { s0 + mr }
            let cfg = HybridConfig { force_hybrid: true, .. }
            let r = if a_hw { filter_sum_u32(ctx_a, true, vals[s0..e0], thresh, cfg) } else { filter_sum_u32(ctx_b, true, vals[s0..e0], thresh, cfg) }
            sum = gfork_columns::agg_add_u64(sum, r.sum)
            hits = gfork_columns::agg_add_u64(hits, r.hits)
        } else {
            let m = next_morsel
            next_morsel += 1
            let s0 = m * mr
            let e0 = if s0 + mr > n { n } else { s0 + mr }
            let cs, ch = cpu_eval_morsels_u32(vals[s0..e0], thresh, 0, 1, e0 - s0)
            sum = gfork_columns::agg_add_u64(sum, cs)
            hits = gfork_columns::agg_add_u64(hits, ch)
        }
    }
    return sum, hits, (clock_ns() - t0) / 1e6
}

// ============================================================================
// Stage 45A: GPU Active-Pair Reduction Kernel (`k_active_pair_reduce_u32`)
// ============================================================================
// Portable 32-bit-ABI Interaction-Net active-pair wave reduction (PTX 6.0 + SPIR-V 1.3).
// Tag encoding matches `ilp::NET_FREE=0, NET_ERA=1, NET_NUM=2, NET_ADD=3, NET_MUL=4, NET_DUP=5, NET_DONE=6`.
#gpu::kernel(256)
fn k_active_pair_reduce_u32(lt: const u32[:], lv: const u32[:],
                            rt: const u32[:], rv: const u32[:],
                            out_t: distinct u32[:], out_v: distinct u32[:]) {
    let i = gpu::gid_x()
    if i < lt.len && i < lv.len && i < rt.len && i < rv.len && i < out_t.len && i < out_v.len {
        let a = lt[i]
        let x = lv[i]
        let b = rt[i]
        let y = rv[i]
        var ot: u32 = 6
        var ov: u32 = x ^ y
        if a == 0 || b == 0 {
            ot = 0
            ov = 0
        } else if a == 1 || b == 1 {
            ot = 1
            ov = 0
        } else if (a == 3 && b == 2) || (a == 2 && b == 3) {
            ot = 2
            ov = x + y
        } else if (a == 4 && b == 2) || (a == 2 && b == 4) {
            ot = 2
            ov = x * y
        } else if (a == 5 && b == 2) || (a == 2 && b == 5) {
            ot = 2
            ov = x ^ y
        } else if a == 2 && b == 2 {
            ot = 6
            ov = x + y
        }
        out_t[i] = ot
        out_v[i] = ov
    }
}

// Dispatches a single active-pair wave onto live CUDA/Vulkan GPU (bit-identical to `ilp::active_pair_reduce_wave_1t`).
fn gpu_active_pair_reduce_wave(ctx: const gpu::DeviceContext&,
                               lt: const u32[:], lv: const u32[:],
                               rt: const u32[:], rv: const u32[:],
                               out_t: u32[>..]&, out_v: u32[>..]&) -> bool {
    return gpu_active_pair_reduce_multi_wave(ctx, lt, lv, rt, rv, 1, out_t, out_v)
}

// Step 46-0 (`CP-157`): Resident multi-wave GPU Active-Pair Arena runner — uploads once, batches up to
// 32 waves per `ComputePass` in VRAM using ping-pong `(lt, lv) <-> (ot, ov)` buffers (0 per-wave PCIe copies!),
// and reads back once at the end. Transparently falls back to CPU multi-wave loop on `CpuEmu`/alloc failure.
fn gpu_active_pair_reduce_multi_wave(ctx: const gpu::DeviceContext&,
                                     lt: const u32[:], lv: const u32[:],
                                     rt: const u32[:], rv: const u32[:],
                                     n_waves: i64,
                                     out_t: u32[>..]&, out_v: u32[>..]&) -> bool {
    let n = lt.len
    if n < 0 || n_waves <= 0 || lv.len != n || rt.len != n || rv.len != n { return false }
    if n == 0 {
        out_t.clear(); out_v.clear()
        return true
    }
    fn run_cpu_waves() {
        out_t.clear(); out_t.resize(n, 0)
        out_v.clear(); out_v.resize(n, 0)
        for i in 0..n { out_t[i] = lt[i]; out_v[i] = lv[i] }
        for _w in 0..n_waves {
            for i in 0..n {
                let pk = ilp::net_step_pair_packed(((out_t[i] as u64) << 32) | out_v[i], ((rt[i] as u64) << 32) | rv[i])
                out_t[i] = (pk >> 32) as! u32
                out_v[i] = (pk & 0xFFFFFFFF) as! u32
            }
        }
    }
    if gpu::backend(ctx) == gpu::Backend.CpuEmu || n > MAX_DIRECT_GRID_ELEMS {
        run_cpu_waves()
        return true
    }
    let bdl = gpu_bundle(k_active_pair_reduce_u32)
    let k, kok = gpu::load_bundle(ctx, bdl, "k_active_pair_reduce_u32")
    if !kok {
        gpu::unload(k)
        run_cpu_waves()
        return true
    }
    let d_lt, o1 = gpu::alloc_shared<u32>(ctx, n)
    let d_lv, o2 = gpu::alloc_shared<u32>(ctx, n)
    let d_rt, o3 = gpu::alloc_shared<u32>(ctx, n)
    let d_rv, o4 = gpu::alloc_shared<u32>(ctx, n)
    let d_ot, o5 = gpu::alloc_shared<u32>(ctx, n)
    let d_ov, o6 = gpu::alloc_shared<u32>(ctx, n)
    if !(o1 && o2 && o3 && o4 && o5 && o6) {
        gpu::free<u32>(d_lt); gpu::free<u32>(d_lv); gpu::free<u32>(d_rt)
        gpu::free<u32>(d_rv); gpu::free<u32>(d_ot); gpu::free<u32>(d_ov)
        gpu::unload(k)
        run_cpu_waves()
        return true
    }
    let u1 = gpu::upload_async<u32>(ctx, d_lt, lt)
    let u2 = gpu::upload_async<u32>(ctx, d_lv, lv)
    let u3 = gpu::upload_async<u32>(ctx, d_rt, rt)
    let u4 = gpu::upload_async<u32>(ctx, d_rv, rv)
    let d_lt2, _ = gpu::await_upload<u32>(u1)
    let d_lv2, _ = gpu::await_upload<u32>(u2)
    let d_rt2, _ = gpu::await_upload<u32>(u3)
    let d_rv2, _ = gpu::await_upload<u32>(u4)
    let nu = n as! u32
    let blks = gpu::grid_1d(nu, 256)
    let ptr_a_t = gpu::buf_ptr<u32>(d_lt2)
    let ptr_a_v = gpu::buf_ptr<u32>(d_lv2)
    let ptr_b_t = gpu::buf_ptr<u32>(d_ot)
    let ptr_b_v = gpu::buf_ptr<u32>(d_ov)
    let ptr_r_t = gpu::buf_ptr<u32>(d_rt2)
    let ptr_r_v = gpu::buf_ptr<u32>(d_rv2)
    var ok_gpu = true
    var w: i64 = 0
    while w < n_waves {
        let batch_end = min(n_waves, w + 32)
        var pass = gpu::begin_compute(ctx)
        while w < batch_end {
            let even = (w & 1) == 0
            let in_t = if even { ptr_a_t } else { ptr_b_t }
            let in_v = if even { ptr_a_v } else { ptr_b_v }
            let out_tp = if even { ptr_b_t } else { ptr_a_t }
            let out_vp = if even { ptr_b_v } else { ptr_a_v }
            let args: u64[12] = [
                in_t, gpu::arg_u32(nu),
                in_v, gpu::arg_u32(nu),
                ptr_r_t, gpu::arg_u32(nu),
                ptr_r_v, gpu::arg_u32(nu),
                out_tp, gpu::arg_u32(nu),
                out_vp, gpu::arg_u32(nu),
            ]
            gpu::dispatch(pass, k, blks, 1, 1, 256, 1, 1, 0, args[..])
            w += 1
        }
        let pc = gpu::submit_compute(pass)
        let st, _ = gpu::try_await_compute(pc, 1500)
        if st != gpu::DeviceStatus.Ok { ok_gpu = false; break }
    }
    if !ok_gpu {
        run_cpu_waves()
    } else {
        out_t.clear(); out_t.resize(n, 0)
        out_v.clear(); out_v.resize(n, 0)
        if (n_waves & 1) == 1 {
            gpu::readback_u32s(ctx, d_ot, out_t[..])
            gpu::readback_u32s(ctx, d_ov, out_v[..])
        } else {
            gpu::readback_u32s(ctx, d_lt2, out_t[..])
            gpu::readback_u32s(ctx, d_lv2, out_v[..])
        }
    }
    gpu::free<u32>(d_lt2); gpu::free<u32>(d_lv2); gpu::free<u32>(d_rt2)
    gpu::free<u32>(d_rv2); gpu::free<u32>(d_ot); gpu::free<u32>(d_ov)
    gpu::unload(k)
    return true
}

// ============================================================================
// 53C-CROSS-PILLAR-TRANSPLANTS (T1): Portable `2×u32` CAS 64-Bit GPU GroupBy
// & HashJoin (`0` 64-bit atomics -> runs identically on CUDA, Vulkan, WGSL, CpuEmu!)
// ============================================================================
pure inline fn feistel_mix32(v_in: u32) -> u32 {
    var v = v_in
    v ^= v >> 16; v *= 0x7feb352d
    v ^= v >> 15; v *= 0x846ca68b
    v ^= v >> 16
    return v
}

#gpu::kernel(256)
fn k_hybrid_groupby_u64_2x32(k_lo: const u32[:], k_hi: const u32[:], vals: const u32[:],
                             tab_w0: distinct u32[:], tab_w1: distinct u32[:],
                             agg_lo: distinct u32[:], agg_hi: distinct u32[:], agg_cnt: distinct u32[:],
                             table_bits: u32, ovf: distinct u32[:]) {
    let gid = gpu::gid_x()
    if gid >= k_lo.len || gid >= k_hi.len || gid >= vals.len { return }
    if table_bits < 6 || table_bits > 24 { return }
    let cap: u32 = 1 << table_bits
    if tab_w0.len < cap || tab_w1.len < cap || agg_lo.len < cap || agg_hi.len < cap || agg_cnt.len < cap { return }
    let kl = k_lo[gid]
    let kh = k_hi[gid]
    let h_hi = kh ^ feistel_mix32(kl)
    let h_lo = kl ^ feistel_mix32(h_hi)
    let mask = cap - 1
    let w1 = (h_lo >> table_bits) | (h_hi << (32 - table_bits))
    let rem_hi = (h_hi >> table_bits) & 0x03FFFFFF
    var slot = h_lo & mask
    var found = false
    for p_i in 0..62 {
        let p = p_i as! u32
        let w0 = ((p + 1) << 26) | rem_hi
        if slot < tab_w0.len && slot < tab_w1.len {
            var cur0 = gpu::atomic_load_u32(tab_w0, slot)
            if cur0 == 0 {
                let prev = gpu::atomic_cas_u32(tab_w0, slot, 0, 0xFFFFFFFF)
                if prev == 0 {
                    let _ = gpu::atomic_cas_u32(tab_w1, slot, 0, w1)
                    let _ = gpu::atomic_cas_u32(tab_w0, slot, 0xFFFFFFFF, w0)
                    found = true
                } else {
                    cur0 = prev
                }
            }
            if found { break }
            for _ in 0..1024 {
                if cur0 != 0xFFFFFFFF { break }
                cur0 = gpu::atomic_load_u32(tab_w0, slot)
            }
            if cur0 == 0xFFFFFFFF { break }
            if cur0 == w0 {
                let cur1 = gpu::atomic_or_u32(tab_w1, slot, 0)
                if cur1 == w1 {
                    found = true
                    break
                }
            }
        }
        slot = (slot + 1) & mask
    }
    if found && slot < agg_lo.len && slot < agg_hi.len && slot < agg_cnt.len {
        let v = vals[gid]
        let old_lo = gpu::atomic_add_u32(agg_lo, slot, v)
        if old_lo + v < old_lo {
            let _ = gpu::atomic_add_u32(agg_hi, slot, 1)
        }
        let _ = gpu::atomic_add_u32(agg_cnt, slot, 1)
    } else if ovf.len > 0 {
        let _ = gpu::atomic_cas_u32(ovf, 0, 0, 1)
    }
}

#gpu::kernel(256)
fn k_hybrid_join_probe_u64_2x32(p_lo: const u32[:], p_hi: const u32[:],
                                tab_w0: const u32[:], tab_w1: const u32[:],
                                agg_lo: const u32[:], agg_hi: const u32[:], agg_cnt: const u32[:],
                                table_bits: u32, out_sum_lo: distinct u32[:],
                                out_sum_hi: distinct u32[:], out_cnt: distinct u32[:]) {
    let gid = gpu::gid_x()
    if gid >= p_lo.len || gid >= p_hi.len || gid >= out_sum_lo.len || gid >= out_sum_hi.len || gid >= out_cnt.len { return }
    if table_bits < 6 || table_bits > 24 { return }
    let cap: u32 = 1 << table_bits
    if tab_w0.len < cap || tab_w1.len < cap || agg_lo.len < cap || agg_hi.len < cap || agg_cnt.len < cap { return }
    let kl = p_lo[gid]
    let kh = p_hi[gid]
    let h_hi = kh ^ feistel_mix32(kl)
    let h_lo = kl ^ feistel_mix32(h_hi)
    let mask = cap - 1
    let w1 = (h_lo >> table_bits) | (h_hi << (32 - table_bits))
    let rem_hi = (h_hi >> table_bits) & 0x03FFFFFF
    var slot = h_lo & mask
    var p: u32 = 0
    var slo: u32 = 0
    var shi: u32 = 0
    var cnt: u32 = 0
    while p < 62 {
        let w0 = ((p + 1) << 26) | rem_hi
        if slot < tab_w0.len && slot < tab_w1.len {
            let cur0 = tab_w0[slot]
            if cur0 == 0 { break }
            if cur0 == w0 && tab_w1[slot] == w1 {
                slo = agg_lo[slot]
                shi = agg_hi[slot]
                cnt = agg_cnt[slot]
                break
            }
        }
        p += 1
        slot = (slot + 1) & mask
    }
    out_sum_lo[gid] = slo
    out_sum_hi[gid] = shi
    out_cnt[gid] = cnt
}

root struct GroupByU64Result {
    keys:    u64[>..] = [],
    sums:    u64[>..] = [],
    counts:  u64[>..] = [],
    gpu_ran: bool     = false,
    ok:      bool     = true,
}

fn cpu_groupby_build_2x32(keys: const u64[:], vals: const u32[:], table_bits: u32,
                          r_w0: u32[>..]&, r_w1: u32[>..]&,
                          r_alo: u32[>..]&, r_ahi: u32[>..]&, r_acn: u32[>..]&) -> bool {
    let cap: i64 = (1 as i64) << table_bits
    let mask: u32 = (cap as! u32) - 1
    r_w0.clear(); r_w0.resize(cap, 0)
    r_w1.clear(); r_w1.resize(cap, 0)
    r_alo.clear(); r_alo.resize(cap, 0)
    r_ahi.clear(); r_ahi.resize(cap, 0)
    r_acn.clear(); r_acn.resize(cap, 0)
    for i in 0..keys.len {
        let kl = (keys[i] & 0xFFFFFFFF) as! u32
        let kh = (keys[i] >> 32) as! u32
        let h_hi = kh ^ feistel_mix32(kl)
        let h_lo = kl ^ feistel_mix32(h_hi)
        let w1 = (h_lo >> table_bits) | (h_hi << (32 - table_bits))
        let rem_hi = (h_hi >> table_bits) & 0x03FFFFFF
        var slot = h_lo & mask
        var ok = false
        for p_i in 0..62 {
            let p = p_i as! u32
            let w0 = ((p + 1) << 26) | rem_hi
            let si = slot as i64
            if r_w0[si] == 0 {
                r_w0[si] = w0; r_w1[si] = w1; ok = true; break
            }
            if r_w0[si] == w0 && r_w1[si] == w1 { ok = true; break }
            slot = (slot + 1) & mask
        }
        if !ok { return false }
        let si = slot as i64
        let v = vals[i]
        let old_lo = r_alo[si]
        r_alo[si] = old_lo + v
        if r_alo[si] < old_lo { r_ahi[si] += 1 }
        r_acn[si] += 1
    }
    return true
}

fn groupby_sum_u64_gpu(ctx: const gpu::DeviceContext&, keys: const u64[:], vals: const u32[:],
                       res: GroupByU64Result&, table_bits: u32 = 12) {
    res.keys.clear(); res.sums.clear(); res.counts.clear()
    res.gpu_ran = false
    res.ok = true
    let n = keys.len
    if n < 0 || n != vals.len || table_bits < 6 || table_bits > 24 || n > 0xFFFFFFFF {
        res.ok = false
        return
    }
    if n == 0 { return }
    let cap: i64 = (1 as i64) << table_bits
    let cap_u: u32 = cap as! u32
    var r_w0: u32[>..] = []
    var r_w1: u32[>..] = []
    var r_alo: u32[>..] = []
    var r_ahi: u32[>..] = []
    var r_acn: u32[>..] = []
    if gpu::backend(ctx) == gpu::Backend.CpuEmu {
        if !cpu_groupby_build_2x32(keys, vals, table_bits, r_w0, r_w1, r_alo, r_ahi, r_acn) {
            res.ok = false
            return
        }
    } else {
        let bdl = gpu_bundle(k_hybrid_groupby_u64_2x32)
        let k, ok_k = gpu::load_bundle(ctx, bdl, "k_hybrid_groupby_u64_2x32")
        if !ok_k {
            gpu::unload(k)
            res.ok = false
            return
        }
        var h_klo: u32[>..] = []; h_klo.resize(n, 0)
        var h_khi: u32[>..] = []; h_khi.resize(n, 0)
        for i in 0..n {
            h_klo[i] = (keys[i] & 0xFFFFFFFF) as! u32
            h_khi[i] = (keys[i] >> 32) as! u32
        }
        let d_klo, o1 = gpu::alloc_shared<u32>(ctx, n)
        let d_khi, o2 = gpu::alloc_shared<u32>(ctx, n)
        let d_val, o3 = gpu::alloc_shared<u32>(ctx, n)
        let d_w0, o4 = gpu::alloc_shared<u32>(ctx, cap)
        let d_w1, o5 = gpu::alloc_shared<u32>(ctx, cap)
        let d_alo, o6 = gpu::alloc_shared<u32>(ctx, cap)
        let d_ahi, o7 = gpu::alloc_shared<u32>(ctx, cap)
        let d_acn, o8 = gpu::alloc_shared<u32>(ctx, cap)
        let d_ovf, o9 = gpu::alloc_shared<u32>(ctx, 4)
        if !(o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8 && o9) {
            gpu::free<u32>(d_klo); gpu::free<u32>(d_khi); gpu::free<u32>(d_val)
            gpu::free<u32>(d_w0); gpu::free<u32>(d_w1); gpu::free<u32>(d_alo)
            gpu::free<u32>(d_ahi); gpu::free<u32>(d_acn); gpu::free<u32>(d_ovf)
            gpu::unload(k)
            res.ok = false
            return
        }
        gpu::upload_slice<u32>(ctx, d_klo, h_klo[..])
        gpu::upload_slice<u32>(ctx, d_khi, h_khi[..])
        gpu::upload_slice<u32>(ctx, d_val, vals)
        gpu::memset_u32<u32>(ctx, d_w0, 0)
        gpu::memset_u32<u32>(ctx, d_w1, 0)
        gpu::memset_u32<u32>(ctx, d_alo, 0)
        gpu::memset_u32<u32>(ctx, d_ahi, 0)
        gpu::memset_u32<u32>(ctx, d_acn, 0)
        gpu::memset_u32<u32>(ctx, d_ovf, 0)

        let nu = n as! u32
        var pass = gpu::begin_compute(ctx)
        let args: u64[19] = [
            gpu::buf_ptr<u32>(d_klo), gpu::arg_u32(nu),
            gpu::buf_ptr<u32>(d_khi), gpu::arg_u32(nu),
            gpu::buf_ptr<u32>(d_val), gpu::arg_u32(nu),
            gpu::buf_ptr<u32>(d_w0), gpu::arg_u32(cap_u),
            gpu::buf_ptr<u32>(d_w1), gpu::arg_u32(cap_u),
            gpu::buf_ptr<u32>(d_alo), gpu::arg_u32(cap_u),
            gpu::buf_ptr<u32>(d_ahi), gpu::arg_u32(cap_u),
            gpu::buf_ptr<u32>(d_acn), gpu::arg_u32(cap_u),
            gpu::arg_u32(table_bits),
            gpu::buf_ptr<u32>(d_ovf), gpu::arg_u32(4),
        ]
        gpu::dispatch(pass, k, gpu::grid_1d(nu, 256), 1, 1, 256, 1, 1, 0, args[..])
        let _ = gpu::end_compute(pass)

        r_w0.resize(cap, 0); r_w1.resize(cap, 0)
        r_alo.resize(cap, 0); r_ahi.resize(cap, 0); r_acn.resize(cap, 0)
        var r_ovf: u32[4] = [0, 0, 0, 0]
        gpu::readback_u32s(ctx, d_w0, r_w0[..])
        gpu::readback_u32s(ctx, d_w1, r_w1[..])
        gpu::readback_u32s(ctx, d_alo, r_alo[..])
        gpu::readback_u32s(ctx, d_ahi, r_ahi[..])
        gpu::readback_u32s(ctx, d_acn, r_acn[..])
        gpu::readback_u32s(ctx, d_ovf, r_ovf[..])
        gpu::free<u32>(d_klo); gpu::free<u32>(d_khi); gpu::free<u32>(d_val)
        gpu::free<u32>(d_w0); gpu::free<u32>(d_w1); gpu::free<u32>(d_alo)
        gpu::free<u32>(d_ahi); gpu::free<u32>(d_acn); gpu::free<u32>(d_ovf)
        gpu::unload(k)

        res.gpu_ran = true
        if r_ovf[0] != 0 { res.ok = false; return }
    }
    let mask = cap_u - 1
    for s in 0..cap {
        let w0 = r_w0[s]
        if w0 == 0 || w0 == 0xFFFFFFFF { continue }
        let p = (w0 >> 26) - 1
        let home = ((s as! u32) - p) & mask
        let h_lo = home | (r_w1[s] << table_bits)
        let h_hi = (r_w1[s] >> (32 - table_bits)) | ((w0 & 0x03FFFFFF) << table_bits)
        let kl = h_lo ^ feistel_mix32(h_hi)
        let kh = h_hi ^ feistel_mix32(kl)
        res.keys.push(((kh as u64) << 32) | kl)
        res.sums.push(((r_ahi[s] as u64) << 32) | r_alo[s])
        res.counts.push(r_acn[s])
    }
}

// Portable `2×u32` CAS 64-bit HashJoin: builds key->(sum, count) table on `(build_keys, build_vals)`
// and probes `probe_keys` in 1 GPU pass (`out_sums[i]`, `out_counts[i]`; exact CPU fallback on `CpuEmu`).
fn hash_join_u64_gpu(ctx: const gpu::DeviceContext&,
                     build_keys: const u64[:], build_vals: const u32[:],
                     probe_keys: const u64[:], out_sums: u64[>..]&, out_counts: u64[>..]&,
                     table_bits: u32 = 12) -> bool {
    out_sums.clear(); out_counts.clear()
    let nb = build_keys.len
    let np = probe_keys.len
    if nb < 0 || np < 0 || nb != build_vals.len || table_bits < 6 || table_bits > 24 ||
       nb > 0xFFFFFFFF || np > 0xFFFFFFFF {
        return false
    }
    if np == 0 { return true }
    if nb == 0 {
        out_sums.resize(np, 0)
        out_counts.resize(np, 0)
        return true
    }
    if gpu::backend(ctx) == gpu::Backend.CpuEmu {
        var r_w0: u32[>..] = []; var r_w1: u32[>..] = []
        var r_alo: u32[>..] = []; var r_ahi: u32[>..] = []; var r_acn: u32[>..] = []
        if !cpu_groupby_build_2x32(build_keys, build_vals, table_bits, r_w0, r_w1, r_alo, r_ahi, r_acn) {
            return false
        }
        let mask: u32 = ((1 as u32) << table_bits) - 1
        out_sums.resize(np, 0); out_counts.resize(np, 0)
        for i in 0..np {
            let kl = (probe_keys[i] & 0xFFFFFFFF) as! u32
            let kh = (probe_keys[i] >> 32) as! u32
            let h_hi = kh ^ feistel_mix32(kl)
            let h_lo = kl ^ feistel_mix32(h_hi)
            let w1 = (h_lo >> table_bits) | (h_hi << (32 - table_bits))
            let rem_hi = (h_hi >> table_bits) & 0x03FFFFFF
            var slot = h_lo & mask
            for p_i in 0..62 {
                let p = p_i as! u32
                let w0 = ((p + 1) << 26) | rem_hi
                let si = slot as i64
                let cur0 = r_w0[si]
                if cur0 == 0 { break }
                if cur0 == w0 && r_w1[si] == w1 {
                    out_sums[i] = ((r_ahi[si] as u64) << 32) | r_alo[si]
                    out_counts[i] = r_acn[si]
                    break
                }
                slot = (slot + 1) & mask
            }
        }
        return true
    }
    let bdl_b = gpu_bundle(k_hybrid_groupby_u64_2x32)
    let bdl_p = gpu_bundle(k_hybrid_join_probe_u64_2x32)
    let kb, ok_b = gpu::load_bundle(ctx, bdl_b, "k_hybrid_groupby_u64_2x32")
    let kp, ok_p = gpu::load_bundle(ctx, bdl_p, "k_hybrid_join_probe_u64_2x32")
    if !ok_b || !ok_p { gpu::unload(kb); gpu::unload(kp); return false }

    let cap: i64 = (1 as i64) << table_bits
    let cap_u: u32 = cap as! u32
    var b_lo: u32[>..] = []; b_lo.resize(nb, 0)
    var b_hi: u32[>..] = []; b_hi.resize(nb, 0)
    for i in 0..nb { b_lo[i] = (build_keys[i] & 0xFFFFFFFF) as! u32; b_hi[i] = (build_keys[i] >> 32) as! u32 }
    var p_lo: u32[>..] = []; p_lo.resize(np, 0)
    var p_hi: u32[>..] = []; p_hi.resize(np, 0)
    for i in 0..np { p_lo[i] = (probe_keys[i] & 0xFFFFFFFF) as! u32; p_hi[i] = (probe_keys[i] >> 32) as! u32 }

    let d_blo, o1 = gpu::alloc_shared<u32>(ctx, nb)
    let d_bhi, o2 = gpu::alloc_shared<u32>(ctx, nb)
    let d_bvl, o3 = gpu::alloc_shared<u32>(ctx, nb)
    let d_plo, o4 = gpu::alloc_shared<u32>(ctx, np)
    let d_phi, o5 = gpu::alloc_shared<u32>(ctx, np)
    let d_w0,  o6 = gpu::alloc_shared<u32>(ctx, cap)
    let d_w1,  o7 = gpu::alloc_shared<u32>(ctx, cap)
    let d_alo, o8 = gpu::alloc_shared<u32>(ctx, cap)
    let d_ahi, o9 = gpu::alloc_shared<u32>(ctx, cap)
    let d_acn, o10 = gpu::alloc_shared<u32>(ctx, cap)
    let d_ovf, o11 = gpu::alloc_shared<u32>(ctx, 4)
    let d_olo, o12 = gpu::alloc_shared<u32>(ctx, np)
    let d_ohi, o13 = gpu::alloc_shared<u32>(ctx, np)
    let d_ocn, o14 = gpu::alloc_shared<u32>(ctx, np)
    if !(o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8 && o9 && o10 && o11 && o12 && o13 && o14) {
        gpu::free<u32>(d_blo); gpu::free<u32>(d_bhi); gpu::free<u32>(d_bvl)
        gpu::free<u32>(d_plo); gpu::free<u32>(d_phi); gpu::free<u32>(d_w0); gpu::free<u32>(d_w1)
        gpu::free<u32>(d_alo); gpu::free<u32>(d_ahi); gpu::free<u32>(d_acn); gpu::free<u32>(d_ovf)
        gpu::free<u32>(d_olo); gpu::free<u32>(d_ohi); gpu::free<u32>(d_ocn)
        gpu::unload(kb); gpu::unload(kp)
        return false
    }
    gpu::upload_slice<u32>(ctx, d_blo, b_lo[..])
    gpu::upload_slice<u32>(ctx, d_bhi, b_hi[..])
    gpu::upload_slice<u32>(ctx, d_bvl, build_vals)
    gpu::upload_slice<u32>(ctx, d_plo, p_lo[..])
    gpu::upload_slice<u32>(ctx, d_phi, p_hi[..])
    gpu::memset_u32<u32>(ctx, d_w0, 0); gpu::memset_u32<u32>(ctx, d_w1, 0)
    gpu::memset_u32<u32>(ctx, d_alo, 0); gpu::memset_u32<u32>(ctx, d_ahi, 0)
    gpu::memset_u32<u32>(ctx, d_acn, 0); gpu::memset_u32<u32>(ctx, d_ovf, 0)

    let nbu = nb as! u32
    let npu = np as! u32
    var pass = gpu::begin_compute(ctx)
    let bargs: u64[19] = [
        gpu::buf_ptr<u32>(d_blo), gpu::arg_u32(nbu),
        gpu::buf_ptr<u32>(d_bhi), gpu::arg_u32(nbu),
        gpu::buf_ptr<u32>(d_bvl), gpu::arg_u32(nbu),
        gpu::buf_ptr<u32>(d_w0), gpu::arg_u32(cap_u),
        gpu::buf_ptr<u32>(d_w1), gpu::arg_u32(cap_u),
        gpu::buf_ptr<u32>(d_alo), gpu::arg_u32(cap_u),
        gpu::buf_ptr<u32>(d_ahi), gpu::arg_u32(cap_u),
        gpu::buf_ptr<u32>(d_acn), gpu::arg_u32(cap_u),
        gpu::arg_u32(table_bits),
        gpu::buf_ptr<u32>(d_ovf), gpu::arg_u32(4),
    ]
    gpu::dispatch(pass, kb, gpu::grid_1d(nbu, 256), 1, 1, 256, 1, 1, 0, bargs[..])
    let pargs: u64[21] = [
        gpu::buf_ptr<u32>(d_plo), gpu::arg_u32(npu),
        gpu::buf_ptr<u32>(d_phi), gpu::arg_u32(npu),
        gpu::buf_ptr<u32>(d_w0), gpu::arg_u32(cap_u),
        gpu::buf_ptr<u32>(d_w1), gpu::arg_u32(cap_u),
        gpu::buf_ptr<u32>(d_alo), gpu::arg_u32(cap_u),
        gpu::buf_ptr<u32>(d_ahi), gpu::arg_u32(cap_u),
        gpu::buf_ptr<u32>(d_acn), gpu::arg_u32(cap_u),
        gpu::arg_u32(table_bits),
        gpu::buf_ptr<u32>(d_olo), gpu::arg_u32(npu),
        gpu::buf_ptr<u32>(d_ohi), gpu::arg_u32(npu),
        gpu::buf_ptr<u32>(d_ocn), gpu::arg_u32(npu),
    ]
    gpu::dispatch(pass, kp, gpu::grid_1d(npu, 256), 1, 1, 256, 1, 1, 0, pargs[..])
    let _ = gpu::end_compute(pass)

    var r_ovf: u32[4] = [0, 0, 0, 0]
    var r_olo: u32[>..] = []; r_olo.resize(np, 0)
    var r_ohi: u32[>..] = []; r_ohi.resize(np, 0)
    var r_ocn: u32[>..] = []; r_ocn.resize(np, 0)
    gpu::readback_u32s(ctx, d_ovf, r_ovf[..])
    gpu::readback_u32s(ctx, d_olo, r_olo[..])
    gpu::readback_u32s(ctx, d_ohi, r_ohi[..])
    gpu::readback_u32s(ctx, d_ocn, r_ocn[..])
    gpu::free<u32>(d_blo); gpu::free<u32>(d_bhi); gpu::free<u32>(d_bvl)
    gpu::free<u32>(d_plo); gpu::free<u32>(d_phi); gpu::free<u32>(d_w0); gpu::free<u32>(d_w1)
    gpu::free<u32>(d_alo); gpu::free<u32>(d_ahi); gpu::free<u32>(d_acn); gpu::free<u32>(d_ovf)
    gpu::free<u32>(d_olo); gpu::free<u32>(d_ohi); gpu::free<u32>(d_ocn)
    gpu::unload(kb); gpu::unload(kp)

    if r_ovf[0] != 0 { return false }
    out_sums.resize(np, 0); out_counts.resize(np, 0)
    for i in 0..np {
        out_sums[i] = ((r_ohi[i] as u64) << 32) | r_olo[i]
        out_counts[i] = r_ocn[i]
    }
    return true
}

// ============================================================================
// Stage 54B (`54B-GPU-PACKED-UPLOAD-AND-RETIRE-GPUCOL`): Migrated from retired `stdlib/gpu_col.goose`
// (-1 stdlib file: `GpuColCache`, SMEM-DFA, Warp/Tile Bitonic Sorts, 1-Barrier CUDA Kernels, & WAL CDC)
// ============================================================================

@monoid(0)
pure fn col_add_u32(a: u32, b: u32) -> u32 = a + b;

#gpu::kernel(256)
fn k_filter_project_u32(n: u32, thresh: f32, metrics: const f32[:], vals: const u32[:], out_vals: u32[:]) {
    let i = gpu::gid_x();
    if i < n && i < metrics.len && i < vals.len && i < out_vals.len {
        out_vals[i] = select(metrics[i] > thresh, vals[i], 0 as u32);
    }
}

#gpu::kernel(256)
fn k_fused_filter_sum_u32(n: u32, thresh: f32, metrics: const f32[:], vals: const u32[:],
                          block_sums: distinct u64[:], block_cnts: distinct u32[:]) {
    if block_sums.len == 0 { return; }
    var s_sum: gpu::SharedTile<u64, 256> = gpu::SharedTile<u64, 256> { data: [0; 256] };
    var s_cnt: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] };
    let tid = gpu::tid_x();
    let bid = gpu::bid_x();
    let grid_stride: u64 = (block_sums.len as! u64) * 256;
    let n64: u64 = n;
    let mlen64: u64 = metrics.len as! u64;
    let vlen64: u64 = vals.len as! u64;
    var acc_s: u64 = 0;
    var acc_c: u32 = 0;
    var i: u64 = (bid as u64) * 256 + tid;
    while i < n64 && i < mlen64 && i < vlen64 {
        let hit = metrics[i] > thresh;
        let vv: u64 = vals[i];
        acc_s += select(hit, vv, 0 as u64);
        acc_c += select(hit, 1 as u32, 0 as u32);
        i += grid_stride;
    }
    var s_lo: u32 = (acc_s & 0xffffffff) as! u32;
    var s_hi: u32 = (acc_s >> 32) as! u32;
    var c_w: u32 = acc_c;
    var sh_m: u32 = 16;
    while sh_m > 0 {
        let p_lo = gpu::warp_shfl_xor(s_lo, sh_m);
        let p_hi = gpu::warp_shfl_xor(s_hi, sh_m);
        let p_c  = gpu::warp_shfl_xor(c_w, sh_m);
        let n_lo = s_lo + p_lo;
        let cry  = select(n_lo < s_lo, 1 as u32, 0 as u32);
        s_lo = n_lo;
        s_hi = s_hi + p_hi + cry;
        c_w  = c_w + p_c;
        sh_m = sh_m >> 1;
    }
    if tid < 256 {
        s_sum.data[tid] = ((s_hi as u64) << 32) | s_lo;
        s_cnt.data[tid] = c_w;
    }
    gpu::workgroup_barrier();
    if tid == 0 {
        var tot_s: u64 = 0;
        var tot_c: u32 = 0;
        var w: u32 = 0;
        while w < 256 {
            tot_s += s_sum.data[w];
            tot_c += s_cnt.data[w];
            w += 32;
        }
        if bid < block_sums.len && bid < block_cnts.len {
            block_sums[bid] = tot_s;
            block_cnts[bid] = tot_c;
        }
    }
}

#gpu::kernel(256)
fn k_fused_filter_groupby8_u32(
    n: u32, thresh: f32,
    grps: const u32[:], metrics: const f32[:], vals: const u32[:],
    out_s0: distinct u64[:], out_s1: distinct u64[:], out_s2: distinct u64[:], out_s3: distinct u64[:],
    out_s4: distinct u64[:], out_s5: distinct u64[:], out_s6: distinct u64[:], out_s7: distinct u64[:],
    out_c0: distinct u32[:], out_c1: distinct u32[:], out_c2: distinct u32[:], out_c3: distinct u32[:],
    out_c4: distinct u32[:], out_c5: distinct u32[:], out_c6: distinct u32[:], out_c7: distinct u32[:]
) {
    if out_s0.len == 0 { return; }
    var s_a: gpu::SharedTile<u64, 256> = gpu::SharedTile<u64, 256> { data: [0; 256] };
    var s_b: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] };
    let tid = gpu::tid_x();
    let bid = gpu::bid_x();
    let grid_stride: u64 = (out_s0.len as! u64) * 256;
    let n64: u64 = n;
    let glen64: u64 = grps.len as! u64;
    let mlen64: u64 = metrics.len as! u64;
    let vlen64: u64 = vals.len as! u64;
    var s0: u64 = 0; var s1: u64 = 0; var s2: u64 = 0; var s3: u64 = 0;
    var s4: u64 = 0; var s5: u64 = 0; var s6: u64 = 0; var s7: u64 = 0;
    var c0: u32 = 0; var c1: u32 = 0; var c2: u32 = 0; var c3: u32 = 0;
    var c4: u32 = 0; var c5: u32 = 0; var c6: u32 = 0; var c7: u32 = 0;
    var i: u64 = (bid as u64) * 256 + tid;
    while i < n64 && i < glen64 && i < mlen64 && i < vlen64 {
        let hit = metrics[i] > thresh;
        let g = grps[i];
        let v: u64 = select(hit, vals[i] as u64, 0 as u64);
        let one = select(hit, 1 as u32, 0 as u32);
        s0 += select(g == 0, v, 0 as u64); c0 += select(g == 0, one, 0 as u32);
        s1 += select(g == 1, v, 0 as u64); c1 += select(g == 1, one, 0 as u32);
        s2 += select(g == 2, v, 0 as u64); c2 += select(g == 2, one, 0 as u32);
        s3 += select(g == 3, v, 0 as u64); c3 += select(g == 3, one, 0 as u32);
        s4 += select(g == 4, v, 0 as u64); c4 += select(g == 4, one, 0 as u32);
        s5 += select(g == 5, v, 0 as u64); c5 += select(g == 5, one, 0 as u32);
        s6 += select(g == 6, v, 0 as u64); c6 += select(g == 6, one, 0 as u32);
        s7 += select(g == 7, v, 0 as u64); c7 += select(g == 7, one, 0 as u32);
        i += grid_stride;
    }
    var lane_s: u64 = 0;
    var lane_c: u32 = 0;
    let lane = tid & 31;
    var g_idx: u32 = 0;
    while g_idx < 8 {
        var sv: u64 = s0; var cv: u32 = c0;
        if g_idx == 1 { sv = s1; cv = c1; }
        else if g_idx == 2 { sv = s2; cv = c2; }
        else if g_idx == 3 { sv = s3; cv = c3; }
        else if g_idx == 4 { sv = s4; cv = c4; }
        else if g_idx == 5 { sv = s5; cv = c5; }
        else if g_idx == 6 { sv = s6; cv = c6; }
        else if g_idx == 7 { sv = s7; cv = c7; }
        var glo: u32 = (sv & 0xffffffff) as! u32;
        var ghi: u32 = (sv >> 32) as! u32;
        var gc: u32 = cv;
        var sh_m: u32 = 16;
        while sh_m > 0 {
            let plo = gpu::warp_shfl_xor(glo, sh_m);
            let phi = gpu::warp_shfl_xor(ghi, sh_m);
            let pc  = gpu::warp_shfl_xor(gc, sh_m);
            let nlo = glo + plo;
            let cry = select(nlo < glo, 1 as u32, 0 as u32);
            glo = nlo;
            ghi = ghi + phi + cry;
            gc  = gc + pc;
            sh_m = sh_m >> 1;
        }
        let wsum: u64 = ((ghi as u64) << 32) | glo;
        if lane == g_idx {
            lane_s = wsum;
            lane_c = gc;
        }
        g_idx += 1;
    }
    if tid < 256 {
        s_a.data[tid] = lane_s;
        s_b.data[tid] = lane_c;
    }
    gpu::workgroup_barrier();
    if tid == 0 {
        var g_out: u32 = 0;
        while g_out < 8 {
            var rs: u64 = 0;
            var rc: u32 = 0;
            var w: u32 = 0;
            while w < 256 {
                let slot = w + g_out;
                if slot < 256 {
                    rs += s_a.data[slot];
                    rc += s_b.data[slot];
                }
                w += 32;
            }
            if g_out == 0 && bid < out_s0.len && bid < out_c0.len { out_s0[bid] = rs; out_c0[bid] = rc; }
            else if g_out == 1 && bid < out_s1.len && bid < out_c1.len { out_s1[bid] = rs; out_c1[bid] = rc; }
            else if g_out == 2 && bid < out_s2.len && bid < out_c2.len { out_s2[bid] = rs; out_c2[bid] = rc; }
            else if g_out == 3 && bid < out_s3.len && bid < out_c3.len { out_s3[bid] = rs; out_c3[bid] = rc; }
            else if g_out == 4 && bid < out_s4.len && bid < out_c4.len { out_s4[bid] = rs; out_c4[bid] = rc; }
            else if g_out == 5 && bid < out_s5.len && bid < out_c5.len { out_s5[bid] = rs; out_c5[bid] = rc; }
            else if g_out == 6 && bid < out_s6.len && bid < out_c6.len { out_s6[bid] = rs; out_c6[bid] = rc; }
            else if g_out == 7 && bid < out_s7.len && bid < out_c7.len { out_s7[bid] = rs; out_c7[bid] = rc; }
            g_out += 1;
        }
    }
}

const DFA_CLASSES:    i64 = 8;
const DFA_MAX_STATES: i64 = 32;

struct SmemDfa {
    cls_tbl:     u32[256] = [0; 256],
    dfa_tbl:     u32[256] = [0; 256],
    accept_mask: u64      = 0,
    num_states:  i64      = 1,
    num_classes: i64      = 1,
}

fn build_multi_literal_dfa(patterns: const u8[:][:]) -> SmemDfa, bool {
    var dfa = SmemDfa {};
    var next_cls: u32 = 1;
    for p in patterns {
        if p.len == 0 { return dfa, false; }
        for b in p {
            if dfa.cls_tbl[b] == 0 {
                if next_cls >= (DFA_CLASSES as! u32) { return dfa, false; }
                dfa.cls_tbl[b] = next_cls;
                next_cls += 1;
            }
        }
    }
    dfa.num_classes = next_cls;

    var goto_tbl: i32[256] = [-1; 256];
    var fail:     i32[32]  = [0; 32];
    var out_mask: u64      = 0;
    var nstates:  i64      = 1;

    for p in patterns {
        var cur: i64 = 0;
        for b in p {
            let c = dfa.cls_tbl[b] as i64;
            let idx = cur * DFA_CLASSES + c;
            if goto_tbl[idx] < 0 {
                if nstates >= DFA_MAX_STATES { return dfa, false; }
                goto_tbl[idx] = nstates as! i32;
                nstates += 1;
            }
            cur = goto_tbl[idx];
        }
        out_mask |= (1 as u64) << (cur as! u64);
    }

    var q: i64[32] = [0; 32];
    var qh: i64 = 0;
    var qt: i64 = 0;
    for c in 0..DFA_CLASSES {
        let nxt = goto_tbl[c];
        if nxt >= 0 {
            dfa.dfa_tbl[c] = nxt as! u32;
            fail[nxt] = 0;
            q[qt] = nxt;
            qt += 1;
        } else {
            dfa.dfa_tbl[c] = 0;
        }
    }
    while qh < qt {
        let r = q[qh];
        qh += 1;
        for c in 0..DFA_CLASSES {
            let nxt = goto_tbl[r * DFA_CLASSES + c];
            if nxt >= 0 {
                let f = dfa.dfa_tbl[fail[r] * DFA_CLASSES + c];
                fail[nxt] = f as! i32;
                if ((out_mask >> f) & 1) != 0 {
                    out_mask |= (1 as u64) << (nxt as! u64);
                }
                dfa.dfa_tbl[r * DFA_CLASSES + c] = nxt as! u32;
                q[qt] = nxt;
                qt += 1;
            } else {
                dfa.dfa_tbl[r * DFA_CLASSES + c] = dfa.dfa_tbl[fail[r] * DFA_CLASSES + c];
            }
        }
    }
    for st in 0..nstates {
        if ((out_mask >> (st as! u64)) & 1) != 0 {
            for c in 0..DFA_CLASSES { dfa.dfa_tbl[st * DFA_CLASSES + c] = st as! u32; }
        }
    }
    dfa.accept_mask = out_mask;
    dfa.num_states = nstates;
    return dfa, true;
}

pure fn smem_dfa_match_cpu(dfa: const SmemDfa&, s: const u8[:]) -> bool {
    var st: u32 = 0;
    for b in s {
        let cls = dfa.cls_tbl[b];
        st = dfa.dfa_tbl[st * 8 + cls];
    }
    return ((dfa.accept_mask >> st) & 1) != 0;
}

#gpu::kernel(256)
fn k_smem_dfa_filter(n: u32, accept_mask: u64,
                     cls_tbl: const u32[:], dfa_tbl: const u32[:],
                     str_offs: const u32[:], str_data: const u8[:],
                     hit_cnt: distinct u32[:], out_hits: distinct u32[:], warp_pop_out: distinct u32[:]) {
    if hit_cnt.len == 0 { return; }
    var s_cls = gpu::SharedTile<u32, 256> { data: [0; 256] };
    var s_dfa = gpu::SharedTile<u32, 256> { data: [0; 256] };
    let tid = gpu::tid_x();
    let gid = gpu::gid_x();
    if tid < cls_tbl.len { s_cls.data[tid] = cls_tbl[tid]; } else { s_cls.data[tid] = 0; }
    if tid < dfa_tbl.len { s_dfa.data[tid] = dfa_tbl[tid]; } else { s_dfa.data[tid] = 0; }
    gpu::workgroup_barrier();

    var matched = false;
    if str_offs.len > 1 && gid < n && gid < str_offs.len - 1 {
        let s0 = str_offs[gid];
        let s1 = str_offs[gid + 1];
        var st: u32 = 0;
        var p = s0;
        while p < s1 && p < str_data.len {
            let b: u32 = str_data[p];
            if b < 256 {
                let cls = s_cls.data[b];
                let idx = st * 8 + cls;
                if idx < 256 { st = s_dfa.data[idx]; }
            }
            p += 1;
        }
        matched = ((accept_mask >> st) & 1) != 0;
    }

    let ballot = gpu::warp_ballot(matched);
    let wpop = gpu::popcount_u32(ballot);
    if gid < warp_pop_out.len {
        warp_pop_out[gid] = wpop;
    }
    let slot = gpu::warp_alloc_u32(hit_cnt, 0, matched);
    if matched && slot < out_hits.len {
        out_hits[slot] = gid;
    }
}

#gpu::kernel(256)
fn k_warp_sort32_u32(n: u32, src: const u32[:], dst: u32[:]) {
    let gid = gpu::gid_x();
    let lane = gpu::warp_lane();
    var v: u32 = 0xffffffff;
    if gid < n && gid < src.len { v = src[gid]; }
    #insert #run sort_simd::emit_gpu_warp_bitonic_stages(32);
    if gid < n && gid < dst.len { dst[gid] = v; }
}

#gpu::kernel(256)
fn k_tile_sort256_u32(n: u32, src: const u32[:], dst: u32[:]) {
    var tile = gpu::SharedTile<u32, 256> { data: [0; 256] };
    let tid = gpu::tid_x();
    let gid = gpu::gid_x();
    var init_v: u32 = 0xffffffff;
    if gid < n && gid < src.len { init_v = src[gid]; }
    tile.data[tid] = init_v;
    gpu::workgroup_barrier();
    var k: u32 = 2;
    while k <= 256 {
        var j: u32 = k >> 1;
        while j > 0 {
            var cur: u32 = 0xffffffff;
            var p: u32 = 0xffffffff;
            if tid < 256 {
                cur = tile.data[tid];
                let pi = (tid ^ j) & 255;
                p = tile.data[pi];
            }
            gpu::workgroup_barrier();
            let lo = select(cur < p, cur, p);
            let hi = select(cur < p, p, cur);
            let keep_lo = ((tid & j) == 0) == ((tid & k) == 0);
            if tid < 256 {
                tile.data[tid] = select(keep_lo, lo, hi);
            }
            gpu::workgroup_barrier();
            j = j >> 1;
        }
        k = k << 1;
    }
    let out_v = tile.data[tid];
    if gid < n && gid < dst.len { dst[gid] = out_v; }
}

sealed struct GpuColCache {
    r_grp:      gpu::RawBuf,
    r_metric:   gpu::RawBuf,
    r_val:      gpu::RawBuf,
    r_bsums:    gpu::RawBuf,
    r_bcnts:    gpu::RawBuf,
    p_grp:      u64,
    p_metric:   u64,
    p_val:      u64,
    row_count:  i64,
    synced_lsn: u64,
}

trusted fn cache_upload(ctx: const gpu::DeviceContext&,
                        grps: const u32[:], metrics: const f32[:], vals: const u32[:],
                        lsn: u64 = 0) -> linear GpuColCache, gpu::Synced, bool {
    let n = grps.len;
    assert(n > 0 && n <= 0xffffffff && metrics.len == n && vals.len == n);
    let bg, okg = gpu::alloc_shared<u32>(ctx, n);
    let bm, okm = gpu::alloc_shared<f32>(ctx, n);
    let bv, okv = gpu::alloc_shared<u32>(ctx, n);
    let bs, oks = gpu::alloc<u64>(ctx, 256);
    let bc, okc = gpu::alloc<u32>(ctx, 256);
    if !okg || !okm || !okv || !oks || !okc {
        gpu::free<u32>(bg);
        gpu::free<f32>(bm);
        gpu::free<u32>(bv);
        gpu::free<u64>(bs);
        gpu::free<u32>(bc);
        let empty = gpu::raw_empty();
        let cache = GpuColCache {
            r_grp: empty, r_metric: empty, r_val: empty, r_bsums: empty, r_bcnts: empty,
            p_grp: 0, p_metric: 0, p_val: 0, row_count: 0, synced_lsn: 0,
        };
        return cache, gpu::Synced {}, false;
    }
    let bg2, _ = upload_shared_uma_or_dma<u32>(ctx, bg, grps);
    let bm2, _ = upload_shared_uma_or_dma<f32>(ctx, bm, metrics);
    let bv2, _ = upload_shared_uma_or_dma<u32>(ctx, bv, vals);
    let rg = gpu::into_raw<u32>(bg2);
    let rm = gpu::into_raw<f32>(bm2);
    let rv = gpu::into_raw<u32>(bv2);
    let rs = gpu::into_raw<u64>(bs);
    let rc = gpu::into_raw<u32>(bc);
    return GpuColCache {
        r_grp: rg, r_metric: rm, r_val: rv, r_bsums: rs, r_bcnts: rc,
        p_grp: gpu::raw_ptr(rg), p_metric: gpu::raw_ptr(rm), p_val: gpu::raw_ptr(rv),
        row_count: n, synced_lsn: lsn,
    }, gpu::Synced {}, true;
}

trusted fn cache_free(c: linear GpuColCache) {
    var r0 = c.r_grp;    gpu::free_raw(r0);
    var r1 = c.r_metric; gpu::free_raw(r1);
    var r2 = c.r_val;    gpu::free_raw(r2);
    var r3 = c.r_bsums;  gpu::free_raw(r3);
    var r4 = c.r_bcnts;  gpu::free_raw(r4);
    let _ .= c;
}

fn run_filter_sum_u32(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                      cache: const GpuColCache&, thresh: f32) -> u64, u64, f32 {
    if cache.row_count <= 0 { return 0, 0, 0.0; }
    assert(cache.row_count <= 0xffffffff && gpu::kernel_valid(k));
    if gpu::backend(ctx) == gpu::Backend.CpuEmu {
        let n = cache.row_count;
        var hm: f32[>..] = [];
        var hv: u32[>..] = [];
        hm.resize(n, 0.0);
        hv.resize(n, 0);
        gpu::readback_raw_f32s(ctx, cache.r_metric, hm[..]);
        gpu::readback_raw_u32s(ctx, cache.r_val, hv[..]);
        var s: u64 = 0;
        var c: u64 = 0;
        for i in 0..n {
            if hm[i] > thresh {
                s += hv[i];
                c += 1;
            }
        }
        return s, c, 0.0;
    }
    let n32 = cache.row_count as! u32;
    let nb: u32 = if cache.row_count < 65536 { gpu::grid_1d(n32, 256) } else { 256 };
    gpu::memset_raw_u32(ctx, cache.r_bsums, 0);
    gpu::memset_raw_u32(ctx, cache.r_bcnts, 0);
    let args: u64[10] = [
        gpu::arg_u32(n32),
        gpu::arg_f32(thresh),
        cache.p_metric,              cache.row_count as! u64,
        cache.p_val,                 cache.row_count as! u64,
        gpu::raw_ptr(cache.r_bsums), nb,
        gpu::raw_ptr(cache.r_bcnts), nb,
    ];
    var pass = gpu::begin_compute(ctx);
    gpu::dispatch(pass, k, nb, 1, 1, 256, 1, 1, 0, args[..]);
    let _, kms = gpu::end_compute(pass);
    var hs: u64[256] = [0; 256];
    var hc: u32[256] = [0; 256];
    gpu::readback_raw_u64s(ctx, cache.r_bsums, hs[..nb]);
    gpu::readback_raw_u32s(ctx, cache.r_bcnts, hc[..nb]);
    var tot_s: u64 = 0;
    var tot_c: u64 = 0;
    for i in 0..nb { tot_s += hs[i]; tot_c += hc[i]; }
    return tot_s, tot_c, kms;
}

root struct WalCdcTailer {
    sub:           gfork_core::SubRing = gfork_core::sub_new(64),
    last_lsn:      u64                 = 0,
    wal_base_lsn:  u64                 = 0,
    wal_pos:       i64                 = 0,
    wal_crc:       u32                 = 0,
    ingested_rows: i64                 = 0,
    resyncs:       i64                 = 0,
    crc_errors:    i64                 = 0,
    lsn_gaps:      i64                 = 0,
    st_grp:        u32[>..]            = [],
    st_met:        f32[>..]            = [],
    st_val:        f64[>..]            = [],
}

fn cdc_init_table(tbl: gfork_columns::Table&) {
    gfork_columns::table_reset(tbl);
    gfork_columns::table_add_col(tbl, "grp",    gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(tbl, "metric", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(tbl, "val",    gfork_columns::ColType.F64, false);
}

fn cdc_encode_row(grp: u32, metric: f32, val: f64, out: u8[>..]&) {
    out.clear();
    binary::write_u32le(out, grp);
    binary::write_f32le(out, metric);
    binary::write_f64le(out, val);
}

fn cdc_flush_staging(tailer: WalCdcTailer&, tbl: gfork_columns::Table&) {
    let n = tailer.st_grp.len;
    if n == 0 { return; }
    assert(tbl.schema.len == 3 &&
           tbl.schema[0].col_type == gfork_columns::ColType.U32 &&
           tbl.schema[1].col_type == gfork_columns::ColType.F32 &&
           tbl.schema[2].col_type == gfork_columns::ColType.F64);
    gfork_columns::push_rg_header(tbl, n);
    gfork_columns::append_u32_chunk(tbl, tailer.st_grp[..]);
    gfork_columns::append_f32_chunk(tbl, tailer.st_met[..]);
    gfork_columns::append_f64_chunk(tbl, tailer.st_val[..]);
    tailer.st_grp.clear();
    tailer.st_met.clear();
    tailer.st_val.clear();
}

fn cdc_resync(core: const gfork_core::GforkCore&, tailer: WalCdcTailer&, synced_lsn: u64) {
    gfork_core::sub_reset_after_resync(tailer.sub, synced_lsn);
    tailer.last_lsn = synced_lsn;
    tailer.wal_base_lsn = core.wal_archive_base_lsn;
    tailer.wal_pos = 0;
    tailer.wal_crc = core.wal_archive_base_crc;
    tailer.st_grp.clear();
    tailer.st_met.clear();
    tailer.st_val.clear();
    while tailer.wal_pos < core.wal_archive.len {
        let fr = gfork_core::decode_wal_frame(core.wal_archive[tailer.wal_pos..], tailer.wal_crc);
        if !fr.ok || fr.total_len <= 0 { break; }
        if fr.lsn > synced_lsn { break; }
        tailer.wal_crc = fr.frame_crc;
        tailer.wal_pos += fr.total_len;
    }
}

fn cdc_poll(core: const gfork_core::GforkCore&, tailer: WalCdcTailer&,
            tbl: gfork_columns::Table&, flush_partial: bool = false) -> i64 {
    if core.wal_archive_base_lsn != tailer.wal_base_lsn {
        if tailer.last_lsn < core.wal_archive_base_lsn {
            tailer.resyncs += 1;
            if flush_partial && tailer.st_grp.len > 0 { cdc_flush_staging(tailer, tbl); }
            return 0;
        }
        tailer.wal_pos = 0;
        tailer.wal_crc = core.wal_archive_base_crc;
        tailer.wal_base_lsn = core.wal_archive_base_lsn;
    }
    var notices: gfork_core::CommitNotice[>..] = [];
    let st = gfork_core::watch_from(core, tailer.sub, tailer.last_lsn, 0, notices);
    if st == gfork_core::WatchStatus.NeedResync {
        tailer.resyncs += 1;
        if flush_partial && tailer.st_grp.len > 0 { cdc_flush_staging(tailer, tbl); }
        return 0;
    }
    var max_notice_lsn = tailer.last_lsn;
    for notice in notices {
        if notice.lsn > max_notice_lsn { max_notice_lsn = notice.lsn; }
    }
    var added: i64 = 0;
    let wlen = core.wal_archive.len;
    while tailer.wal_pos < wlen && max_notice_lsn > tailer.last_lsn {
        let fr = gfork_core::decode_wal_frame(core.wal_archive[tailer.wal_pos..], tailer.wal_crc);
        if !fr.ok || fr.total_len <= 0 {
            tailer.crc_errors += 1;
            break;
        }
        if fr.lsn > max_notice_lsn { break; }
        if fr.lsn > tailer.last_lsn + 1 {
            tailer.lsn_gaps += 1;
            tailer.resyncs += 1;
            break;
        }
        let v_off = tailer.wal_pos + gfork_core::WAL_REC_HDR + fr.key_len;
        let v_end = tailer.wal_pos + fr.total_len;
        let tbl_match = fr.table_id < 64 && ((tailer.sub.table_mask & ((1 as u64) << fr.table_id)) != 0);
        if fr.lsn > tailer.last_lsn && tbl_match && fr.op == gfork_core::OP_PUT && (v_end - v_off) == 16 {
            let v = core.wal_archive[v_off..v_end];
            tailer.st_grp.push(binary::u32le(v, 0));
            tailer.st_met.push(binary::f32_of_bits(binary::u32le(v, 4)));
            tailer.st_val.push(binary::f64_of_bits(binary::u64le(v, 8)));
            added += 1;
            tailer.ingested_rows += 1;
            if tailer.st_grp.len >= gfork_columns::RG_ROWS {
                cdc_flush_staging(tailer, tbl);
            }
        }
        tailer.wal_crc = fr.frame_crc;
        tailer.wal_pos += fr.total_len;
        if fr.lsn > tailer.last_lsn { tailer.last_lsn = fr.lsn; }
    }
    if flush_partial && tailer.st_grp.len > 0 {
        cdc_flush_staging(tailer, tbl);
    }
    return added;
}
