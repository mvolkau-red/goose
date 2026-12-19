// Pure-Goose Hybrid CPU+GPU Work-Stealing Scheduler over 2,048-row `GforkColumns` morsels (Stage 36C).
// Grounded in `docs/design/gpu_hybrid.tla` and `docs/design/research_gpu_portability_hybrid_and_scale.md`:
//   - 50 ns bypass gate when GPU is unavailable, emulated, or `M < min_gpu_morsels` (16 UMA / 64 Discrete).
//   - `#align(128)` `CachePadded<u64>` double-ended atomic deque (`head` = CPU AVX2, `tail` = GPU EWMA feeder).
//   - Anti-straggler shrink (`b_gpu <= max(1, rem / 2)`) + throughput backoff (`gpu_mpms < 0.25 * cpu_mpms`).
//   - Non-blocking `gpu::submit_compute` / `poll_compute` / `await_compute` overlapped with CPU `par for` waves.
//   - Portable 32-bit-ABI `gpu_bundle(...)` kernels running identically on CUDA, Vulkan (Intel UHD 630 UMA + dGPU),
//     and `Backend.CpuEmu`, folded deterministically with Z3-verified `@monoid(0)` `gfork_columns::agg_add_u64`.
namespace gpu_hybrid;

import std, os, math, gpu, gfork_columns, sort_simd;

// Portable 32-bit-ABI grid-stride Filter+Sum kernel (`val > thresh` -> exact 64-bit sum via split lo/hi u32
// + carry + hit count): caps grid at <=256 blocks (3 KB total readback!) so every thread amortizes
// SMEM barriers across coalesced loads. Compiles via `gpu_bundle` to BOTH PTX 6.0 (CUDA) & SPIR-V 1.3 (Vulkan)!
#gpu::kernel(256)
fn k_hybrid_filter_sum_u32(vals: const u32[:], thresh: u32,
                           blk_lo: u32[:], blk_hi: u32[:], blk_cnt: u32[:]) {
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

// Portable 32-bit-ABI Filter+GroupBy(8) kernel (`vals[i] > thresh`, group = `keys[i] & 7`)
// using 100% portable 32-bit `atomic_add_u32` (statement-level hoisted in `GlslEmitter` -> `cute_spirv`!)
// and exact carry propagation into `out_hi[g]` so 64-bit sums are bit-exact on BOTH CUDA & Vulkan!
#gpu::kernel(256)
fn k_hybrid_filter_gb8_u32(keys: const u32[:], vals: const u32[:], thresh: u32,
                           out_lo: u32[:], out_hi: u32[:], out_cnt: u32[:]) {
    let i = gpu::gid_x()
    if i < keys.len && i < vals.len {
        let v = vals[i]
        if v > thresh {
            let g = keys[i] & 7
            if g < out_lo.len && g < out_hi.len && g < out_cnt.len {
                let prev = gpu::atomic_add_u32(out_lo, g, v)
                if prev + v < prev {
                    let _ = gpu::atomic_add_u32(out_hi, g, 1)
                }
                let _ = gpu::atomic_add_u32(out_cnt, g, 1)
            }
        }
    }
}

// Portable 32-bit-ABI Filter+Compact kernel using `gpu::warp_alloc_u32`
// (PTX `shfl.sync` on CUDA; zero-subgroup-extension workgroup SMEM compaction on Vulkan!).
#gpu::kernel(256)
fn k_hybrid_filter_compact_u32(vals: const u32[:], thresh: u32,
                               out_vals: u32[:], out_cnt: u32[:]) {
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

struct HybridConfig {
    min_gpu_morsels_uma:  i64  = 16,
    min_gpu_morsels_disc: i64  = 64,
    cpu_wave_morsels:     i64  = 16,
    init_gpu_batch:       i64  = 32,
    max_gpu_batch:        i64  = 256,
    backoff_ratio:        f64  = 0.25,
    timeout_ms:           i64  = 1500, // bounded GPU TDR wait before CPU AVX2 fallback
    force_hybrid:         bool = false, // for tests on small datasets
}

// Portable warm-start prior table indexed by `(HybridOp x MemoryTier x Residency)` —
// replaces ad-hoc 32k/64k magic cutoffs without baking rigid host-specific constants into `.rodata`.
pure fn default_config_for(op: HybridOp, tier: gpu::MemoryTier, res: Residency) -> HybridConfig {
    let is_disc = tier == gpu::MemoryTier.Discrete;
    let is_res = res == Residency.Resident;
    var min_uma: i64 = 16;
    var min_disc: i64 = 64;
    var init_b: i64 = 32;
    match op {
        .Scan => {
            min_uma = if is_res { 16 } else { 24 };
            min_disc = if is_res { 32 } else { 64 };
            init_b = if is_disc { 48 } else { 24 };
        },
        .FmaScore => {
            // Higher arithmetic intensity favors earlier GPU crossover on resident slabs.
            min_uma = if is_res { 8 } else { 16 };
            min_disc = if is_res { 16 } else { 32 };
            init_b = if is_disc { 32 } else { 16 };
        },
        .GroupBy => {
            min_uma = if is_res { 16 } else { 24 };
            min_disc = if is_res { 32 } else { 64 };
            init_b = if is_disc { 48 } else { 24 };
        },
        .HashProbe => {
            min_uma = if is_res { 16 } else { 32 };
            min_disc = if is_res { 32 } else { 64 };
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
    };
}

pure fn should_use_gpu(ctx: const gpu::DeviceContext&, n_elems: i64, morsel_rows: i64,
                       cfg: const HybridConfig&, st: const HybridState&) -> bool {
    if gpu::backend(ctx) == gpu::Backend.CpuEmu || n_elems <= 0 || morsel_rows <= 0 { return false; }
    if cfg.force_hybrid { return true; }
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

// CPU AVX2 morsel evaluator over `[m_lo, m_hi)` (`morsel_rows = 2048`), folded with Z3 `@monoid(0)` `agg_add_u64`.
fn cpu_eval_morsels_u32(vals: const u32[:], thresh: u32, m_lo: i64, m_hi: i64,
                        morsel_rows: i64) -> u64, u64 {
    let nm = m_hi - m_lo
    if nm <= 0 { return 0, 0 }
    var p_sums: u64[>..] = []
    var p_hits: u64[>..] = []
    p_sums.resize(nm, 0)
    p_hits.resize(nm, 0)
    let n = vals.len
    par for mi in 0..nm {
        let start = (m_lo + mi) * morsel_rows
        var end = start + morsel_rows
        if end > n { end = n }
        var s0: u64 = 0; var s1: u64 = 0; var s2: u64 = 0; var s3: u64 = 0
        var c0: u64 = 0; var c1: u64 = 0; var c2: u64 = 0; var c3: u64 = 0
        var i = start
        while i + 4 <= end {
            let v0 = vals[i];     let v1 = vals[i + 1]
            let v2 = vals[i + 2]; let v3 = vals[i + 3]
            let h0 = v0 > thresh; let h1 = v1 > thresh
            let h2 = v2 > thresh; let h3 = v3 > thresh
            s0 += select(h0, v0 as u64, 0 as u64); c0 += select(h0, 1 as u64, 0 as u64)
            s1 += select(h1, v1 as u64, 0 as u64); c1 += select(h1, 1 as u64, 0 as u64)
            s2 += select(h2, v2 as u64, 0 as u64); c2 += select(h2, 1 as u64, 0 as u64)
            s3 += select(h3, v3 as u64, 0 as u64); c3 += select(h3, 1 as u64, 0 as u64)
            i += 4
        }
        var stot = (s0 + s1) + (s2 + s3)
        var ctot = (c0 + c1) + (c2 + c3)
        while i < end {
            let v = vals[i]
            if v > thresh { stot += v; ctot += 1 }
            i += 1
        }
        p_sums[mi] = stot
        p_hits[mi] = ctot
    }
    var sum: u64 = 0
    var hits: u64 = 0
    for mi in 0..nm {
        sum = gfork_columns::agg_add_u64(sum, p_sums[mi])
        hits = gfork_columns::agg_add_u64(hits, p_hits[mi])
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
    let raw_max_blks = gpu::grid_1d(max_elems as u32, 256)
    let max_blks: i64 = if raw_max_blks > 256 { 256 } else { raw_max_blks }

    let d_in, ok_in = gpu::alloc_shared<u32>(ctx, max_elems)
    let d_lo, ok_lo = gpu::alloc_shared<u32>(ctx, max_blks)
    let d_hi, ok_hi = gpu::alloc_shared<u32>(ctx, max_blks)
    let d_cnt, ok_cnt = gpu::alloc_shared<u32>(ctx, max_blks)
    if !(ok_in && ok_lo && ok_hi && ok_cnt) {
        gpu::free<u32>(d_in); gpu::free<u32>(d_lo); gpu::free<u32>(d_hi); gpu::free<u32>(d_cnt)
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

    var h_lo: u32[>..] = []
    var h_hi: u32[>..] = []
    var h_cnt: u32[>..] = []
    h_lo.resize(max_blks, 0)
    h_hi.resize(max_blks, 0)
    h_cnt.resize(max_blks, 0)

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
            var pass = gpu::begin_compute(ctx)
            let kargs: u64[9] = [
                gpu::buf_ptr<u32>(d_in), gpu::arg_u32(cnt_el as u32),
                gpu::arg_u32(thresh),
                gpu::buf_ptr<u32>(d_lo), gpu::arg_u32(nblks),
                gpu::buf_ptr<u32>(d_hi), gpu::arg_u32(nblks),
                gpu::buf_ptr<u32>(d_cnt), gpu::arg_u32(nblks),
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
            gpu::readback_u32s(ctx, d_lo, h_lo[0..nblks as i64])
            gpu::readback_u32s(ctx, d_hi, h_hi[0..nblks as i64])
            gpu::readback_u32s(ctx, d_cnt, h_cnt[0..nblks as i64])
            let g_readback_ms = (clock_ns() - gt_rb0) / 1e6
            let gdt_wall = (clock_ns() - gt0) / 1e6
            // Fix EWMA double-count: `g_readback_ms` excludes `await_compute` blocking time!
            let gdt = if kms > 0.0 { g_upload_ms + kms + g_readback_ms } else if gdt_wall > c_overlap_ms { gdt_wall - c_overlap_ms } else { gdt_wall }
            res.stats.gpu_ms += if kms > 0.0 { kms } else { gdt }
            res.stats.host_overhead_us += (g_upload_ms + g_readback_ms) * 1000.0

            var gsum: u64 = 0
            var ghits: u64 = 0
            for b in 0..(nblks as i64) {
                let part = ((h_hi[b] as u64) << 32) | h_lo[b]
                gsum = gfork_columns::agg_add_u64(gsum, part)
                ghits = gfork_columns::agg_add_u64(ghits, h_cnt[b])
            }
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
    gpu::free<u32>(d_lo)
    gpu::free<u32>(d_hi)
    gpu::free<u32>(d_cnt)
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

// Load reusable compiled pipeline once for repeated `filter_sum_u32_with_kernel` calls.
fn load_filter_sum_kernel(ctx: const gpu::DeviceContext&) -> linear gpu::Kernel, bool {
    let bdl = gpu_bundle(k_hybrid_filter_sum_u32)
    return gpu::load_bundle(ctx, bdl, "k_hybrid_filter_sum_u32")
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
    if !gpu_ok || gpu::backend(ctx) == gpu::Backend.CpuEmu || (!cfg.force_hybrid && m_total < min_m) {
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
    let bdl = gpu_bundle(k_hybrid_filter_sum_u32)
    let ka, oka = gpu::load_bundle(ctx_a, bdl, "k_hybrid_filter_sum_u32")
    let kb, okb = gpu::load_bundle(ctx_b, bdl, "k_hybrid_filter_sum_u32")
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
    let lo_a, o2 = gpu::alloc_shared<u32>(ctx_a, if blks_a > 0 { blks_a as i64 } else { 1 })
    let hi_a, o3 = gpu::alloc_shared<u32>(ctx_a, if blks_a > 0 { blks_a as i64 } else { 1 })
    let cn_a, o4 = gpu::alloc_shared<u32>(ctx_a, if blks_a > 0 { blks_a as i64 } else { 1 })
    let in_b, o5 = gpu::alloc_shared<u32>(ctx_b, if n_b > 0 { n_b } else { 1 })
    let lo_b, o6 = gpu::alloc_shared<u32>(ctx_b, if blks_b > 0 { blks_b as i64 } else { 1 })
    let hi_b, o7 = gpu::alloc_shared<u32>(ctx_b, if blks_b > 0 { blks_b as i64 } else { 1 })
    let cn_b, o8 = gpu::alloc_shared<u32>(ctx_b, if blks_b > 0 { blks_b as i64 } else { 1 })
    if !(o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8) {
        gpu::free<u32>(in_a); gpu::free<u32>(lo_a); gpu::free<u32>(hi_a); gpu::free<u32>(cn_a)
        gpu::free<u32>(in_b); gpu::free<u32>(lo_b); gpu::free<u32>(hi_b); gpu::free<u32>(cn_b)
        gpu::unload(ka); gpu::unload(kb)
        let nm = (n + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS
        let cs, ch = cpu_eval_morsels_u32(vals, thresh, 0, nm, gfork_columns::RG_ROWS)
        return cs, ch, (clock_ns() - t0) / 1e6
    }

    if n_a > 0 { gpu::upload_slice<u32>(ctx_a, in_a, vals[0..n_a]) }
    if n_b > 0 { gpu::upload_slice<u32>(ctx_b, in_b, vals[n_a..n]) }

    var pa = gpu::begin_compute(ctx_a)
    if n_a > 0 {
        let aa: u64[9] = [
            gpu::buf_ptr<u32>(in_a), gpu::arg_u32(n_a as u32), gpu::arg_u32(thresh),
            gpu::buf_ptr<u32>(lo_a), gpu::arg_u32(blks_a),
            gpu::buf_ptr<u32>(hi_a), gpu::arg_u32(blks_a),
            gpu::buf_ptr<u32>(cn_a), gpu::arg_u32(blks_a),
        ]
        gpu::dispatch(pa, ka, blks_a, 1, 1, 256, 1, 1, 0, aa[..])
    }
    let pca = gpu::submit_compute(pa)

    var pb = gpu::begin_compute(ctx_b)
    if n_b > 0 {
        let ab: u64[9] = [
            gpu::buf_ptr<u32>(in_b), gpu::arg_u32(n_b as u32), gpu::arg_u32(thresh),
            gpu::buf_ptr<u32>(lo_b), gpu::arg_u32(blks_b),
            gpu::buf_ptr<u32>(hi_b), gpu::arg_u32(blks_b),
            gpu::buf_ptr<u32>(cn_b), gpu::arg_u32(blks_b),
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
            var rlo: u32[>..] = []; rlo.resize(blks_a as i64, 0)
            var rhi: u32[>..] = []; rhi.resize(blks_a as i64, 0)
            var rcn: u32[>..] = []; rcn.resize(blks_a as i64, 0)
            gpu::readback_u32s(ctx_a, lo_a, rlo[..])
            gpu::readback_u32s(ctx_a, hi_a, rhi[..])
            gpu::readback_u32s(ctx_a, cn_a, rcn[..])
            for i in 0..(blks_a as i64) {
                sum = gfork_columns::agg_add_u64(sum, ((rhi[i] as u64) << 32) | rlo[i])
                hits = gfork_columns::agg_add_u64(hits, rcn[i])
            }
        }
    }
    if blks_b > 0 {
        if stb != gpu::DeviceStatus.Ok {
            let nm_b = (n_b + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS
            let cs, ch = cpu_eval_morsels_u32(vals[n_a..n], thresh, 0, nm_b, gfork_columns::RG_ROWS)
            sum = gfork_columns::agg_add_u64(sum, cs)
            hits = gfork_columns::agg_add_u64(hits, ch)
        } else {
            var rlo: u32[>..] = []; rlo.resize(blks_b as i64, 0)
            var rhi: u32[>..] = []; rhi.resize(blks_b as i64, 0)
            var rcn: u32[>..] = []; rcn.resize(blks_b as i64, 0)
            gpu::readback_u32s(ctx_b, lo_b, rlo[..])
            gpu::readback_u32s(ctx_b, hi_b, rhi[..])
            gpu::readback_u32s(ctx_b, cn_b, rcn[..])
            for i in 0..(blks_b as i64) {
                sum = gfork_columns::agg_add_u64(sum, ((rhi[i] as u64) << 32) | rlo[i])
                hits = gfork_columns::agg_add_u64(hits, rcn[i])
            }
        }
    }

    gpu::free<u32>(in_a); gpu::free<u32>(lo_a); gpu::free<u32>(hi_a); gpu::free<u32>(cn_a)
    gpu::free<u32>(in_b); gpu::free<u32>(lo_b); gpu::free<u32>(hi_b); gpu::free<u32>(cn_b)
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
                                 dict_count: u32, blk_cnt: u32[:]) {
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
fn k_hybrid_quant_scan_u32(packed_q: const u32[:], w_packed: u32, min_dot: i32, blk_cnt: u32[:]) {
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
                           out_ent: u32[:]) {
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

// Host driver: GPU/CPU Hybrid Fused Filter + `fma.rn.f32` Score + Top-K over zero-copy `GpuSharedRo` slabs.
// Gated by `default_config_for(.FmaScore, tier, .Resident)` + persistent `HybridState` (falls back to AVX2!).
fn filter_score_topk_gpu(ctx: const gpu::DeviceContext&,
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
    let use_gpu = n <= MAX_DIRECT_GRID_ELEMS &&
                  hybrid_try_gpu(ctx, n, gfork_columns::RG_ROWS, cfg, st) &&
                  gpu::shared_ro_len<f32>(f0_ro) == n &&
                  gpu::shared_ro_len<f32>(f1_ro) == n &&
                  gpu::shared_ro_len<f32>(f2_ro) == n &&
                  gpu::shared_ro_len<u32>(tags_ro) >= need_tags
    var scores: f32[>..] = []
    scores.resize(n, SCORE_MISS_F32)
    var ran_gpu = false
    if use_gpu {
        let bdl = gpu_bundle(k_hybrid_fma_score_f32)
        let kern, kok = gpu::load_bundle(ctx, bdl, "k_hybrid_fma_score_f32")
        let d_out, dok = gpu::alloc_shared<f32>(ctx, n)
        if kok && dok {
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
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<f32>(d_out)
        gpu::unload(kern)
    }
    if !ran_gpu {
        for i in 0..n {
            let tag = ((tags_cpu[i >> 2] >> (((i & 3) * 8) as! u32)) & 255) as! u8
            if tag == want_tag && f0_cpu[i] >= min_f0 {
                let s0 = mul_add(f0_cpu[i], w0, bias)
                let s1 = mul_add(f1_cpu[i], w1, s0)
                let sc = mul_add(f2_cpu[i], w2, s1)
                scores[i] = if sc > -3.0e38 { sc } else { SCORE_MISS_F32 }
            }
        }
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

// Host driver: GPU/CPU Hybrid Workgroup `SharedTile` 4096-bit Dict-Mask Filter (`GforkColumns`).
fn dict_mask_filter_gpu(ctx: const gpu::DeviceContext&,
                        codes_ro: const gpu::GpuSharedRo<u32>&, codes_cpu: const u32[:],
                        dict_mask: const u32[:], dict_count: i64,
                        cfg: HybridConfig, st: HybridState&) -> i64, bool {
    let n = codes_cpu.len
    if n <= 0 || dict_count <= 0 { return 0, false }
    if n <= 0xFFFFFFFF && dict_count <= 4096 &&
       hybrid_try_gpu(ctx, n, gfork_columns::RG_ROWS, cfg, st) &&
       gpu::shared_ro_len<u32>(codes_ro) == n {
        let bdl = gpu_bundle(k_hybrid_dict_mask_filter_u32)
        let kern, kok = gpu::load_bundle(ctx, bdl, "k_hybrid_dict_mask_filter_u32")
        let raw_nb = gpu::grid_1d(n as! u32, 256)
        let nblks: u32 = if raw_nb > 256 { 256 } else { raw_nb }
        let d_mask, mok = gpu::alloc_shared<u32>(ctx, max(dict_mask.len, 1))
        let d_cnt, cok = gpu::alloc_shared<u32>(ctx, nblks)
        var ran = false
        var hits: i64 = 0
        if kok && mok && cok {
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
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<u32>(d_mask)
        gpu::free<u32>(d_cnt)
        gpu::unload(kern)
        if ran { st.calls += 1; return hits, true }
    }
    var hits: i64 = 0
    for c in codes_cpu {
        let ci: i64 = c
        if ci < dict_count && (ci >> 5) < dict_mask.len {
            if ((dict_mask[ci >> 5] >> ((ci & 31) as! u32)) & 1) != 0 { hits += 1 }
        }
    }
    st.calls += 1
    return hits, false
}

// Host driver: GPU/CPU Hybrid Packed 4x`i8` Quantized Column Scan (4x VRAM bandwidth win).
fn quant_scan_i8x4_gpu(ctx: const gpu::DeviceContext&,
                       q_ro: const gpu::GpuSharedRo<u32>&, q_cpu: const u32[:],
                       w_packed: u32, min_dot: i32,
                       cfg: HybridConfig, st: HybridState&) -> i64, bool {
    let n = q_cpu.len
    if n <= 0 { return 0, false }
    if n <= 0xFFFFFFFF && hybrid_try_gpu(ctx, n, gfork_columns::RG_ROWS, cfg, st) &&
       gpu::shared_ro_len<u32>(q_ro) == n {
        let bdl = gpu_bundle(k_hybrid_quant_scan_u32)
        let kern, kok = gpu::load_bundle(ctx, bdl, "k_hybrid_quant_scan_u32")
        let raw_nb = gpu::grid_1d(n as! u32, 256)
        let nblks: u32 = if raw_nb > 256 { 256 } else { raw_nb }
        let d_cnt, cok = gpu::alloc_shared<u32>(ctx, nblks)
        var ran = false
        var hits: i64 = 0
        if kok && cok {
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
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<u32>(d_cnt)
        gpu::unload(kern)
        if ran { st.calls += 1; return hits, true }
    }
    let hits = gfork_columns::quant_scan_i8x4_cpu(q_cpu, w_packed, min_dot)
    st.calls += 1
    return hits, false
}

// Host driver: GPU/CPU Hybrid Split-32-Bit Bulk Hash Probe (`GforkKV` analytical `mget_bulk_gpu`).
fn hash_probe_bulk_gpu(ctx: const gpu::DeviceContext&,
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
    if nq <= MAX_DIRECT_GRID_ELEMS && tlen <= 0xFFFFFFFF &&
       hybrid_try_gpu(ctx, nq, gfork_columns::RG_ROWS, cfg, st) &&
       gpu::shared_ro_len<u32>(tab_hi_ro) == tlen &&
       gpu::shared_ro_len<u32>(tab_lo_ro) == tlen &&
       gpu::shared_ro_len<u32>(tab_ent_ro) == tlen {
        let bdl = gpu_bundle(k_hybrid_hash_probe_u32)
        let kern, kok = gpu::load_bundle(ctx, bdl, "k_hybrid_hash_probe_u32")
        let d_qhi, ok1 = gpu::alloc_shared<u32>(ctx, nq)
        let d_qlo, ok2 = gpu::alloc_shared<u32>(ctx, nq)
        let d_out, ok3 = gpu::alloc_shared<u32>(ctx, nq)
        var ran = false
        if kok && ok1 && ok2 && ok3 {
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
            } else {
                hybrid_record_gpu_fault(st)
            }
        }
        gpu::free<u32>(d_qhi); gpu::free<u32>(d_qlo); gpu::free<u32>(d_out)
        gpu::unload(kern)
        if ran { st.calls += 1; return true }
    }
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
    st.calls += 1
    return false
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
