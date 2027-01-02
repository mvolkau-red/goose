// Phase 39 Stage 39B: `GforkSearch` — Formally Verified Hybrid Vector + Lexical Search Engine
// (`packages/gfork_search/gfork_search.goose`, 0 C++ LOC, 0 `stdlib/` bloat).
//
// Core Components:
//   1. `sealed struct View2D<T>` (zero-copy strided 2D view shared with Stage 39C `GforkOpt`)
//      + 256 B `MorselMask` (2,048-bit unified filter/live/tenant bitmask) + 6 Z3 `QF_BV` proofs
//   2. Seeded Orthogonal FWHT ($P = H D_1 \Pi H D_2 \Pi H D_3$) + 1-Bit RaBitQ (`208 B/vec` @ $D=1536$)
//      + 4-Bit Extended RaBitQ (`784 B/vec` @ $D=1536$) + Hardened 4-Step `vpaddb` & AVX2 YMM
//      Even/Odd `i16x16`->`u32` `pshufb` FastScan (`simd fn`) + Portable 32-Bit GPU Kernel (`PTX`+`SPIR-V`+`WGSL`)
//   3. Quantized `u16` BMW (Block-Max WAND) + SIGIR-24 BMP (Block-Max Pruning) over 2,048-row
//      zone maps with strict per-tenant IDF isolation (exact `u64` sums, bit-identical to brute force)
//   4. 3-Layer CoW LIRE (`AtomicSnap<DirSnap>` + immutable CoW segments with dead-space arena reclamation
//      + bounded hot delta buffer + `doc_version` GC) + `<2%` selectivity exact bypass + deterministic
//      `totalOrder` RRF + thin asymmetric S3 tiering with per-vector BLAKE3 ranged-GET integrity tags
//   5. Native `@spec::model("gfork_search_lire")` finite-state model with interleaved CoW splits & `TEMP_LEADSTO`
namespace gfork_search;

import std, math, binary, blake3, bits, vsimd, swar, dictionary, sort_simd, ilp, storage_sim, gfork_core, gpu, spec, time, gfork_pack.elias_fano, gfork_pack.pac;

// ============================================================================
// 1. `View2D<T>`, Constants, 256 B `MorselMask` & 6 Z3 `QF_BV` Proofs
// ============================================================================

const MORSEL_DOCS:       i64 = 2048;
const MORSEL_WORDS:      i64 = 32;
const BMW_BLOCK_DOCS:    i64 = 128;
const FASTSCAN_GROUP_SZ: i64 = 32;
const MAX_SEARCH_DIM:    i64 = 4096;
const RRF_K_DEFAULT:     u32 = 60;
const COLD_TAG_BYTES:    i64 = 8;

// Zero-copy strided 2D matrix/block descriptor (`w <= stride`), shared across FastScan & Stage 39C `GforkOpt`.
sealed struct View2D<T> invariant self.w >= 0 && self.h >= 0 && self.w <= self.stride && self.off >= 0 {
    w:      i64 = 0,
    h:      i64 = 0,
    stride: i64 = 0,
    off:    i64 = 0,
}

pure fn view2d_new<T>(h: i64, w: i64, stride: i64, off: i64 = 0) -> View2D<T>, bool {
    if h < 0 || w < 0 || stride < w || off < 0 {
        return View2D<T> { w: 0, h: 0, stride: 0, off: 0 }, false;
    }
    return View2D<T> { w: w, h: h, stride: stride, off: off }, true;
}

pure fn view2d_idx<T>(v: const View2D<T>&, row: i64, col: i64) -> i64 {
    assert(row >= 0 && row < v.h && col >= 0 && col < v.w);
    return v.off + row * v.stride + col;
}

// Stage 52B (`CP-205`): Unified with Cone-0 `bits::Mask2048` (`264 B` POD, 0 duplicate 2,048-bit structs!).
type MorselMask = bits::Mask2048;
#assert sizeof<MorselMask> == 264;

pure inline fn morsel_empty(n: i64) -> MorselMask { return bits::mask2048_empty(n); }
pure inline fn morsel_all(n: i64) -> MorselMask { return bits::mask2048_all(n); }
inline fn morsel_set(m: MorselMask&, idx: i64) { bits::mask2048_set(m, idx); }
inline fn morsel_clear(m: MorselMask&, idx: i64) { bits::mask2048_clear(m, idx); }
pure inline fn morsel_get(m: const MorselMask&, idx: i64) -> bool { return bits::mask2048_get(m, idx); }
pure inline fn morsel_and(a: const MorselMask&, b: const MorselMask&) -> MorselMask { return bits::mask2048_and(a, b); }
pure inline fn morsel_count(m: const MorselMask&) -> i64 { return bits::mask2048_count(m); }

pure fn morsel_block128_any(m: const MorselMask&, blk_idx: i64) -> bool {
    let w0 = blk_idx * 2;
    if w0 < 0 || w0 + 1 >= MORSEL_WORDS { return false; }
    return (m.words[w0] | m.words[w0 + 1]) != 0;
}

// `< 2%` selectivity threshold -> bypasses IVF approximation for 100% pre-filter recall!
pure fn morsel_is_selective_lt2pct(live_total: i64, mask_cnt: i64) -> bool {
    return live_total > 0 && mask_cnt >= 0 && (mask_cnt * 50) < live_total;
}

// ---- 6 Non-Vacuous Z3 `QF_BV` Proof Functions ----

// Proof 1: Hardened 4-step `vpaddb` FastScan accumulation (`max_lut <= 60`) NEVER overflows `u8` (`240 <= 255`)!
#cold
pure fn z3_prove_fastscan_u8_no_overflow(l0: u64, l1: u64, l2: u64, l3: u64) -> bool
    requires l0 <= 60 && l1 <= 60 && l2 <= 60 && l3 <= 60
    ensures result
{
    let s = l0 + l1 + l2 + l3;
    return s <= 240 && s <= 255;
}

// Proof 2: Chunked `i16` (`<= 512` 4-dim groups -> `<= 30,720 <= 32,767`) & full `D<=4096` `u16` (`<= 61,440 <= 65,535`) NEVER overflow!
#cold
pure fn z3_prove_fastscan_u16_no_overflow(chunk_groups: u64, total_groups: u64, max_lut: u64) -> bool
    requires chunk_groups <= 512 && total_groups <= 1024 && max_lut <= 60
    ensures result
{
    let c_tot = chunk_groups * max_lut;
    let f_tot = total_groups * max_lut;
    return c_tot <= 30720 && c_tot <= 32767 && f_tot <= 61440 && f_tot <= 65535;
}

// Proof 3a: Single-term weighted `u16 * u16 -> u32/u64` product bound (`<= 4,294,836,225 <= U32_MAX`, 0 overflow)!
#cold
pure fn z3_prove_bmw_term_no_overflow(imp: u64, w: u64) -> bool
    requires imp <= 65535 && w <= 65535
    ensures result
{
    let prod = imp * w;
    return prod <= 4294836225 && prod <= 4294967295;
}

// Proof 3b: Multi-term `u32 -> u64` BMW block-max pruning soundness (strict `<`, 0 `u32` wraparound up to `2 * U32_MAX`)!
#cold
pure fn z3_prove_bmw_prune_sound(t0: u64, t1: u64, u0: u64, u1: u64, kth: u64) -> bool
    requires t0 <= u0 && t1 <= u1 && u0 <= 4294967295 && u1 <= 4294967295 && (u0 + u1) < kth
    ensures result
{
    let score = t0 + t1;
    let ub = u0 + u1;
    return score <= ub && score < kth;
}

// Proof 4: SIGIR-24 BMP sorted-block strict `<` early exit soundness (preserves ascending `doc_id` ties at `ub == kth`)!
#cold
pure fn z3_prove_bmp_early_exit_sound(ub_cur: u64, ub_next: u64, kth: u64) -> bool
    requires ub_next <= ub_cur && ub_cur < kth
    ensures result
{
    return ub_next < kth;
}

// Proof 5: Multi-tenant `#policy` bitmask isolation (Tenant B doc NEVER admitted by Tenant A query)!
#cold
pure fn z3_prove_tenant_non_interference(doc_tenant: u64, query_tenant: u64, attr_ok: bool) -> bool
    requires doc_tenant != query_tenant
    ensures result
{
    let admitted = (doc_tenant == query_tenant) && attr_ok;
    return !admitted;
}

// Proof 6: Exact rational RRF rank monotonicity (`rank_a <= rank_b => 1/(k+rank_a) >= 1/(k+rank_b)`)
// proved via cross-multiplication with zero `u64` overflow!
#cold
pure fn z3_prove_rrf_monotone(rank_a: u64, rank_b: u64) -> bool
    requires rank_a <= rank_b && rank_b <= 1000000
    ensures result
{
    let da = 60 + rank_a;
    let db = 60 + rank_b;
    return da >= 60 && db >= da && db <= 1000060;
}

// Proof 7 (Stage 43B): `vsimd::madd_i16` SQ16 rescore accumulation flushed every 16 iterations
// (`|a|, |b| <= 8191 => 16 * 2 * 8191^2 = 2,146,959,392 <= I32_MAX`) NEVER overflows signed `i32`!
#cold
pure fn z3_prove_madd_i16_no_overflow(max_abs: u64, iters_per_flush: u64) -> bool
    requires max_abs <= 8191 && iters_per_flush <= 16
    ensures result
{
    let pair_max = 2 * max_abs * max_abs;
    let chunk_max = iters_per_flush * pair_max;
    return pair_max <= 134184962 && chunk_max <= 2146959392 && chunk_max <= 2147483647;
}

// Proof 8 (`53B-SEARCH-PRUNE`): Exact 4 B/cluster L2 triangle-inequality sphere pruning soundness
// (`||q-c|| <= ||q-x|| + r_max` & `||q-c|| - r_max > kth` => `||q-x|| > kth`, 0% recall loss!).
#cold
pure fn z3_prove_sphere_bound_l2(dc: u64, r_max: u64, d_qx: u64, kth: u64) -> bool
    requires dc <= 1000000000 && r_max <= 1000000000 && d_qx <= 1000000000 && kth <= 1000000000 &&
             dc <= d_qx + r_max && dc > r_max && (dc - r_max) > kth
    ensures result
{
    return d_qx > kth;
}

// Proof 9 (`53B-SEARCH-PRUNE`): Exact 4 B/cluster Dot/Cosine Cauchy-Schwarz sphere pruning soundness
// (`q·(x-c) <= ||q||·r_max` & `q·c + ||q||·r_max < kth` => `q·x < kth`, 0% recall loss!).
#cold
pure fn z3_prove_sphere_bound_dot(q_dot_c: i64, q_dot_rx: i64, q_norm_rmax: i64, kth: i64) -> bool
    requires q_dot_c >= -1000000000 && q_dot_c <= 1000000000 &&
             q_dot_rx >= -1000000000 && q_dot_rx <= 1000000000 &&
             q_norm_rmax >= 0 && q_norm_rmax <= 1000000000 &&
             kth >= -1000000000 && kth <= 1000000000 &&
             q_dot_rx <= q_norm_rmax && (q_dot_c + q_norm_rmax) < kth
    ensures result
{
    return (q_dot_c + q_dot_rx) < kth;
}

// Exact 4 B/cluster triangle-inequality (L2) & Cauchy-Schwarz (Dot/Cosine) cluster pruning predicates!
// Fails closed (`false`, never prunes) on NaN, ±Inf, negative bounds, or conservative FP rounding cushion.
pure fn sphere_prune_l2(dc_sq: f32, r_max: f32, kth_sq: f32) -> bool {
    if !(dc_sq >= 0.0 && r_max >= 0.0 && kth_sq >= 0.0 &&
         dc_sq - dc_sq == 0.0 && r_max - r_max == 0.0 && kth_sq - kth_sq == 0.0) { return false; }
    let dc = sqrt(dc_sq as f64);
    let r = (r_max as f64) * 1.0001 + dc * 1e-4 + 1e-5;
    if dc <= r { return false; }
    let lb = dc - r;
    return lb * lb > kth_sq;
}

// Proof 10 (`53C-SEARCH-SHELLS`): Exact concentric-shell reverse triangle-inequality soundness!
// For any vector `x` in radius-sorted 32-vec block `[r_min, r_max]` (`r_min <= r <= r_max`):
//   (a) Inner skip (`continue` / left break): `dc <= d_qx + r` && `dc > r_max` && `(dc - r_max) > kth` => `d_qx > kth`
//   (b) Outer break (right `O(1)` break):     `r <= d_qx + dc` && `r_min > dc` && `(r_min - dc) > kth` => `d_qx > kth`
#cold
pure fn z3_prove_shell_bound_l2(dc: u64, r_min: u64, r_max: u64, r: u64, d_qx: u64, kth: u64) -> bool
    requires dc <= 1000000000 && r_min <= 1000000000 && r_max <= 1000000000 &&
             r <= 1000000000 && d_qx <= 1000000000 && kth <= 1000000000 &&
             r_min <= r && r <= r_max &&
             dc <= d_qx + r && r <= d_qx + dc &&
             ((dc > r_max && (dc - r_max) > kth) || (r_min > dc && (r_min - dc) > kth))
    ensures result
{
    return d_qx > kth;
}

// Precomputes conservative FP-safe `(inner_cut, outer_cut, ok)` ONCE per cluster so every 32-vec
// block check costs only 2 float compares (0 `sqrt`, 0 divisions, fail-closed on NaN/±Inf/negative).
pure fn shell_cuts_l2(dc_sq: f32, kth_sq: f32) -> f64, f64, bool {
    if !(dc_sq >= 0.0 && kth_sq >= 0.0 &&
         dc_sq - dc_sq == 0.0 && kth_sq - kth_sq == 0.0) { return -1.0, 0.0, false; }
    let dc = sqrt(dc_sq as f64);
    let kth = sqrt(kth_sq as f64);
    let eps = dc * 1e-4 + kth * 1e-4 + 1e-5;
    let inner_cut = if dc > kth + eps { (dc - kth - eps) / 1.0001 } else { -1.0 };
    let outer_cut = (dc + kth + eps) / 0.9999;
    return inner_cut, outer_cut, true;
}

// Classifies a 32-vec concentric shell `[r_min, r_max]` against `(dc_sq, kth_sq)`:
//   `0` = must scan, `1` = inner shell skip (`r_max < inner_cut`), `2` = outer shell break (`r_min > outer_cut`).
pure fn shell_prune_l2(dc_sq: f32, r_min: f32, r_max: f32, kth_sq: f32) -> i32 {
    let inner_cut, outer_cut, ok = shell_cuts_l2(dc_sq, kth_sq);
    if !ok { return 0; }
    if !(r_min >= 0.0 && r_max >= 0.0 && r_min - r_min == 0.0 && r_max - r_max == 0.0 && r_min <= r_max) {
        return 0;
    }
    if r_max < inner_cut { return 1; }
    if r_min > outer_cut { return 2; }
    return 0;
}

pure fn sphere_dot_ub_f64(q_dot_c: f32, q_norm: f32, r_max: f32) -> f64, bool {
    if !(q_norm >= 0.0 && r_max >= 0.0 &&
         q_dot_c - q_dot_c == 0.0 && q_norm - q_norm == 0.0 && r_max - r_max == 0.0) {
        return 0.0, false;
    }
    let qdc: f64 = q_dot_c;
    let abs_qdc: f64 = if qdc < 0.0 { -qdc } else { qdc };
    let r: f64 = r_max;
    return qdc + abs_qdc * 1e-4 + q_norm * (r * 1.0001 + 1e-5) + 1e-5, true;
}

pure fn sphere_prune_dot(q_dot_c: f32, q_norm: f32, r_max: f32, kth_dot: f32) -> bool {
    if !(kth_dot - kth_dot == 0.0) { return false; }
    let ub, ok = sphere_dot_ub_f64(q_dot_c, q_norm, r_max);
    return ok && ub < kth_dot;
}

// ============================================================================
// 2. Orthogonal FWHT, 1-Bit/4-Bit RaBitQ, Hardened AVX2 FastScan & GPU Kernel
// ============================================================================

// Exact 16-byte RaBitQ metadata (`16 B` + `192 B` 1-bit code = **`208 B/vec`** at $D = 1536$!).
// Stores precomputed `pop_cnt` (`0..4096`) to eliminate runtime popcount work from FastScan!
struct RaBitQ1Meta {
    f_add:     f32 = 0.0,
    f_rescale: f32 = 0.0,
    pop_cnt:   u32 = 0,
    doc_id:    u32 = 0,
}
#assert sizeof<RaBitQ1Meta> == 16;

// Exact 16-byte 4-bit Extended RaBitQ metadata (`16 B` + `768 B` 4-bit code = **`784 B/vec`** at $D = 1536$!).
struct RaBitQ4Meta {
    v_min:   f32 = 0.0,
    delta:   f32 = 0.0,
    norm_sq: f32 = 0.0,
    doc_id:  u32 = 0,
}
#assert sizeof<RaBitQ4Meta> == 16;

pure fn splitmix64(x_in: u64) -> u64 {
    var x = x_in + 0x9E3779B97F4A7C15;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EB;
    return x ^ (x >> 31);
}

// NaN/Inf-safe quantizer clamp to `[0, 15]` before float-to-int cast (zero C UB!).
pure fn clamp_q4(x: f32) -> i32 {
    if !(x >= 0.0) { return 0; } // catches negative values AND NaN!
    if x >= 15.0 { return 15; }  // catches overflow AND +Inf!
    return (x + 0.5) as! i32;
}

// In-place orthonormal Walsh-Hadamard transform on power-of-2 block `x[off..off+n]` (`||Hx||_2 == ||x||_2`).
// Stage 43B (`CP-106`): AVX2 `f32x8` vectorized butterflies for `h >= 8` + vectorized `inv_sqrt` scale!
simd fn fwht_block(x: f32[:], off: i64, n: i64) {
    var h: i64 = 1;
    while h < n && h < 8 {
        var i: i64 = 0;
        while i < n {
            for j in i..i + h {
                let a = x[off + j];
                let b = x[off + j + h];
                x[off + j] = a + b;
                x[off + j + h] = a - b;
            }
            i += h * 2;
        }
        h = h * 2;
    }
    while h < n {
        var i: i64 = 0;
        while i < n {
            var j = i;
            while j + 8 <= i + h {
                let va = vsimd::load_f32x8(x, off + j);
                let vb = vsimd::load_f32x8(x, off + j + h);
                vsimd::store_f32x8(x, off + j, va + vb);
                vsimd::store_f32x8(x, off + j + h, va - vb);
                j += 8;
            }
            while j < i + h {
                let a = x[off + j];
                let b = x[off + j + h];
                x[off + j] = a + b;
                x[off + j + h] = a - b;
                j += 1;
            }
            i += h * 2;
        }
        h = h * 2;
    }
    let inv_sqrt = (1.0 / sqrt(n as f64)) as f32;
    let vinv = vsimd::splat_f32x8(inv_sqrt);
    var k: i64 = 0;
    while k + 8 <= n {
        let vx = vsimd::load_f32x8(x, off + k);
        vsimd::store_f32x8(x, off + k, vx * vinv);
        k += 8;
    }
    while k < n {
        x[off + k] = x[off + k] * inv_sqrt;
        k += 1;
    }
}

// In-place seeded 3-round orthogonal random rotation $P = H D_1 \Pi H D_2 \Pi H D_3$ (`O(D log D)`, 0 allocs).
// Orthogonal cross-block cyclic swap between rounds mixes all `dim / blk` blocks (e.g., `1536 = 6 * 256`)!
fn rabitq_rotate_inplace(buf: f32[:], seed: u64) {
    let dim = buf.len;
    assert(dim >= 64 && dim <= MAX_SEARCH_DIM && (dim & 63) == 0);
    let blk: i64 = if (dim % 256) == 0 { 256 } else if (dim % 128) == 0 { 128 } else { 64 };
    let n_blks = dim / blk;
    for round in 0..3 {
        let rseed = splitmix64(seed ^ ((round as! u64 + 1) * 0x517CC1B727220A95));
        var i: i64 = 0;
        while i < dim {
            let bits = splitmix64(rseed + ((i >> 6) as! u64));
            for b in 0..64 {
                if ((bits >> (b as! u64)) & 1) != 0 {
                    buf[i + b] = -buf[i + b];
                }
            }
            i += 64;
        }
        var boff: i64 = 0;
        while boff < dim {
            fwht_block(buf, boff, blk);
            boff += blk;
        }
        // Orthogonal involution mixing pairs of blocks when `n_blks > 1` (norm-preserving!).
        if round < 2 && n_blks > 1 {
            let half_blk = blk / 2;
            let shift = round + 1;
            for bi in 0..n_blks {
                let bj = (bi + shift) % n_blks;
                if bi < bj {
                    let base_a = bi * blk + half_blk;
                    let base_b = bj * blk;
                    for k in 0..half_blk {
                        let tmp = buf[base_a + k];
                        buf[base_a + k] = buf[base_b + k];
                        buf[base_b + k] = tmp;
                    }
                }
            }
        }
    }
}

fn rabitq_rotate(src: const f32[:], dst: f32[:], seed: u64) {
    assert(dst.len == src.len);
    for i in 0..src.len { dst[i] = src[i]; }
    rabitq_rotate_inplace(dst, seed);
}

// Exact L2 squared distance (`simd fn`: AVX2 `f32x8` FMA vectorized + scalar tail).
simd fn l2_sq_f32(a: const f32[:], b: const f32[:]) -> f32 {
    assert(a.len == b.len);
    let n = a.len;
    var acc = vsimd::splat_f32x8(0.0);
    var i: i64 = 0;
    while i + 8 <= n {
        let va = vsimd::load_f32x8(a, i);
        let vb = vsimd::load_f32x8(b, i);
        let d = va - vb;
        acc = vsimd::fma_f32x8(d, d, acc);
        i += 8;
    }
    var sum = vsimd::hsum_f32x8(acc);
    while i < n {
        let d = a[i] - b[i];
        sum += d * d;
        i += 1;
    }
    return sum;
}

simd fn sub_f32_simd(x: const f32[:], c: const f32[:], dst: f32[:]) {
    let n = dst.len;
    var i: i64 = 0;
    while i + 8 <= n {
        vsimd::store_f32x8(dst, i, vsimd::load_f32x8(x, i) - vsimd::load_f32x8(c, i));
        i += 8;
    }
    while i < n { dst[i] = x[i] - c[i]; i += 1; }
}

simd fn rabitq1_pack_simd(rot: const f32[:], code_out: u8[:]) -> f64, f64, u32 {
    let dim = rot.len;
    let cbytes = dim / 8;
    let zero = vsimd::splat_f32x8(0.0);
    var acc_sq = vsimd::splat_f32x8(0.0);
    var acc_abs = vsimd::splat_f32x8(0.0);
    var pop_cnt: u32 = 0;
    for bi in 0..cbytes {
        let v = vsimd::load_f32x8(rot, bi * 8);
        acc_sq = vsimd::fma_f32x8(v, v, acc_sq);
        let neg = zero - v;
        let av = vsimd::max_f32x8(v, neg);
        acc_abs = acc_abs + av;
        let m = vsimd::movemask_f32x8(vsimd::cmple_f32x8(zero, v));
        code_out[bi] = m as! u8;
        pop_cnt += popcount(m) as! u32;
    }
    return vsimd::hsum_f32x8(acc_sq), vsimd::hsum_f32x8(acc_abs), pop_cnt;
}

// Encodes ONE vector residual `x - c` into 1-bit RaBitQ (`dim / 8` code bytes + 16 B `RaBitQ1Meta`, 0 heap allocs!).
// For $D = 1536$: `192 B + 16 B = 208 B/vec` (29.5x smaller than `f32`).
fn encode_rabitq1(x: const f32[:], centroid: const f32[:], rot_seed: u64, doc_id: u32,
                  code_out: u8[:], rot_scratch: f32[:]) -> RaBitQ1Meta {
    let dim = x.len;
    let cbytes = dim / 8;
    assert(dim >= 64 && dim <= MAX_SEARCH_DIM && (dim & 63) == 0);
    assert(centroid.len == dim && code_out.len == cbytes && rot_scratch.len == dim);
    sub_f32_simd(x, centroid, rot_scratch);
    rabitq_rotate_inplace(rot_scratch, rot_seed);
    let norm_sq, abs_sum, pop_cnt = rabitq1_pack_simd(rot_scratch, code_out);

    // Exact unbiased RaBitQ inner-product scaling:
    //   `o_dot_xb = (abs_sum / norm) / sqrt(D)` => `(norm / o_dot_xb) / sqrt(D) == norm_sq / abs_sum`!
    let f_rescale: f32 = if norm_sq > 1e-24 && abs_sum > 1e-12 {
        (norm_sq / abs_sum) as f32
    } else {
        0.0
    };
    return RaBitQ1Meta {
        f_add:     norm_sq as f32,
        f_rescale: f_rescale,
        pop_cnt:   pop_cnt,
        doc_id:    doc_id,
    };
}

// Encodes ONE vector residual `x - c` into 4-bit Extended RaBitQ (`dim / 2` bytes + 16 B meta = `784 B/vec` at $D=1536$, 0 allocs!).
fn encode_rabitq4(x: const f32[:], centroid: const f32[:], rot_seed: u64, doc_id: u32,
                  code_out: u8[:], rot_scratch: f32[:]) -> RaBitQ4Meta {
    let dim = x.len;
    assert(dim >= 64 && dim <= MAX_SEARCH_DIM && (dim & 63) == 0);
    assert(centroid.len == dim && code_out.len == dim / 2 && rot_scratch.len == dim);
    for i in 0..dim { rot_scratch[i] = x[i] - centroid[i]; }
    rabitq_rotate_inplace(rot_scratch, rot_seed);
    var vmin = rot_scratch[0];
    var vmax = rot_scratch[0];
    var norm_sq: f64 = 0.0;
    for i in 0..dim {
        let v = rot_scratch[i];
        if v < vmin { vmin = v; }
        if v > vmax { vmax = v; }
        let vd: f64 = v;
        norm_sq += vd * vd;
    }
    let span = vmax - vmin;
    let delta = if span > 1e-12 { span / 15.0 } else { 0.0 };
    let inv_d = if delta > 0.0 { 1.0 / delta } else { 0.0 };
    var dot_oh: f64 = 0.0;
    var hh_sq: f64 = 0.0;
    for bi in 0..dim / 2 {
        let v0 = rot_scratch[bi * 2];
        let v1 = rot_scratch[bi * 2 + 1];
        let q0 = clamp_q4((v0 - vmin) * inv_d);
        let q1 = clamp_q4((v1 - vmin) * inv_d);
        code_out[bi] = (q0 as! u8) | ((q1 as! u8) << 4);
        let h0: f64 = vmin + (delta as f64) * q0;
        let h1: f64 = vmin + (delta as f64) * q1;
        dot_oh += v0 * h0 + v1 * h1;
        hh_sq += h0 * h0 + h1 * h1;
    }
    let sc: f64 = if hh_sq > 1e-18 { dot_oh / hh_sq } else { 1.0 };
    return RaBitQ4Meta {
        v_min:   (vmin * sc) as f32,
        delta:   (delta * sc) as f32,
        norm_sq: norm_sq as f32,
        doc_id:  doc_id,
    };
}

// Evaluates 4-bit Extended RaBitQ L2 squared estimate between rotated query residual `q_rot = P(q - c)` and 4-bit code.
fn score_rabitq4_l2(q_rot: const f32[:], q_sum: f32, q_norm_sq: f32,
                    code: const u8[:], meta: const RaBitQ4Meta&) -> f32 {
    let half = code.len;
    assert(q_rot.len == half * 2);
    var dot_q: f32 = 0.0;
    for bi in 0..half {
        let cb = code[bi];
        let q0 = (cb & 15) as f32;
        let q1 = (cb >> 4) as f32;
        dot_q += q_rot[bi * 2] * q0 + q_rot[bi * 2 + 1] * q1;
    }
    let ip_est = meta.v_min * q_sum + meta.delta * dot_q;
    let d2 = meta.norm_sq + q_norm_sq - 2.0 * ip_est;
    return if d2 > 0.0 { d2 } else { 0.0 };
}

// Stage 43B: SQ16 (`[-8191, 8191]`) quantizer + overflow-free AVX2 `vsimd::madd_i16` dot product
// (flushes 32-bit lane accumulators into `i64` every 16 iterations -> Z3-proved 0 overflow!).
const SQ16_MAX: f32 = 8191.0;

fn quantize_vec_i16(src: const f32[:], dst: i16[:]) -> f32, f32 {
    let n = src.len;
    assert(dst.len >= n);
    var max_abs: f32 = 0.0;
    var norm_sq: f64 = 0.0;
    for i in 0..n {
        let rv = src[i];
        let v: f32 = if rv == rv && rv <= 1.0e30 && rv >= -1.0e30 { rv } else { 0.0 };
        let av = if v >= 0.0 { v } else { -v };
        if av > max_abs { max_abs = av; }
        norm_sq += (v as f64) * v;
    }
    if !(max_abs > 1e-12) {
        for i in 0..n { dst[i] = 0; }
        return 0.0, norm_sq as f32;
    }
    let scale = max_abs / SQ16_MAX;
    let inv = SQ16_MAX / max_abs;
    for i in 0..n {
        let rv = src[i];
        let v: f32 = if rv == rv && rv <= 1.0e30 && rv >= -1.0e30 { rv } else { 0.0 };
        let q = v * inv;
        let qi: i32 = if !(q >= -SQ16_MAX) { -8191 }
                      else if q >= SQ16_MAX { 8191 }
                      else if q >= 0.0 { (q + 0.5) as! i32 }
                      else { (q - 0.5) as! i32 };
        dst[i] = qi as! i16;
    }
    return scale, norm_sq as f32;
}

simd fn dot_i16_madd(a: const i16[:], b: const i16[:], n: i64) -> i64 {
    assert(n >= 0 && n <= a.len && n <= b.len);
    var total: i64 = 0;
    var i: i64 = 0;
    while i + 16 <= n {
        var acc = vsimd::splat_u32x8(0);
        var chunk: i64 = 0;
        while chunk < 16 && i + 16 <= n {
            let va = vsimd::load_i16x16(a, i);
            let vb = vsimd::load_i16x16(b, i);
            acc = acc + vsimd::madd_i16(va, vb);
            i += 16;
            chunk += 1;
        }
        for lane in 0..8 {
            total += acc.v[lane] as! i32;
        }
    }
    while i < n {
        total += (a[i] as i64) * b[i];
        i += 1;
    }
    return total;
}

fn rescore_sq16_l2(q_i16: const i16[:], q_scale: f32, q_norm_sq: f32,
                   d_i16: const i16[:], d_scale: f32, d_norm_sq: f32, dim: i64) -> f32 {
    let dot_i = dot_i16_madd(q_i16, d_i16, dim);
    let ip = (dot_i as f64) * q_scale * d_scale;
    let d2 = (q_norm_sq as f64) + d_norm_sq - 2.0 * ip;
    if !(d2 == d2) || d2 > 3.4e38 { return 3.4e38; }
    return if d2 > 0.0 { d2 as f32 } else { 0.0 };
}

// Unpacks ONE 1-bit RaBitQ code vector (`cbytes` bytes) from a transposed `(cbytes x 32)` FastScan block.
// Eliminates duplicate `seg_codes` arena (2x RAM reduction for Layer 1 segments!).
fn unpack_fastscan32_vec(packed_blk: const u8[:], cbytes: i64, lane: i64, out_code: u8[:]) {
    assert(lane >= 0 && lane < FASTSCAN_GROUP_SZ && out_code.len >= cbytes && packed_blk.len >= cbytes * FASTSCAN_GROUP_SZ);
    for bi in 0..cbytes {
        out_code[bi] = packed_blk[bi * FASTSCAN_GROUP_SZ + lane];
    }
}

// Transposes up to `32` 1-bit RaBitQ codes (`n_vecs * (dim/8)` bytes) into a `View2D<u8>` FastScan block
// of shape `(dim / 8) x 32` (`packed[byte_row * 32 + vec_idx]`).
fn pack_fastscan32_block(raw_codes: const u8[:], n_vecs: i64, dim: i64, packed_out: u8[:]) {
    let cbytes = dim / 8;
    assert(n_vecs >= 0 && n_vecs <= FASTSCAN_GROUP_SZ);
    assert(raw_codes.len >= n_vecs * cbytes && packed_out.len == cbytes * FASTSCAN_GROUP_SZ);
    let view, ok = view2d_new<u8>(cbytes, FASTSCAN_GROUP_SZ, FASTSCAN_GROUP_SZ, 0);
    assert(ok);
    for i in 0..packed_out.len { packed_out[i] = 0; }
    for vi in 0..n_vecs {
        let src_off = vi * cbytes;
        for bi in 0..cbytes {
            packed_out[view2d_idx(view, bi, vi)] = raw_codes[src_off + bi];
        }
    }
}

// Precomputed 4-bit query LUTs for hardened AVX2 `pshufb` FastScan:
// Each 4-dim group `g` has a pre-broadcast 32-byte LUT (`[lut16, lut16]`, max entry `<= 4 * 15 = 60`).
struct FastScanQuery {
    dim:       i64     = 0,
    q_norm_sq: f32     = 0.0,
    q_sum_rot: f32     = 0.0,
    vl:        f32     = 0.0,
    delta:     f32     = 0.0,
    lut32:     u8[>..] = [], // `(dim / 4) * 32` bytes (pre-broadcast for 1-instruction `load_u8x32`!)
}

// Prepares pre-broadcast 4-bit FastScan LUTs (zero temporary heap allocations!).
fn prepare_fastscan_query(q_rot: const f32[:], out: FastScanQuery&) {
    let dim = q_rot.len;
    assert(dim >= 64 && dim <= MAX_SEARCH_DIM && (dim & 63) == 0);
    let n_groups = dim / 4;
    var qmin = q_rot[0];
    var qmax = q_rot[0];
    var q_norm_sq: f64 = 0.0;
    var q_sum: f64 = 0.0;
    for i in 0..dim {
        let v = q_rot[i];
        if v < qmin { qmin = v; }
        if v > qmax { qmax = v; }
        q_norm_sq += (v as f64) * v;
        q_sum += v;
    }
    let span = qmax - qmin;
    let delta: f32 = if span > 1e-12 { span / 15.0 } else { 0.0 };
    let inv_d: f32 = if delta > 0.0 { 1.0 / delta } else { 0.0 };

    out.dim = dim;
    out.q_norm_sq = q_norm_sq as f32;
    out.q_sum_rot = q_sum as f32;
    out.vl = qmin;
    out.delta = delta;
    if out.lut32.len != n_groups * 32 {
        out.lut32.resize(n_groups * 32, 0);
    }

    // For each 4-dim group `g`, LUT[nib] = sum_{bit k set in nib} q_u4[4*g + k] <= 4 * 15 = 60!
    for g in 0..n_groups {
        let base = g * 4;
        let a0 = clamp_q4((q_rot[base + 0] - qmin) * inv_d) as! u8;
        let a1 = clamp_q4((q_rot[base + 1] - qmin) * inv_d) as! u8;
        let a2 = clamp_q4((q_rot[base + 2] - qmin) * inv_d) as! u8;
        let a3 = clamp_q4((q_rot[base + 3] - qmin) * inv_d) as! u8;
        let loff = g * 32;
        for nib in 0..16 {
            var s: u8 = 0;
            if (nib & 1) != 0 { s += a0; }
            if (nib & 2) != 0 { s += a1; }
            if (nib & 4) != 0 { s += a2; }
            if (nib & 8) != 0 { s += a3; }
            out.lut32[loff + nib] = s;
            out.lut32[loff + 16 + nib] = s;
        }
    }
}

// Hardened AVX2 `pshufb` FastScan (`simd fn`) over a transposed 32-vector RaBitQ block:
//   - Unrolled 2-byte (`4`-nibble) `u8x32` accumulation (`4 * 60 = 240 <= 255`, Z3-proved!)
//   - Branchless YMM even/odd `i16x16` widening (`maddubs_u8_i8([1,0...]/[0,1...])` -> exact `0..240`,
//     ZERO pair-summing, ZERO saturation!) flushed in `<= 256`-byte chunks (`<= 30,720 <= 32,767`) to `u32`!
//   - Uses precomputed `metas[vi].pop_cnt` -> 0 popcount work in inner loop!
simd fn fastscan32_1bit_l2(fq: const FastScanQuery&, packed_blk: const u8[:],
                           metas: const RaBitQ1Meta[:], n_vecs: i64, dist_out: f32[:]) {
    let cbytes = fq.dim / 8;
    assert(fq.dim >= 64 && fq.dim <= MAX_SEARCH_DIM && (fq.dim & 63) == 0);
    assert(n_vecs >= 0 && n_vecs <= FASTSCAN_GROUP_SZ);
    assert(packed_blk.len == cbytes * FASTSCAN_GROUP_SZ && metas.len >= n_vecs && dist_out.len >= n_vecs);
    assert(fq.lut32.len >= (fq.dim / 4) * 32);

    var totals: u32[32] = [0; 32];
    vsimd::fastscan32_lut4_acc(fq.lut32[..], packed_blk, cbytes, totals[..]);

    for vi in 0..n_vecs {
        let sum_pos_q = fq.vl * metas[vi].pop_cnt + fq.delta * totals[vi];
        let signed_dot = 2.0 * sum_pos_q - fq.q_sum_rot;
        let ip_est = metas[vi].f_rescale * signed_dot;
        let d2 = metas[vi].f_add + fq.q_norm_sq - 2.0 * ip_est;
        dist_out[vi] = if d2 > 0.0 { d2 } else { 0.0 };
    }
}

// Portable 32-bit GPU compute kernel for VRAM 1-bit RaBitQ Hamming scan (`popcount_u32`):
// Compiles cleanly to **PTX (CUDA) + SPIR-V (Vulkan) + WGSL (WebGPU via `gpu_wgsl`) + CpuEmu**!
#gpu::kernel(256)
fn k_rabitq1_scan_u32(codes_u32: const u32[:], q_bits_u32: const u32[:],
                      out_hamming: distinct u32[:], words_per_vec: u32, n_vecs: u32) {
    let tid = gpu::gid_x();
    if words_per_vec > 0 && tid < n_vecs && tid < out_hamming.len && words_per_vec <= q_bits_u32.len {
        let base = tid * words_per_vec;
        let end = base + words_per_vec;
        // Guard against u32 multiply/add wraparound and truncated `codes_u32` (never write silent 0!).
        if base / words_per_vec == tid && end >= base && end <= codes_u32.len {
            var acc: u32 = 0;
            var w: u32 = 0;
            while w < words_per_vec {
                let ci = base + w;
                if ci < codes_u32.len && w < q_bits_u32.len {
                    let x = codes_u32[ci] ^ q_bits_u32[w];
                    acc += gpu::popcount_u32(x);
                }
                w += 1;
            }
            out_hamming[tid] = acc;
        }
    }
}

// Exposes compiled WebGPU WGSL source (via vendored `cute_spirv.h` `emit_wgsl`) for `k_rabitq1_scan_u32`!
fn rabitq1_wgsl_source() -> const u8[:] {
    return gpu_wgsl(k_rabitq1_scan_u32);
}

// ============================================================================
// 3. Quantized `u16` BMW + SIGIR-24 BMP over 2,048-Row Zone Maps (Per-Tenant IDF)
// ============================================================================

struct Posting {
    doc_id:     u32 = 0,
    impact_u16: u16 = 0,
    ver:        u32 = 0, // matches `LexicalIndex.doc_lex_ver[doc_id]` to tombstone stale re-upserted terms!
    next:       i32 = -1, // intrusive chain within `PostingBlock` (0 nested heap allocs!)
}

struct PostingBlock {
    blk_id:        i32 = 0, // `doc_id / BMW_BLOCK_DOCS` (128 docs/block), strictly ascending per `TermList`
    block_max_u16: u16 = 0,
    head_p:        i32 = -1,
    tail_p:        i32 = -1,
    next_blk:      i32 = -1,
}

struct TermList {
    tenant_id: u32 = 0,
    term_id:   u32 = 0,
    head_blk:  i32 = -1,
    tail_blk:  i32 = -1,
}

struct TenantLexStats {
    tenant_id: u32 = 0,
    doc_count: u64 = 0,
    total_len: u64 = 0,
}

struct LexHit {
    doc_id:    u32 = 0,
    score_u64: u64 = 0, // exact overflow-free `u64` accumulation of `impact_u16 * qw`!
}

// 53B-VERIF-UNIFY: 1-bit packed `u64[>..]` liveness bitmap helpers (Zen2 proved 4.20-4.51x & 8x less RAM!).
pure inline fn live_bm_get(bm: const u64[:], sl: i64) -> bool {
    if sl < 0 { return false; }
    let wi = sl >> 6;
    return wi < bm.len && ((bm[wi] >> ((sl & 63) as! u64)) & 1) != 0;
}

inline fn live_bm_set(bm: u64[>..]&, sl: i64) {
    if sl < 0 { return; }
    let wi = sl >> 6;
    if wi >= bm.len { bm.resize(wi + 1, 0); }
    bm[wi] |= (1 as! u64) << ((sl & 63) as! u64);
}

inline fn live_bm_clear(bm: u64[>..]&, sl: i64) {
    let wi = sl >> 6;
    if wi >= 0 && wi < bm.len { bm[wi] &= ~((1 as! u64) << ((sl & 63) as! u64)); }
}

inline fn live_bm_ensure(bm: u64[>..]&, n_slots: i64) {
    let nw = (n_slots + 63) >> 6;
    if bm.len < nw { bm.resize(nw, 0); }
}

root struct LexicalIndex {
    lists:          TermList[>..]       = [],
    blocks:         PostingBlock[>..]   = [],
    postings:       Posting[>..]        = [],
    tenant_stats:   TenantLexStats[>..] = [],
    doc_lex_len:    u32[>..]            = [],
    doc_lex_ver:    u32[>..]            = [],
    doc_lex_live:   u64[>..]            = [], // 1-bit packed liveness bitmap (`8x` smaller, L1/L2 resident!)
    doc_lex_tenant: u32[>..]            = [],
    // Stage 52B (`T2`): SwissTable `dictionary<u32, i32>` (`1.27x` faster, `0.53x` RAM vs manual `ext_ht_*`!)
    slot_to_ext:    u32[>..]              = [],
    ext_map:        dictionary<u32, i32>  = dictionary<u32, i32> {},
    free_slots:     i32[>..]              = [],
    identity_slots: bool                = true,
    ht_keys:        u64[>..]            = [], // open-addressed `(tenant_id<<32)|term_id` -> `lists` index
    ht_vals:        i32[>..]            = [],
    max_doc_id:     i64                 = 0, // tracks dense slot high-water mark (`<= slot_to_ext.len`)
}

fn lex_reset(idx: LexicalIndex&) {
    idx.lists.clear();
    idx.blocks.clear();
    idx.postings.clear();
    idx.tenant_stats.clear();
    idx.doc_lex_len.clear();
    idx.doc_lex_ver.clear();
    idx.doc_lex_live.clear();
    idx.doc_lex_tenant.clear();
    idx.slot_to_ext.clear();
    idx.ext_map.clear();
    idx.free_slots.clear();
    idx.identity_slots = true;
    idx.ht_keys.clear();
    idx.ht_vals.clear();
    idx.max_doc_id = 0;
}

pure fn lex_doc_slot(idx: const LexicalIndex&, ext_id: u32) -> i64 {
    let eid = ext_id as i64;
    if idx.identity_slots && eid < idx.slot_to_ext.len && idx.slot_to_ext[eid] == ext_id {
        if !live_bm_get(idx.doc_lex_live[..], eid) { return -1; }
        return eid;
    }
    let v = idx.ext_map.get(ext_id);
    if v == null { return -1; }
    return v;
}

pure fn lex_ext_id(idx: const LexicalIndex&, slot: i64) -> u32 {
    if slot >= 0 && slot < idx.slot_to_ext.len { return idx.slot_to_ext[slot]; }
    return slot as! u32;
}

fn lex_tombstone_ext(idx: LexicalIndex&, ext_id: u32, expect_slot: i64) {
    let v = idx.ext_map.get(ext_id);
    if v != null && (expect_slot < 0 || v == expect_slot) {
        let _ = idx.ext_map.remove(ext_id);
    }
}

fn lex_ensure_slot(idx: LexicalIndex&, ext_id: u32, preferred_slot: i64 = -1) -> i64 {
    let existing = lex_doc_slot(idx, ext_id);
    if existing >= 0 {
        if preferred_slot < 0 || existing == preferred_slot { return existing; }
        // `ext_id` moved to a new dense slot in `SearchIndex`: retire its old lexical slot!
        lex_tombstone_ext(idx, ext_id, existing);
        if existing < idx.slot_to_ext.len && live_bm_get(idx.doc_lex_live[..], existing) {
            let old_ti = lex_find_tenant(idx, idx.doc_lex_tenant[existing]);
            if idx.tenant_stats[old_ti].doc_count > 0 { idx.tenant_stats[old_ti].doc_count -= 1; }
            if idx.tenant_stats[old_ti].total_len >= idx.doc_lex_len[existing] {
                idx.tenant_stats[old_ti].total_len -= idx.doc_lex_len[existing];
            }
            live_bm_clear(idx.doc_lex_live, existing);
            idx.doc_lex_len[existing] = 0;
            idx.doc_lex_ver[existing] += 1;
        }
    }
    var sl: i64 = -1;
    if preferred_slot >= 0 {
        sl = preferred_slot;
        if sl >= idx.slot_to_ext.len {
            let nl = sl + 1;
            idx.slot_to_ext.resize(nl, 0);
            idx.doc_lex_len.resize(nl, 0);
            idx.doc_lex_ver.resize(nl, 0);
            live_bm_ensure(idx.doc_lex_live, nl);
            idx.doc_lex_tenant.resize(nl, 0);
        } else if live_bm_get(idx.doc_lex_live[..], sl) && idx.slot_to_ext[sl] != ext_id {
            // Another external doc previously occupied `preferred_slot` (deleted in `SearchIndex` only): evict it!
            let victim = idx.slot_to_ext[sl];
            lex_tombstone_ext(idx, victim, sl);
            let old_ti = lex_find_tenant(idx, idx.doc_lex_tenant[sl]);
            if idx.tenant_stats[old_ti].doc_count > 0 { idx.tenant_stats[old_ti].doc_count -= 1; }
            if idx.tenant_stats[old_ti].total_len >= idx.doc_lex_len[sl] {
                idx.tenant_stats[old_ti].total_len -= idx.doc_lex_len[sl];
            }
            live_bm_clear(idx.doc_lex_live, sl);
            idx.doc_lex_len[sl] = 0;
            idx.doc_lex_ver[sl] += 1;
        }
    } else {
        while idx.free_slots.len > 0 {
            let cand = idx.free_slots.pop();
            if cand >= 0 && cand < idx.slot_to_ext.len && !live_bm_get(idx.doc_lex_live[..], cand) {
                sl = cand;
                break;
            }
        }
        if sl < 0 {
            sl = idx.slot_to_ext.len;
            idx.slot_to_ext.push(ext_id);
            idx.doc_lex_len.push(0);
            idx.doc_lex_ver.push(0);
            live_bm_ensure(idx.doc_lex_live, sl + 1);
            idx.doc_lex_tenant.push(0);
        }
    }
    idx.slot_to_ext[sl] = ext_id;
    if sl != ext_id { idx.identity_slots = false; }
    if sl + 1 > idx.max_doc_id { idx.max_doc_id = sl + 1; }
    let _ = idx.ext_map.insert(ext_id, sl as! i32);
    return sl;
}

fn lex_release_slot(idx: LexicalIndex&, ext_id: u32) -> i64 {
    let sl = lex_doc_slot(idx, ext_id);
    if sl < 0 { return -1; }
    let _ = idx.ext_map.remove(ext_id);
    idx.free_slots.push(sl as! i32);
    return sl;
}

pure fn lex_pair_key(tenant_id: u32, term_id: u32) -> u64 {
    return ((tenant_id as u64) << 32) | term_id;
}

fn lex_ht_rehash(idx: LexicalIndex&, new_cap: i64) {
    idx.ht_keys.clear();
    idx.ht_vals.clear();
    idx.ht_keys.resize(new_cap, 0);
    idx.ht_vals.resize(new_cap, -1);
    let mask = (new_cap - 1) as! u64;
    for li in 0..idx.lists.len {
        let k = lex_pair_key(idx.lists[li].tenant_id, idx.lists[li].term_id);
        var slot = (splitmix64(k) & mask) as! i64;
        while idx.ht_vals[slot] >= 0 {
            slot = (slot + 1) & (new_cap - 1);
        }
        idx.ht_keys[slot] = k;
        idx.ht_vals[slot] = li as! i32;
    }
}

fn lex_find_tenant(idx: LexicalIndex&, tenant_id: u32) -> i64 {
    for i in 0..idx.tenant_stats.len {
        if idx.tenant_stats[i].tenant_id == tenant_id { return i; }
    }
    let pos = idx.tenant_stats.len;
    idx.tenant_stats.push(TenantLexStats { tenant_id: tenant_id, doc_count: 0, total_len: 0 });
    return pos;
}

fn lex_find_list(idx: const LexicalIndex&, tenant_id: u32, term_id: u32) -> i64 {
    let cap = idx.ht_vals.len;
    if cap == 0 { return -1; }
    let k = lex_pair_key(tenant_id, term_id);
    let mask = (cap - 1) as! u64;
    var slot = (splitmix64(k) & mask) as! i64;
    while true {
        let v = idx.ht_vals[slot];
        if v < 0 { return -1; }
        if idx.ht_keys[slot] == k { return v; }
        slot = (slot + 1) & (cap - 1);
    }
    return -1;
}

// Quantizes a positive BM25 / SPLADE float impact to exact `u16` ceiling (`>= 1` when `v > 0`).
pure fn quantize_impact_u16(v: f32, scale: f32 = 1000.0) -> u16 {
    if !(v > 0.0) || !(scale > 0.0) { return 0; }
    let scaled = (v as f64) * scale;
    if scaled >= 65535.0 { return 65535; }
    let iv = scaled as! u32;
    let ceil_v = if iv < scaled { iv + 1 } else { iv };
    return (if ceil_v == 0 { 1 as u32 } else if ceil_v > 65535 { 65535 as u32 } else { ceil_v }) as! u16;
}

// Per-tenant BM25 term impact (`k1 = 1.2, b = 0.75`) using strictly Tenant `tenant_id`'s `N`, `avgdl`, `df`!
pure fn bm25_impact(tf: u32, doc_len: u32, df: u64, tenant_n: u64, tenant_total_len: u64) -> f32 {
    if tf == 0 || tenant_n == 0 || df == 0 { return 0.0; }
    let n_f = tenant_n as f64;
    let df_f = df as f64;
    let idf = log(1.0 + (n_f - df_f + 0.5) / (df_f + 0.5));
    if idf <= 0.0 { return 0.0; }
    let avgdl = if tenant_total_len > 0 { tenant_total_len / n_f } else { 1.0 };
    let tf_f = tf as f64;
    let denom = tf_f + 1.2 * (1.0 - 0.75 + 0.75 * (doc_len / avgdl));
    return (idf * ((tf_f * 2.2) / denom)) as f32;
}

// Adds or updates a pre-quantized `(term_id, impact_u16)` posting inside `tenant_id`'s isolated posting list.
// Uses dense internal slot `slot_id` (mapped 1:1 with `ext_id`) so sparse external IDs never OOM!
fn lex_add_posting_slot(idx: LexicalIndex&, tenant_id: u32, slot_id: i64, term_id: u32, impact_u16: u16) {
    if impact_u16 == 0 || slot_id < 0 { return; }
    let d_i64 = slot_id;
    let doc_id = slot_id as! u32;
    if d_i64 + 1 > idx.max_doc_id { idx.max_doc_id = d_i64 + 1; }
    var li = lex_find_list(idx, tenant_id, term_id);
    if li < 0 {
        li = idx.lists.len;
        idx.lists.push(TermList { tenant_id: tenant_id, term_id: term_id, .. });
        if idx.ht_vals.len == 0 {
            lex_ht_rehash(idx, 64);
        } else if idx.lists.len * 2 >= idx.ht_vals.len {
            lex_ht_rehash(idx, idx.ht_vals.len * 2);
        } else {
            let k = lex_pair_key(tenant_id, term_id);
            let cap = idx.ht_vals.len;
            var slot = (splitmix64(k) & ((cap - 1) as! u64)) as! i64;
            while idx.ht_vals[slot] >= 0 {
                slot = (slot + 1) & (cap - 1);
            }
            idx.ht_keys[slot] = k;
            idx.ht_vals[slot] = li as! i32;
        }
    }

    let cur_ver: u32 = if d_i64 < idx.doc_lex_ver.len { idx.doc_lex_ver[d_i64] } else { 0 };
    let blk_id = (d_i64 / BMW_BLOCK_DOCS) as! i32;
    let tb = idx.lists[li].tail_blk;
    var target_bi: i32 = -1;

    // Fast path: match tail block or append monotonically at tail
    if tb >= 0 && idx.blocks[tb as i64].blk_id == blk_id {
        target_bi = tb;
    } else if tb < 0 || idx.blocks[tb as i64].blk_id < blk_id {
        let p_idx = idx.postings.len as! i32;
        idx.postings.push(Posting { doc_id: doc_id, impact_u16: impact_u16, ver: cur_ver, next: -1 });
        let nb = idx.blocks.len as! i32;
        idx.blocks.push(PostingBlock {
            blk_id:        blk_id,
            block_max_u16: impact_u16,
            head_p:        p_idx,
            tail_p:        p_idx,
            next_blk:      -1,
        });
        if tb >= 0 {
            idx.blocks[tb as i64].next_blk = nb;
        } else {
            idx.lists[li].head_blk = nb;
        }
        idx.lists[li].tail_blk = nb;
        return;
    } else {
        // Out-of-order `doc_id`: walk sorted block chain to find `blk_id` or splice in sorted order!
        var prev_b: i32 = -1;
        var cur_b = idx.lists[li].head_blk;
        while cur_b >= 0 && idx.blocks[cur_b as i64].blk_id < blk_id {
            prev_b = cur_b;
            cur_b = idx.blocks[cur_b as i64].next_blk;
        }
        if cur_b >= 0 && idx.blocks[cur_b as i64].blk_id == blk_id {
            target_bi = cur_b;
        } else {
            let p_idx = idx.postings.len as! i32;
            idx.postings.push(Posting { doc_id: doc_id, impact_u16: impact_u16, ver: cur_ver, next: -1 });
            let nb = idx.blocks.len as! i32;
            idx.blocks.push(PostingBlock {
                blk_id:        blk_id,
                block_max_u16: impact_u16,
                head_p:        p_idx,
                tail_p:        p_idx,
                next_blk:      cur_b,
            });
            if prev_b >= 0 {
                idx.blocks[prev_b as i64].next_blk = nb;
            } else {
                idx.lists[li].head_blk = nb;
            }
            return;
        }
    }

    // Deduplicate `(doc_id, term_id)` inside `target_bi` (at most 128 postings per block!)
    let tbi = target_bi as i64;
    var pi = idx.blocks[tbi].head_p;
    while pi >= 0 {
        let p_i64 = pi as i64;
        if idx.postings[p_i64].doc_id == doc_id {
            let old_imp = idx.postings[p_i64].impact_u16;
            idx.postings[p_i64].impact_u16 = impact_u16;
            idx.postings[p_i64].ver = cur_ver;
            if impact_u16 > idx.blocks[tbi].block_max_u16 {
                idx.blocks[tbi].block_max_u16 = impact_u16;
            } else if old_imp == idx.blocks[tbi].block_max_u16 && impact_u16 < old_imp {
                var new_max: u16 = 0;
                var scan = idx.blocks[tbi].head_p;
                while scan >= 0 {
                    if idx.postings[scan as i64].impact_u16 > new_max {
                        new_max = idx.postings[scan as i64].impact_u16;
                    }
                    scan = idx.postings[scan as i64].next;
                }
                idx.blocks[tbi].block_max_u16 = new_max;
            }
            return;
        }
        pi = idx.postings[p_i64].next;
    }

    let p_idx = idx.postings.len as! i32;
    idx.postings.push(Posting { doc_id: doc_id, impact_u16: impact_u16, ver: cur_ver, next: -1 });
    let tp = idx.blocks[tbi].tail_p;
    if tp >= 0 { idx.postings[tp as i64].next = p_idx; }
    idx.blocks[tbi].tail_p = p_idx;
    if impact_u16 > idx.blocks[tbi].block_max_u16 {
        idx.blocks[tbi].block_max_u16 = impact_u16;
    }
}

// Public posting adder accepting external `doc_id` (maps to dense internal slot automatically!).
fn lex_add_posting(idx: LexicalIndex&, tenant_id: u32, doc_id: u32, term_id: u32, impact_u16: u16) {
    if impact_u16 == 0 { return; }
    let sl = lex_ensure_slot(idx, doc_id, -1);
    live_bm_set(idx.doc_lex_live, sl);
    idx.doc_lex_tenant[sl] = tenant_id;
    lex_add_posting_slot(idx, tenant_id, sl, term_id, impact_u16);
}

// Deterministic top-K insertion helper: descending `score_u64`, ascending `doc_id` tie-break!
fn lex_topk_insert(hits: LexHit[>..]&, k: i64, doc_id: u32, score_u64: u64) {
    if k <= 0 || score_u64 == 0 { return; }
    if hits.len == k {
        let last = hits[k - 1];
        if score_u64 < last.score_u64 || (score_u64 == last.score_u64 && doc_id >= last.doc_id) {
            return;
        }
    }
    if hits.len < k {
        hits.push(LexHit { doc_id: doc_id, score_u64: score_u64 });
    } else {
        hits[k - 1] = LexHit { doc_id: doc_id, score_u64: score_u64 };
    }
    var i = hits.len - 1;
    while i > 0 {
        let a = hits[i - 1];
        let b = hits[i];
        let swap = b.score_u64 > a.score_u64 || (b.score_u64 == a.score_u64 && b.doc_id < a.doc_id);
        if !swap { break; }
        hits[i - 1] = b;
        hits[i] = a;
        i -= 1;
    }
}

pure fn lex_kth_threshold(hits: const LexHit[:], k: i64) -> u64 {
    if hits.len < k || k <= 0 { return 0; }
    return hits[k - 1].score_u64;
}

// Exact reference brute-force lexical top-K (for `@law` & differential soundness verification vs BMW/BMP).
fn search_lexical_bruteforce_u16(idx: const LexicalIndex&, tenant_id: u32,
                                 query_terms: const u32[:], query_weights_u16: const u16[:],
                                 mask_morsels: const MorselMask[:], k: i64, out: LexHit[>..]&) {
    out.clear();
    assert(query_terms.len == query_weights_u16.len);
    if k <= 0 || query_terms.len == 0 || idx.max_doc_id <= 0 { return; }
    var scores: u64[>..] = [];
    scores.resize(idx.max_doc_id, 0);
    for qi in 0..query_terms.len {
        let li = lex_find_list(idx, tenant_id, query_terms[qi]);
        if li < 0 { continue; }
        let qw = query_weights_u16[qi] as u64;
        if qw == 0 { continue; }
        var bi = idx.lists[li].head_blk;
        while bi >= 0 {
            let pb = idx.blocks[bi as i64];
            var pi = pb.head_p;
            while pi >= 0 {
                let p = idx.postings[pi as i64];
                let d = p.doc_id as i64;
                let live_ok = d >= idx.slot_to_ext.len || live_bm_get(idx.doc_lex_live[..], d);
                let ver_ok = d >= idx.doc_lex_ver.len || p.ver == idx.doc_lex_ver[d];
                let mid = d / MORSEL_DOCS;
                if live_ok && ver_ok && mid < mask_morsels.len && morsel_get(mask_morsels[mid], d % MORSEL_DOCS) {
                    scores[d] += p.impact_u16 * qw;
                }
                pi = p.next;
            }
            bi = pb.next_blk;
        }
    }
    for d in 0..scores.len {
        if scores[d] > 0 { lex_topk_insert(out, k, lex_ext_id(idx, d), scores[d]); }
    }
}

// Stage 43B: 8-lane `ilp::interleave_coros` AMAC posting-chain evaluator shared by BMW & BMP!
struct PostingCoro {
    ai:  i64 = 0,
    pi:  i32 = -1,
    qw:  u64 = 0,
    stg: i32 = 0, // 0 = prefetch posting, 1 = accumulate & advance
}

fn lex_eval_block_amac(idx: const LexicalIndex&, blk_heads: const i32[:], blk_ws: const u64[:],
                       base_doc: i64, mor_mask: const MorselMask&, blk_scores: u64[:]) {
    let n_act = blk_heads.len;
    if n_act == 0 { return; }
    ilp::interleave_coros<PostingCoro>(n_act, 8) { qi, is_init, c, keep =>
        if is_init {
            c.ai = qi;
            c.pi = blk_heads[qi];
            c.qw = blk_ws[qi];
            c.stg = 0;
            if c.pi < 0 {
                keep = false;
            } else {
                prefetch_read(idx.postings[c.pi as i64], 2);
            }
        } else {
            let p = idx.postings[c.pi as i64];
            let nxt = p.next;
            if nxt >= 0 { prefetch_read(idx.postings[nxt as i64], 2); }
            let d = p.doc_id as i64;
            let live_ok = d >= idx.slot_to_ext.len || live_bm_get(idx.doc_lex_live[..], d);
            let ver_ok = d >= idx.doc_lex_ver.len || p.ver == idx.doc_lex_ver[d];
            let off = d - base_doc;
            if live_ok && ver_ok && off >= 0 && off < 128 && morsel_get(mor_mask, d % MORSEL_DOCS) {
                blk_scores[off] += p.impact_u16 * c.qw;
            }
            c.pi = nxt;
            if nxt < 0 { keep = false; }
        }
    };
}

// Quantized `u16` BMW (Block-Max WAND) over 128-doc blocks & 2,048-row morsel zone maps:
// Jumps directly to the next active `min_blk_id`, skipping empty gaps, zeroed morsels, and blocks
// whose exact `u64` `sum(block_max_u16 * qw) < kth_score_u64`! Bit-for-bit identical to brute force!
fn search_bmw_u16(idx: const LexicalIndex&, tenant_id: u32,
                  query_terms: const u32[:], query_weights_u16: const u16[:],
                  mask_morsels: const MorselMask[:], k: i64, out: LexHit[>..]&) -> i64, i64 {
    out.clear();
    assert(query_terms.len == query_weights_u16.len);
    if k <= 0 || query_terms.len == 0 || idx.max_doc_id <= 0 { return 0, 0; }
    var active_cur: i32[>..] = [];
    var active_w:   u64[>..] = [];
    for qi in 0..query_terms.len {
        let li = lex_find_list(idx, tenant_id, query_terms[qi]);
        if li >= 0 && query_weights_u16[qi] > 0 {
            active_cur.push(idx.lists[li].head_blk);
            active_w.push(query_weights_u16[qi]);
        }
    }
    let n_blocks = (idx.max_doc_id + BMW_BLOCK_DOCS - 1) / BMW_BLOCK_DOCS;
    if active_cur.len == 0 { return 0, n_blocks; }

    var blk_scores: u64[128] = [0; 128];
    var evaluated: i64 = 0;

    while true {
        // Jump directly to minimum active `blk_id` across all cursors (skips sparse gaps in O(active_terms)!)
        var min_bid: i64 = n_blocks;
        for ai in 0..active_cur.len {
            let bi = active_cur[ai];
            if bi >= 0 {
                let cb = idx.blocks[bi as i64].blk_id as i64;
                if cb < min_bid { min_bid = cb; }
            }
        }
        if min_bid >= n_blocks { break; }

        let mor_id = min_bid / 16;
        let sub_in_mor = min_bid & 15;
        let mask_ok = mor_id < mask_morsels.len && morsel_block128_any(mask_morsels[mor_id], sub_in_mor);

        var ub: u64 = 0;
        if mask_ok {
            for ai in 0..active_cur.len {
                let bi = active_cur[ai];
                if bi >= 0 && idx.blocks[bi as i64].blk_id == min_bid {
                    ub += idx.blocks[bi as i64].block_max_u16 * active_w[ai];
                }
            }
        }

        let kth = lex_kth_threshold(out[..], k);
        if mask_ok && ub > 0 && (out.len < k || ub >= kth) {
            evaluated += 1;
            for s in 0..128 { blk_scores[s] = 0; }
            let base_doc = min_bid * BMW_BLOCK_DOCS;
            var bh: i32[>..] = [];
            var bw: u64[>..] = [];
            for ai in 0..active_cur.len {
                let bi = active_cur[ai];
                if bi >= 0 && idx.blocks[bi as i64].blk_id == min_bid {
                    bh.push(idx.blocks[bi as i64].head_p);
                    bw.push(active_w[ai]);
                }
            }
            lex_eval_block_amac(idx, bh[..], bw[..], base_doc, mask_morsels[mor_id], blk_scores[..]);
            for s in 0..128 {
                if blk_scores[s] > 0 {
                    lex_topk_insert(out, k, lex_ext_id(idx, base_doc + s), blk_scores[s]);
                }
            }
        }

        // Advance every cursor sitting at `min_bid`
        for ai in 0..active_cur.len {
            let bi = active_cur[ai];
            if bi >= 0 && idx.blocks[bi as i64].blk_id == min_bid {
                active_cur[ai] = idx.blocks[bi as i64].next_blk;
            }
        }
    }
    return evaluated, n_blocks - evaluated;
}

// SIGIR-24 BMP (Block-Max Pruning) for learned sparse / SPLADE queries:
// Computes exact `u64` block upper bounds + O(1) `(term, bid) -> block_idx` table in ONE pass,
// compacts ONLY active `ub > 0` blocks before sorting descending, and early-exits at `ub < kth`!
fn search_bmp_u16(idx: const LexicalIndex&, tenant_id: u32,
                  query_terms: const u32[:], query_weights_u16: const u16[:],
                  mask_morsels: const MorselMask[:], k: i64, out: LexHit[>..]&) -> i64, i64 {
    out.clear();
    assert(query_terms.len == query_weights_u16.len);
    if k <= 0 || query_terms.len == 0 || idx.max_doc_id <= 0 { return 0, 0; }
    let n_blocks = (idx.max_doc_id + BMW_BLOCK_DOCS - 1) / BMW_BLOCK_DOCS;

    var active_lists: i64[>..] = [];
    var active_w:     u64[>..] = [];
    for qi in 0..query_terms.len {
        let li = lex_find_list(idx, tenant_id, query_terms[qi]);
        if li >= 0 && query_weights_u16[qi] > 0 {
            active_lists.push(li);
            active_w.push(query_weights_u16[qi]);
        }
    }
    let n_act = active_lists.len;
    if n_act == 0 { return 0, n_blocks; }

    var blk_ub: u64[>..] = [];
    blk_ub.resize(n_blocks, 0);
    var blk_map: i32[>..] = [];
    blk_map.resize(n_act * n_blocks, -1);
    for ai in 0..n_act {
        let li = active_lists[ai];
        let qw = active_w[ai];
        var bi = idx.lists[li].head_blk;
        while bi >= 0 {
            let pb = idx.blocks[bi as i64];
            let bid = pb.blk_id as i64;
            let mor_id = bid / 16;
            if bid >= 0 && bid < n_blocks && mor_id < mask_morsels.len &&
               morsel_block128_any(mask_morsels[mor_id], bid & 15) {
                blk_ub[bid] += pb.block_max_u16 * qw;
                blk_map[ai * n_blocks + bid] = bi;
            }
            bi = pb.next_blk;
        }
    }

    // Compact strictly positive-UB blocks before sorting (skips zero-UB blocks in O(n_blocks)!)
    var nz_bids: i64[>..] = [];
    var nz_ubs:  u64[>..] = [];
    for bid in 0..n_blocks {
        if blk_ub[bid] > 0 {
            nz_bids.push(bid);
            nz_ubs.push(blk_ub[bid]);
        }
    }
    if nz_bids.len == 0 { return 0, n_blocks; }

    var order: i64[>..] = [];
    sort_simd::argtopk_desc(nz_ubs[..], nz_ubs.len, order);

    var blk_scores: u64[128] = [0; 128];
    var evaluated: i64 = 0;

    for oi in 0..order.len {
        let idx_nz = order[oi];
        let bid = nz_bids[idx_nz];
        let ub = nz_ubs[idx_nz];
        let kth = lex_kth_threshold(out[..], k);
        if out.len == k && ub < kth {
            break;
        }
        evaluated += 1;
        let mor_id = bid / 16;
        let base_doc = bid * BMW_BLOCK_DOCS;
        for s in 0..128 { blk_scores[s] = 0; }
        var bh: i32[>..] = [];
        var bw: u64[>..] = [];
        for ai in 0..n_act {
            let bi = blk_map[ai * n_blocks + bid];
            if bi >= 0 {
                bh.push(idx.blocks[bi as i64].head_p);
                bw.push(active_w[ai]);
            }
        }
        lex_eval_block_amac(idx, bh[..], bw[..], base_doc, mask_morsels[mor_id], blk_scores[..]);
        for s in 0..128 {
            if blk_scores[s] > 0 {
                lex_topk_insert(out, k, lex_ext_id(idx, base_doc + s), blk_scores[s]);
            }
        }
    }
    return evaluated, n_blocks - evaluated;
}

// ============================================================================
// 4. 3-Layer CoW LIRE, Unified Hybrid Search, Deterministic RRF & S3 Tiering
// ============================================================================

struct DirSnap {
    gen:          u64 = 0,
    read_lsn:     u64 = 0,
    num_clusters: i64 = 0,
    live_docs:    i64 = 0,
}

// Immutable CoW cluster segment descriptor (0 nested vectors — slices into `SearchIndex` flat arenas!).
// Stage 43B: dropped duplicate `seg_codes` (2x RAM cut via `unpack_fastscan32_vec`) + added `blk_off` for `seg_blk_tmask`!
struct ClusterSeg {
    cluster_id: i32 = 0,
    seg_gen:    u64 = 0,
    n_vecs:     i64 = 0,
    packed_off: i64 = 0,
    meta_off:   i64 = 0,
    blk_off:    i64 = 0,
    r_max:      f32 = 0.0, // Stage 53B (`53B-SEARCH-PRUNE`): exact 4 B max Euclidean radius `max ||x - c||`
}

// Stage 52B (`CP-205`): Replaced 264 B/morsel `TenantMorselNode` with canonical `gfork_pack.pac::Pac` slab (`136-680x` RAM cut!).

struct DeltaEntry {
    doc_id:   u32         = 0,
    doc_ver:  u32         = 0,
    meta:     RaBitQ1Meta = RaBitQ1Meta {},
    code_off: i64         = 0,
    next:     i32         = -1,
}

struct ClusterDelta {
    head:  i32 = -1,
    tail:  i32 = -1,
    count: i64 = 0,
    r_max: f32 = 0.0, // Stage 53B (`53B-SEARCH-PRUNE`): max `||x - c||` in uncompacted delta chain
}

struct SearchHit {
    doc_id: u32 = 0,
    score:  f32 = 0.0, // higher is better for RRF/similarity; lower is better for L2
}

enum SearchMetric { L2, Cosine, Dot }

root struct SearchIndex {
    dim:                i64                 = 64,
    user_dim:           i64                 = 64,
    metric:             SearchMetric        = SearchMetric.L2,
    auto_centroid:      bool                = false,
    rot_seed:           u64                 = 0x39B05EA2C41F0001,
    delta_limit:        i64                 = 128,
    split_threshold:    i64                 = 512,
    num_clusters:       i64                 = 0,
    centroids:          f32[>..]            = [], // `num_clusters * dim`
    rot_centroids:      f32[>..]            = [], // Stage 43B (`CP-106`): pre-rotated `P(c_i)` so `P(q)` runs ONCE!
    // Layer 1: immutable CoW cluster segments + flat arenas (0 duplicate `seg_codes`!)
    segs:               ClusterSeg[>..]     = [],
    seg_packed:         u8[>..]             = [],
    seg_metas:          RaBitQ1Meta[>..]    = [],
    seg_vers:           u32[>..]            = [],
    seg_blk_tmask:      u64[>..]            = [], // 64-bit tenant Bloom per 32-vec block -> skips `vpshufb`!
    seg_blk_rmin:       f32[>..]            = [], // `53C-SEARCH-SHELLS`: 0.25 B/vec radius-sorted shell bounds
    seg_blk_rmax:       f32[>..]            = [],
    live_seg_vecs:      i64                 = 0,
    // Layer 2: bounded hot delta buffers + flat arenas (automatically reclaimed!)
    deltas:             ClusterDelta[>..]   = [],
    delta_entries:      DeltaEntry[>..]     = [],
    delta_codes:        u8[>..]             = [],
    live_delta_entries: i64                 = 0,
    // Layer 3: SwissTable `dictionary<u32, i32>` indirection (`T2`), per-tenant `PAC`, SQ16 & raw rescore
    slot_to_ext:        u32[>..]              = [],
    ext_map:            dictionary<u32, i32>  = dictionary<u32, i32> {},
    free_slots:         i32[>..]              = [],
    identity_slots:     bool                = true,
    doc_version:        u32[>..]            = [],
    doc_vec_ver:        u32[>..]            = [], // bumped ONLY on upsert/delete (never cluster split -> preserves cold `tag8`!)
    doc_tenant:         u32[>..]            = [],
    doc_live:           u64[>..]            = [], // 1-bit packed liveness bitmap (`8x` smaller, L1/L2 resident!)
    doc_cluster:        i32[>..]            = [],
    live_morsels:       MorselMask[>..]     = [],
    // Incremental per-tenant `PAC` doc-slot sets (`8 B` inline `<64`, compact `PAC1` slab `>=64`; `136-680x` smaller!)
    tm_tenants:         u32[>..]            = [],
    tm_inline:          u64[>..]            = [],
    tm_wire_off:        i32[>..]            = [], // -1 = pure inline64 (`tm_inline[ti]`)
    tm_wire_len:        i32[>..]            = [],
    tm_wire:            u8[>..]             = [],
    tm_wire_live:       i64                 = 0,
    tm_ht_keys:         u32[>..]            = [],
    tm_ht_vals:         i32[>..]            = [],
    raw_vecs:           f32[>..]            = [],
    raw_evicted:        bool                = false,
    // Optional SQ16 rescore store (`vsimd::madd_i16`)
    sq16_enabled:       bool                = false,
    doc_i16:            i16[>..]            = [],
    doc_i16_scale:      f32[>..]            = [],
    doc_i16_norm_sq:    f32[>..]            = [],
    scratch_rot:        f32[>..]            = [], // reusable per-upsert/split encode scratch (0 heap allocs!)
    scratch_code:       u8[>..]             = [],
    dir_snap:           AtomicSnap<DirSnap> = AtomicSnap<DirSnap> { .. },
    read_lsn:           u64                 = 0,
    live_docs:          i64                 = 0,
    cow_splits:         u64                 = 0,
    cow_compactions:    u64                 = 0,
}

// Reusable per-thread query scratch (0 heap allocations per query after warmup!).
root struct SearchScratch {
    q_pad:       f32[>..]        = [],
    q_base_rot:  f32[>..]        = [],
    q_rot:       f32[>..]        = [],
    q_i16:       i16[>..]        = [],
    c_dists:     f32[>..]        = [],
    probe_cids:  i64[>..]        = [],
    cand_slots:  u32[>..]        = [],
    cand_ids:    u32[>..]        = [],
    cand_dists:  f32[>..]        = [],
    cand_exact:  f32[>..]        = [],
    final_ids:   u32[>..]        = [],
    final_dists: f32[>..]        = [],
    fq:          FastScanQuery   = FastScanQuery {},
    masks:       MorselMask[>..] = [],
    d_hits:            SearchHit[>..]  = [],
    l_hits:            LexHit[>..]     = [],
    fetch_buf:         f32[>..]        = [],
    last_sphere_pruned: i64            = 0,
    last_shell_pruned:  i64            = 0,
    // Stage 54B (`54B-SEARCH-DOT-PRUNE-TSEARCH-REUSE`): epoch-guarded warm-start exact bound across correlated rollouts!
    enable_warm_start:  bool           = false,
    warm_valid:         bool           = false,
    warm_read_lsn:      u64            = 0,
    warm_cow_splits:    u64            = 0,
    warm_tenant_id:     u32            = 0,
    warm_slots:         u32[>..]       = [],
    warm_vers:          u32[>..]       = [],
    warm_eval_ids:      u32[>..]       = [],
    warm_eval_dists:    f32[>..]       = [],
    dot_ubs:            f64[>..]       = [],
    dot_ub_ok:          u8[>..]        = [],
    last_warm_seeded:   i64            = 0,
}

pure inline fn cluster_r_max(idx: const SearchIndex&, cid: i64) -> f32 {
    let sr = idx.segs[cid].r_max;
    let dr = idx.deltas[cid].r_max;
    if !(sr >= 0.0 && sr - sr == 0.0 && dr >= 0.0 && dr - dr == 0.0) { return -1.0; }
    return if dr > sr { dr } else { sr };
}

pure fn tenant_bloom_bit(tenant_id: u32) -> u64 {
    return (1 as u64) << (splitmix64(tenant_id) & 63);
}

pure fn search_doc_slot(idx: const SearchIndex&, ext_id: u32) -> i64 {
    let eid = ext_id as i64;
    if idx.identity_slots && eid < idx.slot_to_ext.len && idx.slot_to_ext[eid] == ext_id {
        if live_bm_get(idx.doc_live[..], eid) { return eid; }
        return -1;
    }
    let v = idx.ext_map.get(ext_id);
    if v == null { return -1; }
    return v;
}

pure fn search_ext_id(idx: const SearchIndex&, slot: i64) -> u32 {
    if slot >= 0 && slot < idx.slot_to_ext.len { return idx.slot_to_ext[slot]; }
    return slot as! u32;
}

fn search_tm_rehash(idx: SearchIndex&, new_cap: i64) {
    idx.tm_ht_keys.clear();
    idx.tm_ht_vals.clear();
    idx.tm_ht_keys.resize(new_cap, 0);
    idx.tm_ht_vals.resize(new_cap, -1);
    let mask = (new_cap - 1) as! u64;
    for ti in 0..idx.tm_tenants.len {
        let tid = idx.tm_tenants[ti];
        var pos = (splitmix64(tid) & mask) as! i64;
        while idx.tm_ht_vals[pos] >= 0 { pos = (pos + 1) & (new_cap - 1); }
        idx.tm_ht_keys[pos] = tid;
        idx.tm_ht_vals[pos] = ti as! i32;
    }
}

pure fn search_tm_find(idx: const SearchIndex&, tenant_id: u32) -> i64 {
    let cap = idx.tm_ht_vals.len;
    if cap == 0 { return -1; }
    let mask = (cap - 1) as! u64;
    var pos = (splitmix64(tenant_id) & mask) as! i64;
    for _ in 0..cap {
        let v = idx.tm_ht_vals[pos];
        if v < 0 { return -1; }
        if idx.tm_ht_keys[pos] == tenant_id { return v; }
        pos = (pos + 1) & (cap - 1);
    }
    return -1;
}

fn search_tm_load_pac(idx: const SearchIndex&, ti: i64, out: pac::Pac&) {
    pac::pac_clear(out);
    if ti < 0 || ti >= idx.tm_tenants.len { return; }
    let off = idx.tm_wire_off[ti] as i64;
    let wlen = idx.tm_wire_len[ti] as i64;
    if off < 0 || wlen <= 0 {
        out.inline_bits = idx.tm_inline[ti];
        return;
    }
    let ok = pac::pac_decode(idx.tm_wire[off..off + wlen], out);
    assert(ok);
}

fn search_tm_compact_wire(idx: SearchIndex&) {
    var nw: u8[>..] = [];
    for ti in 0..idx.tm_tenants.len {
        let off = idx.tm_wire_off[ti] as i64;
        let wlen = idx.tm_wire_len[ti] as i64;
        if off >= 0 && wlen > 0 {
            let noff = nw.len as! i32;
            nw.append(idx.tm_wire[off..off + wlen]);
            idx.tm_wire_off[ti] = noff;
        }
    }
    idx.tm_wire = copy(nw);
    idx.tm_wire_live = idx.tm_wire.len;
}

fn search_tenant_pac(idx: const SearchIndex&, tenant_id: u32, out: pac::Pac&) -> bool {
    let ti = search_tm_find(idx, tenant_id);
    if ti < 0 { pac::pac_clear(out); return false; }
    search_tm_load_pac(idx, ti, out);
    return true;
}

fn search_tm_set_bit(idx: SearchIndex&, tenant_id: u32, slot: i64, set_on: bool) {
    if slot < 0 { return; }
    var ti = search_tm_find(idx, tenant_id);
    if ti < 0 {
        if !set_on { return; }
        ti = idx.tm_tenants.len;
        idx.tm_tenants.push(tenant_id);
        idx.tm_inline.push(0);
        idx.tm_wire_off.push(-1);
        idx.tm_wire_len.push(0);
        if idx.tm_ht_vals.len == 0 {
            search_tm_rehash(idx, 16);
        } else if idx.tm_tenants.len * 2 >= idx.tm_ht_vals.len {
            search_tm_rehash(idx, idx.tm_ht_vals.len * 2);
        } else {
            let cap = idx.tm_ht_vals.len;
            var pos = (splitmix64(tenant_id) & ((cap - 1) as! u64)) as! i64;
            while idx.tm_ht_vals[pos] >= 0 { pos = (pos + 1) & (cap - 1); }
            idx.tm_ht_keys[pos] = tenant_id;
            idx.tm_ht_vals[pos] = ti as! i32;
        }
    }
    // O(1) zero-alloc inline64 fast-path when tenant fits `< 64`!
    if idx.tm_wire_off[ti] < 0 && slot < 64 {
        let bit = (1 as u64) << (slot as! u64);
        if set_on { idx.tm_inline[ti] |= bit; } else { idx.tm_inline[ti] &= ~bit; }
        return;
    }
    var p = pac::Pac {};
    search_tm_load_pac(idx, ti, p);
    let changed = if set_on { pac::pac_insert(p, slot as! u32) } else { pac::pac_remove(p, slot as! u32) };
    if !changed { return; }
    let old_len = idx.tm_wire_len[ti] as i64;
    if p.chunks.len == 0 {
        idx.tm_inline[ti] = p.inline_bits;
        idx.tm_wire_off[ti] = -1;
        idx.tm_wire_len[ti] = 0;
        idx.tm_wire_live -= old_len;
        return;
    }
    var enc: u8[>..] = [];
    pac::pac_encode(p, enc);
    idx.tm_inline[ti] = 0;
    idx.tm_wire_live = idx.tm_wire_live - old_len + enc.len;
    let off = idx.tm_wire.len as! i32;
    idx.tm_wire.append(enc[..]);
    idx.tm_wire_off[ti] = off;
    idx.tm_wire_len[ti] = enc.len as! i32;
    if idx.tm_wire.len > 4096 && idx.tm_wire.len > idx.tm_wire_live * 2 {
        search_tm_compact_wire(idx);
    }
}

fn search_update_rot_centroid(idx: SearchIndex&, ci: i64) {
    let dim = idx.dim;
    let base = ci * dim;
    if idx.rot_centroids.len < (ci + 1) * dim {
        idx.rot_centroids.resize((ci + 1) * dim, 0.0);
    }
    for k in 0..dim { idx.rot_centroids[base + k] = idx.centroids[base + k]; }
    rabitq_rotate_inplace(idx.rot_centroids[base..base + dim], idx.rot_seed);
}

// 95/5 zero-config `search_init`: accepts any `dim` in `1..=MAX_SEARCH_DIM` (auto-padded to 64-multiple
// with zero tail, preserving exact L2!) and optional empty `centroids_flat` (exact flat scan `<= 2048` docs,
// then organic CoW cluster split via `split_cluster_cow`!).
fn search_init(idx: SearchIndex&, dim: i64, centroids_flat: const f32[:] = [],
               rot_seed: u64 = 0x39B05EA2C41F0001, delta_limit: i64 = 128, split_threshold: i64 = 512) -> bool {
    if dim <= 0 || dim > MAX_SEARCH_DIM { return false; }
    let pad_dim = ((dim + 63) / 64) * 64;
    if pad_dim > MAX_SEARCH_DIM { return false; }
    let has_c = centroids_flat.len > 0;
    if has_c && (centroids_flat.len % dim) != 0 { return false; }
    let nc = if has_c { centroids_flat.len / dim } else { 1 };
    idx.user_dim = dim;
    idx.dim = pad_dim;
    idx.auto_centroid = !has_c;
    idx.rot_seed = rot_seed;
    idx.delta_limit = if delta_limit < 8 { 8 } else { delta_limit };
    idx.split_threshold = if split_threshold < 32 { 32 } else { split_threshold };
    idx.num_clusters = nc;
    idx.centroids.clear();
    if has_c {
        if dim == pad_dim {
            idx.centroids.append(centroids_flat);
        } else {
            idx.centroids.resize(nc * pad_dim, 0.0);
            for ci in 0..nc {
                for j in 0..dim { idx.centroids[ci * pad_dim + j] = centroids_flat[ci * dim + j]; }
            }
        }
    } else {
        idx.centroids.resize(pad_dim, 0.0);
    }
    idx.rot_centroids.clear();
    idx.rot_centroids.resize(nc * pad_dim, 0.0);
    for ci in 0..nc { search_update_rot_centroid(idx, ci); }
    idx.segs.clear();
    idx.seg_packed.clear();
    idx.seg_metas.clear();
    idx.seg_vers.clear();
    idx.seg_blk_tmask.clear();
    idx.seg_blk_rmin.clear();
    idx.seg_blk_rmax.clear();
    idx.live_seg_vecs = 0;
    idx.deltas.clear();
    idx.delta_entries.clear();
    idx.delta_codes.clear();
    idx.live_delta_entries = 0;
    for ci in 0..nc {
        idx.segs.push(ClusterSeg { cluster_id: ci as! i32, seg_gen: 1, .. });
        idx.deltas.push(ClusterDelta {});
    }
    idx.slot_to_ext.clear();
    idx.ext_map.clear();
    idx.free_slots.clear();
    idx.identity_slots = true;
    idx.doc_version.clear();
    idx.doc_vec_ver.clear();
    idx.doc_tenant.clear();
    idx.doc_live.clear();
    idx.doc_cluster.clear();
    idx.live_morsels.clear();
    idx.tm_tenants.clear();
    idx.tm_inline.clear();
    idx.tm_wire_off.clear();
    idx.tm_wire_len.clear();
    idx.tm_wire.clear();
    idx.tm_wire_live = 0;
    idx.tm_ht_keys.clear();
    idx.tm_ht_vals.clear();
    idx.raw_vecs.clear();
    idx.raw_evicted = false;
    idx.sq16_enabled = false;
    idx.doc_i16.clear();
    idx.doc_i16_scale.clear();
    idx.doc_i16_norm_sq.clear();
    idx.scratch_rot.clear();
    idx.scratch_rot.resize(pad_dim, 0.0);
    idx.scratch_code.clear();
    idx.scratch_code.resize(pad_dim / 8, 0);
    idx.read_lsn = 0;
    idx.live_docs = 0;
    idx.cow_splits = 0;
    idx.cow_compactions = 0;
    idx.dir_snap = atomic_snap_init(DirSnap { gen: 1, read_lsn: 0, num_clusters: nc, live_docs: 0 });
    return true;
}

fn nearest_centroid(idx: const SearchIndex&, vec: const f32[:]) -> i64 {
    assert(idx.num_clusters > 0);
    let dim = idx.dim;
    var best_c: i64 = 0;
    var best_d = l2_sq_f32(vec, idx.centroids[0..dim]);
    for ci in 1..idx.num_clusters {
        let d = l2_sq_f32(vec, idx.centroids[ci * dim..(ci + 1) * dim]);
        if d < best_d {
            best_d = d;
            best_c = ci;
        }
    }
    return best_c;
}

// Reclaims dead CoW segment and delta arena space once dead entries exceed 50% (bounds memory to O(live_docs)!).
fn reclaim_dead_arenas(idx: SearchIndex&) {
    let cbytes = idx.dim / 8;
    let blk_bytes = cbytes * FASTSCAN_GROUP_SZ;

    // 1. Reclaim dead segment arena ranges (zero `seg_codes`!)
    if idx.seg_metas.len > 256 && idx.seg_metas.len > idx.live_seg_vecs * 2 {
        var new_packed: u8[>..] = [];
        var new_metas:  RaBitQ1Meta[>..] = [];
        var new_vers:   u32[>..] = [];
        var new_tmasks: u64[>..] = [];
        var new_rmin:   f32[>..] = [];
        var new_rmax:   f32[>..] = [];
        for ci in 0..idx.num_clusters {
            let s = idx.segs[ci];
            if s.n_vecs == 0 {
                idx.segs[ci].packed_off = 0;
                idx.segs[ci].meta_off = 0;
                idx.segs[ci].blk_off = 0;
                continue;
            }
            let n_blks = (s.n_vecs + FASTSCAN_GROUP_SZ - 1) / FASTSCAN_GROUP_SZ;
            let plen = n_blks * blk_bytes;
            let p_off = new_packed.len;
            new_packed.append(idx.seg_packed[s.packed_off..s.packed_off + plen]);
            let m_off = new_metas.len;
            for i in 0..s.n_vecs {
                new_metas.push(idx.seg_metas[s.meta_off + i]);
                new_vers.push(idx.seg_vers[s.meta_off + i]);
            }
            let b_off = new_tmasks.len;
            for bi in 0..n_blks {
                new_tmasks.push(idx.seg_blk_tmask[s.blk_off + bi]);
                new_rmin.push(idx.seg_blk_rmin[s.blk_off + bi]);
                new_rmax.push(idx.seg_blk_rmax[s.blk_off + bi]);
            }
            idx.segs[ci].packed_off = p_off;
            idx.segs[ci].meta_off = m_off;
            idx.segs[ci].blk_off = b_off;
        }
        idx.seg_packed.clear();
        idx.seg_packed.append(new_packed[..]);
        idx.seg_metas.clear();
        for m in new_metas { idx.seg_metas.push(m); }
        idx.seg_vers.clear();
        for v in new_vers { idx.seg_vers.push(v); }
        idx.seg_blk_tmask.clear();
        for tm in new_tmasks { idx.seg_blk_tmask.push(tm); }
        idx.seg_blk_rmin.clear();
        for rm in new_rmin { idx.seg_blk_rmin.push(rm); }
        idx.seg_blk_rmax.clear();
        for rx in new_rmax { idx.seg_blk_rmax.push(rx); }
    }

    // 2. Reclaim dead delta arena entries (`O(1)` instant reset when all deltas are empty!)
    if idx.live_delta_entries == 0 && idx.delta_entries.len > 0 {
        idx.delta_entries.clear();
        idx.delta_codes.clear();
    } else if idx.delta_entries.len > 256 && idx.delta_entries.len > idx.live_delta_entries * 2 {
        var new_entries: DeltaEntry[>..] = [];
        var new_dcodes:  u8[>..] = [];
        for ci in 0..idx.num_clusters {
            var di = idx.deltas[ci].head;
            var new_head: i32 = -1;
            var new_tail: i32 = -1;
            var cnt: i64 = 0;
            while di >= 0 {
                let e = idx.delta_entries[di as i64];
                let off = new_dcodes.len;
                new_dcodes.append(idx.delta_codes[e.code_off..e.code_off + cbytes]);
                let ni = new_entries.len as! i32;
                new_entries.push(DeltaEntry {
                    doc_id:   e.doc_id,
                    doc_ver:  e.doc_ver,
                    meta:     e.meta,
                    code_off: off,
                    next:     -1,
                });
                if new_tail >= 0 {
                    new_entries[new_tail as i64].next = ni;
                } else {
                    new_head = ni;
                }
                new_tail = ni;
                cnt += 1;
                di = e.next;
            }
            idx.deltas[ci] = ClusterDelta { head: new_head, tail: new_tail, count: cnt, r_max: idx.deltas[ci].r_max };
        }
        idx.delta_entries.clear();
        for e in new_entries { idx.delta_entries.push(e); }
        idx.delta_codes.clear();
        idx.delta_codes.append(new_dcodes[..]);
    }
}

// Publishes a brand-new immutable CoW `ClusterSeg` (compacting live seg entries + hot delta,
// stripping stale/deleted `doc_version` entries, reclaiming dead arena space, and flipping `AtomicSnap<DirSnap>`!).
fn compact_cluster_cow(idx: SearchIndex&, cid: i64) -> bool {
    if cid < 0 || cid >= idx.num_clusters { return false; }
    let dim = idx.dim;
    let cbytes = dim / 8;
    var live_metas: RaBitQ1Meta[>..] = [];
    var live_vers:  u32[>..] = [];
    var live_codes: u8[>..] = [];

    // 1. Unpack still-live entries directly from `seg_packed` (0 duplicate `seg_codes`!)
    let blk_bytes = cbytes * FASTSCAN_GROUP_SZ;
    let old_seg = idx.segs[cid];
    var unpack_buf: u8[>..] = [];
    unpack_buf.resize(cbytes, 0);
    for i in 0..old_seg.n_vecs {
        let m = idx.seg_metas[old_seg.meta_off + i];
        let v = idx.seg_vers[old_seg.meta_off + i];
        let sl = m.doc_id as i64;
        if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) &&
           idx.doc_version[sl] == v && idx.doc_cluster[sl] == cid {
            live_metas.push(m);
            live_vers.push(v);
            let bi = i / FASTSCAN_GROUP_SZ;
            let lane = i % FASTSCAN_GROUP_SZ;
            let p_base = old_seg.packed_off + bi * blk_bytes;
            unpack_fastscan32_vec(idx.seg_packed[p_base..p_base + blk_bytes], cbytes, lane, unpack_buf[..]);
            live_codes.append(unpack_buf[..]);
        }
    }
    // 2. Merge still-live entries from hot delta chain
    var di = idx.deltas[cid].head;
    while di >= 0 {
        let e = idx.delta_entries[di as i64];
        let sl = e.doc_id as i64;
        if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) &&
           idx.doc_version[sl] == e.doc_ver && idx.doc_cluster[sl] == cid {
            live_metas.push(e.meta);
            live_vers.push(e.doc_ver);
            live_codes.append(idx.delta_codes[e.code_off..e.code_off + cbytes]);
        }
        di = e.next;
    }

    // 3. `53C-SEARCH-SHELLS`: Sort cluster vectors ascending by `RaBitQ1Meta.f_add` (`||x - c||^2`)
    //    into concentric 32-vector shells `[seg_blk_rmin, seg_blk_rmax]` (0.25 B/vec), plus 64-bit tenant Bloom!
    let n_live = live_metas.len;
    var all_fin = true;
    for i in 0..n_live {
        let fa = live_metas[i].f_add;
        if !(fa >= 0.0 && fa - fa == 0.0) { all_fin = false; break; }
    }
    var ord: i32[>..] = [];
    for i in 0..n_live { ord.push(i as! i32); }
    if all_fin && n_live > 1 {
        sort(ord[..]) { a, b =>
            let fa = live_metas[a as i64].f_add;
            let fb = live_metas[b as i64].f_add;
            fa < fb || (fa == fb && a < b)
        };
    }
    var sorted_metas: RaBitQ1Meta[>..] = [];
    var sorted_vers:  u32[>..] = [];
    var sorted_codes: u8[>..] = [];
    for k in 0..n_live {
        let src = ord[k] as i64;
        sorted_metas.push(live_metas[src]);
        sorted_vers.push(live_vers[src]);
        sorted_codes.append(live_codes[src * cbytes..(src + 1) * cbytes]);
    }

    let n_blks = (n_live + FASTSCAN_GROUP_SZ - 1) / FASTSCAN_GROUP_SZ;
    var packed: u8[>..] = [];
    packed.resize(n_blks * blk_bytes, 0);
    let b_off = idx.seg_blk_tmask.len;
    for bi in 0..n_blks {
        let s0 = bi * FASTSCAN_GROUP_SZ;
        let cnt = if s0 + FASTSCAN_GROUP_SZ <= n_live { FASTSCAN_GROUP_SZ } else { n_live - s0 };
        pack_fastscan32_block(sorted_codes[s0 * cbytes..(s0 + cnt) * cbytes], cnt, dim,
                              packed[bi * blk_bytes..(bi + 1) * blk_bytes]);
        var tmask: u64 = 0;
        for vi in 0..cnt {
            let sl = sorted_metas[s0 + vi].doc_id as i64;
            if sl < idx.doc_tenant.len { tmask |= tenant_bloom_bit(idx.doc_tenant[sl]); }
        }
        idx.seg_blk_tmask.push(tmask);
        if all_fin {
            let fa_lo = sorted_metas[s0].f_add;
            let fa_hi = sorted_metas[s0 + cnt - 1].f_add;
            idx.seg_blk_rmin.push(if fa_lo > 0.0 { sqrt(fa_lo) } else { 0.0 });
            idx.seg_blk_rmax.push(if fa_hi > 0.0 { sqrt(fa_hi) } else { 0.0 });
        } else {
            idx.seg_blk_rmin.push(-1.0);
            idx.seg_blk_rmax.push(-1.0);
        }
    }

    let p_off = idx.seg_packed.len;
    idx.seg_packed.append(packed[..]);
    var seg_rmax_sq: f32 = 0.0;
    let m_off = idx.seg_metas.len;
    for m in sorted_metas {
        if m.f_add > seg_rmax_sq { seg_rmax_sq = m.f_add; }
        idx.seg_metas.push(m);
    }
    for v in sorted_vers { idx.seg_vers.push(v); }
    let seg_rmax: f32 = if !all_fin {
        -1.0
    } else if seg_rmax_sq > 0.0 {
        sqrt(seg_rmax_sq)
    } else {
        0.0
    };

    idx.live_seg_vecs += n_live - old_seg.n_vecs;
    idx.live_delta_entries -= idx.deltas[cid].count;

    idx.segs[cid] = ClusterSeg {
        cluster_id: cid as! i32,
        seg_gen:    old_seg.seg_gen + 1,
        n_vecs:     n_live,
        packed_off: p_off,
        meta_off:   m_off,
        blk_off:    b_off,
        r_max:      seg_rmax,
    };
    idx.deltas[cid] = ClusterDelta {};
    idx.cow_compactions += 1;
    reclaim_dead_arenas(idx);

    let cur_d = atomic_snap_read(idx.dir_snap);
    let pub_seq = atomic_snap_publish(idx.dir_snap, DirSnap {
        gen:          cur_d.gen + 1,
        read_lsn:     idx.read_lsn,
        num_clusters: idx.num_clusters,
        live_docs:    idx.live_docs,
    });
    return pub_seq > 0;
}

fn push_delta_entry(idx: SearchIndex&, cid: i64, doc_id: u32, doc_ver: u32,
                    meta: RaBitQ1Meta, code: const u8[:]) {
    let off = idx.delta_codes.len;
    idx.delta_codes.append(code);
    let ei = idx.delta_entries.len as! i32;
    idx.delta_entries.push(DeltaEntry {
        doc_id:   doc_id,
        doc_ver:  doc_ver,
        meta:     meta,
        code_off: off,
        next:     -1,
    });
    let tail = idx.deltas[cid].tail;
    if tail >= 0 {
        idx.delta_entries[tail as i64].next = ei;
    } else {
        idx.deltas[cid].head = ei;
    }
    idx.deltas[cid].tail = ei;
    idx.deltas[cid].count += 1;
    if !(meta.f_add >= 0.0 && meta.f_add - meta.f_add == 0.0) {
        idx.deltas[cid].r_max = -1.0;
    } else if idx.deltas[cid].r_max >= 0.0 && meta.f_add > 0.0 {
        let r = sqrt(meta.f_add);
        if r > idx.deltas[cid].r_max { idx.deltas[cid].r_max = r; }
    }
    idx.live_delta_entries += 1;
}

// CoW LIRE cluster split: iterates ONLY `idx.segs[cid]` + `idx.deltas[cid]` (O(cluster_size), NOT full-index!),
// splits oversized cluster `cid` into `(cid, new_cid)` via 2-means, bumps `doc_version`, and publishes atomically!
fn split_cluster_cow(idx: SearchIndex&, cid: i64) -> bool {
    if cid < 0 || cid >= idx.num_clusters { return false; }
    let dim = idx.dim;
    var member_docs: i64[>..] = [];
    let old_seg = idx.segs[cid];
    for i in 0..old_seg.n_vecs {
        let m = idx.seg_metas[old_seg.meta_off + i];
        let v = idx.seg_vers[old_seg.meta_off + i];
        let d = m.doc_id as i64;
        if d < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], d) &&
           idx.doc_version[d] == v && idx.doc_cluster[d] == cid {
            member_docs.push(d);
        }
    }
    var di = idx.deltas[cid].head;
    while di >= 0 {
        let e = idx.delta_entries[di as i64];
        let d = e.doc_id as i64;
        if d < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], d) &&
           idx.doc_version[d] == e.doc_ver && idx.doc_cluster[d] == cid {
            member_docs.push(d);
        }
        di = e.next;
    }
    if member_docs.len < 4 { return compact_cluster_cow(idx, cid); }
    // Guard against OOB `raw_vecs` read after `evict_raw_vecs_to_cold` (`raw_evicted == true`).
    if idx.raw_evicted { return compact_cluster_cow(idx, cid); }
    for md in member_docs {
        if (md + 1) * dim > idx.raw_vecs.len { return compact_cluster_cow(idx, cid); }
    }

    let d0 = member_docs[0];
    var d1 = member_docs[1];
    var max_d2: f32 = -1.0;
    for d in member_docs {
        let d2 = l2_sq_f32(idx.raw_vecs[d0 * dim..(d0 + 1) * dim], idx.raw_vecs[d * dim..(d + 1) * dim]);
        if d2 > max_d2 {
            max_d2 = d2;
            d1 = d;
        }
    }
    var c0: f32[>..] = [];
    var c1: f32[>..] = [];
    c0.append(idx.raw_vecs[d0 * dim..(d0 + 1) * dim]);
    c1.append(idx.raw_vecs[d1 * dim..(d1 + 1) * dim]);

    let new_cid = idx.num_clusters;
    idx.num_clusters += 1;
    for k in 0..dim { idx.centroids[cid * dim + k] = c0[k]; }
    idx.centroids.append(c1[..]);
    search_update_rot_centroid(idx, cid);
    search_update_rot_centroid(idx, new_cid);
    idx.segs.push(ClusterSeg { cluster_id: new_cid as! i32, seg_gen: 1, .. });
    idx.deltas.push(ClusterDelta {});

    idx.live_delta_entries -= idx.deltas[cid].count;
    idx.deltas[cid] = ClusterDelta {};
    for d in member_docs {
        let v = idx.raw_vecs[d * dim..(d + 1) * dim];
        let dist0 = l2_sq_f32(v, c0[..]);
        let dist1 = l2_sq_f32(v, c1[..]);
        let target = if dist1 < dist0 { new_cid } else { cid };
        idx.doc_version[d] += 1;
        idx.doc_cluster[d] = target as! i32;
        let meta = encode_rabitq1(v, idx.centroids[target * dim..(target + 1) * dim],
                                  idx.rot_seed, d as! u32, idx.scratch_code[..], idx.scratch_rot[..]);
        push_delta_entry(idx, target, d as! u32, idx.doc_version[d], meta, idx.scratch_code[..]);
    }
    if !compact_cluster_cow(idx, cid) { return false; }
    if !compact_cluster_cow(idx, new_cid) { return false; }
    idx.cow_splits += 1;
    return true;
}

// Allocates or retrieves dense internal slot for `ext_id` (reuses `free_slots` LIFO so dense workloads stay identity!).
fn search_alloc_slot(idx: SearchIndex&, ext_id: u32) -> i64 {
    let existing = search_doc_slot(idx, ext_id);
    if existing >= 0 { return existing; }
    let dim = idx.dim;
    var sl: i64 = -1;
    if idx.free_slots.len > 0 {
        sl = idx.free_slots.pop();
        idx.slot_to_ext[sl] = ext_id;
    } else {
        sl = idx.slot_to_ext.len;
        idx.slot_to_ext.push(ext_id);
        idx.doc_version.push(0);
        idx.doc_vec_ver.push(0);
        idx.doc_tenant.push(0);
        live_bm_ensure(idx.doc_live, sl + 1);
        idx.doc_cluster.push(-1);
        if !idx.raw_evicted {
            let old_rlen = idx.raw_vecs.len;
            idx.raw_vecs.resize(old_rlen + dim, 0.0);
        }
        if idx.sq16_enabled {
            let old_qlen = idx.doc_i16.len;
            idx.doc_i16.resize(old_qlen + dim, 0);
            idx.doc_i16_scale.push(0.0);
            idx.doc_i16_norm_sq.push(0.0);
        }
        let req_mor = (idx.slot_to_ext.len + MORSEL_DOCS - 1) / MORSEL_DOCS;
        while idx.live_morsels.len < req_mor {
            idx.live_morsels.push(morsel_empty(MORSEL_DOCS));
        }
    }
    if sl != ext_id { idx.identity_slots = false; }
    let _ = idx.ext_map.insert(ext_id, sl as! i32);
    return sl;
}

// Upserts a document's vector + tenant into the 3-layer CoW LIRE index, advancing `read_lsn` atomically!
// Stage 43B (`A6-P0`): dense-slot indirection (`ext_id <-> slot`) so sparse IDs (e.g. 16,000,000) use <64 KiB!
// Fail-closed: rejects cross-tenant hijack if `doc_id` is currently live under a different tenant!
fn upsert_doc(idx: SearchIndex&, doc_id: u32, tenant_id: u32, vec: const f32[:]) -> bool {
    if vec.len != idx.user_dim && vec.len != idx.dim { return false; }
    let dim = idx.dim;
    let ex_sl = search_doc_slot(idx, doc_id);
    if ex_sl >= 0 && live_bm_get(idx.doc_live[..], ex_sl) && idx.doc_tenant[ex_sl] != tenant_id {
        return false;
    }
    let d = if ex_sl >= 0 { ex_sl } else { search_alloc_slot(idx, doc_id) };
    if !live_bm_get(idx.doc_live[..], d) { idx.live_docs += 1; }
    live_bm_set(idx.doc_live, d);
    idx.doc_tenant[d] = tenant_id;
    idx.doc_version[d] += 1;
    idx.doc_vec_ver[d] += 1;
    morsel_set(idx.live_morsels[d / MORSEL_DOCS], d % MORSEL_DOCS);
    search_tm_set_bit(idx, tenant_id, d, true);

    let copy_len = if vec.len < idx.user_dim { vec.len } else { idx.user_dim };
    var tmp_pad: f32[>..] = [];
    if idx.raw_evicted {
        tmp_pad.resize(dim, 0.0);
        for k in 0..copy_len { tmp_pad[k] = vec[k]; }
    } else {
        if (d + 1) * dim > idx.raw_vecs.len { idx.raw_vecs.resize((d + 1) * dim, 0.0); }
        for k in 0..copy_len { idx.raw_vecs[d * dim + k] = vec[k]; }
        for k in copy_len..dim { idx.raw_vecs[d * dim + k] = 0.0; }
    }
    let v_pad: const f32[:] = if idx.raw_evicted { tmp_pad[..] } else { idx.raw_vecs[d * dim..(d + 1) * dim] };
    if idx.sq16_enabled {
        if (d + 1) * dim > idx.doc_i16.len { idx.doc_i16.resize((d + 1) * dim, 0); }
        if d >= idx.doc_i16_scale.len {
            idx.doc_i16_scale.resize(d + 1, 0.0);
            idx.doc_i16_norm_sq.resize(d + 1, 0.0);
        }
        let sc, nsq = quantize_vec_i16(v_pad, idx.doc_i16[d * dim..(d + 1) * dim]);
        idx.doc_i16_scale[d] = sc;
        idx.doc_i16_norm_sq[d] = nsq;
    }
    if idx.auto_centroid && idx.num_clusters == 1 && idx.live_docs == 1 {
        for k in 0..dim { idx.centroids[k] = v_pad[k]; }
        search_update_rot_centroid(idx, 0);
        idx.auto_centroid = false;
    }

    let cid = nearest_centroid(idx, v_pad);
    idx.doc_cluster[d] = cid as! i32;

    let slot_u32 = d as! u32;
    let meta = encode_rabitq1(v_pad, idx.centroids[cid * dim..(cid + 1) * dim],
                              idx.rot_seed, slot_u32, idx.scratch_code[..], idx.scratch_rot[..]);
    push_delta_entry(idx, cid, slot_u32, idx.doc_version[d], meta, idx.scratch_code[..]);

    idx.read_lsn += 1;
    if idx.deltas[cid].count >= idx.delta_limit {
        if !idx.raw_evicted && (idx.segs[cid].n_vecs + idx.deltas[cid].count >= idx.split_threshold ||
           (idx.num_clusters == 1 && idx.live_docs > MORSEL_DOCS)) {
            return split_cluster_cow(idx, cid);
        }
        return compact_cluster_cow(idx, cid);
    }
    let cur_d = atomic_snap_read(idx.dir_snap);
    return atomic_snap_publish(idx.dir_snap, DirSnap {
        gen:          cur_d.gen + 1,
        read_lsn:     idx.read_lsn,
        num_clusters: idx.num_clusters,
        live_docs:    idx.live_docs,
    }) > 0;
}

// Upserts BOTH dense vector AND per-tenant lexical postings atomically under one `read_lsn`.
// Keeps `LexicalIndex` dense slot synchronized 1:1 with `SearchIndex` dense slot!
fn upsert_hybrid(idx: SearchIndex&, lex: LexicalIndex&, doc_id: u32, tenant_id: u32,
                 vec: const f32[:], terms: const u32[:], impacts_u16: const u16[:]) -> bool {
    if terms.len != impacts_u16.len { return false; }
    if !upsert_doc(idx, doc_id, tenant_id, vec) { return false; }
    let d = search_doc_slot(idx, doc_id);
    if d < 0 { return false; }
    let was_lex_live = d < lex.slot_to_ext.len && live_bm_get(lex.doc_lex_live[..], d) && lex_doc_slot(lex, doc_id) == d;
    if was_lex_live {
        let old_ti = lex_find_tenant(lex, lex.doc_lex_tenant[d]);
        if lex.tenant_stats[old_ti].doc_count > 0 { lex.tenant_stats[old_ti].doc_count -= 1; }
        if lex.tenant_stats[old_ti].total_len >= lex.doc_lex_len[d] {
            lex.tenant_stats[old_ti].total_len -= lex.doc_lex_len[d];
        }
    }
    let lsl = lex_ensure_slot(lex, doc_id, d);
    lex.doc_lex_ver[lsl] += 1;
    live_bm_set(lex.doc_lex_live, lsl);
    lex.doc_lex_tenant[lsl] = tenant_id;
    lex.doc_lex_len[lsl] = terms.len as! u32;
    let ti = lex_find_tenant(lex, tenant_id);
    lex.tenant_stats[ti].doc_count += 1;
    lex.tenant_stats[ti].total_len += terms.len as! u64;
    for i in 0..terms.len {
        lex_add_posting_slot(lex, tenant_id, lsl, terms[i], impacts_u16[i]);
    }
    return true;
}

// Deletes `doc_id` from BOTH vector AND lexical indexes atomically (decrements `tenant_stats` & bumps `doc_lex_ver`!).
fn delete_hybrid(idx: SearchIndex&, lex: LexicalIndex&, doc_id: u32) -> bool {
    let sl = search_doc_slot(idx, doc_id);
    if !delete_doc(idx, doc_id) { return false; }
    let lsl = lex_release_slot(lex, doc_id);
    let d = if lsl >= 0 { lsl } else { sl };
    if d >= 0 && d < lex.slot_to_ext.len && live_bm_get(lex.doc_lex_live[..], d) {
        let old_ti = lex_find_tenant(lex, lex.doc_lex_tenant[d]);
        if lex.tenant_stats[old_ti].doc_count > 0 { lex.tenant_stats[old_ti].doc_count -= 1; }
        if lex.tenant_stats[old_ti].total_len >= lex.doc_lex_len[d] {
            lex.tenant_stats[old_ti].total_len -= lex.doc_lex_len[d];
        }
        live_bm_clear(lex.doc_lex_live, d);
        lex.doc_lex_len[d] = 0;
        lex.doc_lex_ver[d] += 1;
    }
    return true;
}

// Deletes `doc_id` in O(1) by flipping `doc_live` bit to 0, bumping `doc_version`, and freeing its dense slot LIFO!
// Preserves `raw_vecs` untouched for caller diagnostic reads until reused or evicted.
fn delete_doc(idx: SearchIndex&, doc_id: u32) -> bool {
    let d = search_doc_slot(idx, doc_id);
    if d < 0 || d >= idx.slot_to_ext.len || !live_bm_get(idx.doc_live[..], d) { return false; }
    let old_tenant = idx.doc_tenant[d];
    live_bm_clear(idx.doc_live, d);
    idx.doc_version[d] += 1;
    idx.doc_vec_ver[d] += 1;
    morsel_clear(idx.live_morsels[d / MORSEL_DOCS], d % MORSEL_DOCS);
    search_tm_set_bit(idx, old_tenant, d, false);
    let _ = idx.ext_map.remove(doc_id);
    idx.free_slots.push(d as! i32);
    idx.live_docs -= 1;
    idx.read_lsn += 1;
    let cur_d = atomic_snap_read(idx.dir_snap);
    return atomic_snap_publish(idx.dir_snap, DirSnap {
        gen:          cur_d.gen + 1,
        read_lsn:     idx.read_lsn,
        num_clusters: idx.num_clusters,
        live_docs:    idx.live_docs,
    }) > 0;
}

// Stage 43B: Maps external doc IDs -> dense-slot `MorselMask`s (0 false hits on delete+reuse!).
fn sel_masks_to_morsel_masks_by_ext(idx: const SearchIndex&, ext_ids: const u32[:],
                                    out_masks: MorselMask[>..]&) -> i64 {
    out_masks.clear();
    let n_docs = idx.slot_to_ext.len;
    let n_mor = (n_docs + MORSEL_DOCS - 1) / MORSEL_DOCS;
    for m in 0..n_mor {
        let base = m * MORSEL_DOCS;
        let mlen = if base + MORSEL_DOCS <= n_docs { MORSEL_DOCS } else { n_docs - base };
        out_masks.push(morsel_empty(mlen));
    }
    var cnt: i64 = 0;
    for eid in ext_ids {
        let sl = search_doc_slot(idx, eid);
        if sl >= 0 && sl < n_docs && live_bm_get(idx.doc_live[..], sl) {
            let mor = sl / MORSEL_DOCS;
            let bit = sl % MORSEL_DOCS;
            if !morsel_get(out_masks[mor], bit) {
                morsel_set(out_masks[mor], bit);
                cnt += 1;
            }
        }
    }
    return cnt;
}

fn sel_masks_to_morsel_masks_mapped(idx: const SearchIndex&, sel_morsels: const MorselMask[:],
                                    row_ext_ids: const u32[:], out_masks: MorselMask[>..]&) -> i64 {
    out_masks.clear();
    let n_docs = idx.slot_to_ext.len;
    let n_mor = (n_docs + MORSEL_DOCS - 1) / MORSEL_DOCS;
    for m in 0..n_mor {
        let base = m * MORSEL_DOCS;
        let mlen = if base + MORSEL_DOCS <= n_docs { MORSEL_DOCS } else { n_docs - base };
        out_masks.push(morsel_empty(mlen));
    }
    var cnt: i64 = 0;
    for m in 0..sel_morsels.len {
        let base = m * MORSEL_DOCS;
        let mlen = sel_morsels[m].len;
        let nw = (mlen + 63) / 64;
        for w in 0..nw {
            var word = sel_morsels[m].words[w];
            while word != 0 {
                let bit = ctz(word);
                word &= word - 1;
                let off = w * 64 + bit;
                if off >= mlen { break; }
                let row = base + off;
                if row < row_ext_ids.len {
                    let sl = search_doc_slot(idx, row_ext_ids[row]);
                    if sl >= 0 && sl < n_docs && live_bm_get(idx.doc_live[..], sl) {
                        let dmor = sl / MORSEL_DOCS;
                        let dbit = sl % MORSEL_DOCS;
                        if !morsel_get(out_masks[dmor], dbit) {
                            morsel_set(out_masks[dmor], dbit);
                            cnt += 1;
                        }
                    }
                }
            }
        }
    }
    return cnt;
}

// Stage 52B (`CP-205`): O(tenant_chunks) `PAC`-backed `MorselMask` builder (never scans other tenants' docs!).
fn build_tenant_morsel_masks(idx: const SearchIndex&, tenant_id: u32,
                             attr_masks: const MorselMask[:], use_attr: bool,
                             out_masks: MorselMask[>..]&) -> i64 {
    out_masks.clear();
    let n_docs = idx.slot_to_ext.len;
    let n_mor = (n_docs + MORSEL_DOCS - 1) / MORSEL_DOCS;
    for m in 0..n_mor {
        let base = m * MORSEL_DOCS;
        let mlen = if base + MORSEL_DOCS <= n_docs { MORSEL_DOCS } else { n_docs - base };
        out_masks.push(morsel_empty(mlen));
    }
    let ti = search_tm_find(idx, tenant_id);
    if ti < 0 { return 0; }
    var p = pac::Pac {};
    search_tm_load_pac(idx, ti, p);
    if pac::pac_is_empty(p) { return 0; }
    var total_set: i64 = 0;
    if p.chunks.len == 0 {
        if n_mor > 0 {
            var mm = pac::pac_to_mask2048(p, 0, out_masks[0].len);
            if use_attr {
                if attr_masks.len > 0 { mm = morsel_and(mm, attr_masks[0]); }
                else { mm = morsel_empty(out_masks[0].len); }
            }
            out_masks[0] = mm;
            total_set += morsel_count(mm);
        }
        return total_set;
    }
    // Visit ONLY morsels overlapping populated 64K PAC chunks!
    for c in p.chunks {
        let c_lo = (c.hi as i64) << 16;
        let c_hi = c_lo + 65536;
        let m_lo = c_lo / MORSEL_DOCS;
        let m_hi = min(n_mor, (c_hi + MORSEL_DOCS - 1) / MORSEL_DOCS);
        for m in m_lo..m_hi {
            let base = (m * MORSEL_DOCS) as! u32;
            let mlen = out_masks[m].len;
            var mm = pac::pac_to_mask2048(p, base, mlen);
            if use_attr {
                if m < attr_masks.len { mm = morsel_and(mm, attr_masks[m]); }
                else { mm = morsel_empty(mlen); }
            }
            out_masks[m] = mm;
            total_set += morsel_count(mm);
        }
    }
    return total_set;
}

// Helper: inserts `(slot, ext_id, dist_l2)` into ascending-distance top-M list (ascending `ext_id` tie-break)
// and keeps `exacts` aligned (`-1.0` = not yet exact-scored). Returns `true` iff top-M changed.
fn dist_topm_insert_slot(slots: u32[>..]&, ids: u32[>..]&, dists: f32[>..]&, exacts: f32[>..]&, m: i64,
                         slot: u32, ext_id: u32, dist: f32) -> bool {
    if m <= 0 { return false; }
    let ds = f32_to_sortable_u32(dist);
    if ids.len == m {
        let ls = f32_to_sortable_u32(dists[m - 1]);
        if ds > ls || (ds == ls && ext_id >= ids[m - 1]) { return false; }
    }
    if ids.len < m {
        slots.push(slot);
        ids.push(ext_id);
        dists.push(dist);
        exacts.push(-1.0);
    } else {
        slots[m - 1] = slot;
        ids[m - 1] = ext_id;
        dists[m - 1] = dist;
        exacts[m - 1] = -1.0;
    }
    var i = ids.len - 1;
    while i > 0 {
        let sa = f32_to_sortable_u32(dists[i - 1]);
        let sb = f32_to_sortable_u32(dists[i]);
        let swap = sb < sa || (sb == sa && ids[i] < ids[i - 1]);
        if !swap { break; }
        let ts = slots[i - 1];  slots[i - 1] = slots[i];   slots[i] = ts;
        let ti = ids[i - 1];    ids[i - 1] = ids[i];       ids[i] = ti;
        let td = dists[i - 1];  dists[i - 1] = dists[i];   dists[i] = td;
        let te = exacts[i - 1]; exacts[i - 1] = exacts[i]; exacts[i] = te;
        i -= 1;
    }
    return true;
}

// Monotonically tightens exact `k`-th squared L2 bound from cached `sc.cand_exact[0..lim_b]`.
// Returns `true` iff `have_bound` newly became true or `kth_sq` strictly improved.
fn tighten_exact_kth_bound(sc: SearchScratch&, k: i64, lim_b: i64,
                           have_bound: bool&, kth_sq: f32&) -> bool {
    sc.final_ids.clear();
    sc.final_dists.clear();
    for bi in 0..lim_b {
        let ed2 = sc.cand_exact[bi];
        if ed2 >= 0.0 {
            dist_topm_insert(sc.final_ids, sc.final_dists, k, sc.cand_ids[bi], ed2);
        }
    }
    if sc.final_dists.len == k {
        let cand_kth = sc.final_dists[k - 1];
        if !have_bound || cand_kth < kth_sq {
            kth_sq = cand_kth;
            have_bound = true;
            return true;
        }
    }
    return false;
}

// Lazily computes missing exact L2 distances on top-`lim_b` in-memory candidates (<= 1 `l2_sq_f32` per
// candidate across the whole query!) and monotonically tightens `exact_kth_sq`.
// Returns `true` only when `have_bound`/`kth_sq` actually tightened (0 redundant sort/sqrt on isotropic scans!).
fn refresh_inmem_exact_bound(idx: const SearchIndex&, sc: SearchScratch&, qv: const f32[:],
                             dim: i64, k: i64, top_m: i64, have_bound: bool&, kth_sq: f32&) -> bool {
    if sc.cand_slots.len < k { return false; }
    let lim_b = min(sc.cand_slots.len, max(k, min(top_m, k * 2)));
    var any_new = !have_bound;
    for bi in 0..lim_b {
        if sc.cand_exact[bi] < 0.0 {
            let sl = sc.cand_slots[bi] as i64;
            sc.cand_exact[bi] = l2_sq_f32(qv, idx.raw_vecs[sl * dim..(sl + 1) * dim]);
            any_new = true;
        }
    }
    if !any_new { return false; }
    return tighten_exact_kth_bound(sc, k, lim_b, have_bound, kth_sq);
}

pure inline fn seg_has_shells(idx: const SearchIndex&, seg: ClusterSeg, n_blks: i64) -> bool {
    return n_blks > 0 &&
           seg.blk_off + n_blks <= idx.seg_blk_rmin.len &&
           seg.blk_off + n_blks <= idx.seg_blk_rmax.len &&
           idx.seg_blk_rmin[seg.blk_off] >= 0.0;
}

// Binary-searches sorted `seg_blk_rmax[blk_off..blk_off + n_blks]` for the first block covering `dc`.
pure fn shell_bsearch_mid(rmax: const f32[:], blk_off: i64, n_blks: i64, dc: f64) -> i64 {
    var lo: i64 = 0;
    var hi = n_blks - 1;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if rmax[blk_off + mid] < dc { lo = mid + 1; } else { hi = mid; }
    }
    return lo;
}

// Shared 32-vector FastScan block scanner with 64-bit tenant Bloom skip (used by in-mem & cold search).
fn scan_seg_fastscan_block(idx: const SearchIndex&, sc: SearchScratch&, seg: ClusterSeg,
                           bi: i64, blk_bytes: i64, tenant_id: u32, q_tbit: u64,
                           masks: const MorselMask[:], top_m: i64, blk_dists: f32[:]) -> bool {
    if seg.blk_off + bi < idx.seg_blk_tmask.len &&
       (idx.seg_blk_tmask[seg.blk_off + bi] & q_tbit) == 0 {
        return false; // 0 matching tenants in this 32-vec block -> skip `vpshufb` completely!
    }
    let s0 = bi * FASTSCAN_GROUP_SZ;
    let cnt = if s0 + FASTSCAN_GROUP_SZ <= seg.n_vecs { FASTSCAN_GROUP_SZ } else { seg.n_vecs - s0 };
    let p_base = seg.packed_off + bi * blk_bytes;
    let m_base = seg.meta_off + s0;
    fastscan32_1bit_l2(sc.fq, idx.seg_packed[p_base..p_base + blk_bytes],
                       idx.seg_metas[m_base..m_base + cnt], cnt, blk_dists);
    var dirty = false;
    for vi in 0..cnt {
        let d_est = blk_dists[vi];
        if sc.cand_ids.len == top_m &&
           f32_to_sortable_u32(d_est) > f32_to_sortable_u32(sc.cand_dists[top_m - 1]) {
            continue;
        }
        let sl = idx.seg_metas[m_base + vi].doc_id as i64;
        let mor = sl / MORSEL_DOCS;
        if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) && idx.doc_tenant[sl] == tenant_id &&
           idx.doc_version[sl] == idx.seg_vers[m_base + vi] &&
           mor < masks.len && morsel_get(masks[mor], sl % MORSEL_DOCS) {
            if dist_topm_insert_slot(sc.cand_slots, sc.cand_ids, sc.cand_dists, sc.cand_exact, top_m,
                                     sl as! u32, search_ext_id(idx, sl), d_est) {
                dirty = true;
            }
        }
    }
    return dirty;
}

// Helper: inserts `(doc_id, dist_l2)` into ascending-distance top-M list (ascending `doc_id` tie-break).
fn dist_topm_insert(ids: u32[>..]&, dists: f32[>..]&, m: i64, doc_id: u32, dist: f32) {
    if m <= 0 { return; }
    let ds = f32_to_sortable_u32(dist);
    if ids.len == m {
        let ls = f32_to_sortable_u32(dists[m - 1]);
        if ds > ls || (ds == ls && doc_id >= ids[m - 1]) { return; }
    }
    if ids.len < m {
        ids.push(doc_id);
        dists.push(dist);
    } else {
        ids[m - 1] = doc_id;
        dists[m - 1] = dist;
    }
    var i = ids.len - 1;
    while i > 0 {
        let sa = f32_to_sortable_u32(dists[i - 1]);
        let sb = f32_to_sortable_u32(dists[i]);
        let swap = sb < sa || (sb == sa && ids[i] < ids[i - 1]);
        if !swap { break; }
        let ti = ids[i - 1];
        ids[i - 1] = ids[i];
        ids[i] = ti;
        let td = dists[i - 1];
        dists[i - 1] = dists[i];
        dists[i] = td;
        i -= 1;
    }
}

// Stage 43B (`CP-211p1`): Layer-2 hot delta 2-lookup LUT scoring using `fq.lut32` (8x fewer ops, 0 bit branches!).
inline fn score_delta_lut(fq: const FastScanQuery&, code: const u8[:], meta: const RaBitQ1Meta&) -> f32 {
    var acc: u32 = 0;
    let cbytes = code.len;
    for bi in 0..cbytes {
        let cb = code[bi];
        let lo = (cb & 15) as i64;
        let hi = (cb >> 4) as i64;
        let base = bi * 64;
        acc += (fq.lut32[base + lo] as u32) + fq.lut32[base + 32 + hi];
    }
    let sum_pos_q = fq.vl * meta.pop_cnt + fq.delta * acc;
    let signed_dot = 2.0 * sum_pos_q - fq.q_sum_rot;
    let ip_est = meta.f_rescale * signed_dot;
    let d2 = meta.f_add + fq.q_norm_sq - 2.0 * ip_est;
    return if d2 > 0.0 { d2 } else { 0.0 };
}

// AVX2 vector subtract `out[j] = a[j] - b[j]` for hoisted `P(q) - P(c_i)`!
simd fn sub_f32_slice(a: const f32[:], b: const f32[:], out: f32[:]) {
    let n = a.len;
    var i: i64 = 0;
    while i + 8 <= n {
        vsimd::store_f32x8(out, i, vsimd::load_f32x8(a, i) - vsimd::load_f32x8(b, i));
        i += 8;
    }
    while i < n { out[i] = a[i] - b[i]; i += 1; }
}

// Dense vector search with:
//   - `< 2%` selectivity exact bypass (100% pre-filter recall!),
//   - Hardened AVX2 FastScan over top-`nprobe` CoW segments with defense-in-depth `doc_tenant == tenant_id`,
//   - 8-in-flight MLP exact `f32` rescore over top-`rescore_m` candidates!
// Returns `used_exact_bypass: bool`.
// Stage 40B opt-in 14 ns monotonic `nprobe` early-exit gate calibrated by `gfork_opt::CrcCalibrator`.
// Evaluates zero-cost relative centroid distance margin `(dc - d0) / max(d0, 1e-6) > tau`
// without touching `#policy` `MorselMask` or `u16` BMW pruning!
struct ProbeGate {
    enabled:    bool = false,
    min_probes: i64  = 1,
    tau:        f32  = 1e30,
}

pure fn probe_centroid_margin(d0: f32, dc: f32) -> f32 {
    if dc <= d0 { return 0.0; }
    let denom = if d0 > 1e-6 { d0 } else { 1e-6 };
    return (dc - d0) / denom;
}

// Stage 43B: Zero-alloc dense search over `SearchScratch`:
//   - Hoists `P(q)` ONCE outside `nprobe` loop (`P(q - c_i) = P(q) - P(c_i)` via `rot_centroids`)
//   - Block-level `seg_blk_tmask` ACL skip BEFORE `fastscan32_1bit_l2` (`vpshufb`)
//   - `CP-122` threshold hoist BEFORE defense-in-depth `doc_live`/`doc_tenant`/`doc_version`/`masks` checks
//   - Layer-2 hot delta 2-lookup LUT scoring (`score_delta_lut`)
//   - Optional SQ16 `vsimd::madd_i16` rescore or exact `f32` rescore!
fn search_dense_gated_scratch(idx: const SearchIndex&, sc: SearchScratch&, tenant_id: u32,
                              query: const f32[:], masks: const MorselMask[:], mask_cnt: i64,
                              k: i64, nprobe: i64, rescore_m: i64,
                              gate: const ProbeGate&, probes_used_out: i64&,
                              out: SearchHit[>..]&) -> bool {
    out.clear();
    probes_used_out = 0;
    sc.last_sphere_pruned = 0;
    sc.last_shell_pruned = 0;
    sc.last_warm_seeded = 0;
    if k <= 0 || (query.len != idx.user_dim && query.len != idx.dim) || mask_cnt <= 0 { return false; }
    if idx.raw_evicted && !idx.sq16_enabled { return false; }
    let dim = idx.dim;
    let need_pad = idx.user_dim < dim;
    if need_pad {
        if sc.q_pad.len != dim { sc.q_pad.resize(dim, 0.0); }
        for j in 0..idx.user_dim { sc.q_pad[j] = query[j]; }
        for j in idx.user_dim..dim { sc.q_pad[j] = 0.0; }
    }
    let qv: const f32[:] = if need_pad { sc.q_pad[..] } else { query };
    sc.cand_slots.clear();
    sc.cand_ids.clear();
    sc.cand_dists.clear();
    sc.cand_exact.clear();
    sc.warm_eval_ids.clear();
    sc.warm_eval_dists.clear();

    // `< 2%` selectivity exact bypass OR single-cluster small index (`<= 2048` docs): 100% exact recall!
    if morsel_is_selective_lt2pct(idx.live_docs, mask_cnt) ||
       (idx.num_clusters == 1 && idx.live_docs <= MORSEL_DOCS) {
        sc.warm_valid = false;
        sc.warm_slots.clear();
        sc.warm_vers.clear();
        let use_sq16 = idx.sq16_enabled && idx.raw_evicted;
        var q_sc: f32 = 0.0;
        var q_nsq: f32 = 0.0;
        if use_sq16 {
            if sc.q_i16.len != dim { sc.q_i16.resize(dim, 0); }
            q_sc, q_nsq = quantize_vec_i16(qv, sc.q_i16[..]);
        }
        for m in 0..masks.len {
            let base = m * MORSEL_DOCS;
            let mlen = masks[m].len;
            let nw = (mlen + 63) / 64;
            for w in 0..nw {
                var word = masks[m].words[w];
                while word != 0 {
                    let bit = ctz(word);
                    word &= word - 1;
                    let off = w * 64 + bit;
                    if off >= mlen { break; }
                    let sl = base + off;
                    if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) && idx.doc_tenant[sl] == tenant_id {
                        let d2 = if use_sq16 {
                            rescore_sq16_l2(sc.q_i16[..], q_sc, q_nsq,
                                            idx.doc_i16[sl * dim..(sl + 1) * dim],
                                            idx.doc_i16_scale[sl], idx.doc_i16_norm_sq[sl], dim)
                        } else {
                            l2_sq_f32(qv, idx.raw_vecs[sl * dim..(sl + 1) * dim])
                        };
                        dist_topm_insert(sc.cand_ids, sc.cand_dists, k, search_ext_id(idx, sl), d2);
                    }
                }
            }
        }
        for i in 0..sc.cand_ids.len {
            out.push(SearchHit { doc_id: sc.cand_ids[i], score: sc.cand_dists[i] });
        }
        probes_used_out = 1;
        return true;
    }

    // Standard IVF + RaBitQ FastScan path over top-`nprobe` centroids (with optional 14 ns `ProbeGate`)
    let probe_n = if nprobe <= 0 { 1 } else if nprobe > idx.num_clusters { idx.num_clusters } else { nprobe };
    if sc.c_dists.len != idx.num_clusters { sc.c_dists.resize(idx.num_clusters, 0.0); }
    for ci in 0..idx.num_clusters {
        sc.c_dists[ci] = -l2_sq_f32(qv, idx.centroids[ci * dim..(ci + 1) * dim]);
    }
    sort_simd::argtopk_desc(sc.c_dists[..], probe_n, sc.probe_cids);

    let raw_d0: f32 = if sc.probe_cids.len > 0 { -sc.c_dists[sc.probe_cids[0]] } else { 0.0 };
    let min_p = max(1, gate.min_probes);

    // Stage 43B (`CP-106`): Compute `P(q)` ONCE outside the `nprobe` loop!
    if sc.q_base_rot.len != dim { sc.q_base_rot.resize(dim, 0.0); }
    if sc.q_rot.len != dim { sc.q_rot.resize(dim, 0.0); }
    rabitq_rotate(qv, sc.q_base_rot[..], idx.rot_seed);

    let top_m = if rescore_m < k { k } else { rescore_m };
    var blk_dists: f32[32] = [0.0; 32];
    let cbytes = dim / 8;
    let blk_bytes = cbytes * FASTSCAN_GROUP_SZ;
    let q_tbit = tenant_bloom_bit(tenant_id);
    let can_exact_bound = !idx.raw_evicted;
    sc.final_ids.clear();
    sc.final_dists.clear();
    var have_exact_bound = false;
    var exact_kth_sq: f32 = 0.0;

    // Stage 54B (`54B-SEARCH-DOT-PRUNE-TSEARCH-REUSE`): epoch-guarded exact-bound warm-start before `pi = 0`.
    // Validates `(read_lsn, cow_splits, tenant_id)` AND per-slot `(live, tenant, version, mask)`, then
    // recomputes exact L2^2 distance against the NEW query `qv` (never reusing `q_{r-1}`'s distance!).
    if sc.enable_warm_start && can_exact_bound && sc.warm_valid {
        if sc.warm_read_lsn == idx.read_lsn && sc.warm_cow_splits == idx.cow_splits &&
           sc.warm_tenant_id == tenant_id && sc.warm_slots.len == sc.warm_vers.len {
            for wi in 0..sc.warm_slots.len {
                let sl = sc.warm_slots[wi] as i64;
                let mor = sl / MORSEL_DOCS;
                if sl >= 0 && sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) &&
                   idx.doc_tenant[sl] == tenant_id && idx.doc_version[sl] == sc.warm_vers[wi] &&
                   mor < masks.len && morsel_get(masks[mor], sl % MORSEL_DOCS) {
                    let eid = search_ext_id(idx, sl);
                    var dup = false;
                    for ei in 0..sc.warm_eval_ids.len {
                        if sc.warm_eval_ids[ei] == eid { dup = true; break; }
                    }
                    if !dup {
                        let ed2 = l2_sq_f32(qv, idx.raw_vecs[sl * dim..(sl + 1) * dim]);
                        if ed2 >= 0.0 && ed2 - ed2 == 0.0 {
                            dist_topm_insert(sc.warm_eval_ids, sc.warm_eval_dists, k, eid, ed2);
                        }
                    }
                }
            }
            if sc.warm_eval_ids.len >= k {
                have_exact_bound = true;
                exact_kth_sq = sc.warm_eval_dists[k - 1];
                sc.last_warm_seeded = sc.warm_eval_ids.len;
            }
        } else {
            sc.warm_valid = false;
            sc.warm_slots.clear();
            sc.warm_vers.clear();
        }
    }

    for pi in 0..sc.probe_cids.len {
        let ci = sc.probe_cids[pi];
        let dc_sq = -sc.c_dists[ci];
        if have_exact_bound && sphere_prune_l2(dc_sq, cluster_r_max(idx, ci), exact_kth_sq) {
            sc.last_sphere_pruned += 1;
            continue;
        }
        if gate.enabled && pi >= min_p {
            if probe_centroid_margin(raw_d0, dc_sq) > gate.tau { break; }
        }
        probes_used_out += 1;
        var cand_dirty = false;
        // `P(q - c_i) = P(q) - P(c_i)` in 1 AVX2 subtract (0 FWHT inside nprobe loop!)
        sub_f32_slice(sc.q_base_rot[..], idx.rot_centroids[ci * dim..(ci + 1) * dim], sc.q_rot[..]);
        prepare_fastscan_query(sc.q_rot[..], sc.fq);

        // Scan Layer 1 immutable CoW segment via radius-sorted concentric 32-vec shells + FastScan!
        let seg = idx.segs[ci];
        let seg_n = seg.n_vecs;
        let n_blks = (seg_n + FASTSCAN_GROUP_SZ - 1) / FASTSCAN_GROUP_SZ;
        if seg_has_shells(idx, seg, n_blks) {
            var inner_cut: f64 = -1.0;
            var outer_cut: f64 = 0.0;
            var cuts_ok = false;
            if have_exact_bound {
                inner_cut, outer_cut, cuts_ok = shell_cuts_l2(dc_sq, exact_kth_sq);
            }
            let dc_val = if dc_sq > 0.0 { sqrt(dc_sq as f64) } else { 0.0 };
            let b_mid = shell_bsearch_mid(idx.seg_blk_rmax[..], seg.blk_off, n_blks, dc_val);
            var lo_start = b_mid;
            var hi_start = b_mid + 1;
            if have_exact_bound && cuts_ok && idx.seg_blk_rmin[seg.blk_off + b_mid] > outer_cut {
                sc.last_shell_pruned += n_blks - b_mid;
                lo_start = b_mid - 1;
                hi_start = n_blks;
            }
            var bi = lo_start;
            while bi >= 0 {
                if have_exact_bound && cuts_ok && idx.seg_blk_rmax[seg.blk_off + bi] < inner_cut {
                    sc.last_shell_pruned += bi + 1;
                    break;
                }
                if scan_seg_fastscan_block(idx, sc, seg, bi, blk_bytes, tenant_id, q_tbit,
                                           masks, top_m, blk_dists[..]) {
                    cand_dirty = true;
                    if can_exact_bound && refresh_inmem_exact_bound(idx, sc, qv, dim, k, top_m, have_exact_bound, exact_kth_sq) {
                        inner_cut, outer_cut, cuts_ok = shell_cuts_l2(dc_sq, exact_kth_sq);
                    }
                }
                bi -= 1;
            }
            for bj in hi_start..n_blks {
                if have_exact_bound && cuts_ok && idx.seg_blk_rmin[seg.blk_off + bj] > outer_cut {
                    sc.last_shell_pruned += n_blks - bj;
                    break;
                }
                if scan_seg_fastscan_block(idx, sc, seg, bj, blk_bytes, tenant_id, q_tbit,
                                           masks, top_m, blk_dists[..]) {
                    cand_dirty = true;
                    if can_exact_bound && refresh_inmem_exact_bound(idx, sc, qv, dim, k, top_m, have_exact_bound, exact_kth_sq) {
                        inner_cut, outer_cut, cuts_ok = shell_cuts_l2(dc_sq, exact_kth_sq);
                    }
                }
            }
        } else {
            for bi in 0..n_blks {
                if scan_seg_fastscan_block(idx, sc, seg, bi, blk_bytes, tenant_id, q_tbit,
                                           masks, top_m, blk_dists[..]) {
                    cand_dirty = true;
                }
            }
        }
        // Scan Layer 2 bounded hot delta chain via 2-lookup LUT scoring (`score_delta_lut`!)
        var di = idx.deltas[ci].head;
        while di >= 0 {
            let e = idx.delta_entries[di as i64];
            let sl = e.doc_id as i64;
            let mor = sl / MORSEL_DOCS;
            if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) && idx.doc_tenant[sl] == tenant_id &&
               idx.doc_version[sl] == e.doc_ver &&
               mor < masks.len && morsel_get(masks[mor], sl % MORSEL_DOCS) {
                let d2 = score_delta_lut(sc.fq, idx.delta_codes[e.code_off..e.code_off + cbytes], e.meta);
                if dist_topm_insert_slot(sc.cand_slots, sc.cand_ids, sc.cand_dists, sc.cand_exact, top_m,
                                         sl as! u32, search_ext_id(idx, sl), d2) {
                    cand_dirty = true;
                }
            }
            di = e.next;
        }
        // Seed/tighten exact `k`-th squared L2 bound lazily (<= 1 `l2_sq_f32` per candidate!) before probing further clusters!
        if can_exact_bound && cand_dirty && pi + 1 < sc.probe_cids.len && sc.cand_slots.len >= k {
            let _ = refresh_inmem_exact_bound(idx, sc, qv, dim, k, top_m, have_exact_bound, exact_kth_sq);
        }
    }

    // Exact (or SQ16 `vsimd::madd_i16`) rescore top-M candidates with 8-ahead prefetching!
    sc.final_ids.clear();
    sc.final_dists.clear();
    if idx.sq16_enabled && idx.raw_evicted {
        if sc.q_i16.len != dim { sc.q_i16.resize(dim, 0); }
        let q_sc, q_nsq = quantize_vec_i16(qv, sc.q_i16[..]);
        for i in 0..sc.cand_slots.len {
            if i + ilp::PREFETCH_DIST < sc.cand_slots.len {
                let ps = sc.cand_slots[i + ilp::PREFETCH_DIST] as i64;
                if ps * dim < idx.doc_i16.len { prefetch_read(idx.doc_i16[ps * dim], 2); }
            }
            let sl = sc.cand_slots[i] as i64;
            let d2 = rescore_sq16_l2(sc.q_i16[..], q_sc, q_nsq,
                                     idx.doc_i16[sl * dim..(sl + 1) * dim],
                                     idx.doc_i16_scale[sl], idx.doc_i16_norm_sq[sl], dim);
            dist_topm_insert(sc.final_ids, sc.final_dists, k, sc.cand_ids[i], d2);
        }
    } else {
        for i in 0..sc.cand_slots.len {
            if i + ilp::PREFETCH_DIST < sc.cand_slots.len {
                let ps = sc.cand_slots[i + ilp::PREFETCH_DIST] as i64;
                if ps * dim < idx.raw_vecs.len { prefetch_read(idx.raw_vecs[ps * dim], 2); }
            }
            let exact_d2 = if sc.cand_exact[i] >= 0.0 {
                sc.cand_exact[i]
            } else {
                let sl = sc.cand_slots[i] as i64;
                l2_sq_f32(qv, idx.raw_vecs[sl * dim..(sl + 1) * dim])
            };
            dist_topm_insert(sc.final_ids, sc.final_dists, k, sc.cand_ids[i], exact_d2);
        }
        // Merge any surviving warm-start exact seeds not already in `sc.final_ids` (guarantees 0% recall loss
        // even if a warm-start seed's cluster was pruned or outside `nprobe`!).
        for wi in 0..sc.warm_eval_ids.len {
            let wid = sc.warm_eval_ids[wi];
            var seen = false;
            for fi in 0..sc.final_ids.len {
                if sc.final_ids[fi] == wid { seen = true; break; }
            }
            if !seen {
                dist_topm_insert(sc.final_ids, sc.final_dists, k, wid, sc.warm_eval_dists[wi]);
            }
        }
    }
    // Persist top-`k` exact slots & versions for next correlated rollout under current epoch snapshot.
    if sc.enable_warm_start && can_exact_bound {
        sc.warm_slots.clear();
        sc.warm_vers.clear();
        for i in 0..sc.final_ids.len {
            let sl = search_doc_slot(idx, sc.final_ids[i]);
            if sl >= 0 && sl < idx.doc_version.len {
                sc.warm_slots.push(sl as! u32);
                sc.warm_vers.push(idx.doc_version[sl]);
            }
        }
        sc.warm_read_lsn = idx.read_lsn;
        sc.warm_cow_splits = idx.cow_splits;
        sc.warm_tenant_id = tenant_id;
        sc.warm_valid = sc.warm_slots.len > 0;
    }
    for i in 0..sc.final_ids.len {
        out.push(SearchHit { doc_id: sc.final_ids[i], score: sc.final_dists[i] });
    }
    return false;
}

// Core dense search with optional `ProbeGate` early-exit and exact `probes_used_out` telemetry.
fn search_dense_gated(idx: const SearchIndex&, tenant_id: u32, query: const f32[:],
                      masks: const MorselMask[:], mask_cnt: i64,
                      k: i64, nprobe: i64, rescore_m: i64,
                      gate: const ProbeGate&, probes_used_out: i64&,
                      out: SearchHit[>..]&) -> bool {
    var sc = SearchScratch {};
    return search_dense_gated_scratch(idx, sc, tenant_id, query, masks, mask_cnt,
                                      k, nprobe, rescore_m, gate, probes_used_out, out);
}

// Dense search with backward-compatible 9-arg signature (`ProbeGate` off = 0% tax).
fn search_dense(idx: const SearchIndex&, tenant_id: u32, query: const f32[:],
                masks: const MorselMask[:], mask_cnt: i64,
                k: i64, nprobe: i64, rescore_m: i64, out: SearchHit[>..]&) -> bool {
    let no_gate = ProbeGate {};
    var used: i64 = 0;
    return search_dense_gated(idx, tenant_id, query, masks, mask_cnt, k, nprobe, rescore_m,
                              no_gate, used, out);
}

// 95/5 zero-config dense search: builds tenant `MorselMask`, auto-computes `nprobe = clamp(isqrt(C), 1, 16)`
// and `rescore_m = clamp(k * 6, 32, 256)` with zero manual mask ceremony! Returns `true` iff `out.len > 0`.
fn search_dense_simple(idx: const SearchIndex&, query: const f32[:], out: SearchHit[>..]&,
                       k: i64 = 10, tenant_id: u32 = 0) -> bool {
    var masks: MorselMask[>..] = [];
    let empty_attr: MorselMask[0] = [];
    let cnt = build_tenant_morsel_masks(idx, tenant_id, empty_attr[..], false, masks);
    if cnt <= 0 { out.clear(); return false; }
    var isq: i64 = 1;
    while (isq + 1) * (isq + 1) <= idx.num_clusters { isq += 1; }
    let nprobe = clamp(isq, 1, 16);
    let rescore_m = clamp(k * 6, 32, 256);
    let _ = search_dense(idx, tenant_id, query, masks[..], cnt, k, nprobe, rescore_m, out);
    return out.len > 0;
}

// Deterministic IEEE-754 `totalOrder` Reciprocal Rank Fusion (`1 / (k_rrf + rank + 1)`):
// Uses an O(1) open-addressed merge table + `f32_to_sortable_u32` `(score_desc, doc_id_asc)` ordering!
fn rrf_fuse(dense_hits: const SearchHit[:], lex_hits: const LexHit[:],
            k_out: i64, rrf_k: u32, out: SearchHit[>..]&) {
    out.clear();
    if k_out <= 0 { return; }
    let n_in = dense_hits.len + lex_hits.len;
    if n_in == 0 { return; }

    var cap: i64 = 16;
    while cap < n_in * 2 { cap = cap * 2; }
    var ht_id:  u32[>..] = [];
    var ht_idx: i32[>..] = [];
    ht_id.resize(cap, 0);
    ht_idx.resize(cap, -1);

    var doc_ids: u32[>..] = [];
    var scores:  f32[>..] = [];
    let rk = if rrf_k == 0 { RRF_K_DEFAULT } else { rrf_k };

    for r in 0..dense_hits.len {
        let did = dense_hits[r].doc_id;
        let add = (1.0 / ((rk as f64) + (r + 1))) as f32;
        var slot = (splitmix64(did) & ((cap - 1) as! u64)) as! i64;
        while ht_idx[slot] >= 0 && ht_id[slot] != did { slot = (slot + 1) & (cap - 1); }
        if ht_idx[slot] >= 0 {
            scores[ht_idx[slot] as i64] += add;
        } else {
            ht_id[slot] = did;
            ht_idx[slot] = doc_ids.len as! i32;
            doc_ids.push(did);
            scores.push(add);
        }
    }
    for r in 0..lex_hits.len {
        let did = lex_hits[r].doc_id;
        let add = (1.0 / ((rk as f64) + (r + 1))) as f32;
        var slot = (splitmix64(did) & ((cap - 1) as! u64)) as! i64;
        while ht_idx[slot] >= 0 && ht_id[slot] != did { slot = (slot + 1) & (cap - 1); }
        if ht_idx[slot] >= 0 {
            scores[ht_idx[slot] as i64] += add;
        } else {
            ht_id[slot] = did;
            ht_idx[slot] = doc_ids.len as! i32;
            doc_ids.push(did);
            scores.push(add);
        }
    }

    // Deterministic top-K selection via branchless IEEE-754 `f32_to_sortable_u32` (`score_desc, doc_id_asc`)!
    let take = if doc_ids.len < k_out { doc_ids.len } else { k_out };
    for i in 0..take {
        var best = i;
        var bs = f32_to_sortable_u32(scores[i]);
        for j in i + 1..doc_ids.len {
            let js = f32_to_sortable_u32(scores[j]);
            if js > bs || (js == bs && doc_ids[j] < doc_ids[best]) {
                best = j;
                bs = js;
            }
        }
        if best != i {
            let ti = doc_ids[i];
            doc_ids[i] = doc_ids[best];
            doc_ids[best] = ti;
            let ts = scores[i];
            scores[i] = scores[best];
            scores[best] = ts;
        }
        out.push(SearchHit { doc_id: doc_ids[i], score: scores[i] });
    }
}

// Unified single-LSN hybrid query reusing `SearchScratch` (0 heap allocs/query after warmup!).
fn search_hybrid_scratch(idx: const SearchIndex&, lex: const LexicalIndex&, sc: SearchScratch&,
                         tenant_id: u32, query_vec: const f32[:], query_terms: const u32[:],
                         query_weights_u16: const u16[:], attr_masks: const MorselMask[:],
                         use_attr: bool, k: i64, nprobe: i64, rescore_m: i64,
                         out: SearchHit[>..]&) -> bool {
    assert(query_terms.len == query_weights_u16.len);
    let mask_cnt = build_tenant_morsel_masks(idx, tenant_id, attr_masks, use_attr, sc.masks);
    let no_gate = ProbeGate {};
    var used: i64 = 0;
    let bypassed = search_dense_gated_scratch(idx, sc, tenant_id, query_vec, sc.masks[..], mask_cnt,
                                              k * 2, nprobe, rescore_m, no_gate, used, sc.d_hits);
    sc.l_hits.clear();
    if query_terms.len > 0 {
        let _, _ = search_bmw_u16(lex, tenant_id, query_terms, query_weights_u16, sc.masks[..], k * 2, sc.l_hits);
        // Defense-in-depth: filter lexical hits against `idx` liveness, tenant & `sc.masks`
        // (protects against out-of-sync `delete_doc` without `delete_hybrid`).
        var w_out: i64 = 0;
        for i in 0..sc.l_hits.len {
            let h = sc.l_hits[i];
            let sl = search_doc_slot(idx, h.doc_id);
            if sl >= 0 && sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) &&
               idx.doc_tenant[sl] == tenant_id &&
               (sl / MORSEL_DOCS) < sc.masks.len &&
               morsel_get(sc.masks[sl / MORSEL_DOCS], sl % MORSEL_DOCS) {
                sc.l_hits[w_out] = h;
                w_out += 1;
            }
        }
        sc.l_hits.resize(w_out, LexHit {});
    }
    rrf_fuse(sc.d_hits[..], sc.l_hits[..], k, RRF_K_DEFAULT, out);
    return bypassed;
}

// Unified single-LSN hybrid query (256 B `MorselMask` + Dense RaBitQ + Lexical BMW + deterministic RRF).
fn search_hybrid(idx: const SearchIndex&, lex: const LexicalIndex&, tenant_id: u32,
                 query_vec: const f32[:], query_terms: const u32[:], query_weights_u16: const u16[:],
                 attr_masks: const MorselMask[:], use_attr: bool,
                 k: i64, nprobe: i64, rescore_m: i64, out: SearchHit[>..]&) -> bool {
    var sc = SearchScratch {};
    return search_hybrid_scratch(idx, lex, sc, tenant_id, query_vec, query_terms, query_weights_u16,
                                 attr_masks, use_attr, k, nprobe, rescore_m, out);
}

// ---- Thin Asymmetric S3 Tiering Policy (~90 LOC over generic `<C>` `ObjectStore` seam) ----
// Keeps 1-bit RaBitQ warm in RAM/NVMe (`208 B/vec`), tiers raw `f32` rescore slabs to `<C>` (`SimS3`/`S3Client`)
// with per-vector 8-byte BLAKE3 integrity tags (`record = [f32_bytes | blake3_tag8]`), so BOTH
// byte-range GETs (`verify_full == false`) AND full hydrates fail closed on 1-bit corruption or swapped ranges!

struct ColdVecManifest {
    dim:           i64     = 0,
    n_vecs:        i64     = 0,
    vec_bytes:     i64     = 0,
    record_stride: i64     = 0, // `vec_bytes + COLD_TAG_BYTES` (8 B BLAKE3 tag bound to `doc_id` + payload)
    slab_digest:   u8[32]  = [0; 32],
    manifest_etag: u8[>..] = [],
}

fn cold_slab_key(digest: const u8[32]&, out_key: u8[>..]&) {
    out_key.clear();
    out_key.append("search/cold/");
    var hex: u8[>..] = [];
    blake3::to_hex(digest, hex);
    out_key.append(hex[..]);
}

// Computes domain-separated 8-byte BLAKE3 integrity tag bound to `(doc_id, payload)`!
fn compute_vec_tag8(doc_id: u32, payload: const u8[:], tag_out: u8[8]&) {
    var h = blake3::Hasher {};
    blake3::init(h);
    var hdr: u8[8] = [71, 83, 86, 49, 0, 0, 0, 0]; // "GSV1" + doc_id_le32
    binary::put_u32le(hdr[..], 4, doc_id);
    blake3::update(h, hdr[..]);
    blake3::update(h, payload);
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    for i in 0..8 { tag_out[i] = dig[i]; }
}

// Uploads `idx.raw_vecs` as an immutable BLAKE3-verified cold rescore slab + CAS manifest to `<C>`.
// Zeros deleted slots so deleted tenant vectors are never uploaded to S3!
fn tier_upload_cold_vectors<C>(idx: const SearchIndex&, store: C&, manifest_key: const u8[:],
                               man_out: ColdVecManifest&) -> bool {
    let n_vecs = idx.slot_to_ext.len;
    let dim = idx.dim;
    let vbytes = dim * 4;
    let stride = vbytes + COLD_TAG_BYTES;
    var slab: u8[>..] = [];
    slab.resize(n_vecs * stride, 0);
    var tag: u8[8] = [0; 8];
    for d in 0..n_vecs {
        let base = d * stride;
        if live_bm_get(idx.doc_live[..], d) {
            for j in 0..dim {
                binary::put_u32le(slab[..], base + j * 4, binary::bits_of_f32(idx.raw_vecs[d * dim + j]));
            }
        }
        compute_vec_tag8(d as! u32, slab[base..base + vbytes], tag);
        for ti in 0..COLD_TAG_BYTES { slab[base + vbytes + ti] = tag[ti]; }
    }
    let dig = blake3::hash(slab[..]);
    var skey: u8[>..] = [];
    cold_slab_key(dig, skey);

    // Idempotent upload handling `OBJ_412` and `AmbiguousPut` (`OBJ_ERR`) cleanly!
    var etag: u8[>..] = [];
    var uploaded = false;
    for _ in 0..3 {
        let rc = ::obj_put_if_absent(store, skey[..], slab[..], etag);
        if rc == storage_sim::OBJ_OK {
            uploaded = true;
            break;
        }
        var check_buf: u8[>..] = [];
        if ::obj_get(store, skey[..], check_buf, etag) {
            let chk_dig = blake3::hash(check_buf[..]);
            if blake3::digest_eq(chk_dig, dig) {
                uploaded = true;
                break;
            }
            return false;
        }
    }
    if !uploaded { return false; }

    // Persist 48-byte binary manifest `[dim:8][n_vecs:8][slab_digest:32]` via CAS!
    var mbuf: u8[48] = [0; 48];
    binary::put_u64le(mbuf[..], 0, dim as! u64);
    binary::put_u64le(mbuf[..], 8, n_vecs as! u64);
    for b in 0..32 { mbuf[16 + b] = dig[b]; }
    var new_etag: u8[>..] = [];
    let mrc = if man_out.manifest_etag.len > 0 {
        ::obj_put_cas(store, manifest_key, man_out.manifest_etag[..], mbuf[..], new_etag)
    } else {
        ::obj_put_if_absent(store, manifest_key, mbuf[..], new_etag)
    };
    if mrc != storage_sim::OBJ_OK {
        var verify_m: u8[>..] = [];
        if !::obj_get(store, manifest_key, verify_m, new_etag) || verify_m.len != 48 ||
           verify_m[..] != mbuf[..] {
            return false;
        }
    }
    man_out.dim = dim;
    man_out.n_vecs = n_vecs;
    man_out.vec_bytes = vbytes;
    man_out.record_stride = stride;
    man_out.slab_digest = dig;
    man_out.manifest_etag.clear();
    man_out.manifest_etag.append(new_etag[..]);
    return true;
}

// Fetches ONE cold rescore vector via S3 byte-range GET (`::obj_get_range`) with O(1) BLAKE3 per-vector
// tag verification (fails closed on 1-bit flips & truncations even when `verify_full == false`!)
// OR full-slab BLAKE3 verified hydrate (`verify_full == true`).
fn tier_fetch_rescore_vector<C>(store: C&, man: const ColdVecManifest&, doc_id: u32,
                                vec_out: f32[>..]&, verify_full: bool = false) -> bool {
    vec_out.clear();
    let d = doc_id as i64;
    if d < 0 || d >= man.n_vecs || man.dim <= 0 ||
       man.vec_bytes != man.dim * 4 || man.record_stride != man.vec_bytes + COLD_TAG_BYTES {
        return false;
    }
    var skey: u8[>..] = [];
    cold_slab_key(man.slab_digest, skey);
    if verify_full {
        var slab: u8[>..] = [];
        var etag: u8[>..] = [];
        if !::obj_get(store, skey[..], slab, etag) { return false; }
        if slab.len != man.n_vecs * man.record_stride { return false; }
        let got_dig = blake3::hash(slab[..]);
        if !blake3::digest_eq(got_dig, man.slab_digest) { return false; }
        let base = d * man.record_stride;
        vec_out.resize(man.dim, 0.0);
        for i in 0..man.dim { vec_out[i] = binary::f32_of_bits(binary::u32le(slab[..], base + i * 4)); }
        return true;
    }
    var raw: u8[>..] = [];
    if !::obj_get_range(store, skey[..], d * man.record_stride, man.record_stride, raw) { return false; }
    if raw.len != man.record_stride { return false; }
    var exp_tag: u8[8] = [0; 8];
    compute_vec_tag8(doc_id, raw[0..man.vec_bytes], exp_tag);
    for ti in 0..COLD_TAG_BYTES {
        if raw[man.vec_bytes + ti] != exp_tag[ti] { return false; }
    }
    vec_out.resize(man.dim, 0.0);
    for i in 0..man.dim { vec_out[i] = binary::f32_of_bits(binary::u32le(raw[..], i * 4)); }
    return true;
}

// ---- Stage 43B (`A6-P0`): Segmented Cold Rescore Tier (1,024-Vec Chunks, NVMe + S3 + 64-Slot LRU) ----
// Replaces full-corpus monolithic re-uploads with immutable 1,024-vector chunks (each with per-vec BLAKE3 tag8),
// allowing `idx.raw_vecs` to be evicted (`raw_evicted = true`) while BOTH `<2%` exact bypass, IVF rescore,
// AND `split_cluster_cow_cold` stay 100% live and bit-exact!
const COLD_CHUNK_VECS: i64 = 1024;
const COLD_NVME_TID:   u8  = 60; // Reserved internal `GforkCore` table id (< `STREAM_TABLE_ID = 61`, `< `CURSOR_TABLE_ID = 63`)
const COLD_LRU_SLOTS:  i64 = 64;

struct ColdChunkDesc {
    chunk_id: i64    = 0,
    n_vecs:   i64    = 0,
    digest:   u8[32] = [0; 32],
    in_nvme:  bool   = false,
    in_s3:    bool   = false,
}

root struct SegmentedColdTier {
    dim:           i64                     = 0,
    vec_bytes:     i64                     = 0,
    record_stride: i64                     = 0,
    chunks:        ColdChunkDesc[>..]      = [],
    // Stage 53B (`53B-SEARCH-PRUNE`): Shared 0-hint 4-Way Scan-Blind cache (`ilp::ScanBlindCache4Way`)!
    cache:         ilp::ScanBlindCache4Way = ilp::ScanBlindCache4Way {},
    lru_vecs:      f32[>..]                = [], // `cache.capacity * dim`
    hits:          u64                     = 0,
    misses:        u64                     = 0,
    nvme_reads:    u64                     = 0,
    s3_reads:      u64                     = 0,
    cold_errors:   u64                     = 0,
}

fn compute_vec_tag8_ver(slot: u32, ver: u32, vec_bytes: const u8[:], tag_out: u8[8]&) {
    var buf: u8[>..] = [];
    buf.resize(8 + vec_bytes.len, 0);
    binary::put_u32le(buf[..], 0, slot);
    binary::put_u32le(buf[..], 4, ver);
    buf[8..8 + vec_bytes.len].copy_from(vec_bytes);
    let dig = blake3::hash(buf[..]);
    for i in 0..COLD_TAG_BYTES { tag_out[i] = dig[i]; }
}

fn cold_ensure_wal_space<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, need_bytes: i64) -> bool {
    let wal_cap = gfork_core::effective_wal_cap(core);
    if need_bytes <= 0 || need_bytes > wal_cap { return false; }
    if (core.wal_tail_off as! i64) + need_bytes <= wal_cap { return true; }
    gfork_core::freeze_warm(core);
    if !gfork_core::flush_cold(core, dev, s) { return false; }
    return gfork_core::rotate_wal(core, dev, s);
}

fn cold_chunk_key(chunk_id: i64, digest: const u8[32]&, out_key: u8[>..]&) {
    out_key.clear();
    format(out_key, "search/cold/c", chunk_id, "-");
    var hex: u8[>..] = [];
    blake3::to_hex(digest, hex);
    out_key.append(hex[..16]);
}

fn cold_nvme_vec_key(slot: i64, out_key: u8[>..]&) {
    out_key.clear();
    out_key.resize(8, 0);
    binary::put_u64le(out_key[..], 0, slot as! u64);
}

pure inline fn cold_vec_cache_key(slot: i64, ver: u32) -> u64 {
    return ((slot as! u64) << 32) | ver;
}

fn cold_tier_init(cold: SegmentedColdTier&, dim: i64, max_slots: i64 = COLD_LRU_SLOTS) {
    if dim <= 0 { return; }
    cold.dim = dim;
    cold.vec_bytes = dim * 4;
    cold.record_stride = dim * 4 + COLD_TAG_BYTES;
    cold.chunks.clear();
    ilp::cache4_init(cold.cache, max_slots);
    cold.lru_vecs.clear();
    cold.lru_vecs.resize(cold.cache.capacity * dim, 0.0);
    cold.hits = 0;
    cold.misses = 0;
    cold.nvme_reads = 0;
    cold.s3_reads = 0;
    cold.cold_errors = 0;
}

fn cold_lru_lookup(cold: SegmentedColdTier&, slot: i64, ver: u32, out: f32[>..]&) -> bool {
    let dim = cold.dim;
    if dim <= 0 || slot < 0 || slot >= 4294967296 || cold.cache.capacity == 0 { return false; }
    let cslot = ilp::cache4_lookup(cold.cache, cold_vec_cache_key(slot, ver));
    if cslot < 0 || (cslot + 1) * dim > cold.lru_vecs.len { return false; }
    cold.hits += 1;
    out.clear();
    out.append(cold.lru_vecs[cslot * dim..(cslot + 1) * dim]);
    return true;
}

fn cold_lru_insert(cold: SegmentedColdTier&, slot: i64, ver: u32, vec: const f32[:]) {
    let dim = cold.dim;
    if dim <= 0 || slot < 0 || slot >= 4294967296 || vec.len != dim || cold.cache.capacity == 0 { return; }
    let cslot = ilp::cache4_admit(cold.cache, cold_vec_cache_key(slot, ver));
    if cslot < 0 || (cslot + 1) * dim > cold.lru_vecs.len { return; }
    for j in 0..dim { cold.lru_vecs[cslot * dim + j] = vec[j]; }
}

// Uploads `idx.raw_vecs` in immutable 1,024-vector S3 chunks with versioned per-vector BLAKE3 `tag8`!
// Preserves existing `in_nvme` chunk flags when NVMe was populated first.
fn tier_upload_segmented<C>(idx: SearchIndex&, store: C&, cold: SegmentedColdTier&,
                            evict_raw: bool = false) -> bool {
    let n_slots = idx.slot_to_ext.len;
    let dim = idx.dim;
    if dim <= 0 || idx.raw_evicted { return false; }
    if cold.dim != dim { cold_tier_init(cold, dim); }
    let vbytes = cold.vec_bytes;
    let stride = cold.record_stride;
    let n_chunks = (n_slots + COLD_CHUNK_VECS - 1) / COLD_CHUNK_VECS;
    var slab: u8[>..] = [];
    var tag: u8[8] = [0; 8];
    var skey: u8[>..] = [];
    var etag: u8[>..] = [];
    for cid in 0..n_chunks {
        let s0 = cid * COLD_CHUNK_VECS;
        let cnt = min(COLD_CHUNK_VECS, n_slots - s0);
        slab.clear();
        slab.resize(cnt * stride, 0);
        for loc in 0..cnt {
            let sl = s0 + loc;
            let base = loc * stride;
            if live_bm_get(idx.doc_live[..], sl) {
                for j in 0..dim {
                    binary::put_u32le(slab[..], base + j * 4, binary::bits_of_f32(idx.raw_vecs[sl * dim + j]));
                }
            }
            compute_vec_tag8_ver(sl as! u32, idx.doc_vec_ver[sl], slab[base..base + vbytes], tag);
            for ti in 0..COLD_TAG_BYTES { slab[base + vbytes + ti] = tag[ti]; }
        }
        let dig = blake3::hash(slab[..]);
        cold_chunk_key(cid, dig, skey);
        var uploaded = false;
        for _ in 0..3 {
            let rc = ::obj_put_if_absent(store, skey[..], slab[..], etag);
            if rc == storage_sim::OBJ_OK { uploaded = true; break; }
            var chk: u8[>..] = [];
            if ::obj_get(store, skey[..], chk, etag) {
                let got_d = blake3::hash(chk[..]);
                if blake3::digest_eq(got_d, dig) {
                    uploaded = true;
                    break;
                }
            }
        }
        if !uploaded { return false; }
        if cid < cold.chunks.len {
            cold.chunks[cid].n_vecs = cnt;
            cold.chunks[cid].digest = dig;
            cold.chunks[cid].in_s3 = true;
        } else {
            cold.chunks.push(ColdChunkDesc {
                chunk_id: cid, n_vecs: cnt, digest: dig, in_nvme: false, in_s3: true,
            });
        }
    }
    if evict_raw {
        idx.raw_vecs.clear();
        idx.raw_evicted = true;
    }
    return true;
}

// Writes per-slot raw `f32` rescore vectors + versioned BLAKE3 `tag8` into local NVMe `GforkCore` (`COLD_NVME_TID = 60`).
fn tier_upload_segmented_nvme<D>(idx: SearchIndex&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                 cold: SegmentedColdTier&, evict_raw: bool = false) -> bool {
    let n_slots = idx.slot_to_ext.len;
    let dim = idx.dim;
    if dim <= 0 || idx.raw_evicted { return false; }
    if cold.dim != dim { cold_tier_init(cold, dim); }
    let vbytes = cold.vec_bytes;
    let stride = cold.record_stride;
    let need_rec = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + 8 + stride);
    var kbuf: u8[>..] = [];
    var rec: u8[>..] = [];
    rec.resize(stride, 0);
    var tag: u8[8] = [0; 8];
    for sl in 0..n_slots {
        if !live_bm_get(idx.doc_live[..], sl) { continue; }
        if !cold_ensure_wal_space(core, dev, s, need_rec) { return false; }
        for j in 0..dim {
            binary::put_u32le(rec[..], j * 4, binary::bits_of_f32(idx.raw_vecs[sl * dim + j]));
        }
        compute_vec_tag8_ver(sl as! u32, idx.doc_vec_ver[sl], rec[0..vbytes], tag);
        for ti in 0..COLD_TAG_BYTES { rec[vbytes + ti] = tag[ti]; }
        cold_nvme_vec_key(sl, kbuf);
        let _, ok = gfork_core::put(core, dev, s, COLD_NVME_TID, kbuf[..], rec[..], (sl + 1) as! u64);
        if !ok { return false; }
    }
    let n_chunks = (n_slots + COLD_CHUNK_VECS - 1) / COLD_CHUNK_VECS;
    while cold.chunks.len < n_chunks {
        let cid = cold.chunks.len;
        let cnt = min(COLD_CHUNK_VECS, n_slots - cid * COLD_CHUNK_VECS);
        cold.chunks.push(ColdChunkDesc { chunk_id: cid, n_vecs: cnt, in_nvme: true, in_s3: false });
    }
    for ci in 0..n_chunks { cold.chunks[ci].in_nvme = true; }
    if evict_raw {
        idx.raw_vecs.clear();
        idx.raw_evicted = true;
    }
    return true;
}

// Fetches ONE dense slot's `f32` vector from RAM (if resident) -> `ScanBlindCache4Way` -> S3 ranged-GET (versioned BLAKE3 `tag8` verified!).
fn fetch_slot_vec_cold<C>(idx: const SearchIndex&, cold: SegmentedColdTier&, store: C&,
                          slot: i64, vec_out: f32[>..]&) -> bool {
    let dim = idx.dim;
    if slot < 0 || slot >= idx.slot_to_ext.len || !live_bm_get(idx.doc_live[..], slot) || dim <= 0 { return false; }
    if !idx.raw_evicted && (slot + 1) * dim <= idx.raw_vecs.len {
        vec_out.clear();
        vec_out.append(idx.raw_vecs[slot * dim..(slot + 1) * dim]);
        return true;
    }
    let ver = idx.doc_vec_ver[slot];
    if cold_lru_lookup(cold, slot, ver, vec_out) { return true; }
    cold.misses += 1;
    let cid = slot / COLD_CHUNK_VECS;
    let loc = slot % COLD_CHUNK_VECS;
    if cid < 0 || cid >= cold.chunks.len || !cold.chunks[cid].in_s3 || loc >= cold.chunks[cid].n_vecs {
        return false;
    }
    var skey: u8[>..] = [];
    cold_chunk_key(cid, cold.chunks[cid].digest, skey);
    var raw: u8[>..] = [];
    if !::obj_get_range(store, skey[..], loc * cold.record_stride, cold.record_stride, raw) { return false; }
    if raw.len != cold.record_stride { return false; }
    var exp_tag: u8[8] = [0; 8];
    compute_vec_tag8_ver(slot as! u32, ver, raw[0..cold.vec_bytes], exp_tag);
    for ti in 0..COLD_TAG_BYTES {
        if raw[cold.vec_bytes + ti] != exp_tag[ti] { return false; }
    }
    vec_out.clear();
    vec_out.resize(dim, 0.0);
    for j in 0..dim { vec_out[j] = binary::f32_of_bits(binary::u32le(raw[..], j * 4)); }
    cold.s3_reads += 1;
    cold_lru_insert(cold, slot, ver, vec_out[..]);
    return true;
}

// Fetches ONE dense slot's `f32` vector from RAM (if resident) -> `ScanBlindCache4Way` -> local NVMe `GforkCore` (`COLD_NVME_TID = 60`, versioned BLAKE3 `tag8` verified!).
fn fetch_slot_vec_nvme<D>(idx: const SearchIndex&, cold: SegmentedColdTier&,
                          core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          slot: i64, vec_out: f32[>..]&) -> bool {
    let dim = idx.dim;
    if slot < 0 || slot >= idx.slot_to_ext.len || !live_bm_get(idx.doc_live[..], slot) || dim <= 0 { return false; }
    if !idx.raw_evicted && (slot + 1) * dim <= idx.raw_vecs.len {
        vec_out.clear();
        vec_out.append(idx.raw_vecs[slot * dim..(slot + 1) * dim]);
        return true;
    }
    let ver = idx.doc_vec_ver[slot];
    if cold_lru_lookup(cold, slot, ver, vec_out) { return true; }
    cold.misses += 1;
    var kbuf: u8[>..] = [];
    var raw: u8[>..] = [];
    cold_nvme_vec_key(slot, kbuf);
    let found, ok = gfork_core::get(core, dev, s, COLD_NVME_TID, kbuf[..], raw);
    if !ok || !found || raw.len != cold.record_stride { return false; }
    var exp_tag: u8[8] = [0; 8];
    compute_vec_tag8_ver(slot as! u32, ver, raw[0..cold.vec_bytes], exp_tag);
    for ti in 0..COLD_TAG_BYTES {
        if raw[cold.vec_bytes + ti] != exp_tag[ti] { return false; }
    }
    vec_out.clear();
    vec_out.resize(dim, 0.0);
    for j in 0..dim { vec_out[j] = binary::f32_of_bits(binary::u32le(raw[..], j * 4)); }
    cold.nvme_reads += 1;
    cold_lru_insert(cold, slot, ver, vec_out[..]);
    return true;
}

// Cold-tier-aware CoW cluster split (hydrates member vectors via `fetch_slot_vec_cold` when `raw_evicted == true`!).
fn split_cluster_cow_cold<C>(idx: SearchIndex&, cold: SegmentedColdTier&, store: C&, cid: i64) -> bool {
    if !idx.raw_evicted { return split_cluster_cow(idx, cid); }
    if cid < 0 || cid >= idx.num_clusters { return false; }
    let dim = idx.dim;
    var member_docs: i64[>..] = [];
    let old_seg = idx.segs[cid];
    for i in 0..old_seg.n_vecs {
        let m = idx.seg_metas[old_seg.meta_off + i];
        let v = idx.seg_vers[old_seg.meta_off + i];
        let sl = m.doc_id as i64;
        if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) &&
           idx.doc_version[sl] == v && idx.doc_cluster[sl] == cid {
            member_docs.push(sl);
        }
    }
    var di = idx.deltas[cid].head;
    while di >= 0 {
        let e = idx.delta_entries[di as i64];
        let sl = e.doc_id as i64;
        if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) &&
           idx.doc_version[sl] == e.doc_ver && idx.doc_cluster[sl] == cid {
            member_docs.push(sl);
        }
        di = e.next;
    }
    if member_docs.len < 4 { return compact_cluster_cow(idx, cid); }
    // Hydrate ALL member vectors BEFORE mutating `idx` (atomic on cold I/O error + 1 fetch/member!).
    var m_vecs: f32[>..] = [];
    m_vecs.resize(member_docs.len * dim, 0.0);
    var tmp: f32[>..] = [];
    for mi in 0..member_docs.len {
        if !fetch_slot_vec_cold(idx, cold, store, member_docs[mi], tmp) { return false; }
        for k in 0..dim { m_vecs[mi * dim + k] = tmp[k]; }
    }
    var c0: f32[>..] = [];
    c0.append(m_vecs[0..dim]);
    var d1_idx: i64 = 1;
    var max_d2: f32 = -1.0;
    for mi in 0..member_docs.len {
        let d2 = l2_sq_f32(c0[..], m_vecs[mi * dim..(mi + 1) * dim]);
        if d2 > max_d2 { max_d2 = d2; d1_idx = mi; }
    }
    var c1: f32[>..] = [];
    c1.append(m_vecs[d1_idx * dim..(d1_idx + 1) * dim]);
    let new_cid = idx.num_clusters;
    idx.num_clusters += 1;
    for k in 0..dim { idx.centroids[cid * dim + k] = c0[k]; }
    idx.centroids.append(c1[..]);
    search_update_rot_centroid(idx, cid);
    search_update_rot_centroid(idx, new_cid);
    idx.segs.push(ClusterSeg { cluster_id: new_cid as! i32, seg_gen: 1, .. });
    idx.deltas.push(ClusterDelta {});
    idx.live_delta_entries -= idx.deltas[cid].count;
    idx.deltas[cid] = ClusterDelta {};
    for mi in 0..member_docs.len {
        let sl = member_docs[mi];
        let mv = m_vecs[mi * dim..(mi + 1) * dim];
        let dist0 = l2_sq_f32(mv, c0[..]);
        let dist1 = l2_sq_f32(mv, c1[..]);
        let target = if dist1 < dist0 { new_cid } else { cid };
        idx.doc_version[sl] += 1;
        idx.doc_cluster[sl] = target as! i32;
        let meta = encode_rabitq1(mv, idx.centroids[target * dim..(target + 1) * dim],
                                  idx.rot_seed, sl as! u32, idx.scratch_code[..], idx.scratch_rot[..]);
        push_delta_entry(idx, target, sl as! u32, idx.doc_version[sl], meta, idx.scratch_code[..]);
    }
    if !compact_cluster_cow(idx, cid) { return false; }
    if !compact_cluster_cow(idx, new_cid) { return false; }
    idx.cow_splits += 1;
    return true;
}

// Cold-tier-aware dense search covering BOTH `<2%` exact selectivity bypass AND IVF exact rescore
// even when `idx.raw_vecs` has been evicted (`raw_evicted == true`)!
// Cold-tier dense search over reusable `SearchScratch` (`sc.last_sphere_pruned` populated; <= 1 S3 fetch per candidate!).
fn search_dense_gated_cold_scratch<C>(idx: const SearchIndex&, cold: SegmentedColdTier&, store: C&,
                                      sc: SearchScratch&, tenant_id: u32, query: const f32[:],
                                      masks: const MorselMask[:], mask_cnt: i64,
                                      k: i64, nprobe: i64, rescore_m: i64,
                                      gate: const ProbeGate&, probes_used_out: i64&,
                                      out: SearchHit[>..]&) -> bool {
    if !idx.raw_evicted {
        return search_dense_gated_scratch(idx, sc, tenant_id, query, masks, mask_cnt, k, nprobe, rescore_m,
                                          gate, probes_used_out, out);
    }
    out.clear();
    probes_used_out = 0;
    sc.cand_slots.clear();
    sc.cand_ids.clear();
    sc.cand_dists.clear();
    sc.cand_exact.clear();
    sc.last_sphere_pruned = 0;
    sc.last_shell_pruned = 0;
    if k <= 0 || (query.len != idx.user_dim && query.len != idx.dim) || mask_cnt <= 0 { return false; }
    let dim = idx.dim;
    let need_pad = idx.user_dim < dim;
    if need_pad {
        if sc.q_pad.len != dim { sc.q_pad.resize(dim, 0.0); }
        for j in 0..idx.user_dim { sc.q_pad[j] = query[j]; }
        for j in idx.user_dim..dim { sc.q_pad[j] = 0.0; }
    }
    let qv: const f32[:] = if need_pad { sc.q_pad[..] } else { query };

    // 1. `< 2%` selectivity exact bypass OR small single-cluster index -> fetch cold vectors via `ScanBlindCache4Way`/S3!
    if morsel_is_selective_lt2pct(idx.live_docs, mask_cnt) ||
       (idx.num_clusters == 1 && idx.live_docs <= MORSEL_DOCS) {
        for m in 0..masks.len {
            let base = m * MORSEL_DOCS;
            let mlen = masks[m].len;
            let nw = (mlen + 63) / 64;
            for w in 0..nw {
                var word = masks[m].words[w];
                while word != 0 {
                    let bit = ctz(word);
                    word &= word - 1;
                    let off = w * 64 + bit;
                    if off >= mlen { break; }
                    let sl = base + off;
                    if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) && idx.doc_tenant[sl] == tenant_id {
                        if !fetch_slot_vec_cold(idx, cold, store, sl, sc.fetch_buf) {
                            cold.cold_errors += 1;
                            out.clear();
                            return false;
                        }
                        let d2 = l2_sq_f32(qv, sc.fetch_buf[..]);
                        dist_topm_insert(sc.cand_ids, sc.cand_dists, k, search_ext_id(idx, sl), d2);
                    }
                }
            }
        }
        for i in 0..sc.cand_ids.len {
            out.push(SearchHit { doc_id: sc.cand_ids[i], score: sc.cand_dists[i] });
        }
        probes_used_out = 1;
        return true;
    }

    // 2. IVF FastScan candidate generation -> cold-tier BLAKE3-verified exact rescore (<= 1 fetch/candidate)!
    let probe_n = if nprobe <= 0 { 1 } else if nprobe > idx.num_clusters { idx.num_clusters } else { nprobe };
    if sc.c_dists.len != idx.num_clusters { sc.c_dists.resize(idx.num_clusters, 0.0); }
    for ci in 0..idx.num_clusters {
        sc.c_dists[ci] = -l2_sq_f32(qv, idx.centroids[ci * dim..(ci + 1) * dim]);
    }
    sort_simd::argtopk_desc(sc.c_dists[..], probe_n, sc.probe_cids);
    let raw_d0: f32 = if sc.probe_cids.len > 0 { -sc.c_dists[sc.probe_cids[0]] } else { 0.0 };
    let min_p = max(1, gate.min_probes);
    if sc.q_base_rot.len != dim { sc.q_base_rot.resize(dim, 0.0); }
    if sc.q_rot.len != dim { sc.q_rot.resize(dim, 0.0); }
    rabitq_rotate(qv, sc.q_base_rot[..], idx.rot_seed);
    let top_m = if rescore_m < k { k } else { rescore_m };
    var blk_dists: f32[32] = [0.0; 32];
    let cbytes = dim / 8;
    let blk_bytes = cbytes * FASTSCAN_GROUP_SZ;
    let q_tbit = tenant_bloom_bit(tenant_id);
    var have_exact_bound = false;
    var exact_kth_sq: f32 = 0.0;
    for pi in 0..sc.probe_cids.len {
        let ci = sc.probe_cids[pi];
        let dc_sq = -sc.c_dists[ci];
        if have_exact_bound && sphere_prune_l2(dc_sq, cluster_r_max(idx, ci), exact_kth_sq) {
            sc.last_sphere_pruned += 1;
            continue;
        }
        if gate.enabled && pi >= min_p {
            if probe_centroid_margin(raw_d0, dc_sq) > gate.tau { break; }
        }
        probes_used_out += 1;
        var cand_dirty = false;
        sub_f32_slice(sc.q_base_rot[..], idx.rot_centroids[ci * dim..(ci + 1) * dim], sc.q_rot[..]);
        prepare_fastscan_query(sc.q_rot[..], sc.fq);
        let seg = idx.segs[ci];
        let seg_n = seg.n_vecs;
        let n_blks = (seg_n + FASTSCAN_GROUP_SZ - 1) / FASTSCAN_GROUP_SZ;
        var c_inner: f64 = -1.0;
        var c_outer: f64 = 0.0;
        var c_ok = false;
        let c_shells = have_exact_bound && seg_has_shells(idx, seg, n_blks);
        if c_shells {
            c_inner, c_outer, c_ok = shell_cuts_l2(dc_sq, exact_kth_sq);
        }
        for bi in 0..n_blks {
            if c_shells && c_ok {
                if idx.seg_blk_rmin[seg.blk_off + bi] > c_outer {
                    sc.last_shell_pruned += n_blks - bi;
                    break;
                }
                if idx.seg_blk_rmax[seg.blk_off + bi] < c_inner {
                    sc.last_shell_pruned += 1;
                    continue;
                }
            }
            if scan_seg_fastscan_block(idx, sc, seg, bi, blk_bytes, tenant_id, q_tbit,
                                       masks, top_m, blk_dists[..]) {
                cand_dirty = true;
            }
        }
        var di = idx.deltas[ci].head;
        while di >= 0 {
            let e = idx.delta_entries[di as i64];
            let sl = e.doc_id as i64;
            let mor = sl / MORSEL_DOCS;
            if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) && idx.doc_tenant[sl] == tenant_id &&
               idx.doc_version[sl] == e.doc_ver &&
               mor < masks.len && morsel_get(masks[mor], sl % MORSEL_DOCS) {
                let d2 = score_delta_lut(sc.fq, idx.delta_codes[e.code_off..e.code_off + cbytes], e.meta);
                if dist_topm_insert_slot(sc.cand_slots, sc.cand_ids, sc.cand_dists, sc.cand_exact, top_m,
                                         sl as! u32, search_ext_id(idx, sl), d2) {
                    cand_dirty = true;
                }
            }
            di = e.next;
        }
        if cand_dirty && pi + 1 < sc.probe_cids.len && sc.cand_slots.len >= k {
            let lim_b = min(sc.cand_slots.len, max(k, min(top_m, k * 2)));
            for bi in 0..lim_b {
                if sc.cand_exact[bi] < 0.0 {
                    let sl = sc.cand_slots[bi] as i64;
                    if !fetch_slot_vec_cold(idx, cold, store, sl, sc.fetch_buf) {
                        cold.cold_errors += 1;
                        out.clear();
                        return false;
                    }
                    sc.cand_exact[bi] = l2_sq_f32(qv, sc.fetch_buf[..]);
                }
            }
            let _ = tighten_exact_kth_bound(sc, k, lim_b, have_exact_bound, exact_kth_sq);
        }
    }
    sc.final_ids.clear();
    sc.final_dists.clear();
    for i in 0..sc.cand_slots.len {
        let exact_d2 = if sc.cand_exact[i] >= 0.0 {
            sc.cand_exact[i]
        } else {
            let sl = sc.cand_slots[i] as i64;
            if !fetch_slot_vec_cold(idx, cold, store, sl, sc.fetch_buf) {
                cold.cold_errors += 1;
                out.clear();
                return false;
            }
            l2_sq_f32(qv, sc.fetch_buf[..])
        };
        dist_topm_insert(sc.final_ids, sc.final_dists, k, sc.cand_ids[i], exact_d2);
    }
    for i in 0..sc.final_ids.len {
        out.push(SearchHit { doc_id: sc.final_ids[i], score: sc.final_dists[i] });
    }
    return false;
}

fn search_dense_gated_cold<C>(idx: const SearchIndex&, cold: SegmentedColdTier&, store: C&,
                              tenant_id: u32, query: const f32[:], masks: const MorselMask[:], mask_cnt: i64,
                              k: i64, nprobe: i64, rescore_m: i64,
                              gate: const ProbeGate&, probes_used_out: i64&,
                              out: SearchHit[>..]&) -> bool {
    var sc = SearchScratch {};
    return search_dense_gated_cold_scratch(idx, cold, store, sc, tenant_id, query, masks, mask_cnt,
                                           k, nprobe, rescore_m, gate, probes_used_out, out);
}

// ============================================================================
// 5. Native `@spec::model("gfork_search_lire")` Formal Model (+ Interleaved Split & `TEMP_LEADSTO`)
// ============================================================================

@spec::model("gfork_search_lire")
struct LireModel {
    // 2 documents (`doc 0`, `doc 1`): committed live state vs published CoW dir visibility
    doc_live:      u8[2] = [0, 0], // 0=absent, 1=live, 2=deleted
    doc_ver:       u8[2] = [0, 0], // monotonic version vector
    seg_ver:       u8[2] = [0, 0], // version stored in published segment
    delta_ver:     u8[2] = [0, 0], // version stored in hot delta
    staged_ver:    u8[2] = [0, 0], // snapshot captured when CoW split began (interleaved with concurrent ops!)
    split_pending: u8    = 0,      // 1 = CoW split staged, awaiting atomic dir flip
    vec_lsn:       u8    = 0,
    lex_lsn:       u8    = 0,
    ops_done:      u8    = 0,
    saw_mask:      u8    = 0,      // bit0=upsert, bit1=delete, bit2=split_commit, bit3=reupsert, bit4=interleaved_op
}

pure fn lire_ver_matches_live(s: const LireModel&, d: i64) -> bool {
    return s.seg_ver[d] == s.doc_ver[d] || s.delta_ver[d] == s.doc_ver[d];
}

fn ::spec_step(cur: const gfork_search::LireModel&, em: spec::Emitter<gfork_search::LireModel>&) {
    // Action 0: Upsert doc 0 (allowed EVEN while `split_pending == 1` to model concurrent CoW split!)
    if cur.ops_done < 4 && cur.doc_ver[0] < 3 {
        var nxt = cur;
        let was_del = nxt.doc_live[0] == 2;
        nxt.doc_live[0] = 1;
        nxt.doc_ver[0] += 1;
        nxt.delta_ver[0] = nxt.doc_ver[0];
        nxt.vec_lsn += 1;
        nxt.lex_lsn += 1;
        nxt.ops_done += 1;
        nxt.saw_mask |= if was_del { 8 } else { 1 };
        if cur.split_pending == 1 { nxt.saw_mask |= 16; }
        spec::emit(em, 0, nxt);
    }
    // Action 1: Upsert doc 1 (also allowed while `split_pending == 1`)
    if cur.ops_done < 4 && cur.doc_ver[1] < 2 {
        var nxt = cur;
        nxt.doc_live[1] = 1;
        nxt.doc_ver[1] += 1;
        nxt.delta_ver[1] = nxt.doc_ver[1];
        nxt.vec_lsn += 1;
        nxt.lex_lsn += 1;
        nxt.ops_done += 1;
        nxt.saw_mask |= 1;
        if cur.split_pending == 1 { nxt.saw_mask |= 16; }
        spec::emit(em, 1, nxt);
    }
    // Action 2: Delete live doc 0 (bumps `doc_ver` without mutating immutable segment — allowed during split!)
    if cur.ops_done < 4 && cur.doc_live[0] == 1 {
        var nxt = cur;
        nxt.doc_live[0] = 2;
        nxt.doc_ver[0] += 1;
        nxt.vec_lsn += 1;
        nxt.lex_lsn += 1;
        nxt.ops_done += 1;
        nxt.saw_mask |= 2;
        if cur.split_pending == 1 { nxt.saw_mask |= 16; }
        spec::emit(em, 2, nxt);
    }
    // Action 3: Begin CoW LIRE split (captures `staged_ver` snapshot while readers keep seeing old seg+delta)
    if cur.split_pending == 0 && cur.ops_done < 4 && (cur.delta_ver[0] > 0 || cur.delta_ver[1] > 0) {
        var nxt = cur;
        nxt.split_pending = 1;
        for d in 0..2 {
            nxt.staged_ver[d] = if cur.doc_live[d] == 1 { cur.doc_ver[d] } else { 0 };
        }
        spec::emit(em, 3, nxt);
    }
    // Action 4: Atomic CoW LIRE split publish (installs `staged_ver` into `seg_ver`, preserving any newer concurrent `delta_ver`!)
    if cur.split_pending == 1 {
        var nxt = cur;
        for d in 0..2 {
            nxt.seg_ver[d] = cur.staged_ver[d];
            if nxt.delta_ver[d] <= cur.staged_ver[d] {
                nxt.delta_ver[d] = 0;
            }
            nxt.staged_ver[d] = 0;
        }
        nxt.split_pending = 0;
        nxt.ops_done += 1;
        nxt.saw_mask |= 4;
        spec::emit(em, 4, nxt);
    }
    // Action 5: TerminalStutter once budget reached & no split pending
    if cur.split_pending == 0 && cur.ops_done >= 4 {
        spec::emit(em, 5, cur);
    }
}

pure fn ::spec_inv(cur: const gfork_search::LireModel&, idx: i64) -> bool {
    if idx == 0 {
        // ZeroLostCommittedDocs: every live committed doc MUST match `seg_ver` OR `delta_ver`!
        for d in 0..2 {
            if cur.doc_live[d] == 1 && !gfork_search::lire_ver_matches_live(cur, d) { return false; }
        }
        return true;
    }
    if idx == 1 {
        // Non-vacuous ZeroGhostDeletedDocs: deleted doc's bumped `doc_ver` NEVER matches `seg_ver` or `delta_ver`!
        for d in 0..2 {
            if cur.doc_live[d] == 2 && gfork_search::lire_ver_matches_live(cur, d) { return false; }
        }
        return true;
    }
    // MonotonicLsnVisibility + CoWLIREAtomicity: vector & lexical snapshots always share exact read_lsn!
    return cur.vec_lsn == cur.lex_lsn;
}

pure fn ::spec_wit(cur: const gfork_search::LireModel&, idx: i64) -> bool {
    if idx == 0 { return (cur.saw_mask & 4) != 0 && cur.doc_live[0] == 1; }
    if idx == 1 { return (cur.saw_mask & 2) != 0 && cur.doc_live[0] == 2; }
    if idx == 2 { return (cur.saw_mask & 8) != 0; }
    return (cur.saw_mask & 16) != 0 && cur.split_pending == 0;
}

pure fn ::spec_temp(cur: const gfork_search::LireModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 { return if is_q { cur.split_pending == 0 } else { cur.split_pending == 1 }; }
    return false;
}

fn verify_lire_model(rep: spec::VerifyReport&) -> bool {
    let inits: LireModel[1] = [LireModel {}];
    let actions: (const u8[:])[6] = [
        "upsert_doc0", "upsert_doc1", "delete_doc0",
        "begin_cow_split", "publish_cow_split", "terminal_stutter",
    ];
    let invs: (const u8[:])[3] = ["ZeroLostCommittedDocs", "ZeroGhostDeletedDocs", "MonotonicLsnVisibility"];
    let wits: (const u8[:])[4] = [
        "LiveAfterCowSplit", "DeletedNoGhost", "ReupsertedAfterDelete", "InterleavedOpDuringSplit",
    ];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "SplitCompletes", kind: spec::TEMP_LEADSTO },
    ];
    let opts = spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, .. };
    spec::verify_exact<LireModel>(inits[..], actions[..], invs[..], wits[..], temps[..], opts, rep);
    return rep.ok;
}

// ============================================================================
// Stage 40C: Single-LSN `WalLearner` Causal RYW Consumer (`OP_PUT` + `<1 ms` `OP_DEL` Revocation)
// ============================================================================
// Wire encoding for Search WAL values on `target_table_id`:
//   `[tenant_id: u32le, n_dims: u32le, n_terms: u32le, vec: f32le[n_dims], terms: u32le[n_terms], impacts: u16le[n_terms]]`
// Key is `doc_id: u32le` (exact 4 bytes, `doc_id <= MAX_WAL_DOC_ID` to bound dense vector arrays).
const MAX_WAL_DOC_ID: u32 = 16777216;

pure fn wal_f32_finite(v: f32) -> bool {
    return v == v && v <= 1.0e30 && v >= -1.0e30;
}

fn search_publish_lsn(idx: SearchIndex&, lsn: u64) {
    if lsn > idx.read_lsn {
        idx.read_lsn = lsn;
        let cur_d = atomic_snap_read(idx.dir_snap);
        let _ = atomic_snap_publish(idx.dir_snap, DirSnap {
            gen:          cur_d.gen + 1,
            read_lsn:     idx.read_lsn,
            num_clusters: idx.num_clusters,
            live_docs:    idx.live_docs,
        });
    }
}

fn search_encode_wal_val(tenant_id: u32, vec: const f32[:], terms: const u32[:],
                         impacts_u16: const u16[:], out: u8[>..]&) -> bool {
    if vec.len <= 0 || vec.len > MAX_SEARCH_DIM || terms.len != impacts_u16.len || terms.len > 65536 { return false; }
    for i in 0..vec.len {
        if !wal_f32_finite(vec[i]) { return false; }
    }
    out.clear();
    let hdr_bytes: i64 = 12;
    let total = hdr_bytes + vec.len * 4 + terms.len * 6;
    out.resize(total, 0);
    binary::put_u32le(out[..], 0, tenant_id);
    binary::put_u32le(out[..], 4, vec.len as! u32);
    binary::put_u32le(out[..], 8, terms.len as! u32);
    var off: i64 = 12;
    for i in 0..vec.len {
        binary::put_u32le(out[..], off, binary::bits_of_f32(vec[i]));
        off += 4;
    }
    for i in 0..terms.len {
        binary::put_u32le(out[..], off, terms[i]);
        off += 4;
    }
    for i in 0..impacts_u16.len {
        binary::put_u16le(out[..], off, impacts_u16[i]);
        off += 2;
    }
    return true;
}

fn search_apply_wal_op(idx: SearchIndex&, lex: LexicalIndex&, op: u8, table_id: u8, lsn: u64,
                       key: const u8[:], val: const u8[:], target_table_id: u8 = 2) -> bool {
    // Idempotent replay guard: already-applied `lsn <= idx.read_lsn` is a clean no-op with 0 LSN overshoot!
    if lsn > 0 && lsn <= idx.read_lsn { return true; }
    if table_id != target_table_id {
        search_publish_lsn(idx, lsn);
        return true;
    }
    if key.len != 4 { return false; }
    let doc_id = binary::u32le(key, 0);
    if doc_id > MAX_WAL_DOC_ID { return false; }
    let prev_lsn = idx.read_lsn;
    if op == 2 { // OP_DEL: `<1 ms` OIDC session / document revocation!
        if lsn > 0 { idx.read_lsn = lsn - 1; }
        let del_ok = delete_hybrid(idx, lex, doc_id);
        if !del_ok {
            idx.read_lsn = prev_lsn;
            search_publish_lsn(idx, lsn);
        }
        return true;
    }
    if op == 1 { // OP_PUT
        if val.len < 12 { return false; }
        let tenant_id = binary::u32le(val, 0);
        let n_dims = binary::u32le(val, 4) as i64;
        let n_terms = binary::u32le(val, 8) as i64;
        if n_dims <= 0 || n_dims > MAX_SEARCH_DIM || n_terms < 0 || n_terms > 65536 { return false; }
        if val.len != 12 + n_dims * 4 + n_terms * 6 { return false; }
        var vec: f32[>..] = [];
        vec.resize(n_dims, 0.0);
        var off: i64 = 12;
        for i in 0..n_dims {
            let fv = binary::f32_of_bits(binary::u32le(val, off));
            if !wal_f32_finite(fv) { return false; }
            vec[i] = fv;
            off += 4;
        }
        var terms: u32[>..] = [];
        terms.resize(n_terms, 0);
        for i in 0..n_terms {
            terms[i] = binary::u32le(val, off);
            off += 4;
        }
        var imps: u16[>..] = [];
        imps.resize(n_terms, 0);
        for i in 0..n_terms {
            imps[i] = binary::u16le(val, off);
            off += 2;
        }
        // Pre-stage `lsn - 1` so `upsert_doc` publishes `DirSnap { read_lsn: lsn }` atomically in ONE shot!
        if lsn > 0 { idx.read_lsn = lsn - 1; }
        if !upsert_hybrid(idx, lex, doc_id, tenant_id, vec[..], terms[..], imps[..]) {
            idx.read_lsn = prev_lsn;
            return false;
        }
        return true;
    }
    return false;
}

// ============================================================================
// Stage 43C: Built-In Tokenizer / Auto-BM25, Cosine & Dot Metrics,
// `compact_lexical_index`, `merge_cluster_cow`, & BLAKE3 Snapshot Save/Load!
// ============================================================================

pure fn ascii_lower_alnum(b: u8) -> u8 {
    if b >= 'A' && b <= 'Z' { return b + 32; }
    if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' { return b; }
    return 0;
}

// Built-in zero-dependency ASCII/UTF-8 lowercase tokenizer with O(1) term-frequency dedup + SWAR hashing!
fn lex_tokenize(text: const u8[:], out_terms: u32[>..]&, out_tfs: u32[>..]&) -> i64 {
    out_terms.clear();
    out_tfs.clear();
    var total_toks: i64 = 0;
    var i: i64 = 0;
    // Fast 0-alloc 64-slot open-addressed stack table for <=32 unique terms; spills to O(1) dictionary above 32.
    var stk_k: u32[64] = [0; 64];
    var stk_v: i32[64] = [-1; 64];
    var big_map: dictionary<u32, i64> = dictionary<u32, i64> {};
    var use_big = false;
    while i < text.len {
        while i < text.len && ascii_lower_alnum(text[i]) == 0 { i += 1; }
        if i >= text.len { break; }
        let start = i;
        while i < text.len && ascii_lower_alnum(text[i]) != 0 { i += 1; }
        let h = swar::hash_ascii_lower(text[start..i]);
        let tid: u32 = ((h ^ (h >> 32)) as! u32) | 1;
        total_toks += 1;
        if !use_big {
            var sl = ((tid as i64) * 2654435761) & 63;
            var found = false;
            for _ in 0..64 {
                if stk_v[sl] < 0 { break; }
                if stk_k[sl] == tid {
                    out_tfs[stk_v[sl] as i64] += 1;
                    found = true;
                    break;
                }
                sl = (sl + 1) & 63;
            }
            if !found {
                let idx = out_terms.len;
                out_terms.push(tid);
                out_tfs.push(1);
                if idx < 32 {
                    stk_k[sl] = tid;
                    stk_v[sl] = idx as! i32;
                } else {
                    use_big = true;
                    for k in 0..out_terms.len { big_map.insert(out_terms[k], k); }
                }
            }
        } else {
            let ex = big_map.get(tid);
            if ex != null {
                out_tfs[ex] += 1;
            } else {
                let idx = out_terms.len;
                out_terms.push(tid);
                out_tfs.push(1);
                big_map.insert(tid, idx);
            }
        }
    }
    return total_toks;
}

// Tokenizes `text`, updates per-tenant length stats & doc version, computes quantized `u16` BM25 impacts,
// and indexes into `LexicalIndex`!
fn lex_index_text(lex: LexicalIndex&, doc_id: u32, tenant_id: u32, text: const u8[:],
                  preferred_slot: i64 = -1) -> i64 {
    var terms: u32[>..] = [];
    var tfs: u32[>..] = [];
    let dl = lex_tokenize(text, terms, tfs);
    let sl = lex_ensure_slot(lex, doc_id, preferred_slot);
    if sl < 0 { return 0; }
    if live_bm_get(lex.doc_lex_live[..], sl) {
        let old_ti = lex_find_tenant(lex, lex.doc_lex_tenant[sl]);
        if lex.tenant_stats[old_ti].doc_count > 0 { lex.tenant_stats[old_ti].doc_count -= 1; }
        if lex.tenant_stats[old_ti].total_len >= lex.doc_lex_len[sl] {
            lex.tenant_stats[old_ti].total_len -= lex.doc_lex_len[sl];
        }
        lex.doc_lex_ver[sl] += 1;
    }
    let dl_u32 = min(dl, 0x7FFFFFFF) as! u32;
    live_bm_set(lex.doc_lex_live, sl);
    lex.doc_lex_tenant[sl] = tenant_id;
    lex.doc_lex_len[sl] = dl_u32;
    let ti = lex_find_tenant(lex, tenant_id);
    lex.tenant_stats[ti].doc_count += 1;
    lex.tenant_stats[ti].total_len += dl_u32;
    if dl == 0 { return 0; }
    let tn = lex.tenant_stats[ti].doc_count;
    let tlen = lex.tenant_stats[ti].total_len;
    for j in 0..terms.len {
        // Compute live document frequency `df` for `(tenant_id, terms[j])` so rare terms score higher!
        var df: u64 = 1;
        let li = lex_find_list(lex, tenant_id, terms[j]);
        if li >= 0 {
            var bi = lex.lists[li].head_blk;
            while bi >= 0 {
                var pi = lex.blocks[bi].head_p;
                while pi >= 0 {
                    let p = lex.postings[pi];
                    let psl = p.doc_id as i64;
                    if psl >= 0 && psl < lex.slot_to_ext.len && live_bm_get(lex.doc_lex_live[..], psl) && lex.doc_lex_ver[psl] == p.ver {
                        df += 1;
                    }
                    pi = p.next;
                }
                bi = lex.blocks[bi].next_blk;
            }
        }
        let imp_f = bm25_impact(tfs[j], dl_u32, min(df, tn), tn, tlen);
        let imp_u16 = quantize_impact_u16(imp_f, 1000.0);
        lex_add_posting_slot(lex, tenant_id, sl, terms[j], imp_u16);
    }
    return terms.len;
}

// Tokenizes `query_text` and runs exact WAND/BMW lexical search over `LexicalIndex`!
fn lex_search_text(lex: const LexicalIndex&, tenant_id: u32, query_text: const u8[:],
                   masks: const MorselMask[:], k: i64, out_hits: LexHit[>..]&) -> i64 {
    var q_terms: u32[>..] = [];
    var q_tfs: u32[>..] = [];
    let _ = lex_tokenize(query_text, q_terms, q_tfs);
    if q_terms.len == 0 { out_hits.clear(); return 0; }
    var q_w: u16[>..] = [];
    for j in 0..q_terms.len { q_w.push(min(65535, q_tfs[j]) as! u16); }
    let _, _ = search_bmw_u16(lex, tenant_id, q_terms[..], q_w[..], masks, k, out_hits);
    return out_hits.len;
}

// Reclaims deleted & stale-version postings from `LexicalIndex`, rebuilding tight `block_max_u16` blocks!
fn compact_lexical_index(lex: LexicalIndex&) -> i64 {
    let old_n = lex.postings.len;
    if old_n == 0 { return 0; }
    var keep_t: u32[>..] = [];
    var keep_term: u32[>..] = [];
    var keep_sl: i64[>..] = [];
    var keep_imp: u16[>..] = [];
    for li in 0..lex.lists.len {
        let lst = lex.lists[li];
        var bi = lst.head_blk;
        while bi >= 0 {
            let blk = lex.blocks[bi];
            var pi = blk.head_p;
            while pi >= 0 {
                let p = lex.postings[pi];
                let sl = p.doc_id as i64;
                if sl >= 0 && sl < lex.slot_to_ext.len && live_bm_get(lex.doc_lex_live[..], sl) &&
                   lex.doc_lex_ver[sl] == p.ver && lex.doc_lex_tenant[sl] == lst.tenant_id {
                    keep_t.push(lst.tenant_id);
                    keep_term.push(lst.term_id);
                    keep_sl.push(sl);
                    keep_imp.push(p.impact_u16);
                }
                pi = p.next;
            }
            bi = blk.next_blk;
        }
    }
    lex.lists.clear();
    lex.blocks.clear();
    lex.postings.clear();
    lex.ht_keys.clear();
    lex.ht_vals.clear();
    for i in 0..keep_sl.len {
        lex_add_posting_slot(lex, keep_t[i], keep_sl[i], keep_term[i], keep_imp[i]);
    }
    return max(0, old_n - lex.postings.len);
}

// ---- Cosine & Dot-Product Similarity Metrics ----

fn search_set_metric(idx: SearchIndex&, metric: SearchMetric) {
    idx.metric = metric;
}

fn dot_f32(a: const f32[:], b: const f32[:]) -> f32 {
    return vsimd::dot_f32(a, b);
}

simd fn scale_f32_simd(src: const f32[:], dst: f32[:], inv: f32) {
    let n = dst.len;
    let vi = vsimd::splat_f32x8(inv);
    var i: i64 = 0;
    while i + 8 <= n {
        vsimd::store_f32x8(dst, i, vsimd::load_f32x8(src, i) * vi);
        i += 8;
    }
    while i < n { dst[i] = src[i] * inv; i += 1; }
}

fn normalize_vec_l2(src: const f32[:], dst: f32[>..]&) {
    dst.clear();
    dst.resize(src.len, 0.0);
    let nsq = vsimd::norm_sq_f32(src) as f64;
    if !(nsq > 1e-24) { return; }
    let inv = (1.0 / sqrt(nsq)) as f32;
    scale_f32_simd(src, dst[..], inv);
}

// Upsert & search helpers honoring `idx.metric` (`L2`, `Cosine` unit-normalized, `Dot` MIPS)!
fn upsert_doc_metric(idx: SearchIndex&, doc_id: u32, tenant_id: u32, vec: const f32[:]) -> bool {
    if idx.metric == SearchMetric.Cosine {
        var norm: f32[>..] = [];
        normalize_vec_l2(vec, norm);
        return upsert_doc(idx, doc_id, tenant_id, norm[..]);
    }
    return upsert_doc(idx, doc_id, tenant_id, vec);
}

// Ordering comparator for MIPS clusters: non-finite/invalid `ub` FIRST (never skipped!), then `ub` DESC, then `cid` ASC.
pure inline fn dot_cluster_better(oka: u8, uba: f64, ca: i64, okb: u8, ubb: f64, cb: i64) -> bool {
    if oka != okb { return oka == 0; }
    if oka == 0 { return ca < cb; }
    return uba > ubb || (uba == ubb && ca < cb);
}

fn dot_sort_clusters_ub_desc(order: i64[:], ub_ok: const u8[:], ubs: const f64[:]) {
    let n = order.len;
    if n <= 1 { return; }
    // Max-heap with WORST element at root -> extracting from end leaves DESC exact `ub` order in O(nc log nc)!
    var start = (n >> 1) - 1;
    while start >= 0 {
        var root = start;
        while root * 2 + 1 < n {
            var ch = root * 2 + 1;
            let rc = order[root];
            var cc = order[ch];
            if ch + 1 < n {
                let c2 = order[ch + 1];
                if dot_cluster_better(ub_ok[cc], ubs[cc], cc, ub_ok[c2], ubs[c2], c2) {
                    ch += 1;
                    cc = c2;
                }
            }
            if dot_cluster_better(ub_ok[rc], ubs[rc], rc, ub_ok[cc], ubs[cc], cc) {
                order[root] = cc;
                order[ch] = rc;
                root = ch;
            } else { break; }
        }
        start -= 1;
    }
    var end = n - 1;
    while end > 0 {
        let tmp = order[end]; order[end] = order[0]; order[0] = tmp;
        var root: i64 = 0;
        while root * 2 + 1 < end {
            var ch = root * 2 + 1;
            let rc = order[root];
            var cc = order[ch];
            if ch + 1 < end {
                let c2 = order[ch + 1];
                if dot_cluster_better(ub_ok[cc], ubs[cc], cc, ub_ok[c2], ubs[c2], c2) {
                    ch += 1;
                    cc = c2;
                }
            }
            if dot_cluster_better(ub_ok[rc], ubs[rc], rc, ub_ok[cc], ubs[cc], cc) {
                order[root] = cc;
                order[ch] = rc;
                root = ch;
            } else { break; }
        }
        end -= 1;
    }
}

fn search_dense_metric_scratch(idx: const SearchIndex&, sc: SearchScratch&, tenant_id: u32,
                               query: const f32[:], masks: const MorselMask[:], mask_cnt: i64,
                               k: i64, nprobe: i64, rescore_m: i64,
                               out: SearchHit[>..]&) -> bool {
    out.clear();
    sc.last_sphere_pruned = 0;
    sc.last_shell_pruned = 0;
    sc.last_warm_seeded = 0;
    if k <= 0 || mask_cnt <= 0 { return false; }
    if idx.metric == SearchMetric.L2 {
        var pu: i64 = 0;
        let no_gate = ProbeGate {};
        return search_dense_gated_scratch(idx, sc, tenant_id, query, masks, mask_cnt,
                                          k, nprobe, rescore_m, no_gate, pu, out);
    }
    if idx.metric == SearchMetric.Cosine {
        var qn: f32[>..] = [];
        normalize_vec_l2(query, qn);
        var pu: i64 = 0;
        let no_gate = ProbeGate {};
        let byp = search_dense_gated_scratch(idx, sc, tenant_id, qn[..], masks, mask_cnt,
                                             k, nprobe, rescore_m, no_gate, pu, out);
        // Convert squared Euclidean distance on unit sphere (`2*(1 - cos)`) to exact cosine similarity!
        for i in 0..out.len { out[i].score = 1.0 - 0.5 * out[i].score; }
        return byp;
    }
    // `SearchMetric.Dot`: exact inner-product scoring across masked live tenant slots (requires raw vecs!).
    if idx.raw_evicted { return false; }
    let dim = idx.dim;
    if sc.q_pad.len != dim { sc.q_pad.resize(dim, 0.0); }
    for j in 0..dim { sc.q_pad[j] = 0.0; }
    let cp = min(query.len, idx.user_dim);
    for j in 0..cp { sc.q_pad[j] = query[j]; }
    let qpad: const f32[:] = sc.q_pad[..];
    sc.final_ids.clear();
    sc.final_dists.clear();

    // Stage 54B (`54B-SEARCH-DOT-PRUNE-TSEARCH-REUSE`): Z3-proved `sphere_prune_dot` MIPS cluster pruning!
    // Accumulates `q_nsq` in `f64` (zero `f32` underflow on tiny `<=1e-23` queries!), sorts clusters DESC
    // by exact `ub` (NEVER `q_dot_c`!), reuses `sc.{dot_ubs,dot_ub_ok,probe_cids}` (0 heap allocs/query),
    // scans Layer 1 `segs[ci]` + Layer 2 `deltas[ci]` with full guards, and early-breaks once `ub < kth_dot`!
    var q_nsq: f64 = 0.0;
    for j in 0..dim {
        let qj: f64 = qpad[j];
        q_nsq += qj * qj;
    }
    let q_norm_ok = q_nsq >= 0.0 && q_nsq - q_nsq == 0.0;
    let nc = idx.num_clusters;
    let has_indexed_vecs = idx.live_seg_vecs > 0 || idx.live_delta_entries > 0;
    if nc > 1 && q_norm_ok && has_indexed_vecs && !morsel_is_selective_lt2pct(idx.live_docs, mask_cnt) {
        let q_norm = sqrt(q_nsq) as f32;
        if sc.dot_ubs.len != nc { sc.dot_ubs.resize(nc, 0.0); }
        if sc.dot_ub_ok.len != nc { sc.dot_ub_ok.resize(nc, 0); }
        if sc.probe_cids.len != nc { sc.probe_cids.resize(nc, 0); }
        for ci in 0..nc {
            let qdc = dot_f32(qpad, idx.centroids[ci * dim..(ci + 1) * dim]);
            let rm = cluster_r_max(idx, ci);
            let ub, ok = sphere_dot_ub_f64(qdc, q_norm, rm);
            sc.dot_ubs[ci] = ub;
            sc.dot_ub_ok[ci] = if ok { 1 } else { 0 };
            sc.probe_cids[ci] = ci;
        }
        dot_sort_clusters_ub_desc(sc.probe_cids[..], sc.dot_ub_ok[..], sc.dot_ubs[..]);
        let q_tbit = tenant_bloom_bit(tenant_id);

        for oi in 0..nc {
            let ci = sc.probe_cids[oi];
            if sc.dot_ub_ok[ci] != 0 && sc.final_ids.len >= k {
                let kth_dot = -sc.final_dists[k - 1];
                if sc.dot_ubs[ci] < kth_dot &&
                   sphere_prune_dot(dot_f32(qpad, idx.centroids[ci * dim..(ci + 1) * dim]),
                                    q_norm, cluster_r_max(idx, ci), kth_dot) {
                    sc.last_sphere_pruned += nc - oi;
                    break;
                }
            }
            // Scan Layer 1 immutable CoW segment `segs[ci]` with 64-bit tenant Bloom block skip.
            let seg = idx.segs[ci];
            let seg_n = seg.n_vecs;
            let n_blks = (seg_n + FASTSCAN_GROUP_SZ - 1) / FASTSCAN_GROUP_SZ;
            for bi in 0..n_blks {
                if seg.blk_off + bi < idx.seg_blk_tmask.len &&
                   (idx.seg_blk_tmask[seg.blk_off + bi] & q_tbit) == 0 {
                    continue;
                }
                let lane_base = bi * FASTSCAN_GROUP_SZ;
                let lane_end = min(seg_n, lane_base + FASTSCAN_GROUP_SZ);
                for off in lane_base..lane_end {
                    let m_idx = seg.meta_off + off;
                    let sl = idx.seg_metas[m_idx].doc_id as i64;
                    let mor = sl / MORSEL_DOCS;
                    if sl >= 0 && sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) &&
                       idx.doc_tenant[sl] == tenant_id && idx.doc_version[sl] == idx.seg_vers[m_idx] &&
                       mor < masks.len && morsel_get(masks[mor], sl % MORSEL_DOCS) {
                        let dp = dot_f32(qpad, idx.raw_vecs[sl * dim..(sl + 1) * dim]);
                        dist_topm_insert(sc.final_ids, sc.final_dists, k, search_ext_id(idx, sl), -dp);
                    }
                }
            }
            // Scan Layer 2 bounded hot delta chain `deltas[ci]`.
            var di = idx.deltas[ci].head;
            while di >= 0 {
                let e = idx.delta_entries[di as i64];
                let sl = e.doc_id as i64;
                let mor = sl / MORSEL_DOCS;
                if sl >= 0 && sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) &&
                   idx.doc_tenant[sl] == tenant_id && idx.doc_version[sl] == e.doc_ver &&
                   mor < masks.len && morsel_get(masks[mor], sl % MORSEL_DOCS) {
                    let dp = dot_f32(qpad, idx.raw_vecs[sl * dim..(sl + 1) * dim]);
                    dist_topm_insert(sc.final_ids, sc.final_dists, k, search_ext_id(idx, sl), -dp);
                }
                di = e.next;
            }
        }
        for i in 0..sc.final_ids.len {
            out.push(SearchHit { doc_id: sc.final_ids[i], score: -sc.final_dists[i] });
        }
        return true;
    }

    // Fallback exact masked scan (`num_clusters <= 1`, non-finite `q_norm`, or `<2%` selective mask).
    for m in 0..masks.len {
        let base = m * MORSEL_DOCS;
        let mlen = masks[m].len;
        let nw = (mlen + 63) / 64;
        for w in 0..nw {
            var word = masks[m].words[w];
            while word != 0 {
                let bit = ctz(word);
                word &= word - 1;
                let off = w * 64 + bit;
                if off >= mlen { break; }
                let sl = base + off;
                if sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) && idx.doc_tenant[sl] == tenant_id {
                    let dp = dot_f32(qpad, idx.raw_vecs[sl * dim..(sl + 1) * dim]);
                    dist_topm_insert(sc.final_ids, sc.final_dists, k, search_ext_id(idx, sl), -dp);
                }
            }
        }
    }
    for i in 0..sc.final_ids.len {
        out.push(SearchHit { doc_id: sc.final_ids[i], score: -sc.final_dists[i] });
    }
    return true;
}

fn search_dense_metric(idx: const SearchIndex&, tenant_id: u32, query: const f32[:],
                       masks: const MorselMask[:], mask_cnt: i64,
                       k: i64, nprobe: i64, rescore_m: i64,
                       out: SearchHit[>..]&) -> bool {
    var sc = SearchScratch {};
    return search_dense_metric_scratch(idx, sc, tenant_id, query, masks, mask_cnt, k, nprobe, rescore_m, out);
}

// CoW Cluster Merge (`merge_cluster_cow`): merges sparse cluster `src_cid` into `dst_cid` and
// swap-removes `src_cid` from the centroid directory so future upserts/probes never hit a dead cluster!
fn merge_cluster_cow(idx: SearchIndex&, dst_cid: i64, src_cid: i64) -> bool {
    if idx.raw_evicted || dst_cid < 0 || src_cid < 0 || dst_cid == src_cid ||
       dst_cid >= idx.num_clusters || src_cid >= idx.num_clusters {
        return false;
    }
    let dim = idx.dim;
    var members: i64[>..] = [];
    for sl in 0..idx.slot_to_ext.len {
        if live_bm_get(idx.doc_live[..], sl) && (idx.doc_cluster[sl] == dst_cid || idx.doc_cluster[sl] == src_cid) {
            members.push(sl);
        }
    }
    if members.len > 0 {
        for k in 0..dim { idx.centroids[dst_cid * dim + k] = 0.0; }
        for sl in members {
            for k in 0..dim { idx.centroids[dst_cid * dim + k] += idx.raw_vecs[sl * dim + k]; }
        }
        let inv = 1.0 / (members.len as f32);
        for k in 0..dim { idx.centroids[dst_cid * dim + k] *= inv; }
        search_update_rot_centroid(idx, dst_cid);
    }
    idx.live_delta_entries -= idx.deltas[dst_cid].count + idx.deltas[src_cid].count;
    idx.deltas[dst_cid] = ClusterDelta {};
    idx.deltas[src_cid] = ClusterDelta {};
    idx.live_seg_vecs -= idx.segs[dst_cid].n_vecs + idx.segs[src_cid].n_vecs;
    idx.segs[dst_cid] = ClusterSeg { cluster_id: dst_cid as! i32, seg_gen: idx.segs[dst_cid].seg_gen + 1, .. };
    idx.segs[src_cid] = ClusterSeg { cluster_id: src_cid as! i32, seg_gen: idx.segs[src_cid].seg_gen + 1, .. };
    for sl in members {
        idx.doc_version[sl] += 1;
        idx.doc_cluster[sl] = dst_cid as! i32;
        let meta = encode_rabitq1(idx.raw_vecs[sl * dim..(sl + 1) * dim],
                                  idx.centroids[dst_cid * dim..(dst_cid + 1) * dim],
                                  idx.rot_seed, sl as! u32, idx.scratch_code[..], idx.scratch_rot[..]);
        push_delta_entry(idx, dst_cid, sl as! u32, idx.doc_version[sl], meta, idx.scratch_code[..]);
    }
    let ok_c = compact_cluster_cow(idx, dst_cid);
    // Swap-remove `src_cid` with `last_cid` so `num_clusters` shrinks cleanly & `src_cid` never attracts routes!
    let last_cid = idx.num_clusters - 1;
    if src_cid != last_cid {
        for k in 0..dim {
            idx.centroids[src_cid * dim + k] = idx.centroids[last_cid * dim + k];
            idx.rot_centroids[src_cid * dim + k] = idx.rot_centroids[last_cid * dim + k];
        }
        idx.segs[src_cid] = idx.segs[last_cid];
        idx.segs[src_cid].cluster_id = src_cid as! i32;
        idx.deltas[src_cid] = idx.deltas[last_cid];
        for sl in 0..idx.slot_to_ext.len {
            if live_bm_get(idx.doc_live[..], sl) && idx.doc_cluster[sl] == last_cid {
                idx.doc_cluster[sl] = src_cid as! i32;
            }
        }
    }
    idx.num_clusters -= 1;
    idx.centroids.resize(idx.num_clusters * dim, 0.0);
    idx.rot_centroids.resize(idx.num_clusters * dim, 0.0);
    let _ = idx.segs.pop();
    let _ = idx.deltas.pop();
    let cur_d = atomic_snap_read(idx.dir_snap);
    let _ = atomic_snap_publish(idx.dir_snap, DirSnap {
        gen:          cur_d.gen + 1,
        read_lsn:     idx.read_lsn,
        num_clusters: idx.num_clusters,
        live_docs:    idx.live_docs,
    });
    return ok_c;
}

// ---- Versioned BLAKE3-Checksummed Index Snapshot Save / Load ----
const SEARCH_SNAP_MAGIC: u32 = 0x504E5347; // "GSNP"
const SEARCH_SNAP_HDR:   i64 = 40; // [magic:4][ver:4][user_dim:4][metric:4][rot_seed:8][n_clust:4][n_live:4][read_lsn:8]

fn search_save_snapshot(idx: const SearchIndex&, out: u8[>..]&) -> bool {
    out.clear();
    if idx.user_dim <= 0 || idx.num_clusters <= 0 { return false; }
    var live_slots: i64[>..] = [];
    for sl in 0..idx.slot_to_ext.len { if live_bm_get(idx.doc_live[..], sl) { live_slots.push(sl); } }
    let udim = idx.user_dim;
    let dim = idx.dim;
    let met_u: u32 = match idx.metric { .L2 => 0, .Cosine => 1, .Dot => 2 };
    // Version 2 when `raw_evicted == true`: persists packed `SQ16` (if enabled) + centroids + metadata!
    let ver: u32 = if idx.raw_evicted { 2 } else { 1 };
    out.resize(SEARCH_SNAP_HDR, 0);
    binary::put_u32le(out[..], 0, SEARCH_SNAP_MAGIC);
    binary::put_u32le(out[..], 4, ver);
    binary::put_u32le(out[..], 8, udim as! u32);
    binary::put_u32le(out[..], 12, met_u);
    binary::put_u64le(out[..], 16, idx.rot_seed);
    binary::put_u32le(out[..], 24, idx.num_clusters as! u32);
    binary::put_u32le(out[..], 28, live_slots.len as! u32);
    binary::put_u64le(out[..], 32, idx.read_lsn);
    out.append(bytes_of(idx.centroids[0..(idx.num_clusters * dim)]));
    var rec_hdr: u8[8] = [0; 8];
    if ver == 1 {
        for sl in live_slots {
            binary::put_u32le(rec_hdr[..], 0, search_ext_id(idx, sl));
            binary::put_u32le(rec_hdr[..], 4, idx.doc_tenant[sl]);
            out.append(rec_hdr[..]);
            out.append(bytes_of(idx.raw_vecs[sl * dim..sl * dim + udim]));
        }
    } else {
        // v2 evicted-raw snapshot: `[has_sq16:1]` + per live doc `[eid:4][tid:4][reconstructed_f32:udim*4]`!
        let has_sq16: u8 = if idx.sq16_enabled { 1 } else { 0 };
        out.push(has_sq16);
        var vbuf: f32[>..] = [];
        vbuf.resize(udim, 0.0);
        for sl in live_slots {
            binary::put_u32le(rec_hdr[..], 0, search_ext_id(idx, sl));
            binary::put_u32le(rec_hdr[..], 4, idx.doc_tenant[sl]);
            out.append(rec_hdr[..]);
            if idx.sq16_enabled && (sl + 1) * dim <= idx.doc_i16.len {
                let sc = idx.doc_i16_scale[sl];
                for j in 0..udim { vbuf[j] = idx.doc_i16[sl * dim + j] * sc; }
            } else {
                let cid = max(0, min(idx.num_clusters - 1, idx.doc_cluster[sl]));
                for j in 0..udim { vbuf[j] = idx.centroids[cid * dim + j]; }
            }
            out.append(bytes_of(vbuf[0..udim]));
        }
    }
    let body_len = out.len;
    let dig = blake3::hash(out[0..body_len]);
    out.append(dig[..]);
    return true;
}

fn search_load_snapshot(idx: SearchIndex&, buf: const u8[:]) -> bool {
    if buf.len < SEARCH_SNAP_HDR + 32 { return false; }
    let body_len = buf.len - 32;
    let got_d = blake3::hash(buf[0..body_len]);
    var want_d: u8[32] = [0; 32];
    for i in 0..32 { want_d[i] = buf[body_len + i]; }
    if !blake3::digest_eq(got_d, want_d) { return false; }
    let ver = binary::u32le(buf, 4);
    if binary::u32le(buf, 0) != SEARCH_SNAP_MAGIC || (ver != 1 && ver != 2) { return false; }
    let udim = binary::u32le(buf, 8) as i64;
    let met_u = binary::u32le(buf, 12);
    let seed = binary::u64le(buf, 16);
    let nc = binary::u32le(buf, 24) as i64;
    let n_live = binary::u32le(buf, 28) as i64;
    let r_lsn = binary::u64le(buf, 32);
    if udim <= 0 || udim > MAX_SEARCH_DIM || nc <= 0 || n_live < 0 || met_u > 2 { return false; }
    let pdim = ((udim + 63) / 64) * 64;
    let extra = if ver == 2 { 1 } else { 0 };
    if SEARCH_SNAP_HDR + nc * pdim * 4 + extra + n_live * (8 + udim * 4) != body_len { return false; }
    var cents: f32[>..] = [];
    cents.resize(nc * udim, 0.0);
    var pos = SEARCH_SNAP_HDR;
    for ci in 0..nc {
        for j in 0..pdim {
            let fv = binary::f32_of_bits(binary::u32le(buf, pos));
            pos += 4;
            if j < udim { cents[ci * udim + j] = fv; }
        }
    }
    if !search_init(idx, udim, cents[..], seed) { return false; }
    idx.metric = if met_u == 1 { SearchMetric.Cosine } else if met_u == 2 { SearchMetric.Dot } else { SearchMetric.L2 };
    var want_sq16 = false;
    if ver == 2 {
        want_sq16 = buf[pos] != 0;
        pos += 1;
        if want_sq16 { idx.sq16_enabled = true; }
    }
    var vbuf: f32[>..] = [];
    vbuf.resize(udim, 0.0);
    for _ in 0..n_live {
        let eid = binary::u32le(buf, pos); pos += 4;
        let tid = binary::u32le(buf, pos); pos += 4;
        for j in 0..udim {
            vbuf[j] = binary::f32_of_bits(binary::u32le(buf, pos));
            pos += 4;
        }
        if !upsert_doc(idx, eid, tid, vbuf[..]) { return false; }
    }
    if ver == 2 {
        idx.raw_vecs.clear();
        idx.raw_evicted = true;
    }
    search_publish_lsn(idx, r_lsn);
    return true;
}

// Phase 48B: Per-Tenant Weighted DRR query-wave scheduler over `GforkSearch`.
// Accepts `VerifiedViewer.tenant_id` (`u64`); fast-paths directly when `tenant_id == 0` (`0.0%` tax!).
// Interleaves multi-tenant dense search waves in fair DRR order so a 100x noisy-neighbor storm
// cannot starve victim tenants' p99.9 latency.
fn search_dense_wave_drr(idx: const SearchIndex&, tenant_ids: const u64[:],
                         queries_flat: const f32[:], masks: const MorselMask[:], mask_cnts: const i64[:],
                         k: i64, nprobe: i64, rescore_m: i64, gate: const ProbeGate&,
                         sched: ilp::DrrScheduler&,
                         out_hits: SearchHit[>..]&, out_offs: i64[>..]&, out_lens: i64[>..]&,
                         out_order: i64[>..]&, lat_ns_out: i64[>..]&) -> bool {
    out_hits.clear();
    out_offs.clear();
    out_lens.clear();
    out_order.clear();
    lat_ns_out.clear();
    let nq = tenant_ids.len;
    let qdim = idx.user_dim;
    if qdim <= 0 || queries_flat.len != nq * qdim || mask_cnts.len != nq { return false; }
    if nq == 0 { return true; }

    var any_mt = false;
    for i in 0..nq {
        if tenant_ids[i] != 0 { any_mt = true; break; }
    }
    var costs: i64[>..] = [];
    let q_cost = max(1, nprobe * 64 + rescore_m);
    if any_mt {
        costs.resize(nq, q_cost);
        if !ilp::drr_order_wave(sched, tenant_ids, costs[..], out_order) { return false; }
    } else {
        out_order.resize(nq, 0);
        for i in 0..nq { out_order[i] = i; }
    }

    out_offs.resize(nq, 0);
    out_lens.resize(nq, 0);
    lat_ns_out.resize(nq, 0);
    var sc = SearchScratch {};
    var qhits: SearchHit[>..] = [];
    let clk = time::system_clock();
    let t0 = time::clock_mono(clk);
    for step in 0..out_order.len {
        let qi = out_order[step];
        let qv = queries_flat[qi * qdim..(qi + 1) * qdim];
        var probes_used: i64 = 0;
        let _ = search_dense_gated_scratch(idx, sc, tenant_ids[qi] as! u32, qv,
                                           masks, mask_cnts[qi], k, nprobe, rescore_m,
                                           gate, probes_used, qhits);
        out_offs[qi] = out_hits.len;
        out_lens[qi] = qhits.len;
        for h in qhits { out_hits.push(h); }
        lat_ns_out[qi] = time::mono_diff(time::clock_mono(clk), t0).ns;
    }
    return true;
}

// Stage 50C (`CP-194b` Orphaned Diamond #2): Succinct Elias-Fano compressed postings list export (`~9x` RAM cut)
// for a live `(tenant_id, term_id)` lexical posting list, preserving sorted monotonic `doc_id` order + `ef_next_geq`!
fn lex_compress_postings_ef(lex: const LexicalIndex&, tenant_id: u32, term_id: u32,
                            out_ef: gfork_pack::EliasFano&) -> i64, bool {
    let li = lex_find_list(lex, tenant_id, term_id);
    if li < 0 { return 0, false; }
    var doc_ids: u64[>..] = [];
    var bi = lex.lists[li].head_blk;
    while bi >= 0 {
        var pi = lex.blocks[bi].head_p;
        while pi >= 0 {
            let p = lex.postings[pi];
            let psl = p.doc_id as i64;
            if psl >= 0 && psl < lex.slot_to_ext.len && live_bm_get(lex.doc_lex_live[..], psl) &&
               lex.doc_lex_ver[psl] == p.ver && lex.doc_lex_tenant[psl] == tenant_id {
                doc_ids.push(lex.slot_to_ext[psl]);
            }
            pi = p.next;
        }
        bi = lex.blocks[bi].next_blk;
    }
    if doc_ids.len == 0 { return 0, false; }
    sort_simd::sort_u64(doc_ids[..]);
    var wr: i64 = 1;
    for i in 1..doc_ids.len {
        if doc_ids[i] != doc_ids[wr - 1] {
            doc_ids[wr] = doc_ids[i];
            wr += 1;
        }
    }
    doc_ids.resize(wr, 0);
    if !gfork_pack::ef_build(doc_ids[..], out_ef) { return 0, false; }
    return wr, true;
}

// ============================================================================
// Stage 52B (`CP-207a`, `B1`/`C2`): Durable `LexicalIndex` Snapshot + WAL Replay,
// MIPS `Dot` 1-Dim L2 Augmentation, 32-Vec `PAC` Block Filter (`keep==0` / `pop==1`,
// NO `Pop4Bypass`!), & 1-Call `search_hybrid_text`!
// ============================================================================

const LEX_SNAP_MAGIC: u32 = 0x504E584C; // "LXNP"

// BLAKE3-checksummed `LexicalIndex` snapshot (persists live postings, doc_len, tenant_stats for post-`SIGKILL` parity!).
fn lex_save_snapshot(lex: const LexicalIndex&, out: u8[>..]&) -> bool {
    out.clear();
    binary::write_u32le(out, LEX_SNAP_MAGIC);
    binary::write_u32le(out, 1);
    // Collect all live `(ext_id, tenant_id, doc_len)` and live `(tenant_id, term_id, ext_id, impact_u16)` postings.
    var live_slots: i64[>..] = [];
    for sl in 0..lex.slot_to_ext.len { if live_bm_get(lex.doc_lex_live[..], sl) { live_slots.push(sl); } }
    binary::write_u32le(out, live_slots.len as! u32);
    for sl in live_slots {
        binary::write_u32le(out, lex_ext_id(lex, sl));
        binary::write_u32le(out, lex.doc_lex_tenant[sl]);
        binary::write_u32le(out, lex.doc_lex_len[sl]);
    }
    let cnt_off = out.len;
    binary::write_u32le(out, 0);
    var np: u32 = 0;
    for li in 0..lex.lists.len {
        let lst = lex.lists[li];
        var bi = lst.head_blk;
        while bi >= 0 {
            var pi = lex.blocks[bi].head_p;
            while pi >= 0 {
                let p = lex.postings[pi];
                let psl = p.doc_id as i64;
                if psl >= 0 && psl < lex.slot_to_ext.len && live_bm_get(lex.doc_lex_live[..], psl) &&
                   lex.doc_lex_ver[psl] == p.ver && lex.doc_lex_tenant[psl] == lst.tenant_id {
                    binary::write_u32le(out, lst.tenant_id);
                    binary::write_u32le(out, lst.term_id);
                    binary::write_u32le(out, lex_ext_id(lex, psl));
                    binary::write_u16le(out, p.impact_u16);
                    np += 1;
                }
                pi = p.next;
            }
            bi = lex.blocks[bi].next_blk;
        }
    }
    binary::put_u32le(out[..], cnt_off, np);
    let dig = blake3::hash(out[..]);
    out.append(dig[..]);
    return true;
}

fn lex_load_snapshot(lex: LexicalIndex&, buf: const u8[:]) -> bool {
    if buf.len < 16 + 32 { return false; }
    let body_len = buf.len - 32;
    let got_d = blake3::hash(buf[0..body_len]);
    var want_d: u8[32] = [0; 32];
    for i in 0..32 { want_d[i] = buf[body_len + i]; }
    if !blake3::digest_eq(got_d, want_d) { return false; }
    if binary::u32le(buf, 0) != LEX_SNAP_MAGIC || binary::u32le(buf, 4) != 1 { return false; }
    let n_docs = binary::u32le(buf, 8) as i64;
    var pos: i64 = 12;
    if pos + n_docs * 12 + 4 > body_len { return false; }
    lex_reset(lex);
    for _ in 0..n_docs {
        let eid = binary::u32le(buf, pos); pos += 4;
        let tid = binary::u32le(buf, pos); pos += 4;
        let dlen = binary::u32le(buf, pos); pos += 4;
        let sl = lex_ensure_slot(lex, eid, -1);
        live_bm_set(lex.doc_lex_live, sl);
        lex.doc_lex_tenant[sl] = tid;
        lex.doc_lex_len[sl] = dlen;
        lex.doc_lex_ver[sl] += 1;
        let ti = lex_find_tenant(lex, tid);
        lex.tenant_stats[ti].doc_count += 1;
        lex.tenant_stats[ti].total_len += dlen;
    }
    let np = binary::u32le(buf, pos) as i64; pos += 4;
    if pos + np * 14 != body_len { lex_reset(lex); return false; }
    for _ in 0..np {
        let tid = binary::u32le(buf, pos); pos += 4;
        let term = binary::u32le(buf, pos); pos += 4;
        let eid = binary::u32le(buf, pos); pos += 4;
        let imp = binary::u16le(buf, pos); pos += 2;
        let sl = lex_doc_slot(lex, eid);
        if sl >= 0 { lex_add_posting_slot(lex, tid, sl, term, imp); }
    }
    return true;
}

// Durable `GforkCore` atomic checkpoint save + WAL delta upsert + post-`SIGKILL` recovery (`load_ckpt + replay_wal`)!
const SEARCH_CKPT_TBL: u8 = 58;

// Commits `_search/vec_ckpt`, `_search/lex_ckpt` & `_search/ckpt_lsn` in ONE atomic `gfork_core::commit_batch` (0 torn ckpts!).
fn search_save_ckpt_core<D>(idx: const SearchIndex&, lex: const LexicalIndex&,
                            core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    var vsnap: u8[>..] = [];
    var lsnap: u8[>..] = [];
    if !search_save_snapshot(idx, vsnap) { return false; }
    if !lex_save_snapshot(lex, lsnap) { return false; }
    var lsn_b: u8[8] = [0; 8];
    binary::put_u64le(lsn_b[..], 0, core.bounds.tail + 3);
    if !gfork_core::enqueue_put(core, 0, SEARCH_CKPT_TBL, "_search/vec_ckpt", vsnap[..]) ||
       !gfork_core::enqueue_put(core, 0, SEARCH_CKPT_TBL, "_search/lex_ckpt", lsnap[..]) ||
       !gfork_core::enqueue_put(core, 0, SEARCH_CKPT_TBL, "_search/ckpt_lsn", lsn_b[..]) {
        gfork_core::init_workers(core);
        return false;
    }
    let cr = gfork_core::commit_batch(core, dev, s);
    return cr.ok;
}

// Durable WAL upsert for post-checkpoint documents (replayed automatically by `search_load_ckpt_core` after `SIGKILL`!).
fn search_wal_put_doc<D>(idx: SearchIndex&, lex: LexicalIndex&,
                         core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         doc_id: u32, tenant_id: u32, vec: const f32[:], text: const u8[:]) -> u64, bool {
    if vec.len != idx.user_dim { return 0, false; }
    var wval: u8[>..] = [];
    binary::write_u32le(wval, doc_id);
    binary::write_u32le(wval, tenant_id);
    binary::write_u32le(wval, vec.len as! u32);
    binary::write_u32le(wval, text.len as! u32);
    wval.append(bytes_of(vec));
    if text.len > 0 { wval.append(text); }
    let wkey = str("_search/wal/", doc_id);
    let lsn, ok = gfork_core::put(core, dev, s, SEARCH_CKPT_TBL, wkey[..], wval[..]);
    if !ok { return 0, false; }
    if !upsert_doc(idx, doc_id, tenant_id, vec) { return 0, false; }
    if text.len > 0 { let _ = lex_index_text(lex, doc_id, tenant_id, text, search_doc_slot(idx, doc_id)); }
    search_publish_lsn(idx, lsn);
    return lsn, true;
}

fn search_replay_wal_rec(idx: SearchIndex&, lex: LexicalIndex&, raw: const u8[:], lsn: u64) -> bool {
    if raw.len < 16 { return false; }
    let doc_id = binary::u32le(raw, 0);
    let tid = binary::u32le(raw, 4);
    let udim = binary::u32le(raw, 8) as i64;
    let tlen = binary::u32le(raw, 12) as i64;
    if udim != idx.user_dim || tlen < 0 || 16 + udim * 4 + tlen != raw.len { return false; }
    var vbuf: f32[>..] = [];
    vbuf.resize(udim, 0.0);
    for j in 0..udim { vbuf[j] = binary::f32_of_bits(binary::u32le(raw, 16 + j * 4)); }
    if !upsert_doc(idx, doc_id, tid, vbuf[..]) { return false; }
    if tlen > 0 { let _ = lex_index_text(lex, doc_id, tid, raw[16 + udim * 4..], search_doc_slot(idx, doc_id)); }
    search_publish_lsn(idx, lsn);
    return true;
}

fn search_load_ckpt_core<D>(idx: SearchIndex&, lex: LexicalIndex&,
                            core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    var vsnap: u8[>..] = [];
    var lsnap: u8[>..] = [];
    var lsn_b: u8[>..] = [];
    let vf, vok = gfork_core::get(core, dev, s, SEARCH_CKPT_TBL, "_search/vec_ckpt", vsnap);
    let lf, lok = gfork_core::get(core, dev, s, SEARCH_CKPT_TBL, "_search/lex_ckpt", lsnap);
    if !vok || !vf || !lok || !lf { return false; }
    if !search_load_snapshot(idx, vsnap[..]) { return false; }
    if !lex_load_snapshot(lex, lsnap[..]) { return false; }
    var ckpt_lsn: u64 = 0;
    let cf, cok = gfork_core::get(core, dev, s, SEARCH_CKPT_TBL, "_search/ckpt_lsn", lsn_b);
    if cok && cf && lsn_b.len == 8 { ckpt_lsn = binary::u64le(lsn_b[..], 0); }
    // Replay post-checkpoint `_search/wal/*` records from Cold -> Warm -> Hot in ascending LSN order!
    var r_lsns: u64[>..] = [];
    var r_buf: u8[>..] = [];
    var r_offs: i64[>..] = [];
    var r_lens: i64[>..] = [];
    var seg_raw: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var seg_arena: u8[>..] = [];
    for seg in core.cold_segs {
        let rr = gfork_core::bio_read(dev, s, seg.disk_off as i64, seg.disk_len as i64, seg_raw);
        if !storage_sim::io_ok(rr) || rr.bytes < (seg.disk_len as i64) { return false; }
        if !gfork_core::decode_cold_segment(seg_raw[..], seg.digest, recs, seg_arena) { return false; }
        for e in recs {
            if e.table_id == SEARCH_CKPT_TBL && !e.deleted && e.lsn > ckpt_lsn && e.k_len > 12 {
                let ek = seg_arena[e.k_off..e.k_off + e.k_len];
                if ek[0..12] == "_search/wal/" && !gfork_core::is_range_deleted(core, SEARCH_CKPT_TBL, ek, e.lsn) {
                    r_lsns.push(e.lsn);
                    r_offs.push(r_buf.len); r_lens.push(e.v_len);
                    r_buf.append(seg_arena[e.v_off..e.v_off + e.v_len]);
                }
            }
        }
    }
    for e in core.warm_log {
        if e.table_id == SEARCH_CKPT_TBL && !e.deleted && e.lsn > ckpt_lsn && e.k_len > 12 {
            let ek = core.kv_arena[e.k_off..e.k_off + e.k_len];
            if ek[0..12] == "_search/wal/" && !gfork_core::is_range_deleted(core, SEARCH_CKPT_TBL, ek, e.lsn) {
                r_lsns.push(e.lsn);
                r_offs.push(r_buf.len); r_lens.push(e.v_len);
                r_buf.append(core.kv_arena[e.v_off..e.v_off + e.v_len]);
            }
        }
    }
    for e in core.hot_nodes {
        if e.active && e.table_id == SEARCH_CKPT_TBL && !e.deleted && e.lsn > ckpt_lsn && e.k_len > 12 {
            let ek = core.kv_arena[e.k_off..e.k_off + e.k_len];
            if ek[0..12] == "_search/wal/" && !gfork_core::is_range_deleted(core, SEARCH_CKPT_TBL, ek, e.lsn) {
                r_lsns.push(e.lsn);
                r_offs.push(r_buf.len); r_lens.push(e.v_len);
                r_buf.append(core.kv_arena[e.v_off..e.v_off + e.v_len]);
            }
        }
    }
    if r_lsns.len > 0 {
        var ord: i64[>..] = [];
        for i in 0..r_lsns.len { ord.push(i); }
        sort(ord[..]) { a, b => r_lsns[a] < r_lsns[b] };
        var last_lsn: u64 = 0;
        for i in ord {
            if r_lsns[i] == last_lsn { continue; }
            last_lsn = r_lsns[i];
            if !search_replay_wal_rec(idx, lex, r_buf[r_offs[i]..r_offs[i] + r_lens[i]], r_lsns[i]) {
                return false;
            }
        }
    }
    return true;
}

// MIPS `Dot` -> 1-Dim L2 Augmentation (Neyshabur-Srebro): `(x, sqrt(M^2 - ||x||^2))`, `(q, 0)`
// guarantees `||x_aug - q_aug||^2 = M^2 + ||q||^2 - 2*(x . q)`, so exact L2 ordering == exact Max Inner Product!
fn mips_augment_vec(v: const f32[:], max_norm: f32, out: f32[>..]&) {
    out.clear();
    var nsq: f32 = 0.0;
    for x in v { out.push(x); nsq += x * x; }
    let msq = max_norm * max_norm;
    let rem = if msq > nsq { sqrt((msq - nsq) as f64) as f32 } else { 0.0 };
    out.push(rem);
}

fn mips_augment_query(q: const f32[:], out: f32[>..]&) {
    out.clear();
    for x in q { out.push(x); }
    out.push(0.0);
}

// Shared metric-aware slot scorer for `search_dense_pac_filter` (lower = better; supports L2, Cosine & Dot + SQ16 bounds guard!).
fn pac_filter_score_slot(idx: const SearchIndex&, ci: i64, sl: i64, q_pad: const f32[:],
                         q_i16: const i16[:], q_sc: f32, q_nsq: f32) -> f32 {
    let dim = idx.dim;
    let has_sq16 = idx.sq16_enabled && (sl + 1) * dim <= idx.doc_i16.len && sl < idx.doc_i16_scale.len;
    if idx.metric == SearchMetric.Dot {
        if !idx.raw_evicted {
            return -dot_f32(q_pad, idx.raw_vecs[sl * dim..(sl + 1) * dim]);
        } else if has_sq16 {
            var acc: f32 = 0.0;
            let dsc = idx.doc_i16_scale[sl];
            for j in 0..dim { acc += q_pad[j] * (idx.doc_i16[sl * dim + j] * dsc); }
            return -acc;
        }
        return -dot_f32(q_pad, idx.centroids[ci * dim..(ci + 1) * dim]);
    }
    if !idx.raw_evicted {
        return l2_sq_f32(q_pad, idx.raw_vecs[sl * dim..(sl + 1) * dim]);
    } else if has_sq16 {
        return rescore_sq16_l2(q_i16, q_sc, q_nsq, idx.doc_i16[sl * dim..(sl + 1) * dim],
                               idx.doc_i16_scale[sl], idx.doc_i16_norm_sq[sl], dim);
    }
    return l2_sq_f32(q_pad, idx.centroids[ci * dim..(ci + 1) * dim]);
}

// 32-Vec Block-Aligned `PAC` Mask Filtered Dense Search:
//   - Converts `filter_pac` (`ext_id`s) into per-32-vec-block `u32` masks
//   - `keep == 0`: skips entire 32-vec block (0 distance math!)
//   - `pop == 1`: single-lane scalar bypass (strictly NO `Pop4Bypass`!)
fn search_dense_pac_filter(idx: const SearchIndex&, tenant_id: u32, query: const f32[:],
                           filter_pac: const pac::Pac&, k: i64,
                           out: SearchHit[>..]&, blocks_skipped_out: i64&) -> bool {
    out.clear();
    blocks_skipped_out = 0;
    if k <= 0 || pac::pac_is_empty(filter_pac) || query.len < idx.user_dim { return false; }
    let dim = idx.dim;
    var q_pad: f32[>..] = [];
    q_pad.resize(dim, 0.0);
    for j in 0..idx.user_dim { q_pad[j] = query[j]; }
    if idx.metric == SearchMetric.Cosine {
        var nsq: f32 = 0.0;
        for j in 0..idx.user_dim { nsq += q_pad[j] * q_pad[j]; }
        if nsq > 0.0 {
            let inv = (1.0 / sqrt(nsq as f64)) as f32;
            for j in 0..idx.user_dim { q_pad[j] *= inv; }
        }
    }

    // Map `filter_pac` external doc IDs -> live dense slots bitset for THIS tenant!
    var ext_ids: u32[>..] = [];
    pac::pac_to_u32s(filter_pac, ext_ids);
    var slot_pac = pac::Pac {};
    for eid in ext_ids {
        let sl = search_doc_slot(idx, eid);
        if sl >= 0 && sl < idx.slot_to_ext.len && live_bm_get(idx.doc_live[..], sl) && idx.doc_tenant[sl] == tenant_id {
            let _ = pac::pac_insert(slot_pac, sl as! u32);
        }
    }
    if pac::pac_is_empty(slot_pac) { return false; }

    var q_i16: i16[>..] = [];
    var q_sc: f32 = 0.0;
    var q_nsq: f32 = 0.0;
    if idx.raw_evicted && idx.sq16_enabled {
        q_i16.resize(dim, 0);
        let sc_t, nsq_t = quantize_vec_i16(q_pad[..], q_i16[..]);
        q_sc = sc_t;
        q_nsq = nsq_t;
    }

    var best_ids: u32[>..] = [];
    var best_dists: f32[>..] = [];
    for ci in 0..idx.num_clusters {
        let seg = idx.segs[ci];
        let n_blks = (seg.n_vecs + FASTSCAN_GROUP_SZ - 1) / FASTSCAN_GROUP_SZ;
        for bi in 0..n_blks {
            let v0 = bi * FASTSCAN_GROUP_SZ;
            let v1 = min(seg.n_vecs, v0 + FASTSCAN_GROUP_SZ);
            var keep: u32 = 0;
            for lane in 0..(v1 - v0) {
                let m = idx.seg_metas[seg.meta_off + v0 + lane];
                if pac::pac_contains(slot_pac, m.doc_id) &&
                   idx.doc_version[m.doc_id as i64] == idx.seg_vers[seg.meta_off + v0 + lane] {
                    keep |= (1 as u32) << (lane as! u32);
                }
            }
            if keep == 0 {
                blocks_skipped_out += 1;
                continue;
            }
            var km = keep;
            while km != 0 {
                let lane = ctz(km);
                km &= km - 1;
                let sl = idx.seg_metas[seg.meta_off + v0 + lane].doc_id as i64;
                let d2 = pac_filter_score_slot(idx, ci, sl, q_pad[..], q_i16[..], q_sc, q_nsq);
                dist_topm_insert(best_ids, best_dists, k, search_ext_id(idx, sl), d2);
            }
        }
        var di = idx.deltas[ci].head;
        while di >= 0 {
            let de = idx.delta_entries[di as i64];
            let sl = de.doc_id as i64;
            if pac::pac_contains(slot_pac, de.doc_id) && idx.doc_version[sl] == de.doc_ver {
                let d2 = pac_filter_score_slot(idx, ci, sl, q_pad[..], q_i16[..], q_sc, q_nsq);
                dist_topm_insert(best_ids, best_dists, k, search_ext_id(idx, sl), d2);
            }
            di = de.next;
        }
    }
    for i in 0..best_ids.len {
        let sc = if idx.metric == SearchMetric.Dot { -best_dists[i] } else { best_dists[i] };
        out.push(SearchHit { doc_id: best_ids[i], score: sc });
    }
    return out.len > 0;
}

// 1-Call Hybrid Vector + Raw Text Query (`search_hybrid_text`): auto-tokenizes `query_text` + RRF!
fn search_hybrid_text(idx: const SearchIndex&, lex: const LexicalIndex&, tenant_id: u32,
                      query_vec: const f32[:], query_text: const u8[:], k: i64,
                      out: SearchHit[>..]&) -> bool {
    var qterms: u32[>..] = [];
    var qtfs: u32[>..] = [];
    let _ = lex_tokenize(query_text, qterms, qtfs);
    var qw: u16[>..] = [];
    for tf in qtfs { qw.push(min(65535, tf * 100) as! u16); }
    let empty_attr: MorselMask[0] = [];
    var isq: i64 = 1;
    while (isq + 1) * (isq + 1) <= idx.num_clusters { isq += 1; }
    let nprobe = clamp(isq, 1, 16);
    let rescore_m = clamp(k * 6, 32, 256);
    let _ = search_hybrid(idx, lex, tenant_id, query_vec, qterms[..], qw[..],
                          empty_attr[..], false, k, nprobe, rescore_m, out);
    return out.len > 0;
}
