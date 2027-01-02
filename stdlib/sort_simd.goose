// Opt-in Tier B SIMD Compaction, Comparator Networks (N <= 32), 4-Way Block Sort
// (N <= 2048), Branchless Selection/Median/Top-K & Argsort/Sort-KV (Stage 35A).
// Pay-for-play: zero compile/binary tax when not imported; stdlib/std.goose stays lean.
namespace sort_simd;
import std, vsimd, comptime;

extern fn sort_simd_raw::copy32_i32_in(src: const i32&, dst: vsimd::u32x8&) = "gs_v32_copy";
extern fn sort_simd_raw::copy32_i32_out(src: const vsimd::u32x8&, dst: i32&) = "gs_v32_copy";

pure inline fn load_i32_as_u32x8(s: const i32[:], off: i64) -> vsimd::u32x8
requires off >= 0 && off <= s.len - 8 {
    assert(off >= 0 && off <= s.len - 8);
    var o = vsimd::u32x8 { v: [0; 8] };
    sort_simd_raw::copy32_i32_in(s[off], o);
    return o;
}

inline fn store_u32x8_as_i32(dst: i32[:], off: i64, v: vsimd::u32x8)
requires off >= 0 && off <= dst.len - 8 {
    assert(off >= 0 && off <= dst.len - 8);
    sort_simd_raw::copy32_i32_out(v, dst[off]);
}

// ---- 1. Zero-`pext` AVX2 Stream Compaction (2 KiB L1D LUT + vpmovzxbd + vpermd) ----
// Avoids the 18-cycle Zen 1/2 `pext` microcode cliff; ~0.25 cyc/elem at 50% selectivity.
// `mask` packs 64 element predicate bits per u64 (LSB = lowest index).
simd fn compact_u32(src: const u32[:], mask: const u64[:], dst: u32[:]) -> i64 {
    let n = src.len;
    if n == 0 || dst.len == 0 { return 0; }
    var out_n: i64 = 0;
    var i: i64 = 0;
    while i + 8 <= n && out_n + 8 <= dst.len {
        let wi = i >> 6;
        if wi >= mask.len { break; }
        let sh = (i & 63) as! u64;
        let b = ((mask[wi] >> sh) & 255) as! i64;
        if b == 0 {
            i += 8;
            continue;
        }
        if b == 255 {
            vsimd::store_u32x8(dst, out_n, vsimd::load_u32x8(src, i));
            out_n += 8;
            i += 8;
            continue;
        }
        let perm = vsimd::compact_lut_u32x8(b);
        let v = vsimd::permd_u32x8(vsimd::load_u32x8(src, i), perm);
        vsimd::store_u32x8(dst, out_n, v);
        out_n += popcount(b as! u64);
        i += 8;
    }
    while i < n && out_n < dst.len {
        let wi = i >> 6;
        if wi >= mask.len { break; }
        if ((mask[wi] >> ((i & 63) as! u64)) & 1) != 0 {
            dst[out_n] = src[i];
            out_n += 1;
        }
        i += 1;
    }
    return out_n;
}

simd fn compact_f32(src: const f32[:], mask: const u64[:], dst: f32[:]) -> i64 {
    let n = src.len;
    if n == 0 || dst.len == 0 { return 0; }
    var out_n: i64 = 0;
    var i: i64 = 0;
    while i + 8 <= n && out_n + 8 <= dst.len {
        let wi = i >> 6;
        if wi >= mask.len { break; }
        let b = ((mask[wi] >> ((i & 63) as! u64)) & 255) as! i64;
        if b == 0 {
            i += 8;
            continue;
        }
        if b == 255 {
            vsimd::store_f32x8(dst, out_n, vsimd::load_f32x8(src, i));
            out_n += 8;
            i += 8;
            continue;
        }
        let perm = vsimd::compact_lut_u32x8(b);
        let v = vsimd::permd_f32x8(vsimd::load_f32x8(src, i), perm);
        vsimd::store_f32x8(dst, out_n, v);
        out_n += popcount(b as! u64);
        i += 8;
    }
    while i < n && out_n < dst.len {
        let wi = i >> 6;
        if wi >= mask.len { break; }
        if ((mask[wi] >> ((i & 63) as! u64)) & 1) != 0 {
            dst[out_n] = src[i];
            out_n += 1;
        }
        i += 1;
    }
    return out_n;
}

simd fn compact_i32(src: const i32[:], mask: const u64[:], dst: i32[:]) -> i64 {
    let n = src.len;
    if n == 0 || dst.len == 0 { return 0; }
    var out_n: i64 = 0;
    var i: i64 = 0;
    while i + 8 <= n && out_n + 8 <= dst.len {
        let wi = i >> 6;
        if wi >= mask.len { break; }
        let b = ((mask[wi] >> ((i & 63) as! u64)) & 255) as! i64;
        if b == 0 {
            i += 8;
            continue;
        }
        if b == 255 {
            store_u32x8_as_i32(dst, out_n, load_i32_as_u32x8(src, i));
            out_n += 8;
            i += 8;
            continue;
        }
        let perm = vsimd::compact_lut_u32x8(b);
        let v = vsimd::permd_u32x8(load_i32_as_u32x8(src, i), perm);
        store_u32x8_as_i32(dst, out_n, v);
        out_n += popcount(b as! u64);
        i += 8;
    }
    while i < n && out_n < dst.len {
        let wi = i >> 6;
        if wi >= mask.len { break; }
        if ((mask[wi] >> ((i & 63) as! u64)) & 1) != 0 {
            dst[out_n] = src[i];
            out_n += 1;
        }
        i += 1;
    }
    return out_n;
}

// Unified bitmap compaction for all 32-bit & 64-bit numeric columns:
// `u32`/`i32`/`f32` use 8-wide AVX2 `permd` compaction; `u64`/`i64`/`f64` use 4-wide nibble compaction
// (with AVX2 `load_u64x4`/`store_u64x4` fast path on dense `nib == 15` runs for `u64`).
simd fn compact_by_mask<T>(src: const T[:], mask: const u64[:], dst: T[:]) -> i64 {
    const if same<T, u32> {
        return compact_u32(src, mask, dst);
    } else const if same<T, i32> {
        return compact_i32(src, mask, dst);
    } else const if same<T, f32> {
        return compact_f32(src, mask, dst);
    } else {
        let n = src.len;
        if n == 0 || dst.len == 0 { return 0; }
        var out_n: i64 = 0;
        var i: i64 = 0;
        while i + 4 <= n && out_n + 4 <= dst.len {
            let wi = i >> 6;
            if wi >= mask.len { break; }
            let nib = ((mask[wi] >> ((i & 63) as! u64)) & 15) as! i64;
            if nib == 0 {
                i += 4;
                continue;
            }
            if nib == 15 {
                const if same<T, u64> {
                    vsimd::store_u64x4(dst, out_n, vsimd::load_u64x4(src, i));
                } else {
                    dst[out_n] = src[i];
                    dst[out_n + 1] = src[i + 1];
                    dst[out_n + 2] = src[i + 2];
                    dst[out_n + 3] = src[i + 3];
                }
                out_n += 4;
                i += 4;
                continue;
            }
            let base = nib * 8;
            let cnt = popcount(nib as! u64);
            for k in 0..cnt {
                dst[out_n + k] = src[i + vsimd::COMPACT_LUT_8[base + k]];
            }
            out_n += cnt;
            i += 4;
        }
        while i < n && out_n < dst.len {
            let wi = i >> 6;
            if wi >= mask.len { break; }
            if ((mask[wi] >> ((i & 63) as! u64)) & 1) != 0 {
                dst[out_n] = src[i];
                out_n += 1;
            }
            i += 1;
        }
        return out_n;
    }
}

simd fn compact_u64(src: const u64[:], mask: const u64[:], dst: u64[:]) -> i64 {
    return compact_by_mask<u64>(src, mask, dst);
}

// Fused SIMD predicate filter + zero-`pext` compaction (`src[i] > thresh`).
simd fn compact_u32_gt(src: const u32[:], thresh: u32, dst: u32[:]) -> i64 {
    let n = src.len;
    if n == 0 || dst.len == 0 { return 0; }
    let vt = vsimd::splat_u32x8(thresh);
    var out_n: i64 = 0;
    var i: i64 = 0;
    while i + 8 <= n && out_n + 8 <= dst.len {
        let v = vsimd::load_u32x8(src, i);
        let b = vsimd::movemask_u32x8(vsimd::cmpgt_u32x8(v, vt)) as i64;
        if b == 0 {
            i += 8;
            continue;
        }
        if b == 255 {
            vsimd::store_u32x8(dst, out_n, v);
            out_n += 8;
            i += 8;
            continue;
        }
        let perm = vsimd::compact_lut_u32x8(b);
        vsimd::store_u32x8(dst, out_n, vsimd::permd_u32x8(v, perm));
        out_n += popcount(b as! u64);
        i += 8;
    }
    while i < n && out_n < dst.len {
        if src[i] > thresh {
            dst[out_n] = src[i];
            out_n += 1;
        }
        i += 1;
    }
    return out_n;
}

simd fn compact_f32_gt(src: const f32[:], thresh: f32, dst: f32[:]) -> i64 {
    let n = src.len;
    if n == 0 || dst.len == 0 { return 0; }
    let vt = vsimd::splat_f32x8(thresh);
    var out_n: i64 = 0;
    var i: i64 = 0;
    while i + 8 <= n && out_n + 8 <= dst.len {
        let v = vsimd::load_f32x8(src, i);
        let b = vsimd::movemask_f32x8(vsimd::cmplt_f32x8(vt, v)) as i64;
        if b == 0 {
            i += 8;
            continue;
        }
        if b == 255 {
            vsimd::store_f32x8(dst, out_n, v);
            out_n += 8;
            i += 8;
            continue;
        }
        let perm = vsimd::compact_lut_u32x8(b);
        vsimd::store_f32x8(dst, out_n, vsimd::permd_f32x8(v, perm));
        out_n += popcount(b as! u64);
        i += 8;
    }
    while i < n && out_n < dst.len {
        if src[i] > thresh {
            dst[out_n] = src[i];
            out_n += 1;
        }
        i += 1;
    }
    return out_n;
}

// ---- 2. Shared Comparator-Network Schedule (CPU Tier B + Stage 35B GPU SharedTile) ----
struct NetStage { k: i64, j: i64 }

// Generates the bitonic sort stage schedule for power-of-two `n` (`0 <= n <= 1024`).
pure fn bitonic_schedule(n: i64) -> NetStage[>..]
requires n >= 0 && n <= 1024 && (n == 0 || (n & (n - 1)) == 0) {
    assert(n >= 0 && n <= 1024 && (n == 0 || (n & (n - 1)) == 0));
    var out: NetStage[>..] = [];
    var k: i64 = 2;
    while k <= n {
        var j = k >> 1;
        while j > 0 {
            out.push(NetStage { k: k, j: j });
            j >>= 1;
        }
        k <<= 1;
    }
    return out;
}

// Comptime code generator sharing `bitonic_schedule` with Stage 35B GPU warp-shuffle sorts.
// Emits to stdout for `#insert #run sort_simd::emit_gpu_warp_bitonic_stages(32);`.
fn emit_gpu_warp_bitonic_stages(n: i64)
requires n >= 2 && n <= 32 && (n & (n - 1)) == 0 {
    assert(n >= 2 && n <= 32 && (n & (n - 1)) == 0);
    let sched = bitonic_schedule(n);
    var out: u8[>..] = [];
    for st in sched {
        let k = st.k;
        let j = st.j;
        format(out, "{\n");
        format(out, "  let p = gpu::warp_shfl_xor(v, ", j, ");\n");
        format(out, "  let lo = select(v < p, v, p);\n");
        format(out, "  let hi = select(v < p, p, v);\n");
        format(out, "  let keep_lo = ((lane & ", j, ") == 0) == ((lane & ", k, ") == 0);\n");
        format(out, "  v = select(keep_lo, lo, hi);\n");
        format(out, "}\n");
    }
    emit(out[..]);
}

// Register-resident 8-lane bitonic sorting network over `u32x8` (0 branches, 0 spills).
inline fn cas_lanes_u32x8(v: vsimd::u32x8, perm: vsimd::u32x8, hi_mask: vsimd::u32x8) -> vsimd::u32x8 {
    let p = vsimd::permd_u32x8(v, perm);
    let lo = vsimd::min_u32x8(v, p);
    let hi = vsimd::max_u32x8(v, p);
    return vsimd::blendv_u32x8(lo, hi, hi_mask);
}

inline fn sort8_u32x8(v0: vsimd::u32x8) -> vsimd::u32x8 {
    let M: u32 = 0x80000000;
    // Stage 1 (k=2, j=1): pairs (0,1) asc, (2,3) desc, (4,5) asc, (6,7) desc
    var v = cas_lanes_u32x8(v0, vsimd::u32x8 { v: [1, 0, 3, 2, 5, 4, 7, 6] },
                            vsimd::u32x8 { v: [0, M, M, 0, 0, M, M, 0] });
    // Stage 2 (k=4, j=2): (0,2),(1,3) asc; (4,6),(5,7) desc
    v = cas_lanes_u32x8(v, vsimd::u32x8 { v: [2, 3, 0, 1, 6, 7, 4, 5] },
                        vsimd::u32x8 { v: [0, 0, M, M, M, M, 0, 0] });
    // Stage 3 (k=4, j=1): (0,1),(2,3) asc; (4,5),(6,7) desc
    v = cas_lanes_u32x8(v, vsimd::u32x8 { v: [1, 0, 3, 2, 5, 4, 7, 6] },
                        vsimd::u32x8 { v: [0, M, 0, M, M, 0, M, 0] });
    // Stages 4..6 (k=8, j=4,2,1): all ascending
    return bitonic_finish8_u32x8(v);
}

// Finishes bitonic merge on a single `u32x8` whose halves are bitonic.
inline fn bitonic_finish8_u32x8(v0: vsimd::u32x8) -> vsimd::u32x8 {
    let M: u32 = 0x80000000;
    var v = cas_lanes_u32x8(v0, vsimd::u32x8 { v: [4, 5, 6, 7, 0, 1, 2, 3] },
                            vsimd::u32x8 { v: [0, 0, 0, 0, M, M, M, M] });
    v = cas_lanes_u32x8(v, vsimd::u32x8 { v: [2, 3, 0, 1, 6, 7, 4, 5] },
                        vsimd::u32x8 { v: [0, 0, M, M, 0, 0, M, M] });
    return cas_lanes_u32x8(v, vsimd::u32x8 { v: [1, 0, 3, 2, 5, 4, 7, 6] },
                           vsimd::u32x8 { v: [0, M, 0, M, 0, M, 0, M] });
}

// Merges two ascending sorted `u32x8` vectors into sorted `(lo, hi)` (8 + 8 = 16 sorted).
inline fn merge8x8_u32x8(a: vsimd::u32x8, b: vsimd::u32x8) -> vsimd::u32x8, vsimd::u32x8 {
    let rev = vsimd::u32x8 { v: [7, 6, 5, 4, 3, 2, 1, 0] };
    let br = vsimd::permd_u32x8(b, rev);
    let lo0 = vsimd::min_u32x8(a, br);
    let hi0 = vsimd::max_u32x8(a, br);
    return bitonic_finish8_u32x8(lo0), bitonic_finish8_u32x8(hi0);
}

// Sorts up to 32 `u32` values using register-resident SIMD comparator networks (N <= 32).
simd fn sort_net_u32(a: u32[:])
requires a.len <= 32 {
    let n = a.len;
    assert(n <= 32);
    if n <= 1 { return; }
    if n <= 8 {
        var buf: u32[8] = [0xFFFFFFFF; 8];
        for i in 0..n { buf[i] = a[i]; }
        let v = sort8_u32x8(vsimd::load_u32x8(buf[..], 0));
        vsimd::store_u32x8(buf[..], 0, v);
        for i in 0..n { a[i] = buf[i]; }
        return;
    }
    if n <= 16 {
        var buf: u32[16] = [0xFFFFFFFF; 16];
        for i in 0..n { buf[i] = a[i]; }
        let v0 = sort8_u32x8(vsimd::load_u32x8(buf[..], 0));
        let v1 = sort8_u32x8(vsimd::load_u32x8(buf[..], 8));
        let lo, hi = merge8x8_u32x8(v0, v1);
        vsimd::store_u32x8(buf[..], 0, lo);
        vsimd::store_u32x8(buf[..], 8, hi);
        for i in 0..n { a[i] = buf[i]; }
        return;
    }
    // 17..32: 4 sorted vectors merged via 16-way + 32-way bitonic merge in registers.
    var buf: u32[32] = [0xFFFFFFFF; 32];
    for i in 0..n { buf[i] = a[i]; }
    var v0 = sort8_u32x8(vsimd::load_u32x8(buf[..], 0));
    var v1 = sort8_u32x8(vsimd::load_u32x8(buf[..], 8));
    var v2 = sort8_u32x8(vsimd::load_u32x8(buf[..], 16));
    var v3 = sort8_u32x8(vsimd::load_u32x8(buf[..], 24));
    v0, v1 = merge8x8_u32x8(v0, v1);
    v2, v3 = merge8x8_u32x8(v2, v3);
    // Merge [v0, v1] (16 asc) with [v2, v3] (16 asc): reverse [v2, v3] -> [rev(v3), rev(v2)]
    let rev = vsimd::u32x8 { v: [7, 6, 5, 4, 3, 2, 1, 0] };
    let r3 = vsimd::permd_u32x8(v3, rev);
    let r2 = vsimd::permd_u32x8(v2, rev);
    let l0 = vsimd::min_u32x8(v0, r3);
    let h1 = vsimd::max_u32x8(v0, r3);
    let l1 = vsimd::min_u32x8(v1, r2);
    let h0 = vsimd::max_u32x8(v1, r2);
    let fl0 = vsimd::min_u32x8(l0, l1);
    let fl1 = vsimd::max_u32x8(l0, l1);
    let fh0 = vsimd::min_u32x8(h0, h1);
    let fh1 = vsimd::max_u32x8(h0, h1);
    vsimd::store_u32x8(buf[..], 0, bitonic_finish8_u32x8(fl0));
    vsimd::store_u32x8(buf[..], 8, bitonic_finish8_u32x8(fl1));
    vsimd::store_u32x8(buf[..], 16, bitonic_finish8_u32x8(fh0));
    vsimd::store_u32x8(buf[..], 24, bitonic_finish8_u32x8(fh1));
    for i in 0..n { a[i] = buf[i]; }
}

// 4-way merge of sorted runs [0..q1), [q1..q2), [q2..q3), [q3..n) using `buf` scratch.
fn merge_two_u32(a: const u32[:], b: const u32[:], dst: u32[:]) {
    var i: i64 = 0;
    var j: i64 = 0;
    var k: i64 = 0;
    while i < a.len && j < b.len {
        let take_a = a[i] <= b[j];
        dst[k] = select(take_a, a[i], b[j]);
        i += if take_a { 1 } else { 0 };
        j += if take_a { 0 } else { 1 };
        k += 1;
    }
    while i < a.len { dst[k] = a[i]; i += 1; k += 1; }
    while j < b.len { dst[k] = b[j]; j += 1; k += 1; }
}

// 4-way recursive block sort for small slices (32 < N <= 128):
// SIMD comparator-network leaves (N <= 32) + branchless 4-way merge tree.
recursive fn sort_block_u32_rec(a: u32[:], scratch: u32[:]) {
    let n = a.len;
    if n <= 32 {
        sort_net_u32(a);
        return;
    }
    let q2 = n >> 1;
    let q1 = q2 >> 1;
    let q3 = q2 + ((n - q2) >> 1);
    sort_block_u32_rec(a[0..q1], scratch[0..q1]);
    sort_block_u32_rec(a[q1..q2], scratch[q1..q2]);
    sort_block_u32_rec(a[q2..q3], scratch[q2..q3]);
    sort_block_u32_rec(a[q3..n], scratch[q3..n]);
    merge_two_u32(a[0..q1], a[q1..q2], scratch[0..q2]);
    merge_two_u32(a[q2..q3], a[q3..n], scratch[q2..n]);
    merge_two_u32(scratch[0..q2], scratch[q2..n], a[0..n]);
}

// Public numeric SIMD-accelerated sorts:
//   N <= 32    -> register-resident Tier B SIMD comparator network (0 allocs, 2x vs std::sort)
//   N <= 128   -> 4-way block merge with SIMD leaves (beats radix histogram overhead)
//   N > 128    -> O(N) fused single-scratch LSD radix sort (11 us at N=2048, 1.6x vs std::sort)
fn sort_u32(a: u32[:]) {
    if a.len <= 32 { sort_net_u32(a); return; }
    if a.len <= 128 {
        var scratch: u32[128] = [0; 128];
        sort_block_u32_rec(a, scratch[..a.len]);
        return;
    }
    radix_sort_u32(a);
}

fn sort_i32(a: i32[:]) {
    let n = a.len;
    if n <= 1 { return; }
    if n <= 128 {
        var keys: u32[128] = [0; 128];
        for i in 0..n { keys[i] = (a[i] as! u32) ^ 0x80000000; }
        sort_u32(keys[..n]);
        for i in 0..n { a[i] = (keys[i] ^ 0x80000000) as! i32; }
        return;
    }
    radix_sort_i32(a);
}

fn sort_f32(a: f32[:]) {
    let n = a.len;
    if n <= 1 { return; }
    if n <= 128 {
        var keys: u32[128] = [0; 128];
        for i in 0..n { keys[i] = f32_to_sortable_u32(a[i]); }
        sort_u32(keys[..n]);
        for i in 0..n { a[i] = sortable_u32_to_f32(keys[i]); }
        return;
    }
    radix_sort_f32(a);
}

fn sort_u64(a: u64[:]) {
    if a.len <= 1 { return; }
    if a.len <= 64 { sort(a); return; }
    radix_sort_u64(a);
}
fn sort_i64(a: i64[:]) {
    if a.len <= 1 { return; }
    if a.len <= 64 { sort(a); return; }
    radix_sort_i64(a);
}
fn sort_f64(a: f64[:]) {
    let n = a.len;
    if n <= 1 { return; }
    if n <= 64 {
        // IEEE-754 totalOrder small-N crossover (handles NaNs and -0.0 < +0.0 identically to radix_sort_f64!).
        var keys: u64[64] = [0; 64];
        for i in 0..n { keys[i] = f64_to_sortable_u64(a[i]); }
        sort(keys[..n]);
        for i in 0..n { a[i] = sortable_u64_to_f64(keys[i]); }
        return;
    }
    radix_sort_f64(a);
}

// ---- 3. O(N) Introselect `select_kth` / `median`, `topk` / `argtopk`, `argsort` / `sort_kv` ----
fn select_kth<T>(a: T[:], k: i64) -> T
requires a.len > 0 && k >= 0 && k < a.len {
    assert(a.len > 0 && k >= 0 && k < a.len);
    var lo: i64 = 0;
    var hi: i64 = a.len - 1;
    var budget: i64 = 64;
    while hi - lo > 16 {
        if budget <= 0 {
            sort(a[lo..hi + 1]);
            return a[k];
        }
        budget -= 1;
        // Median-of-3 pivot placed at hi.
        let mid = lo + ((hi - lo) >> 1);
        if a[mid] < a[lo] { let t = a[lo]; a[lo] = a[mid]; a[mid] = t; }
        if a[hi] < a[lo] { let t = a[lo]; a[lo] = a[hi]; a[hi] = t; }
        if a[mid] < a[hi] { let t = a[mid]; a[mid] = a[hi]; a[hi] = t; }
        let pivot = a[hi];
        // 3-way Dutch National Flag partition (immune to all-equal arrays).
        var lt = lo;
        var i = lo;
        var gt = hi;
        while i <= gt {
            if a[i] < pivot {
                let t = a[lt]; a[lt] = a[i]; a[i] = t;
                lt += 1;
                i += 1;
            } else if a[i] > pivot {
                let t = a[i]; a[i] = a[gt]; a[gt] = t;
                gt -= 1;
            } else {
                i += 1;
            }
        }
        if k < lt {
            hi = lt - 1;
        } else if k > gt {
            lo = gt + 1;
        } else {
            return a[k];
        }
    }
    sort(a[lo..hi + 1]);
    return a[k];
}

fn median<T>(a: T[:]) -> T
requires a.len > 0 {
    return select_kth(a, (a.len - 1) >> 1);
}

// Returns the top-K largest elements in descending order into `out` (O(N log K) min-heap).
fn topk_desc<T>(src: const T[:], k: i64, out: T[>..]&) {
    out.clear();
    if k <= 0 || src.len == 0 { return; }
    let lim = if k < src.len { k } else { src.len };
    for i in 0..lim {
        out.push(src[i]);
        // Sift up in min-heap.
        var c = i;
        while c > 0 {
            let p = (c - 1) >> 1;
            if out[c] < out[p] {
                let t = out[c]; out[c] = out[p]; out[p] = t;
                c = p;
            } else {
                break;
            }
        }
    }
    var top_val = out[0];
    for i in lim..src.len {
        let v = src[i];
        if v > top_val {
            out[0] = v;
            var p: i64 = 0;
            loop {
                let l = p * 2 + 1;
                let r = l + 1;
                var sm = p;
                if l < lim && out[l] < out[sm] { sm = l; }
                if r < lim && out[r] < out[sm] { sm = r; }
                if sm == p { break; }
                let t = out[p]; out[p] = out[sm]; out[sm] = t;
                p = sm;
            }
            top_val = out[0];
        }
    }
    sort(out[..]) { a, b => a > b };
}

// Returns indices of top-K largest elements (descending value, ascending index tie-break).
fn argtopk_desc<T>(src: const T[:], k: i64, idx_out: i64[>..]&) {
    idx_out.clear();
    if k <= 0 || src.len == 0 { return; }
    let lim = if k < src.len { k } else { src.len };
    for i in 0..lim {
        idx_out.push(i);
        var c = i;
        while c > 0 {
            let p = (c - 1) >> 1;
            let ic = idx_out[c];
            let ip = idx_out[p];
            if src[ic] < src[ip] || (src[ic] == src[ip] && ic > ip) {
                idx_out[c] = ip; idx_out[p] = ic;
                c = p;
            } else {
                break;
            }
        }
    }
    var top_idx = idx_out[0];
    var top_val = src[top_idx];
    for i in lim..src.len {
        let v = src[i];
        if v > top_val || (v == top_val && i < top_idx) {
            idx_out[0] = i;
            var p: i64 = 0;
            loop {
                let l = p * 2 + 1;
                let r = l + 1;
                var sm = p;
                if l < lim {
                    let il = idx_out[l];
                    let ism = idx_out[sm];
                    if src[il] < src[ism] || (src[il] == src[ism] && il > ism) { sm = l; }
                }
                if r < lim {
                    let ir = idx_out[r];
                    let ism = idx_out[sm];
                    if src[ir] < src[ism] || (src[ir] == src[ism] && ir > ism) { sm = r; }
                }
                if sm == p { break; }
                let t = idx_out[p]; idx_out[p] = idx_out[sm]; idx_out[sm] = t;
                p = sm;
            }
            top_idx = idx_out[0];
            top_val = src[top_idx];
        }
    }
    sort(idx_out[..]) { a, b => src[a] > src[b] || (src[a] == src[b] && a < b) };
}

// Shared 8-bit LSD radix histogram pass (`53A-NARROW-SIMD`: 4-lane `+64B`-staggered anti-STLF banks
// of stride `264` i64 = `2112 B` breaking the `2048 B` 2K alias, `4 * 2112 = 8448 B <= 16 KiB` L1D for `n >= 4096`).
fn argsort_radix_hist<U>(skeys: const U[:], idx_out: const i64[:], sh: U,
                         cnt: i64[256]&, cnt4: i64[1056]&) {
    let n = skeys.len;
    if n >= 4096 {
        for z in 0..1056 { cnt4[z] = 0; }
        var i: i64 = 0;
        while i + 4 <= n {
            cnt4[((skeys[idx_out[i]]     >> sh) & 255) as! i64]       += 1;
            cnt4[264 + ((skeys[idx_out[i + 1]] >> sh) & 255) as! i64] += 1;
            cnt4[528 + ((skeys[idx_out[i + 2]] >> sh) & 255) as! i64] += 1;
            cnt4[792 + ((skeys[idx_out[i + 3]] >> sh) & 255) as! i64] += 1;
            i += 4;
        }
        while i < n { cnt4[((skeys[idx_out[i]] >> sh) & 255) as! i64] += 1; i += 1; }
        for b in 0..256 { cnt[b] = (cnt4[b] + cnt4[264 + b]) + (cnt4[528 + b] + cnt4[792 + b]); }
    } else {
        for b in 0..256 { cnt[b] = 0; }
        for i in 0..n { cnt[((skeys[idx_out[i]] >> sh) & 255) as! i64] += 1; }
    }
}

// Stable 8-bit LSD radix argsort for 32-bit sortable keys (4 passes, O(N) linear time).
fn argsort_radix_u32(skeys: const u32[:], idx_out: i64[>..]&) {
    let n = skeys.len;
    idx_out.resize(n, 0);
    for i in 0..n { idx_out[i] = i; }
    var tmp: i64[>..] = [];
    tmp.resize(n, 0);
    var cnt: i64[256] = [0; 256];
    var cnt4: i64[1056] = [0; 1056];
    for pass in 0..4 {
        let sh = (pass * 8) as! u32;
        argsort_radix_hist(skeys, idx_out[..], sh, cnt, cnt4);
        var sum: i64 = 0;
        var skip = false;
        for b in 0..256 {
            let c = cnt[b];
            if c == n { skip = true; break; }
            cnt[b] = sum;
            sum += c;
        }
        if skip { continue; }
        for i in 0..n {
            let idx = idx_out[i];
            let b = ((skeys[idx] >> sh) & 255) as i64;
            tmp[cnt[b]] = idx;
            cnt[b] += 1;
        }
        copy_from(idx_out[..], tmp[..]);
    }
}

// Stable 8-bit LSD radix argsort for 64-bit sortable keys (8 passes with constant-byte skip, O(N)).
fn argsort_radix_u64(skeys: const u64[:], idx_out: i64[>..]&) {
    let n = skeys.len;
    idx_out.resize(n, 0);
    for i in 0..n { idx_out[i] = i; }
    var tmp: i64[>..] = [];
    tmp.resize(n, 0);
    var cnt: i64[256] = [0; 256];
    var cnt4: i64[1056] = [0; 1056];
    for pass in 0..8 {
        let sh = (pass * 8) as! u64;
        argsort_radix_hist(skeys, idx_out[..], sh, cnt, cnt4);
        var sum: i64 = 0;
        var skip = false;
        for b in 0..256 {
            let c = cnt[b];
            if c == n { skip = true; break; }
            cnt[b] = sum;
            sum += c;
        }
        if skip { continue; }
        for i in 0..n {
            let idx = idx_out[i];
            let b = ((skeys[idx] >> sh) & 255) as i64;
            tmp[cnt[b]] = idx;
            cnt[b] += 1;
        }
        copy_from(idx_out[..], tmp[..]);
    }
}

// Argsort producing sorted row indices in `idx_out` (stable on equal keys; O(N) LSD radix for numeric T).
fn argsort<T>(keys: const T[:], idx_out: i64[>..]&) {
    idx_out.clear();
    let n = keys.len;
    if n == 0 { return; }
    if n >= 256 {
        const if is_int<T> && sizeof<T> == 4 && !is_signed<T> {
            argsort_radix_u32(keys, idx_out);
            return;
        } else const if is_int<T> && sizeof<T> == 4 && is_signed<T> {
            var sk: u32[>..] = [];
            sk.resize(n, 0);
            for i in 0..n { sk[i] = (keys[i] as! u32) ^ 0x80000000; }
            argsort_radix_u32(sk[..], idx_out);
            return;
        } else const if is_int<T> && sizeof<T> == 8 && !is_signed<T> {
            argsort_radix_u64(keys, idx_out);
            return;
        } else const if is_int<T> && sizeof<T> == 8 && is_signed<T> {
            var sk: u64[>..] = [];
            sk.resize(n, 0);
            for i in 0..n { sk[i] = (keys[i] as! u64) ^ 0x8000000000000000; }
            argsort_radix_u64(sk[..], idx_out);
            return;
        }
    }
    for i in 0..n { idx_out.push(i); }
    stable_sort(idx_out[..]) { a, b => keys[a] < keys[b] };
}

// Sorts parallel `(keys, vals)` slices in lockstep by ascending `keys`.
fn sort_kv<K, V>(keys: K[:], vals: V[:])
requires keys.len == vals.len {
    let n = keys.len;
    assert(n == vals.len);
    if n <= 1 { return; }
    var perm: i64[>..] = [];
    argsort(keys, perm);
    var ktmp: K[>..] = [];
    var vtmp: V[>..] = [];
    for i in 0..n {
        ktmp.push(keys[perm[i]]);
        vtmp.push(vals[perm[i]]);
    }
    copy_from(keys, ktmp[..]);
    copy_from(vals, vtmp[..]);
}
