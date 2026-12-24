// Stage 43E MEVE Core: Z3-Invariant `BitPackedSoA` Compressed-Domain Morsel Engine
//   - Stage-1 comptime generator reads `DT_CLAUSE` (`sealed struct` `invariant` linear bounds
//     `lo <= self.f && self.f <= hi`), failing closed to full native width on non-linear/unbounded
//     predicates (0% soundness risk!).
//   - Immutable/batch-sealed 2,048-row morsels with +8 B tail padding for safe unaligned `load_le64`.
//   - Reuses `gfork_columns::bitunpack_u32_bw<const BW>` + AVX2/BitWeaving compressed-domain
//     equality & range scans (`>= 3.0x` RAM cut, `>= 2.5x` rows/s vs uncompressed `soa struct`).
namespace gfork_pack;

import std, comptime, vsimd, binary, gfork_columns;

const PACK_MORSEL_ROWS: i64 = 2048;

root struct PackedU32Col {
    len:        i64       = 0,
    lo:         i64       = 0,
    bw:         i64       = 32,
    data:       u8[>..]   = [], // packed morsels (each morsel byte-aligned) + 8 B zero pad
    morsel_off: i64[>..]  = [], // byte offset in `data` for morsel `m`
    morsel_min: u32[>..]  = [], // per-morsel zone-map minimum (raw stored delta `v - lo`)
    morsel_max: u32[>..]  = [], // per-morsel zone-map maximum (raw stored delta `v - lo`)
}

pure fn packed_morsel_bytes(count: i64, bw: i64) -> i64 {
    if count <= 0 || bw <= 0 { return 0; }
    return (count * bw + 7) >> 3;
}

pure fn packed_u32_ram_bytes(c: const PackedU32Col&) -> i64 {
    return c.data.len + c.morsel_off.len * 8 + c.morsel_min.len * 4 + c.morsel_max.len * 4;
}

fn packed_u32_build_parts(vals: const u32[:], lo: i64, bw: i64,
                          data: u8[>..]&, morsel_off: i64[>..]&,
                          morsel_min: u32[>..]&, morsel_max: u32[>..]&) -> bool {
    let b = clamp(bw, 0, 32);
    data.clear();
    morsel_off.clear();
    morsel_min.clear();
    morsel_max.clear();
    let n = vals.len;
    if n == 0 {
        data.resize(8, 0);
        return true;
    }
    let max_delta: u64 = if b == 32 { 0xFFFFFFFF } else if b == 0 { 0 } else { ((1 as u64) << (b as! u64)) - 1 };
    var deltas: u32[2048] = [0; 2048];
    var pos: i64 = 0;
    while pos < n {
        let take = min(PACK_MORSEL_ROWS, n - pos);
        var mn: u32 = 0xFFFFFFFF;
        var mx: u32 = 0;
        for i in 0..take {
            let v64: i64 = vals[pos + i];
            let d = v64 - lo;
            if d < 0 || (d as! u64) > max_delta {
                data.clear();
                morsel_off.clear();
                morsel_min.clear();
                morsel_max.clear();
                return false;
            }
            let du = d as! u32;
            deltas[i] = du;
            if du < mn { mn = du; }
            if du > mx { mx = du; }
        }
        morsel_off.push(data.len);
        morsel_min.push(mn);
        morsel_max.push(mx);
        if b > 0 {
            if b == 8 {
                let base = data.len;
                data.resize(base + take, 0);
                for i in 0..take { data[base + i] = deltas[i] as! u8; }
            } else if b == 4 {
                let nb = (take + 1) >> 1;
                let base = data.len;
                data.resize(base + nb, 0);
                var i: i64 = 0;
                while i + 1 < take {
                    data[base + (i >> 1)] = ((deltas[i] & 0xF) | ((deltas[i + 1] & 0xF) << 4)) as! u8;
                    i += 2;
                }
                if i < take { data[base + (i >> 1)] = (deltas[i] & 0xF) as! u8; }
            } else if b == 2 {
                let nb = (take + 3) >> 2;
                let base = data.len;
                data.resize(base + nb, 0);
                var i: i64 = 0;
                while i + 3 < take {
                    data[base + (i >> 2)] = ((deltas[i] & 3) | ((deltas[i + 1] & 3) << 2) |
                                             ((deltas[i + 2] & 3) << 4) | ((deltas[i + 3] & 3) << 6)) as! u8;
                    i += 4;
                }
                if i < take {
                    var acc: u8 = 0;
                    var sh: u8 = 0;
                    while i < take {
                        acc |= ((deltas[i] & 3) as! u8) << sh;
                        sh += 2;
                        i += 1;
                    }
                    data[base + (take >> 2)] = acc;
                }
            } else {
                gfork_columns::bitpack_u32(deltas[..take], b, data);
            }
        }
        pos += take;
    }
    data.resize(data.len + 8, 0);
    return true;
}

// Packs `vals` (offset by `lo`, width `bw` in `0..32`) into immutable 2,048-row morsels + 8 B pad.
// Fails closed (returns `false`) if any element falls outside `[lo, lo + (1 << bw) - 1]`.
fn packed_u32_build(vals: const u32[:], lo: i64, bw: i64, out: PackedU32Col&) -> bool {
    out.len = 0;
    out.lo = lo;
    out.bw = clamp(bw, 0, 32);
    if !packed_u32_build_parts(vals, lo, out.bw, out.data, out.morsel_off, out.morsel_min, out.morsel_max) {
        return false;
    }
    out.len = vals.len;
    return true;
}

// O(1) random access into packed morsel slices.
inline fn packed_u32_get_parts(n: i64, lo: i64, b: i64, data: const u8[:], morsel_off: const i64[:], idx: i64) -> u32 {
    assert(idx >= 0 && idx < n);
    if b == 0 { return lo as! u32; }
    let m = idx / PACK_MORSEL_ROWS;
    let r = idx - m * PACK_MORSEL_ROWS;
    let base = morsel_off[m];
    if b == 8 { return (lo + data[base + r]) as! u32; }
    if b == 4 {
        let byte = data[base + (r >> 1)];
        let nib = if (r & 1) == 0 { byte & 0xF } else { byte >> 4 };
        return (lo + nib) as! u32;
    }
    if b == 2 {
        let byte = data[base + (r >> 2)];
        let cr = (byte >> (((r & 3) * 2) as! u8)) & 3;
        return (lo + cr) as! u32;
    }
    let bit_pos = r * b;
    let mask: u64 = if b == 32 { 0xFFFFFFFF } else { ((1 as u64) << (b as! u64)) - 1 };
    let w = load_le64(data, base + (bit_pos >> 3)) >> ((bit_pos & 7) as! u64);
    return (lo + ((w & mask) as! i64)) as! u32;
}

inline fn packed_u32_get(col: const PackedU32Col&, idx: i64) -> u32 {
    return packed_u32_get_parts(col.len, col.lo, col.bw, col.data[..], col.morsel_off[..], idx);
}

// Unpacks morsel `m` reusing Stage 43D's `<const BW>` `bitunpack_u32_bw`.
simd fn packed_u32_unpack_morsel<const BW: i64>(col: const PackedU32Col&, m: i64, dst: u32[:]) -> i64 {
    if m < 0 || m >= col.morsel_off.len { return 0; }
    let start = m * PACK_MORSEL_ROWS;
    let take = min(PACK_MORSEL_ROWS, col.len - start);
    if take <= 0 || take > dst.len { return 0; }
    var pos = col.morsel_off[m];
    if !gfork_columns::bitunpack_u32_bw<BW>(col.data[..], pos, take, dst) { return 0; }
    if col.lo != 0 {
        let lo_u = col.lo as! u32;
        for i in 0..take { dst[i] += lo_u; }
    }
    return take;
}

// Compressed-domain AVX2/BitWeaving equality count (`0` decompression writes to RAM!).
simd fn packed_u32_count_eq_parts<const BW: i64>(n: i64, lo: i64, data: const u8[:],
                                                 morsel_off: const i64[:], morsel_min: const u32[:],
                                                 morsel_max: const u32[:], target: u32) -> i64 {
    if n <= 0 { return 0; }
    let d64 = (target as i64) - lo;
    let max_d: u64 = if BW == 32 { 0xFFFFFFFF } else if BW == 0 { 0 } else { ((1 as u64) << (BW as! u64)) - 1 };
    if d64 < 0 || (d64 as! u64) > max_d { return 0; }
    let td = d64 as! u32;
    if BW == 0 { return n; }

    var total: i64 = 0;
    let nm = morsel_off.len;

    if BW == 8 {
        let vt = vsimd::splat_u8x32(td as! u8);
        for m in 0..nm {
            if td < morsel_min[m] || td > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if morsel_min[m] == td && morsel_max[m] == td { total += take; continue; }
            let base = morsel_off[m];
            var i: i64 = 0;
            while i + 32 <= take {
                let v = vsimd::load_u8x32(data, base + i);
                let mask = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v, vt));
                total += popcount(mask as u64);
                i += 32;
            }
            while i < take {
                if data[base + i] == (td as! u8) { total += 1; }
                i += 1;
            }
        }
    } else if BW == 4 {
        let vt = vsimd::splat_u8x32(td as! u8);
        let v0f = vsimd::splat_u8x32(0x0F);
        for m in 0..nm {
            if td < morsel_min[m] || td > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if morsel_min[m] == td && morsel_max[m] == td { total += take; continue; }
            let base = morsel_off[m];
            let full_bytes = take >> 1;
            var bi: i64 = 0;
            while bi + 32 <= full_bytes {
                let v = vsimd::load_u8x32(data, base + bi);
                let m_lo = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v & v0f, vt));
                let m_hi = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(vsimd::shr4_u8x32(v), vt));
                total += popcount(m_lo as u64) + popcount(m_hi as u64);
                bi += 32;
            }
            let t8 = td as! u8;
            while bi < full_bytes {
                let b = data[base + bi];
                if (b & 0xF) == t8 { total += 1; }
                if (b >> 4) == t8 { total += 1; }
                bi += 1;
            }
            if (take & 1) != 0 && (data[base + full_bytes] & 0xF) == t8 { total += 1; }
        }
    } else if BW == 2 {
        let vt = vsimd::splat_u8x32(td as! u8);
        let v03 = vsimd::splat_u8x32(0x03);
        let v0c = vsimd::splat_u8x32(0x0C);
        let vt1 = vsimd::splat_u8x32((td << 2) as! u8);
        for m in 0..nm {
            if td < morsel_min[m] || td > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if morsel_min[m] == td && morsel_max[m] == td { total += take; continue; }
            let base = morsel_off[m];
            let full_bytes = take >> 2;
            var bi: i64 = 0;
            while bi + 32 <= full_bytes {
                let v = vsimd::load_u8x32(data, base + bi);
                let hi = vsimd::shr4_u8x32(v);
                let m0 = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v & v03, vt));
                let m1 = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v & v0c, vt1));
                let m2 = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(hi & v03, vt));
                let m3 = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(hi & v0c, vt1));
                total += popcount(m0 as u64) + popcount(m1 as u64) + popcount(m2 as u64) + popcount(m3 as u64);
                bi += 32;
            }
            let t8 = td as! u8;
            var r = bi * 4;
            while r < take {
                let cr = (data[base + (r >> 2)] >> (((r & 3) * 2) as! u8)) & 3;
                if cr == t8 { total += 1; }
                r += 1;
            }
        }
    } else if BW == 1 {
        let want_one = td != 0;
        for m in 0..nm {
            if td < morsel_min[m] || td > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if morsel_min[m] == td && morsel_max[m] == td { total += take; continue; }
            let base = morsel_off[m];
            var r: i64 = 0;
            while r + 64 <= take {
                let w = load_le64(data, base + (r >> 3));
                total += popcount(if want_one { w } else { ~w });
                r += 64;
            }
            while r < take {
                let bit = (data[base + (r >> 3)] >> ((r & 7) as! u8)) & 1;
                if (bit != 0) == want_one { total += 1; }
                r += 1;
            }
        }
    } else if BW == 32 {
        let vt = vsimd::splat_u32x8(td);
        for m in 0..nm {
            if td < morsel_min[m] || td > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if morsel_min[m] == td && morsel_max[m] == td { total += take; continue; }
            let base = morsel_off[m];
            var i: i64 = 0;
            while i + 8 <= take {
                let v = vsimd::load_u32x8_le(data, base + i * 4);
                let eq = vsimd::cmpeq_u32x8(v, vt);
                total += popcount(vsimd::movemask_u8x32(vsimd::u32x8_as_u8x32(eq)) as u64) >> 2;
                i += 8;
            }
            while i < take {
                if (load_le32(data, base + i * 4) as! u32) == td { total += 1; }
                i += 1;
            }
        }
    } else if BW == 16 {
        let t16 = td as! u32;
        for m in 0..nm {
            if td < morsel_min[m] || td > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if morsel_min[m] == td && morsel_max[m] == td { total += take; continue; }
            let base = morsel_off[m];
            var lane_cnt: i64[8] = [0; 8];
            let blocks = take >> 3;
            simd for lane in 0..8 {
                var c: i64 = 0;
                for b in 0..blocks {
                    let off = base + ((b << 3) + lane) * 2;
                    let x: u32 = (data[off] as u32) | ((data[off + 1] as u32) << 8);
                    if x == t16 { c += 1; }
                }
                lane_cnt[lane] = c;
            }
            for l in 0..8 { total += lane_cnt[l]; }
            var i = blocks << 3;
            while i < take {
                let off = base + i * 2;
                let x: u32 = (data[off] as u32) | ((data[off + 1] as u32) << 8);
                if x == t16 { total += 1; }
                i += 1;
            }
        }
    } else {
        let mask: u64 = if BW == 32 { 0xFFFFFFFF } else { ((1 as u64) << (BW as! u64)) - 1 };
        let td64: u64 = td as u64;
        for m in 0..nm {
            if td < morsel_min[m] || td > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if morsel_min[m] == td && morsel_max[m] == td { total += take; continue; }
            let base = morsel_off[m];
            var bit_pos: i64 = 0;
            for _ in 0..take {
                let w = load_le64(data, base + (bit_pos >> 3)) >> ((bit_pos & 7) as! u64);
                if (w & mask) == td64 { total += 1; }
                bit_pos += BW;
            }
        }
    }
    return total;
}

simd fn packed_u32_count_eq<const BW: i64>(col: const PackedU32Col&, target: u32) -> i64 {
    return packed_u32_count_eq_parts<BW>(col.len, col.lo, col.data[..], col.morsel_off[..],
                                         col.morsel_min[..], col.morsel_max[..], target);
}

// Compressed-domain AVX2/BitWeaving inclusive range count (`lo_v <= val <= hi_v`).
simd fn packed_u32_count_range_parts<const BW: i64>(n: i64, lo: i64, data: const u8[:],
                                                    morsel_off: const i64[:], morsel_min: const u32[:],
                                                    morsel_max: const u32[:], lo_v: u32, hi_v: u32) -> i64 {
    if n <= 0 || lo_v > hi_v { return 0; }
    let max_d: i64 = if BW == 32 { 0xFFFFFFFF } else if BW == 0 { 0 } else { ((1 as i64) << BW) - 1 };
    let d_lo_raw = (lo_v as i64) - lo;
    let d_hi_raw = (hi_v as i64) - lo;
    if d_hi_raw < 0 || d_lo_raw > max_d { return 0; }
    let d_lo = (if d_lo_raw < 0 { 0 } else { d_lo_raw }) as! u32;
    let d_hi = (if d_hi_raw > max_d { max_d } else { d_hi_raw }) as! u32;
    if BW == 0 { return n; }

    var total: i64 = 0;
    let nm = morsel_off.len;

    if BW == 8 {
        let vlo = vsimd::splat_u8x32(d_lo as! u8);
        let vhi = vsimd::splat_u8x32(d_hi as! u8);
        for m in 0..nm {
            if d_hi < morsel_min[m] || d_lo > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if d_lo <= morsel_min[m] && morsel_max[m] <= d_hi { total += take; continue; }
            let base = morsel_off[m];
            var i: i64 = 0;
            while i + 32 <= take {
                let v = vsimd::load_u8x32(data, base + i);
                let cl = vsimd::min_u8x32(vsimd::max_u8x32(v, vlo), vhi);
                total += popcount(vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(cl, v)) as u64);
                i += 32;
            }
            let l8 = d_lo as! u8;
            let h8 = d_hi as! u8;
            while i < take {
                let x = data[base + i];
                if x >= l8 && x <= h8 { total += 1; }
                i += 1;
            }
        }
    } else if BW == 4 {
        let vlo = vsimd::splat_u8x32(d_lo as! u8);
        let vhi = vsimd::splat_u8x32(d_hi as! u8);
        let v0f = vsimd::splat_u8x32(0x0F);
        for m in 0..nm {
            if d_hi < morsel_min[m] || d_lo > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if d_lo <= morsel_min[m] && morsel_max[m] <= d_hi { total += take; continue; }
            let base = morsel_off[m];
            let full_bytes = take >> 1;
            var bi: i64 = 0;
            while bi + 32 <= full_bytes {
                let v = vsimd::load_u8x32(data, base + bi);
                let a = v & v0f;
                let b = vsimd::shr4_u8x32(v);
                let ma = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(vsimd::min_u8x32(vsimd::max_u8x32(a, vlo), vhi), a));
                let mb = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(vsimd::min_u8x32(vsimd::max_u8x32(b, vlo), vhi), b));
                total += popcount(ma as u64) + popcount(mb as u64);
                bi += 32;
            }
            let l8 = d_lo as! u8;
            let h8 = d_hi as! u8;
            while bi < full_bytes {
                let by = data[base + bi];
                let a = by & 0xF;
                let b = by >> 4;
                if a >= l8 && a <= h8 { total += 1; }
                if b >= l8 && b <= h8 { total += 1; }
                bi += 1;
            }
            if (take & 1) != 0 {
                let a = data[base + full_bytes] & 0xF;
                if a >= l8 && a <= h8 { total += 1; }
            }
        }
    } else if BW == 32 {
        for m in 0..nm {
            if d_hi < morsel_min[m] || d_lo > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if d_lo <= morsel_min[m] && morsel_max[m] <= d_hi { total += take; continue; }
            let base = morsel_off[m];
            var lane_cnt: i64[8] = [0; 8];
            let blocks = take >> 3;
            simd for lane in 0..8 {
                var c: i64 = 0;
                for b in 0..blocks {
                    let off = base + ((b << 3) + lane) * 4;
                    let x = load_le32(data, off) as! u32;
                    if x >= d_lo && x <= d_hi { c += 1; }
                }
                lane_cnt[lane] = c;
            }
            for l in 0..8 { total += lane_cnt[l]; }
            var i = blocks << 3;
            while i < take {
                let x = load_le32(data, base + i * 4) as! u32;
                if x >= d_lo && x <= d_hi { total += 1; }
                i += 1;
            }
        }
    } else if BW == 16 {
        for m in 0..nm {
            if d_hi < morsel_min[m] || d_lo > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if d_lo <= morsel_min[m] && morsel_max[m] <= d_hi { total += take; continue; }
            let base = morsel_off[m];
            var lane_cnt: i64[8] = [0; 8];
            let blocks = take >> 3;
            simd for lane in 0..8 {
                var c: i64 = 0;
                for b in 0..blocks {
                    let off = base + ((b << 3) + lane) * 2;
                    let x: u32 = (data[off] as u32) | ((data[off + 1] as u32) << 8);
                    if x >= d_lo && x <= d_hi { c += 1; }
                }
                lane_cnt[lane] = c;
            }
            for l in 0..8 { total += lane_cnt[l]; }
            var i = blocks << 3;
            while i < take {
                let off = base + i * 2;
                let x: u32 = (data[off] as u32) | ((data[off + 1] as u32) << 8);
                if x >= d_lo && x <= d_hi { total += 1; }
                i += 1;
            }
        }
    } else {
        let mask: u64 = if BW == 32 { 0xFFFFFFFF } else { ((1 as u64) << (BW as! u64)) - 1 };
        let l64: u64 = d_lo as u64;
        let h64: u64 = d_hi as u64;
        for m in 0..nm {
            if d_hi < morsel_min[m] || d_lo > morsel_max[m] { continue; }
            let take = min(PACK_MORSEL_ROWS, n - m * PACK_MORSEL_ROWS);
            if d_lo <= morsel_min[m] && morsel_max[m] <= d_hi { total += take; continue; }
            let base = morsel_off[m];
            var bit_pos: i64 = 0;
            for _ in 0..take {
                let x = (load_le64(data, base + (bit_pos >> 3)) >> ((bit_pos & 7) as! u64)) & mask;
                if x >= l64 && x <= h64 { total += 1; }
                bit_pos += BW;
            }
        }
    }
    return total;
}

simd fn packed_u32_count_range<const BW: i64>(col: const PackedU32Col&, lo_v: u32, hi_v: u32) -> i64 {
    return packed_u32_count_range_parts<BW>(col.len, col.lo, col.data[..], col.morsel_off[..],
                                            col.morsel_min[..], col.morsel_max[..], lo_v, hi_v);
}

// ============================================================================
// Stage-1 Comptime Z3-Invariant Bound Extractor & `BitPackedSoA` Emitter
// ============================================================================

struct FieldBound {
    has_lo: bool = false,
    has_hi: bool = false,
    lo:     i64  = 0,
    hi:     i64  = 0,
    poison: bool = false, // fail-closed flag if field appears in non-linear/disjunctive clause
}

pure fn trim_ws(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n') { b -= 1; }
    return s[a..b];
}

pure fn strip_parens(s0: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s0.len;
    loop {
        while a < b && (s0[a] == ' ' || s0[a] == '\t' || s0[a] == '\r' || s0[a] == '\n') { a += 1; }
        while b > a && (s0[b - 1] == ' ' || s0[b - 1] == '\t' || s0[b - 1] == '\r' || s0[b - 1] == '\n') { b -= 1; }
        if b - a < 2 || s0[a] != '(' || s0[b - 1] != ')' { break; }
        var depth: i64 = 0;
        var wraps = true;
        for i in a..b {
            if s0[i] == '(' { depth += 1; }
            else if s0[i] == ')' { depth -= 1; if depth == 0 && i + 1 < b { wraps = false; break; } }
        }
        if !wraps { break; }
        a += 1;
        b -= 1;
    }
    return s0[a..b];
}

pure fn is_self_field_expr(s: const u8[:], fname: const u8[:]) -> bool {
    let t = strip_parens(s);
    if t.len != 5 + fname.len { return false; }
    return t[..5] == "self." && t[5..] == fname;
}

pure fn parse_const_i64_strict(s0: const u8[:]) -> i64, bool {
    let s = strip_parens(s0);
    if s.len == 0 { return 0, false; }
    return parse_int(s);
}

// Parses ONE conjunct of an `invariant` clause for strict linear integer bounds on `self.<fname>`.
// Fails closed on `||`, `!`, arithmetic, or ambiguous expressions.
fn parse_linear_conjunct(atom0: const u8[:], fname: const u8[:], b: FieldBound&) {
    let atom = strip_parens(atom0);
    if atom.len == 0 { return; }
    if find_bytes(atom, "||") >= 0 || find_byte(atom, '!') >= 0 {
        if find_bytes(atom, str("self.", fname)[..]) >= 0 { b.poison = true; }
        return;
    }
    // Find comparison operator (`<=`, `>=`, `<`, `>`, `==`).
    var op_pos: i64 = -1;
    var op_len: i64 = 0;
    var op_kind: i64 = 0; // 1=<=, 2=>=, 3=<, 4=>, 5===
    var i: i64 = 0;
    while i < atom.len {
        let c = atom[i];
        if i + 1 < atom.len && c == '<' && atom[i + 1] == '=' { op_pos = i; op_len = 2; op_kind = 1; break; }
        if i + 1 < atom.len && c == '>' && atom[i + 1] == '=' { op_pos = i; op_len = 2; op_kind = 2; break; }
        if i + 1 < atom.len && c == '=' && atom[i + 1] == '=' { op_pos = i; op_len = 2; op_kind = 5; break; }
        if c == '<' { op_pos = i; op_len = 1; op_kind = 3; break; }
        if c == '>' { op_pos = i; op_len = 1; op_kind = 4; break; }
        i += 1;
    }
    if op_pos < 0 { return; }
    let lhs = strip_parens(atom[..op_pos]);
    let rhs = strip_parens(atom[op_pos + op_len..]);
    if is_self_field_expr(lhs, fname) {
        let v, ok = parse_const_i64_strict(rhs);
        if !ok { return; }
        if op_kind == 1 { if !b.has_hi || v < b.hi { b.hi = v; b.has_hi = true; } }
        else if op_kind == 2 { if !b.has_lo || v > b.lo { b.lo = v; b.has_lo = true; } }
        else if op_kind == 3 {
            if v == -9223372036854775807 - 1 { b.poison = true; return; }
            if !b.has_hi || v - 1 < b.hi { b.hi = v - 1; b.has_hi = true; }
        } else if op_kind == 4 {
            if v == 9223372036854775807 { b.poison = true; return; }
            if !b.has_lo || v + 1 > b.lo { b.lo = v + 1; b.has_lo = true; }
        } else if op_kind == 5 {
            if !b.has_lo || v > b.lo { b.lo = v; b.has_lo = true; }
            if !b.has_hi || v < b.hi { b.hi = v; b.has_hi = true; }
        }
    } else if is_self_field_expr(rhs, fname) {
        let v, ok = parse_const_i64_strict(lhs);
        if !ok { return; }
        if op_kind == 1 { if !b.has_lo || v > b.lo { b.lo = v; b.has_lo = true; } }
        else if op_kind == 2 { if !b.has_hi || v < b.hi { b.hi = v; b.has_hi = true; } }
        else if op_kind == 3 {
            if v == 9223372036854775807 { b.poison = true; return; }
            if !b.has_lo || v + 1 > b.lo { b.lo = v + 1; b.has_lo = true; }
        } else if op_kind == 4 {
            if v == -9223372036854775807 - 1 { b.poison = true; return; }
            if !b.has_hi || v - 1 < b.hi { b.hi = v - 1; b.has_hi = true; }
        } else if op_kind == 5 {
            if !b.has_lo || v > b.lo { b.lo = v; b.has_lo = true; }
            if !b.has_hi || v < b.hi { b.hi = v; b.has_hi = true; }
        }
    }
}

recursive fn parse_conj_tree(expr0: const u8[:], fname: const u8[:], b: FieldBound&) {
    let expr = strip_parens(expr0);
    if expr.len == 0 || b.poison { return; }
    // Scan at paren depth 0: reject any `||`, split on any `&&`.
    var depth: i64 = 0;
    var i: i64 = 0;
    while i < expr.len {
        let c = expr[i];
        if c == '(' { depth += 1; }
        else if c == ')' { depth -= 1; }
        else if depth == 0 && i + 1 < expr.len {
            if c == '|' && expr[i + 1] == '|' { b.poison = true; return; }
            if c == '&' && expr[i + 1] == '&' {
                parse_conj_tree(expr[..i], fname, b);
                parse_conj_tree(expr[i + 2..], fname, b);
                return;
            }
        }
        i += 1;
    }
    parse_linear_conjunct(expr, fname, b);
}

fn extract_field_bound(inv_text: const u8[:], fname: const u8[:]) -> FieldBound {
    var b = FieldBound {};
    if inv_text.len == 0 { return b; }
    // Fail closed on any disjunction, conditional block, match, or bitwise expression!
    if find_bytes(inv_text, "||") >= 0 || find_byte(inv_text, '{') >= 0 || find_byte(inv_text, '}') >= 0 ||
       find_byte(inv_text, '?') >= 0 || find_byte(inv_text, '|') >= 0 || find_byte(inv_text, '^') >= 0 ||
       find_bytes(inv_text, "if ") >= 0 || find_bytes(inv_text, "match ") >= 0 {
        b.poison = true;
        return b;
    }
    parse_conj_tree(inv_text, fname, b);
    return b;
}

pure fn is_packable_int_ty(ty: const u8[:]) -> bool {
    return ty == "u8" || ty == "u16" || ty == "u32" || ty == "i8" || ty == "i16" || ty == "i32" || ty == "i64" || ty == "u64";
}

pure fn native_type_bits(ty: const u8[:]) -> i64 {
    if ty == "bool" { return 1; }
    if ty == "u8" || ty == "i8" { return 8; }
    if ty == "u16" || ty == "i16" { return 16; }
    if ty == "u32" || ty == "i32" || ty == "f32" { return 32; }
    return 64;
}

// Computes exact pack width `(lo, bw, is_packed)` for field `(fname, fty)` from struct invariant text.
// Fails closed (`is_packed = false`, full native width) on non-linear/unbounded/wide domains!
fn resolve_field_pack_spec(inv_text: const u8[:], fname: const u8[:], fty: const u8[:]) -> i64, i64, bool {
    if fty == "bool" { return 0, 1, true; }
    if !is_packable_int_ty(fty) { return 0, native_type_bits(fty), false; }
    let b = extract_field_bound(inv_text, fname);
    if b.poison { return 0, native_type_bits(fty), false; }
    var lo = b.lo;
    var has_lo = b.has_lo;
    if !has_lo && (fty == "u8" || fty == "u16" || fty == "u32" || fty == "u64") {
        lo = 0;
        has_lo = true;
    }
    if !has_lo || !b.has_hi || lo < 0 || b.hi < lo || b.hi > 0xFFFFFFFF { return 0, native_type_bits(fty), false; }
    let span_u: u64 = (b.hi as! u64) - (lo as! u64);
    let bw = gfork_columns::bit_width_u64(span_u);
    if bw > 32 { return 0, native_type_bits(fty), false; }
    return lo, bw, true;
}

// Stage-1 `#insert #run gfork_pack::emit_bitpacked_soa("MyRow");`
// Reads `DT_CLAUSE` (`CLAUSE_INVARIANT`) + `decl_fields()` and emits a zero-C++ compressed-domain
// `<Name>PackedSoA` container with compile-time `<const BW>` scans & exact RAM accounting!
fn emit_bitpacked_soa(struct_name: const u8[:]) {
    let pool = decl_pool();
    let sts = decl_structs();
    let flds = decl_fields();
    let clauses = decl_clauses();

    var si: i64 = -1;
    for i in 0..sts.len {
        let nm = decl_str(pool[..], sts[i].name);
        if nm == struct_name || ct_short_name(nm) == struct_name {
            si = i;
            break;
        }
    }
    if si < 0 {
        fail(str("gfork_pack::emit_bitpacked_soa: unknown struct `", struct_name, "`"), "<gfork_pack>", 1);
    }
    let full_name = decl_str(pool[..], sts[si].name);

    // Concatenate all `CLAUSE_INVARIANT` texts attached to struct `si` (`fn_ == -(si + 1)`).
    var inv_text: u8[>..] = [];
    for cl in clauses {
        if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == -(si + 1) {
            if inv_text.len > 0 { inv_text.append(" && "); }
            inv_text.append(decl_str(pool[..], cl.text));
        }
    }

    var fnames: (const u8[:])[>..] = [];
    var ftys: (const u8[:])[>..] = [];
    var flos: i64[>..] = [];
    var fbws: i64[>..] = [];
    var fpack: bool[>..] = [];
    for f in flds {
        if decl_str(pool[..], f.owner) != full_name { continue; }
        let fnm = decl_str(pool[..], f.name);
        let fty = decl_str(pool[..], f.ty);
        let lo, bw, okp = resolve_field_pack_spec(inv_text[..], fnm, fty);
        fnames.push(fnm);
        ftys.push(fty);
        flos.push(lo);
        fbws.push(bw);
        fpack.push(okp);
    }

    let short = ct_short_name(full_name);
    let out_ty = str(short, "PackedSoA");
    var code: u8[>..] = [];
    format(code, "root struct ", out_ty[..], " {\n    len: i64 = 0,\n");
    for i in 0..fnames.len {
        if fpack[i] {
            format(code, "    ", fnames[i], "_data: u8[>..] = [],\n");
            format(code, "    ", fnames[i], "_moff: i64[>..] = [],\n");
            format(code, "    ", fnames[i], "_mmin: u32[>..] = [],\n");
            format(code, "    ", fnames[i], "_mmax: u32[>..] = [],\n");
        } else {
            format(code, "    ", fnames[i], ": ", ftys[i], "[>..] = [],\n");
        }
    }
    code.append("}\n");

    for i in 0..fnames.len {
        format(code, "pure fn ", out_ty[..], "_bw_", fnames[i], "() -> i64 { return ", fbws[i], "; }\n");
        format(code, "pure fn ", out_ty[..], "_lo_", fnames[i], "() -> i64 { return ", flos[i], "; }\n");
    }

    // Per-column packer + whole-struct builder.
    for i in 0..fnames.len {
        if fpack[i] {
            format(code, "fn ", out_ty[..], "_pack_", fnames[i], "(out: ", out_ty[..], "&, vals: const u32[:]) -> bool {\n");
            format(code, "    out.len = vals.len;\n");
            format(code, "    return gfork_pack::packed_u32_build_parts(vals, ", flos[i], ", ", fbws[i],
                   ", out.", fnames[i], "_data, out.", fnames[i], "_moff, out.", fnames[i], "_mmin, out.", fnames[i], "_mmax);\n}\n");
        }
    }
    format(code, "fn ", out_ty[..], "_build(rows: const ", full_name, "[:], out: ", out_ty[..], "&) -> bool {\n");
    code.append("    out.len = 0;\n    var tmp_u32: u32[>..] = [];\n    tmp_u32.resize(rows.len, 0);\n");
    for i in 0..fnames.len {
        if fpack[i] {
            if ftys[i] == "bool" {
                format(code, "    for r in 0..rows.len { tmp_u32[r] = if rows[r].", fnames[i], " { 1 } else { 0 }; }\n");
            } else if ftys[i] == "u32" || ftys[i] == "u16" || ftys[i] == "u8" {
                format(code, "    for r in 0..rows.len { tmp_u32[r] = rows[r].", fnames[i], "; }\n");
            } else if ftys[i] == "u64" {
                format(code, "    for r in 0..rows.len { if rows[r].", fnames[i], " > 0xFFFFFFFF { out.len = 0; return false; } tmp_u32[r] = rows[r].", fnames[i], " as! u32; }\n");
            } else {
                format(code, "    for r in 0..rows.len { let rv: i64 = rows[r].", fnames[i], "; if rv < 0 || rv > 0xFFFFFFFF { out.len = 0; return false; } tmp_u32[r] = rv as! u32; }\n");
            }
            format(code, "    if !", out_ty[..], "_pack_", fnames[i], "(out, tmp_u32[..]) { out.len = 0; return false; }\n");
        } else {
            format(code, "    out.", fnames[i], ".clear();\n");
            format(code, "    for r in 0..rows.len { out.", fnames[i], ".push(rows[r].", fnames[i], "); }\n");
        }
    }
    code.append("    out.len = rows.len;\n    return true;\n}\n");

    format(code, "pure fn ", out_ty[..], "_ram_bytes(p: const ", out_ty[..], "&) -> i64 {\n    var b: i64 = 0;\n");
    for i in 0..fnames.len {
        if fpack[i] {
            format(code, "    b += p.", fnames[i], "_data.len + p.", fnames[i], "_moff.len * 8 + p.", fnames[i], "_mmin.len * 4 + p.", fnames[i], "_mmax.len * 4;\n");
        } else {
            format(code, "    b += p.", fnames[i], ".len * sizeof<", ftys[i], ">;\n");
        }
    }
    code.append("    return b;\n}\n");

    for i in 0..fnames.len {
        if fpack[i] {
            if ftys[i] == "bool" {
                format(code, "inline fn ", out_ty[..], "_get_", fnames[i], "(p: const ", out_ty[..], "&, idx: i64) -> bool {\n");
                format(code, "    return gfork_pack::packed_u32_get_parts(p.len, ", flos[i], ", ", fbws[i], ", p.", fnames[i], "_data[..], p.", fnames[i], "_moff[..], idx) != 0;\n}\n");
            } else if ftys[i] == "u32" || ftys[i] == "u64" || ftys[i] == "i64" {
                format(code, "inline fn ", out_ty[..], "_get_", fnames[i], "(p: const ", out_ty[..], "&, idx: i64) -> ", ftys[i], " {\n");
                format(code, "    return gfork_pack::packed_u32_get_parts(p.len, ", flos[i], ", ", fbws[i], ", p.", fnames[i], "_data[..], p.", fnames[i], "_moff[..], idx);\n}\n");
            } else {
                format(code, "inline fn ", out_ty[..], "_get_", fnames[i], "(p: const ", out_ty[..], "&, idx: i64) -> ", ftys[i], " {\n");
                format(code, "    return gfork_pack::packed_u32_get_parts(p.len, ", flos[i], ", ", fbws[i], ", p.", fnames[i], "_data[..], p.", fnames[i], "_moff[..], idx) as! ", ftys[i], ";\n}\n");
            }
            format(code, "fn ", out_ty[..], "_count_eq_", fnames[i], "(p: const ", out_ty[..], "&, target: u32) -> i64 {\n");
            format(code, "    return gfork_pack::packed_u32_count_eq_parts<", fbws[i], ">(p.len, ", flos[i], ", p.", fnames[i], "_data[..], p.", fnames[i], "_moff[..], p.", fnames[i], "_mmin[..], p.", fnames[i], "_mmax[..], target);\n}\n");
            format(code, "fn ", out_ty[..], "_count_range_", fnames[i], "(p: const ", out_ty[..], "&, lo_v: u32, hi_v: u32) -> i64 {\n");
            format(code, "    return gfork_pack::packed_u32_count_range_parts<", fbws[i], ">(p.len, ", flos[i], ", p.", fnames[i], "_data[..], p.", fnames[i], "_moff[..], p.", fnames[i], "_mmin[..], p.", fnames[i], "_mmax[..], lo_v, hi_v);\n}\n");
        } else {
            format(code, "inline fn ", out_ty[..], "_get_", fnames[i], "(p: const ", out_ty[..], "&, idx: i64) -> ", ftys[i], " { return p.", fnames[i], "[idx]; }\n");
        }
    }
    emit(code[..]);
}
