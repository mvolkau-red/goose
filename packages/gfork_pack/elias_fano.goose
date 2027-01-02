// Stage 43E MEVE Core: `#mono` Elias-Fano Succinct Monotonic Sequence (`EliasFano`)
//   - Packs immutable monotonic CSR/offset/timestamp columns to `<= 2 + ceil(log2(U/N))` bits/entry
//     (`>= 2.5x` to `12x` RAM cut vs `u64` CSR!).
//   - O(1) random access (`ef_get`) & successor search (`ef_next_geq`) via `popcount` +
//     `swar::select64` + `ctz` over a compact 1-per-256 select-sample directory.
namespace gfork_pack;

import std, swar, comptime, gfork_columns;

const EF_SAMPLE_STEP: i64 = 256;

root struct EliasFano {
    len:         i64       = 0,
    base:        u64       = 0,
    universe:    u64       = 0,
    low_bits:    i64       = 0,
    low_mask:    u64       = 0,
    low_words:   u64[>..]  = [], // tightly packed `low_bits`-wide integers + 1 pad word
    high_words:  u64[>..]  = [], // unary high-bits bitmap + 1 pad word
    sel_samples: u32[>..]  = [], // exact bit position in `high_words` of every 256th 1-bit
}

pure fn ef_ram_bytes(ef: const EliasFano&) -> i64 {
    return ef.low_words.len * 8 + ef.high_words.len * 8 + ef.sel_samples.len * 4;
}

pure fn ef_bits_per_entry(ef: const EliasFano&) -> f64 {
    if ef.len <= 0 { return 0.0; }
    return ((ef_ram_bytes(ef) * 8) as f64) / ef.len;
}

// Builds a succinct Elias-Fano index from a non-decreasing `u64` sequence.
// Fails closed (returns `false`) if `vals` is NOT monotonically non-decreasing!
fn ef_build(vals: const u64[:], out: EliasFano&) -> bool {
    out.len = 0;
    out.base = 0;
    out.universe = 0;
    out.low_bits = 0;
    out.low_mask = 0;
    out.low_words.clear();
    out.high_words.clear();
    out.sel_samples.clear();

    let n = vals.len;
    if n <= 0 { return true; }
    for i in 1..n {
        if vals[i] < vals[i - 1] { return false; }
    }
    let base = vals[0];
    let u = vals[n - 1] - base;
    let avg = u / (n as! u64);
    var l: i64 = 0;
    if avg > 0 {
        l = 63 - clz(avg); // floor(log2(U / N))
    }
    if l > 63 { l = 63; }
    let lmask: u64 = if l == 0 { 0 } else { ((1 as u64) << (l as! u64)) - 1 };

    let max_hi_u = u >> (l as! u64);
    if max_hi_u > 0x7FFFFFFF { return false; }
    let max_hi = max_hi_u as! i64;
    if n > 0x7FFFFFFF - max_hi - 1 { return false; }
    let total_hi_bits = max_hi + n + 1;
    let n_hi_words = (total_hi_bits + 63) / 64 + 1;

    let total_low_bits = n * l;
    let n_low_words = (total_low_bits + 63) / 64 + 1;
    out.low_words.resize(n_low_words, 0);
    out.high_words.resize(n_hi_words, 0);

    for i in 0..n {
        let d = vals[i] - base;
        if l > 0 {
            let lo_v = d & lmask;
            let bit_pos = i * l;
            let wi = bit_pos >> 6;
            let sh = (bit_pos & 63) as! u64;
            out.low_words[wi] |= lo_v << sh;
            if sh + (l as! u64) > 64 {
                out.low_words[wi + 1] |= lo_v >> (64 - sh);
            }
        }
        let hi_pos = ((d >> (l as! u64)) as! i64) + i;
        out.high_words[hi_pos >> 6] |= (1 as u64) << ((hi_pos & 63) as! u64);
        if (i & (EF_SAMPLE_STEP - 1)) == 0 {
            out.sel_samples.push(hi_pos as! u32);
        }
    }

    out.len = n;
    out.base = base;
    out.universe = u;
    out.low_bits = l;
    out.low_mask = lmask;
    return true;
}

pure inline fn ef_read_low(ef: const EliasFano&, idx: i64) -> u64 {
    let l = ef.low_bits;
    if l == 0 { return 0; }
    let bit_pos = idx * l;
    let wi = bit_pos >> 6;
    let sh = (bit_pos & 63) as! u64;
    var v = ef.low_words[wi] >> sh;
    if sh + (l as! u64) > 64 {
        v |= ef.low_words[wi + 1] << (64 - sh);
    }
    return v & ef.low_mask;
}

// O(1) random access to element `idx` (`0 <= idx < ef.len`).
pure fn ef_get(ef: const EliasFano&, idx: i64) -> u64 {
    assert(idx >= 0 && idx < ef.len);
    let s_idx = idx / EF_SAMPLE_STEP;
    var rem = idx - s_idx * EF_SAMPLE_STEP;
    let start_bit = ef.sel_samples[s_idx] as i64;
    var wi = start_bit >> 6;
    let sh = (start_bit & 63) as! u64;
    var w = ef.high_words[wi] & (~((0 as u64)) << sh);
    loop {
        let pc = popcount(w);
        if rem < pc {
            let bit_in_w = swar::select64(w, rem as! u64) as! i64;
            let hi_pos = (wi << 6) + bit_in_w;
            let hi_val = (hi_pos - idx) as! u64;
            return ef.base + (hi_val << (ef.low_bits as! u64)) + ef_read_low(ef, idx);
        }
        rem -= pc;
        wi += 1;
        w = ef.high_words[wi];
    }
}

// Finds the smallest index `idx` such that `ef_get(ef, idx) >= target` (returns `-1, 0` if none).
pure fn ef_next_geq(ef: const EliasFano&, target: u64) -> i64, u64 {
    if ef.len <= 0 { return -1, 0; }
    if target <= ef.base { return 0, ef.base; }
    let rel = target - ef.base;
    if rel > ef.universe { return -1, 0; }

    // Binary search over the compact `sel_samples` directory (1 sample / 256 entries -> <= 12 steps for 1M!).
    let ns = ef.sel_samples.len;
    let t_hi = rel >> (ef.low_bits as! u64);
    var lo_s: i64 = 0;
    var hi_s: i64 = ns - 1;
    while lo_s < hi_s {
        let mid = (lo_s + hi_s + 1) >> 1;
        let sample_idx = mid * EF_SAMPLE_STEP;
        let s_pos: i64 = ef.sel_samples[mid];
        let sample_hi = (s_pos - sample_idx) as! u64;
        if sample_hi < t_hi { lo_s = mid; } else { hi_s = mid - 1; }
    }
    let idx = lo_s * EF_SAMPLE_STEP;
    let limit = min(ef.len, idx + EF_SAMPLE_STEP * 2);
    // Binary search inside the narrow sample window using O(1) `ef_get`!
    var a = idx;
    var b = ef.len - 1;
    if limit - 1 < b && ef_get(ef, limit - 1) >= target {
        b = limit - 1;
    }
    while a < b {
        let mid = a + ((b - a) >> 1);
        if ef_get(ef, mid) < target { a = mid + 1; } else { b = mid; }
    }
    let v = ef_get(ef, a);
    if v >= target { return a, v; }
    return -1, 0;
}

// Stage-1 comptime query: lists all `#mono`-annotated fields on `struct_name`.
fn mono_fields_of(pool: const u8[:], struct_name: const u8[:]) -> (const u8[:])[>..] {
    let notes = decl_notes();
    let short = ct_short_name(struct_name);
    var out: (const u8[:])[>..] = [];
    for n in notes {
        if ct_short_name(decl_str(pool, n.name)) != "mono" { continue; }
        let ow = decl_str(pool, n.owner);
        let dot = find_byte(ow, '.');
        if dot <= 0 { continue; }
        let s_ow = ow[..dot];
        if s_ow == struct_name || ct_short_name(s_ow) == short {
            out.push(ow[dot + 1..]);
        }
    }
    return out;
}
