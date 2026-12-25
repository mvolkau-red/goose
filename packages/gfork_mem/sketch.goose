// Stage 49A: Ablation-Gated 32–128 B Binary SimHash/HDC Sidecar (`packages/gfork_mem/sketch.goose`).
// Strictly routing/dedup/drift sidecar ONLY (NEVER used for payload reconstruction!).
// `sketch256_hamming` compiles to 4x `xor` + `popcount` (~2 ns/sketch).
namespace gfork_mem;

import std;

struct Sketch256 {
    w0: u64 = 0,
    w1: u64 = 0,
    w2: u64 = 0,
    w3: u64 = 0,
}

struct Sketch1024 {
    w: u64[16] = [0; 16],
}

pure inline fn sketch_mix64(x: u64) -> u64 {
    var z = x + 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

// 4x `xor` + `popcount` exact Hamming distance in `0..=256` (~2 ns/sketch).
#inline(always)
pure inline fn sketch256_hamming(a: Sketch256, b: Sketch256) -> i64
    ensures result >= 0 && result <= 256
{
    return popcount(a.w0 ^ b.w0) + popcount(a.w1 ^ b.w1) +
           popcount(a.w2 ^ b.w2) + popcount(a.w3 ^ b.w3);
}

pure inline fn sketch256_sim(a: Sketch256, b: Sketch256) -> f64 {
    return 1.0 - sketch256_hamming(a, b) / 256.0;
}

pure inline fn sketch1024_hamming(a: const Sketch1024&, b: const Sketch1024&) -> i64
    ensures result >= 0 && result <= 1024
{
    var d: i64 = 0;
    for i in 0..16 { d += popcount(a.w[i] ^ b.w[i]); }
    return d;
}

// 1-bit sign projection from a 256-dim `code_features::encode_code_vec` vector into 32 B `Sketch256`.
pure fn sketch256_from_code_vec(v: const f32[256]&) -> Sketch256 {
    var w0: u64 = 0;
    var w1: u64 = 0;
    var w2: u64 = 0;
    var w3: u64 = 0;
    for i in 0..64 {
        let bit = (1 as u64) << (i as! u64);
        if v[i]       >= 0.0 { w0 |= bit; }
        if v[64 + i]  >= 0.0 { w1 |= bit; }
        if v[128 + i] >= 0.0 { w2 |= bit; }
        if v[192 + i] >= 0.0 { w3 |= bit; }
    }
    return Sketch256 { w0: w0, w1: w1, w2: w2, w3: w3 };
}

// Fast 32 B SimHash over whitespace-normalized character 4-grams (arbitrary code/text/memory spans).
pure fn sketch256_from_bytes(s: const u8[:]) -> Sketch256 {
    var acc: i32[256] = [0; 256];
    if s.len == 0 { return Sketch256 {}; }
    var win: u64 = 0;
    var seen: i64 = 0;
    var prev_ws = true;
    var hashed_any = false;
    for b in s {
        let is_ws = b == ' ' || b == '\t' || b == '\r' || b == '\n';
        if is_ws {
            if prev_ws { continue; }
            prev_ws = true;
        } else {
            prev_ws = false;
        }
        var c = if is_ws { ' ' as u8 } else { b };
        if c >= 'A' && c <= 'Z' { c += 32; }
        win = ((win << 8) | c) & 0xFFFFFFFF;
        seen += 1;
        if seen >= 4 {
            hashed_any = true;
            let h0 = sketch_mix64(win ^ 0xA0761D6478BD642F);
            let h1 = sketch_mix64(win ^ 0xE7037ED1A0B428DB);
            let h2 = sketch_mix64(win ^ 0x8EBC6AF09C88C6E3);
            let h3 = sketch_mix64(win ^ 0x589965CC75374CC3);
            for k in 0..64 {
                let sh = k as! u64;
                acc[k]       += if ((h0 >> sh) & 1) != 0 { 1 } else { -1 };
                acc[64 + k]  += if ((h1 >> sh) & 1) != 0 { 1 } else { -1 };
                acc[128 + k] += if ((h2 >> sh) & 1) != 0 { 1 } else { -1 };
                acc[192 + k] += if ((h3 >> sh) & 1) != 0 { 1 } else { -1 };
            }
        }
    }
    if !hashed_any && seen > 0 {
        let h0 = sketch_mix64(win ^ 0xA0761D6478BD642F);
        let h1 = sketch_mix64(win ^ 0xE7037ED1A0B428DB);
        let h2 = sketch_mix64(win ^ 0x8EBC6AF09C88C6E3);
        let h3 = sketch_mix64(win ^ 0x589965CC75374CC3);
        for k in 0..64 {
            let sh = k as! u64;
            acc[k]       += if ((h0 >> sh) & 1) != 0 { 1 } else { -1 };
            acc[64 + k]  += if ((h1 >> sh) & 1) != 0 { 1 } else { -1 };
            acc[128 + k] += if ((h2 >> sh) & 1) != 0 { 1 } else { -1 };
            acc[192 + k] += if ((h3 >> sh) & 1) != 0 { 1 } else { -1 };
        }
    }
    var w0: u64 = 0;
    var w1: u64 = 0;
    var w2: u64 = 0;
    var w3: u64 = 0;
    for k in 0..64 {
        let bit = (1 as u64) << (k as! u64);
        if acc[k]       >= 0 { w0 |= bit; }
        if acc[64 + k]  >= 0 { w1 |= bit; }
        if acc[128 + k] >= 0 { w2 |= bit; }
        if acc[192 + k] >= 0 { w3 |= bit; }
    }
    return Sketch256 { w0: w0, w1: w1, w2: w2, w3: w3 };
}

// 128 B high-resolution SimHash sidecar for large memory clusters / subtree routing.
pure fn sketch1024_from_bytes(s: const u8[:]) -> Sketch1024 {
    var out = Sketch1024 {};
    if s.len == 0 { return out; }
    // Derive 4 independent salted 256-bit projections via streaming chunk fold.
    let n = s.len;
    let q = max(1, n / 4);
    for seg in 0..4 {
        let a = min(n, seg * q);
        let b = if seg == 3 { n } else { min(n, (seg + 1) * q) };
        let sk = sketch256_from_bytes(s[a..b]);
        out.w[seg * 4 + 0] = sk.w0;
        out.w[seg * 4 + 1] = sk.w1;
        out.w[seg * 4 + 2] = sk.w2;
        out.w[seg * 4 + 3] = sk.w3;
    }
    return out;
}

// Write-time near-duplicate suppressor & context-drift novelty gate over `Sketch256`.
root struct SketchDedup {
    sketches:  Sketch256[>..],
    max_dist:  i64 = 24, // <= 24/256 (~90.6% bit agreement) treated as near-duplicate
    total_in:  i64 = 0,
    total_dup: i64 = 0,
}

// Returns `(is_novel, nearest_idx, min_hamming)`. If `is_novel`, inserts `sk` into `d`.
fn sketch_dedup_admit(d: SketchDedup&, sk: Sketch256) -> bool, i64, i64 {
    d.total_in += 1;
    var best_idx: i64 = -1;
    var best_dist: i64 = 257;
    for i in 0..d.sketches.len {
        let hd = sketch256_hamming(d.sketches[i], sk);
        if hd < best_dist {
            best_dist = hd;
            best_idx = i;
            if hd == 0 { break; }
        }
    }
    if best_idx >= 0 && best_dist <= d.max_dist {
        d.total_dup += 1;
        return false, best_idx, best_dist;
    }
    d.sketches.push(sk);
    return true, best_idx, best_dist;
}

pure fn sketch_dedup_ratio(d: const SketchDedup&) -> f64 {
    if d.total_in <= 0 { return 0.0; }
    return (d.total_dup as f64) / d.total_in;
}

// `53A-SPILL-GUARD`: Compact `144 B` (`1024`-bit, `k=4`) whole-symbol spill Bloom filter with
// fail-closed `50%`-popcount saturation fuse (`pop_bits >= 512` -> `saturated = true`, `may_contain = true`).
struct SymbolSpillBloom {
    words:     u64[16] = [0; 16], // 128 B (1024 bits)
    inserted:  u32     = 0,
    pop_bits:  u32     = 0,
    saturated: bool    = false,
    _pad:      u8[7]   = [0; 7],
}

pure fn spill_bloom_hash(sym: const u8[:]) -> u64, u64 {
    var h1: u64 = 0xCBF29CE484222325;
    for b in sym { h1 = (h1 ^ b) * 0x100000001B3; }
    let a = sketch_mix64(h1);
    let b = sketch_mix64(a ^ 0x9E3779B97F4A7C15) | 1;
    return a, b;
}

fn spill_bloom_insert(bf: SymbolSpillBloom&, sym: const u8[:]) {
    if sym.len == 0 || bf.saturated { return; }
    let h1, h2 = spill_bloom_hash(sym);
    for k in 0..4 {
        let bit_idx = ((h1 + (k as! u64) * h2) & 1023) as i64;
        let w = bit_idx >> 6;
        let m = (1 as u64) << ((bit_idx & 63) as! u64);
        if (bf.words[w] & m) == 0 {
            bf.words[w] |= m;
            bf.pop_bits += 1;
        }
    }
    bf.inserted += 1;
    if bf.pop_bits >= 512 { bf.saturated = true; }
}

pure fn spill_bloom_may_contain(bf: const SymbolSpillBloom&, sym: const u8[:]) -> bool {
    if sym.len == 0 { return false; }
    if bf.saturated { return true; } // Fail-closed saturation fuse!
    let h1, h2 = spill_bloom_hash(sym);
    for k in 0..4 {
        let bit_idx = ((h1 + (k as! u64) * h2) & 1023) as i64;
        let w = bit_idx >> 6;
        let m = (1 as u64) << ((bit_idx & 63) as! u64);
        if (bf.words[w] & m) == 0 { return false; }
    }
    return true;
}
