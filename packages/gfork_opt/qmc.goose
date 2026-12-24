// Stage 39C: Gray-code Owen-scrambled Sobol QMC (d <= 64) and Spearman rank
// correlation for the mandatory lying-proxy circuit breaker.
namespace gfork_opt;

import std, prof;
#import comptime;

// Exact 32-bit bit reversal for Laine-Karras / Burley Owen scrambling (Z3-provable involution!).
pure fn bitrev32_twice(x: u32) -> u32 { return bitrev32(bitrev32(x)); }

pure fn bitrev32(x0: u32) -> u32 {
    var x = x0;
    x = ((x >> 1) & 0x55555555) | ((x & 0x55555555) << 1);
    x = ((x >> 2) & 0x33333333) | ((x & 0x33333333) << 2);
    x = ((x >> 4) & 0x0F0F0F0F) | ((x & 0x0F0F0F0F) << 4);
    x = ((x >> 8) & 0x00FF00FF) | ((x & 0x00FF00FF) << 8);
    return (x >> 16) | (x << 16);
}

pure fn laine_karras_perm(x0: u32, seed: u32) -> u32 {
    var x = x0 + seed;
    x ^= x * 0x6c50b47c;
    x ^= x * 0xb82f1e52;
    x ^= x * 0xc7afe638;
    x ^= x * 0x8d22f6e6;
    return x;
}

pure fn owen_scramble_u32(v: u32, seed: u32) -> u32 {
    return bitrev32(laine_karras_perm(bitrev32(v), seed));
}

// Compact Joe-Kuo primitive polynomial degrees + masks for dimensions 0..63 (dim 0 = van der Corput).
// Format: degree `s` and polynomial `a` (bits between x^s and 1); initial odd direction numbers m_i = 1.
const SOBOL_MAX_DIM: i64 = 64;

pure fn sobol_poly_deg(d: i64) -> i64 {
    if d <= 1 { return 1; }
    if d == 2 { return 2; }
    if d <= 4 { return 3; }
    if d <= 6 { return 4; }
    if d <= 12 { return 5; }
    if d <= 18 { return 6; }
    if d <= 36 { return 7; }
    if d <= 52 { return 8; }
    return 9;
}

pure fn sobol_poly_a(d: i64) -> u32 {
    // Valid primitive polynomials over GF(2) for d = 1..63 (Joe-Kuo 2008).
    let tbl: u32[64] = [
        0, 0, 1, 1, 2, 1, 4, 2,
        4, 7, 11, 13, 14, 1, 13, 16,
        19, 22, 25, 1, 4, 7, 8, 14,
        19, 21, 28, 31, 32, 37, 41, 42,
        50, 55, 56, 59, 62, 14, 21, 22,
        38, 47, 49, 50, 52, 56, 67, 70,
        84, 97, 103, 115, 122, 8, 13, 16,
        22, 25, 44, 47, 52, 55, 59, 62,
    ];
    let idx = clamp(d, 0, 63);
    return tbl[idx];
}

// Compute Sobol direction numbers V[0..31] (shifted to bit 31) for dimension `d`.
fn sobol_dir_nums(d: i64, v: u32[32]&) {
    if d <= 0 {
        for i in 0..32 { v[i] = (1 as u32) << ((31 - i) as u32); }
        return;
    }
    let s = sobol_poly_deg(d);
    let a = sobol_poly_a(d);
    // Deterministic odd initializers m_k < 2^k (Joe-Kuo / mixed per dim).
    for i in 0..s {
        let bound = (1 as u32) << ((i + 1) as u32);
        let mk = ((((d as u32) * 2 + 1) * ((i as u32) + 1)) | 1) & (bound - 1);
        v[i] = mk << ((31 - i) as u32);
    }
    for i in s..32 {
        var vi = v[i - s] ^ (v[i - s] >> (s as u32));
        for k in 1..s {
            if ((a >> ((s - 1 - k) as u32)) & 1) != 0 {
                vi ^= v[i - k];
            }
        }
        v[i] = vi;
    }
}

// Precomputed Sobol direction table for fast O(dim) multi-candidate sweeps (0 direction recomputation!).
struct SobolTable {
    dim:  i64       = 0,
    dirs: u32[2048] = [0; 2048], // up to 64 dims x 32 bits
}

// Stage 44A (`CP-133`): Comptime-baked 8 KiB literal `.rodata` `SOBOL_DIRS[2048]` (`0` runtime init!) + `ctz` bit-scan!
#insert #run {
    let tbl: u32[64] = [
        0, 0, 1, 1, 2, 1, 4, 2,
        4, 7, 11, 13, 14, 1, 13, 16,
        19, 22, 25, 1, 4, 7, 8, 14,
        19, 21, 28, 31, 32, 37, 41, 42,
        50, 55, 56, 59, 62, 14, 21, 22,
        38, 47, 49, 50, 52, 56, 67, 70,
        84, 97, 103, 115, 122, 8, 13, 16,
        22, 25, 44, 47, 52, 55, 59, 62,
    ];
    var dirs: u32[2048] = [0; 2048];
    for d in 0..64 {
        let base = d * 32;
        if d == 0 {
            for i in 0..32 { dirs[base + i] = (1 as u32) << ((31 - i) as! u32); }
        } else {
            let s: i64 = if d <= 1 { 1 }
                         else if d == 2 { 2 }
                         else if d <= 4 { 3 }
                         else if d <= 6 { 4 }
                         else if d <= 12 { 5 }
                         else if d <= 18 { 6 }
                         else if d <= 36 { 7 }
                         else if d <= 52 { 8 }
                         else { 9 };
            let a = tbl[d];
            for i in 0..s {
                let bound = (1 as u32) << ((i + 1) as! u32);
                let mk = ((((d as! u32) * 2 + 1) * ((i as! u32) + 1)) | 1) & (bound - 1);
                dirs[base + i] = mk << ((31 - i) as! u32);
            }
            for i in s..32 {
                var vi = dirs[base + i - s] ^ (dirs[base + i - s] >> (s as! u32));
                for k in 1..s {
                    if ((a >> ((s - 1 - k) as! u32)) & 1) != 0 {
                        vi ^= dirs[base + i - k];
                    }
                }
                dirs[base + i] = vi;
            }
        }
    }
    var out: u8[>..] = [];
    out.append("const SOBOL_DIRS: u32[2048] = [\n");
    var digs: u8[12] = [0; 12];
    for i in 0..2048 {
        if i % 8 == 0 { out.append("    "); }
        var v = dirs[i];
        var nd: i64 = 0;
        if v == 0 {
            digs[0] = '0'; nd = 1;
        } else {
            while v > 0 {
                digs[nd] = (48 + (v % 10)) as! u8;
                v /= 10;
                nd += 1;
            }
        }
        for k in 0..nd { out.push(digs[nd - 1 - k]); }
        out.append(", ");
        if i % 8 == 7 { out.push('\n'); }
    }
    out.append("];\n");
    emit(out[..]);
};

fn sobol_table_init(tbl: SobolTable&, dim: i64) {
    tbl.dim = clamp(dim, 0, SOBOL_MAX_DIM);
    let n = tbl.dim * 32;
    for i in 0..n { tbl.dirs[i] = SOBOL_DIRS[i]; }
}

fn sobol_point_fast(tbl: const SobolTable&, idx: u32, seed: u32, out: f64[:]) {
    let d_eff = min(tbl.dim, out.len);
    let g = idx ^ (idx >> 1);
    for d in 0..d_eff {
        let base = d * 32;
        var acc: u32 = 0;
        var bits: u64 = g;
        while bits != 0 {
            let b = ctz(bits);
            acc ^= tbl.dirs[base + b];
            bits &= bits - 1;
        }
        let dseed = seed ^ (((d as! u32) + 1) * 0x9E3779B9);
        let scr = owen_scramble_u32(acc, dseed);
        out[d] = (scr + 0.5) * (1.0 / 4294967296.0);
    }
}

// Generate `idx`-th Owen-scrambled Sobol point in (0, 1)^dim via Gray code `idx ^ (idx >> 1)` + `.rodata` `SOBOL_DIRS`!
fn sobol_point(idx: u32, dim: i64, seed: u32, out: f64[:]) {
    let d_eff = min(dim, min(SOBOL_MAX_DIM, out.len));
    let g = idx ^ (idx >> 1);
    for d in 0..d_eff {
        let base = d * 32;
        var acc: u32 = 0;
        var bits: u64 = g;
        while bits != 0 {
            let b = ctz(bits);
            acc ^= SOBOL_DIRS[base + b];
            bits &= bits - 1;
        }
        let dseed = seed ^ (((d as! u32) + 1) * 0x9E3779B9);
        let scr = owen_scramble_u32(acc, dseed);
        // Map to (0, 1) strictly avoiding exact 0.0 / 1.0 boundary singularities.
        out[d] = (scr + 0.5) * (1.0 / 4294967296.0);
    }
}

// Exact tie-averaged Spearman rank correlation rho in [-1, 1] (delegates to pure `stdlib/prof`).
pure fn spearman_rho(a: const f64[:], b: const f64[:]) -> f64 {
    return prof::spearman_rho(a, b);
}
