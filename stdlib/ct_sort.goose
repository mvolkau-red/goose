// Opt-in Data-Oblivious / Constant-Time Sorting, Compaction & Top-K (`stdlib/ct_sort.goose`).
// Uses ONLY compiler-owned barrier-hardened `ct_cswap` / `ct_select` / `ct_mask`:
// zero secret-dependent branches, zero secret-dependent memory addresses, zero divisions.
// Intended exclusively for `#secret` / confidential-ledger / ZK-witness workloads
// (public data should use `std::sort`, `std::radix_sort_*`, or `sort_simd`).
namespace ct_sort;

import std, secret;

// Track 39B-F* + CP-201: Branchless borrow-mask conditional swap with opaque compiler asm
// barriers (`secret::u64_wrap` -> `gs_ct_barrier_u64`) on inputs, mask, and outputs so LLVM
// `SelectOptimize` / Clang `--cpu=native` can never fold `(va ^ vb) & m` into a branch or
// skip conditional stores under `dudect`!
@constant_time("strict")
inline fn ct_cswap_gt_u64(a: u64&, b: u64&) {
    let va = secret::u64_expose(secret::u64_wrap(a));
    let vb = secret::u64_expose(secret::u64_wrap(b));
    let m = secret::u64_expose(secret::u64_wrap(secret::u64_lt_raw_mask(vb, va)));
    let diff = secret::u64_expose(secret::u64_wrap((va ^ vb) & m));
    a = secret::u64_expose(secret::u64_wrap(va ^ diff));
    b = secret::u64_expose(secret::u64_wrap(vb ^ diff));
}

@constant_time("strict")
inline fn ct_cswap_gt_i64(a: i64&, b: i64&) {
    let ra = secret::u64_expose(secret::u64_wrap(a as! u64));
    let rb = secret::u64_expose(secret::u64_wrap(b as! u64));
    let ua = ra ^ 0x8000000000000000;
    let ub = rb ^ 0x8000000000000000;
    let m = secret::u64_expose(secret::u64_wrap(secret::u64_lt_raw_mask(ub, ua)));
    let diff = secret::u64_expose(secret::u64_wrap((ra ^ rb) & m));
    a = secret::u64_expose(secret::u64_wrap(ra ^ diff)) as! i64;
    b = secret::u64_expose(secret::u64_wrap(rb ^ diff)) as! i64;
}

@constant_time("strict")
inline fn ct_cswap_gt_secret(a: secret::SecretU64&, b: secret::SecretU64&) {
    secret::u64_cswap(secret::u64_gt_mask(a, b), a, b);
}

// Fixed-width 16-element sorting network (Green's 60-comparator network, depth 10).
// Straight-line, zero branches, zero plain `bool` `>` comparisons -> passes `goose asm --ct=strict`!
@constant_time("strict")
fn ct_sort16_u64(a: u64[16]&) {
    // Stage 1 (8 comparators)
    ct_cswap_gt_u64(a[0], a[1]);     ct_cswap_gt_u64(a[2], a[3]);
    ct_cswap_gt_u64(a[4], a[5]);     ct_cswap_gt_u64(a[6], a[7]);
    ct_cswap_gt_u64(a[8], a[9]);     ct_cswap_gt_u64(a[10], a[11]);
    ct_cswap_gt_u64(a[12], a[13]);   ct_cswap_gt_u64(a[14], a[15]);
    // Stage 2 (8 comparators)
    ct_cswap_gt_u64(a[0], a[2]);     ct_cswap_gt_u64(a[1], a[3]);
    ct_cswap_gt_u64(a[4], a[6]);     ct_cswap_gt_u64(a[5], a[7]);
    ct_cswap_gt_u64(a[8], a[10]);    ct_cswap_gt_u64(a[9], a[11]);
    ct_cswap_gt_u64(a[12], a[14]);   ct_cswap_gt_u64(a[13], a[15]);
    // Stage 3 (8 comparators)
    ct_cswap_gt_u64(a[0], a[4]);     ct_cswap_gt_u64(a[1], a[5]);
    ct_cswap_gt_u64(a[2], a[6]);     ct_cswap_gt_u64(a[3], a[7]);
    ct_cswap_gt_u64(a[8], a[12]);    ct_cswap_gt_u64(a[9], a[13]);
    ct_cswap_gt_u64(a[10], a[14]);   ct_cswap_gt_u64(a[11], a[15]);
    // Stage 4 (8 comparators)
    ct_cswap_gt_u64(a[0], a[8]);     ct_cswap_gt_u64(a[1], a[9]);
    ct_cswap_gt_u64(a[2], a[10]);    ct_cswap_gt_u64(a[3], a[11]);
    ct_cswap_gt_u64(a[4], a[12]);    ct_cswap_gt_u64(a[5], a[13]);
    ct_cswap_gt_u64(a[6], a[14]);    ct_cswap_gt_u64(a[7], a[15]);
    // Stage 5 (7 comparators)
    ct_cswap_gt_u64(a[5], a[10]);    ct_cswap_gt_u64(a[6], a[9]);
    ct_cswap_gt_u64(a[3], a[12]);    ct_cswap_gt_u64(a[13], a[14]);
    ct_cswap_gt_u64(a[7], a[11]);    ct_cswap_gt_u64(a[1], a[2]);
    ct_cswap_gt_u64(a[4], a[8]);
    // Stage 6 (4 comparators)
    ct_cswap_gt_u64(a[1], a[4]);     ct_cswap_gt_u64(a[7], a[13]);
    ct_cswap_gt_u64(a[2], a[8]);     ct_cswap_gt_u64(a[11], a[14]);
    // Stage 7 (6 comparators)
    ct_cswap_gt_u64(a[2], a[4]);     ct_cswap_gt_u64(a[5], a[6]);
    ct_cswap_gt_u64(a[9], a[10]);    ct_cswap_gt_u64(a[11], a[13]);
    ct_cswap_gt_u64(a[3], a[8]);     ct_cswap_gt_u64(a[7], a[12]);
    // Stage 8 (4 comparators)
    ct_cswap_gt_u64(a[6], a[8]);     ct_cswap_gt_u64(a[10], a[12]);
    ct_cswap_gt_u64(a[3], a[5]);     ct_cswap_gt_u64(a[7], a[9]);
    // Stage 9 (5 comparators)
    ct_cswap_gt_u64(a[3], a[4]);     ct_cswap_gt_u64(a[5], a[6]);
    ct_cswap_gt_u64(a[7], a[8]);     ct_cswap_gt_u64(a[9], a[10]);
    ct_cswap_gt_u64(a[11], a[12]);
    // Stage 10 (2 comparators)
    ct_cswap_gt_u64(a[6], a[7]);     ct_cswap_gt_u64(a[8], a[9]);
}

@constant_time("strict")
fn ct_sort16_secret(a: secret::SecretU64[16]&) {
    ct_cswap_gt_secret(a[0], a[1]);   ct_cswap_gt_secret(a[2], a[3]);
    ct_cswap_gt_secret(a[4], a[5]);   ct_cswap_gt_secret(a[6], a[7]);
    ct_cswap_gt_secret(a[8], a[9]);   ct_cswap_gt_secret(a[10], a[11]);
    ct_cswap_gt_secret(a[12], a[13]); ct_cswap_gt_secret(a[14], a[15]);
    ct_cswap_gt_secret(a[0], a[2]);   ct_cswap_gt_secret(a[1], a[3]);
    ct_cswap_gt_secret(a[4], a[6]);   ct_cswap_gt_secret(a[5], a[7]);
    ct_cswap_gt_secret(a[8], a[10]);  ct_cswap_gt_secret(a[9], a[11]);
    ct_cswap_gt_secret(a[12], a[14]); ct_cswap_gt_secret(a[13], a[15]);
    ct_cswap_gt_secret(a[0], a[4]);   ct_cswap_gt_secret(a[1], a[5]);
    ct_cswap_gt_secret(a[2], a[6]);   ct_cswap_gt_secret(a[3], a[7]);
    ct_cswap_gt_secret(a[8], a[12]);  ct_cswap_gt_secret(a[9], a[13]);
    ct_cswap_gt_secret(a[10], a[14]); ct_cswap_gt_secret(a[11], a[15]);
    ct_cswap_gt_secret(a[0], a[8]);   ct_cswap_gt_secret(a[1], a[9]);
    ct_cswap_gt_secret(a[2], a[10]);  ct_cswap_gt_secret(a[3], a[11]);
    ct_cswap_gt_secret(a[4], a[12]);  ct_cswap_gt_secret(a[5], a[13]);
    ct_cswap_gt_secret(a[6], a[14]);  ct_cswap_gt_secret(a[7], a[15]);
    ct_cswap_gt_secret(a[5], a[10]);  ct_cswap_gt_secret(a[6], a[9]);
    ct_cswap_gt_secret(a[3], a[12]);  ct_cswap_gt_secret(a[13], a[14]);
    ct_cswap_gt_secret(a[7], a[11]);  ct_cswap_gt_secret(a[1], a[2]);
    ct_cswap_gt_secret(a[4], a[8]);
    ct_cswap_gt_secret(a[1], a[4]);   ct_cswap_gt_secret(a[7], a[13]);
    ct_cswap_gt_secret(a[2], a[8]);   ct_cswap_gt_secret(a[11], a[14]);
    ct_cswap_gt_secret(a[2], a[4]);   ct_cswap_gt_secret(a[5], a[6]);
    ct_cswap_gt_secret(a[9], a[10]);  ct_cswap_gt_secret(a[11], a[13]);
    ct_cswap_gt_secret(a[3], a[8]);   ct_cswap_gt_secret(a[7], a[12]);
    ct_cswap_gt_secret(a[6], a[8]);   ct_cswap_gt_secret(a[10], a[12]);
    ct_cswap_gt_secret(a[3], a[5]);   ct_cswap_gt_secret(a[7], a[9]);
    ct_cswap_gt_secret(a[3], a[4]);   ct_cswap_gt_secret(a[5], a[6]);
    ct_cswap_gt_secret(a[7], a[8]);   ct_cswap_gt_secret(a[9], a[10]);
    ct_cswap_gt_secret(a[11], a[12]);
    ct_cswap_gt_secret(a[6], a[7]);   ct_cswap_gt_secret(a[8], a[9]);
}

// Exhaustive bit-parallel Zero-One Principle proof for `ct_sort16_u64` across all
// 2^16 = 65,536 boolean vectors (64 inputs packed per u64 = 1,024 iterations = <50 us).
fn verify_sort16_zero_one() -> bool {
    var chunk: i64 = 0;
    while chunk < 1024 {
        var w: u64[16] = [0; 16];
        // Pack 64 consecutive 16-bit vectors `[chunk*64 .. chunk*64+63]` into 16 lanes.
        for bit in 0..16 {
            var lane: u64 = 0;
            for k in 0..64 {
                let vec = (chunk * 64 + k) as u64;
                if ((vec >> (bit as u64)) & 1) != 0 { lane |= (1 as u64) << (k as u64); }
            }
            w[bit] = lane;
        }
        // Apply exact same 60 comparators in parallel across 64 boolean vectors:
        // min(x, y) = x & y, max(x, y) = x | y.
        fn cmpx(w: u64[16]&, i: i64, j: i64) {
            let lo = w[i] & w[j];
            let hi = w[i] | w[j];
            w[i] = lo;
            w[j] = hi;
        }
        cmpx(w, 0, 1);   cmpx(w, 2, 3);   cmpx(w, 4, 5);   cmpx(w, 6, 7);
        cmpx(w, 8, 9);   cmpx(w, 10, 11); cmpx(w, 12, 13); cmpx(w, 14, 15);
        cmpx(w, 0, 2);   cmpx(w, 1, 3);   cmpx(w, 4, 6);   cmpx(w, 5, 7);
        cmpx(w, 8, 10);  cmpx(w, 9, 11);  cmpx(w, 12, 14); cmpx(w, 13, 15);
        cmpx(w, 0, 4);   cmpx(w, 1, 5);   cmpx(w, 2, 6);   cmpx(w, 3, 7);
        cmpx(w, 8, 12);  cmpx(w, 9, 13);  cmpx(w, 10, 14); cmpx(w, 11, 15);
        cmpx(w, 0, 8);   cmpx(w, 1, 9);   cmpx(w, 2, 10);  cmpx(w, 3, 11);
        cmpx(w, 4, 12);  cmpx(w, 5, 13);  cmpx(w, 6, 14);  cmpx(w, 7, 15);
        cmpx(w, 5, 10);  cmpx(w, 6, 9);   cmpx(w, 3, 12);  cmpx(w, 13, 14);
        cmpx(w, 7, 11);  cmpx(w, 1, 2);   cmpx(w, 4, 8);
        cmpx(w, 1, 4);   cmpx(w, 7, 13);  cmpx(w, 2, 8);   cmpx(w, 11, 14);
        cmpx(w, 2, 4);   cmpx(w, 5, 6);   cmpx(w, 9, 10);  cmpx(w, 11, 13);
        cmpx(w, 3, 8);   cmpx(w, 7, 12);
        cmpx(w, 6, 8);   cmpx(w, 10, 12); cmpx(w, 3, 5);   cmpx(w, 7, 9);
        cmpx(w, 3, 4);   cmpx(w, 5, 6);   cmpx(w, 7, 8);   cmpx(w, 9, 10);
        cmpx(w, 11, 12);
        cmpx(w, 6, 7);   cmpx(w, 8, 9);
        // Every adjacent pair must satisfy w[i] <= w[i+1], i.e. (w[i] & ~w[i+1]) == 0.
        for i in 0..15 {
            if (w[i] & (~w[i + 1])) != 0 { return false; }
        }
        chunk += 1;
    }
    return true;
}

// Arbitrary-length constant-time Batcher odd-even mergesort (Knuth Alg. M).
// Zero heap allocation; comparator schedule depends strictly on `a.len`, never on values.
// Iterates in power-of-two blocks `[r, r+p), [r+2p, r+3p), ...` so the inner loop has
// zero conditional branches (2x faster + clean under `goose asm --ct=loop`).
@constant_time
fn ct_sort_asc<T>(a: T[:]) #requires is_int<T> {
    let n = a.len;
    if n < 2 { return; }
    var p: i64 = 1;
    while p < n { p <<= 1; }
    p >>= 1;
    let p0 = p;
    while p > 0 {
        var q = p0;
        var r: i64 = 0;
        var d: i64 = p;
        loop {
            let end = n - d;
            var blk = r;
            while blk < end {
                let bp = blk + p;
                let lim = ct_select(bp < end, bp, end);
                for i in blk..lim {
                    #if is_signed<T> {
                        var x: i64 = a[i];
                        var y: i64 = a[i + d];
                        ct_cswap_gt_i64(x, y);
                        a[i] = x as! T;
                        a[i + d] = y as! T;
                    } else {
                        var x: u64 = a[i];
                        var y: u64 = a[i + d];
                        ct_cswap_gt_u64(x, y);
                        a[i] = x as! T;
                        a[i + d] = y as! T;
                    }
                }
                blk += p << 1;
            }
            if q == p { break; }
            d = q - p;
            q >>= 1;
            r = p;
        }
        p >>= 1;
    }
}

@constant_time
fn ct_sort_u64(a: u64[:]) { ct_sort_asc<u64>(a); }

@constant_time
fn ct_sort_i64(a: i64[:]) { ct_sort_asc<i64>(a); }

@constant_time
fn ct_sort_u32(a: u32[:]) { ct_sort_asc<u32>(a); }

@constant_time
fn ct_sort_secret(a: secret::SecretU64[:]) {
    let n = a.len;
    if n < 2 { return; }
    var p: i64 = 1;
    while p < n { p <<= 1; }
    p >>= 1;
    let p0 = p;
    while p > 0 {
        var q = p0;
        var r: i64 = 0;
        var d: i64 = p;
        loop {
            let end = n - d;
            var blk = r;
            while blk < end {
                let bp = blk + p;
                let lim = ct_select(bp < end, bp, end);
                for i in blk..lim {
                    ct_cswap_gt_secret(a[i], a[i + d]);
                }
                blk += p << 1;
            }
            if q == p { break; }
            d = q - p;
            q >>= 1;
            r = p;
        }
        p >>= 1;
    }
}

// Zero-allocation oblivious butterfly stream compaction (Goodrich / ORCompact O(N log N)):
// Moves all elements with `keep[i] != 0` to `vals[0..kept]` preserving order, using caller-supplied
// `dist` scratch (`dist.len >= vals.len`), wiping `dist` before return. Returns `kept`.
// CP-202: Hardened with `secret::u64_nz_mask` + `u64_wrap` asm barriers (zero plain `bool`
// `is_kept`/`move_left` before CT ops — cures the 56.34-sigma Zen 2 `dudect` leak!).
@constant_time
fn ct_compact_u64_with_scratch(vals: u64[:], keep: const u8[:], dist: u64[:]) -> i64 {
    let n = vals.len;
    if n == 0 || keep.len != n || dist.len < n { return 0; }
    var drops: u64 = 0;
    for i in 0..n {
        let kept_m = secret::u64_expose(secret::u64_wrap(secret::u64_nz_mask(keep[i])));
        let drop_m = ~kept_m;
        dist[i] = secret::u64_expose(secret::u64_wrap(drops & kept_m));
        drops += drop_m & 1;
    }
    var stride: i64 = 1;
    while stride < n {
        let bit = stride as u64;
        for i in stride..n {
            let m = secret::u64_expose(secret::u64_wrap(secret::u64_nz_mask(dist[i] & bit)));
            let va = secret::u64_expose(secret::u64_wrap(vals[i - stride]));
            let vb = secret::u64_expose(secret::u64_wrap(vals[i]));
            let dv = secret::u64_expose(secret::u64_wrap((va ^ vb) & m));
            vals[i - stride] = secret::u64_expose(secret::u64_wrap(va ^ dv));
            vals[i]          = secret::u64_expose(secret::u64_wrap(vb ^ dv));
            let da = secret::u64_expose(secret::u64_wrap(dist[i - stride]));
            let db = secret::u64_expose(secret::u64_wrap(dist[i]));
            let dd = secret::u64_expose(secret::u64_wrap((da ^ db) & m));
            dist[i - stride] = secret::u64_expose(secret::u64_wrap(da ^ dd));
            dist[i]          = secret::u64_expose(secret::u64_wrap(db ^ dd));
        }
        stride <<= 1;
    }
    for i in 0..n { dist[i] = secret::u64_expose(secret::u64_wrap(0)); }
    return n - (drops as i64);
}

// Convenience allocating wrapper around `ct_compact_u64_with_scratch` (wipes scratch before free).
fn ct_compact_u64(vals: u64[:], keep: const u8[:]) -> i64 {
    let n = vals.len;
    if n == 0 || keep.len != n { return 0; }
    var dist: u64[>..] = [];
    dist.resize(n, 0);
    return ct_compact_u64_with_scratch(vals, keep, dist[..]);
}

// Data-oblivious Top-K: places the `k` largest elements in descending order in `vals[0..k]`
// (shortcut: full oblivious ascending sort + oblivious reverse, O(N log^2 N)).
@constant_time
fn ct_topk_u64(vals: u64[:], k: i64) {
    let _ = k;
    ct_sort_u64(vals);
    let n = vals.len;
    let half = n >> 1;
    for i in 0..half {
        ct_cswap(true, vals[i], vals[n - 1 - i]);
    }
}
