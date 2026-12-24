// Deterministic reductions across for, simd for, par for, and par simd for:
// integer ops (+, *, &, |, ^, min, max), float `reduce var`, narrow integer widths,
// empty/single/large ranges, slices, soa columns, nested loops, and continue.

import std;

soa struct Point { x: i64, y: i64 }

fn main() {
    let n = 50000;
    var xs: i64[>..] = [];
    for i in n { xs.push((i % 97) - 48); }

    // 1. Integer reductions agree across for / simd for / par for / par simd for.
    var s1: i64 = 0; for i in n { s1 += xs[i]; }
    var s2: i64 = 0; simd for i in n { s2 += xs[i]; }
    var s3: i64 = 0; par for i in n { s3 += xs[i]; }
    var s4: i64 = 0; par simd for i in n { s4 += xs[i]; }
    assert(s1 == s2 && s2 == s3 && s3 == s4);

    var x1: i64 = 0; for &v in xs { x1 ^= v; }
    var x2: i64 = 0; par for &v in xs { x2 ^= v; }
    assert(x1 == x2);

    var o1: i64 = 0; for i in n { o1 |= xs[i] & 255; }
    var o2: i64 = 0; par simd for i in n { o2 |= xs[i] & 255; }
    assert(o1 == o2);

    var a1: i64 = -1; for i in n { a1 &= xs[i] | 0x0f; }
    var a2: i64 = -1; par simd for i in n { a2 &= xs[i] | 0x0f; }
    assert(a1 == a2);

    var mn1: i64 = 9223372036854775807; for i in n { mn1 = min(mn1, xs[i]); }
    var mn2: i64 = 9223372036854775807; par simd for i in n { mn2 = min(mn2, xs[i]); }
    assert(mn1 == mn2 && mn1 == -48);

    var mx1: i64 = -9223372036854775807; for i in n { mx1 = max(mx1, xs[i]); }
    var mx2: i64 = -9223372036854775807; par simd for i in n { mx2 = max(mx2, xs[i]); }
    assert(mx1 == mx2 && mx1 == 48);

    // Multiplication with wrapping arithmetic on non-trivial factors.
    var p1: u64 = 1; for i in 1..20000 { p1 *= ((i * 2 + 1) as u64); }
    var p2: u64 = 1; par simd for i in 1..20000 { p2 *= ((i * 2 + 1) as u64); }
    assert(p1 == p2);

    // 2. Empty ranges preserve the initial accumulator value.
    var e_add: i64 = 0; par for i in 0..0 { e_add += i; }
    var e_mul: i64 = 1; par for i in 0..0 { e_mul *= i; }
    var e_and: u32 = 4294967295; par for i in 0..0 { e_and &= i as u32; }
    var e_or:  u32 = 0; par for i in 0..0 { e_or |= i as u32; }
    var e_xor: u32 = 0; par for i in 0..0 { e_xor ^= i as u32; }
    assert(e_add == 0 && e_mul == 1 && e_and == 4294967295 && e_or == 0 && e_xor == 0);

    // 3. Narrow integer types (u8/i32) with wrapping.
    var u8s: u8 = 0; par for i in 1000 { u8s += (i & 255) as u8; }
    var u8seq: u8 = 0; for i in 1000 { u8seq += (i & 255) as u8; }
    assert(u8s == u8seq);

    var i32m: i32 = 2147483647;
    par simd for i in 10000 { i32m = min(i32m, ((i % 500) - 250) as i32); }
    assert(i32m == -250);

    // 4. SoA column reduction.
    var pts: Point[>..] = [];
    for i in 4096 { pts.push(Point { x: i, y: i * 2 }); }
    var soa_sum: i64 = 0;
    par simd for i in pts.len { soa_sum += pts[i].x + pts[i].y; }
    assert(soa_sum == 3 * (4096 * 4095 / 2));

    // 5. Nested reductions (par outer, seq inner).
    var nested: i64 = 0;
    par for i in 256 {
        var row: i64 = 0;
        for j in 32 { row += i * 32 + j; }
        nested += row;
    }
    assert(nested == (256 * 32) * (256 * 32 - 1) / 2);

    // 6. Continue skips an iteration without adding to accumulator.
    var evens: i64 = 0;
    par for i in 1000 {
        if (i & 1) != 0 { continue; }
        evens += i;
    }
    assert(evens == 500 * 499);

    // 7. Deterministic float reduction (`reduce var`) matches across par/simd.
    reduce var fs1: f64 = 0.0;
    simd for i in 1024 { fs1 += (i + 1) as f64; }
    reduce var fs2: f64 = 0.0;
    par simd for i in 1024 { fs2 += (i + 1) as f64; }
    assert(fs1 == fs2 && fs2 == 524800.0);

    print(s4, " ", x2, " ", mn2, " ", mx2, " ", p2, " ", u8s, " ", soa_sum, " ", nested, " ", evens);
}
