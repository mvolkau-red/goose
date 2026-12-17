// Deterministic reductions across for, simd for, par for, and par simd for:
// all 7 operators (+, *, &, |, ^, min, max), machine integer widths,
// empty/single/large ranges, slices, soa columns, nested reductions, and continue.

soa struct Point { x: i64, y: i64 }

fn main() {
    let n = 50000;
    var xs: i64[>..] = [];
    for i in n { xs.push((i % 97) - 48); }

    // 1. All 7 ops agree across for / simd for / par for / par simd for.
    let s1 = for i in n reduce(+) { xs[i] };
    let s2 = simd for i in n reduce(+) { xs[i] };
    let s3 = par for i in n reduce(+) { xs[i] };
    let s4 = par simd for i in n reduce(+) { xs[i] };
    assert(s1 == s2 && s2 == s3 && s3 == s4);

    let x1 = for &v in xs reduce(^) { v };
    let x2 = par for &v in xs reduce(^) { v };
    assert(x1 == x2);

    let o1 = for i in n reduce(|) { xs[i] & 255 };
    let o2 = par simd for i in n reduce(|) { xs[i] & 255 };
    assert(o1 == o2);

    let a1 = for i in n reduce(&) { xs[i] | 0x0f };
    let a2 = par simd for i in n reduce(&) { xs[i] | 0x0f };
    assert(a1 == a2);

    let mn1 = for i in n reduce(min) { xs[i] };
    let mn2 = par simd for i in n reduce(min) { xs[i] };
    assert(mn1 == mn2 && mn1 == -48);

    let mx1 = for i in n reduce(max) { xs[i] };
    let mx2 = par simd for i in n reduce(max) { xs[i] };
    assert(mx1 == mx2 && mx1 == 48);

    // Multiplication with wrapping arithmetic on non-trivial factors.
    let p1 = for i in 1..20000 reduce(*) { ((i * 2 + 1) as u64) };
    let p2 = par simd for i in 1..20000 reduce(*) { ((i * 2 + 1) as u64) };
    assert(p1 == p2);

    // 2. Empty ranges return each operator's exact identity element.
    let e_add: i64 = par for i in 0..0 reduce(+) { i };
    let e_mul: i64 = par for i in 0..0 reduce(*) { i };
    let e_and: u32 = par for i in 0..0 reduce(&) { i as u32 };
    let e_or:  u32 = par for i in 0..0 reduce(|) { i as u32 };
    let e_xor: u32 = par for i in 0..0 reduce(^) { i as u32 };
    let e_min_i8: i8 = par for i in 0..0 reduce(min) { i as i8 };
    let e_max_i8: i8 = par for i in 0..0 reduce(max) { i as i8 };
    let e_min_u8: u8 = par for i in 0..0 reduce(min) { i as u8 };
    let e_max_u8: u8 = par for i in 0..0 reduce(max) { i as u8 };
    assert(e_add == 0 && e_mul == 1 && e_and == 4294967295 && e_or == 0 && e_xor == 0);
    assert(e_min_i8 == 127 && e_max_i8 == -128 && e_min_u8 == 255 && e_max_u8 == 0);

    // 3. Narrow integer types (u8/i16/i32) with wrapping.
    let u8s = par for i in 1000 reduce(+) { (i & 255) as u8 };
    let u8seq = for i in 1000 reduce(+) { (i & 255) as u8 };
    assert(u8s == u8seq);

    let i32m = par simd for i in 10000 reduce(min) { ((i % 500) - 250) as i32 };
    assert(i32m == -250);

    // 4. SoA column reduction.
    var pts: Point[>..] = [];
    for i in 4096 { pts.push(Point { x: i, y: i * 2 }); }
    let soa_sum = par simd for i in pts.len reduce(+) { pts[i].x + pts[i].y };
    assert(soa_sum == 3 * (4096 * 4095 / 2));

    // 5. Nested reductions (par outer, seq inner).
    let nested = par for i in 256 reduce(+) {
        for j in 32 reduce(+) { i * 32 + j }
    };
    assert(nested == (256 * 32) * (256 * 32 - 1) / 2);

    // 6. Continue skips an iteration without adding to accumulator.
    let evens = par for i in 1000 reduce(+) {
        if (i & 1) != 0 { continue; }
        i
    };
    assert(evens == 500 * 499);

    // 7. Discarded statement-position reduction compiles and runs cleanly.
    par for i in 100 reduce(+) { i };

    print(s4, " ", x2, " ", mn2, " ", mx2, " ", p2, " ", u8s, " ", soa_sum, " ", nested, " ", evens);
}
