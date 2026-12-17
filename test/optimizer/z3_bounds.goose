// Bounds checks BCE keeps that the Z3 tier proves from what the path knows: requires, loop
// invariants, earlier kept checks, nonlinear arithmetic (src/z3prove.h, IndexCheck). At -O1.
// A compiler built without Z3 keeps them and does not verify these annotations.

import os;

fn sum_strided(xs: const i64[:], stride: i64) -> i64
    requires stride >= 1 && stride <= 4
{
    var s: i64 = 0;
    // i * stride is variable-by-variable (nonlinear for BCE); with 0 <= i <= xs.len
    // and 1 <= stride <= 4, Z3 proves 0 <= i * stride < xs.len (no i64 wraparound).
    var i = 0;
    while i * stride < xs.len
        invariant i >= 0 && i <= xs.len           // contract:proved
    {
        s += xs[i * stride];                      // z3:elide
        i += 1;
    }
    // The same loop without the invariant: i could be negative or wrap, so the check stays.
    var j = 0;
    while j * stride < xs.len {
        s += xs[j * stride];                      // z3:keep
        j += 1;
    }
    return s;
}

fn main() {
    let k = arg_count();
    var xs: i64[>..] = [];
    for i in 8 { xs.push(i * 10); }
    let stride = if k > 1000000 { 3 } else { 2 };
    print(sum_strided(xs, stride), " ", k > 0);
}
