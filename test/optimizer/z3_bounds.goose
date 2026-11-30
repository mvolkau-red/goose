// Bounds checks BCE keeps that the Z3 tier proves from what the path knows: requires, loop
// invariants, earlier kept checks, nonlinear arithmetic (src/z3prove.h, IndexCheck). At -O1.
// A compiler built without Z3 keeps them and does not verify these annotations.

import os;

fn main() {
    let k = arg_count();
    var xs: i64[>..] = [];
    for i in 8 { xs.push(i * 10); }
    var s: i64 = 0;
    // i * 2 is nonlinear for BCE; with 0 <= i <= xs.len stated (i64 wraps, so i >= 0 alone
    // allows i = 2^62, where i * 2 is negative), Z3 proves 0 <= i * 2 < xs.len.
    var i = 0;
    while i * 2 < xs.len
        invariant i >= 0 && i <= xs.len           // contract:proved
    {
        s += xs[i * 2];                        // z3:elide
        i += 1;
    }
    // The same loop without the invariant: i could be negative, so the check stays.
    var j = 0;
    while j * 2 < xs.len {
        s += xs[j * 2];                        // z3:keep
        j += 1;
    }
    print(s, " ", k > 0);
}
