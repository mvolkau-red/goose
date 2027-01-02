// runtime-debug: signed arithmetic the Z3 tier proves free of overflow loses its debug check (src/z3prove.h, Overflow)
// An annotation on a line says that every signed + - * there is proved free of overflow from what
// the path knows (requires, loop ranges), so a GS_DEBUG build emits no check, or that each keeps it.
// Verified at -O0 and -O1 by --contracts-test. A compiler built without Z3 keeps every check.

import os;

fn mix(n: i64, m: i64) -> i64
    requires n >= 0 && n < 1000
{
    var t: i64 = 0;
    for i in n {
        let d = i * 2;                         // z3:nochk
        t += d;                                // z3:chk
    }
    let a = n + 1;                             // z3:nochk
    let b = m + 1;                             // z3:chk
    var c: i64 = n;
    c++;                                       // z3:nochk
    t + a + b + c
}

fn main() {
    let k = arg_count();
    print(mix(k * 100, arg_count()), "\n");
}
