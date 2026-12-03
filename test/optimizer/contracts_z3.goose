// The Z3 contract tier (src/z3prove.h): each clause line says whether its checks are all
// gone at compile time (proved, or folded by the optimizer) or kept as run-time checks, at
// -O1 and at -O0. At -O1 calls are inlined, so a requires is proved where the arguments are
// known; at -O0 each call is judged against the callee's clauses (modular calls), and a
// requires every call proves loses the callee's own check. A compiler built without Z3 keeps
// every check and does not verify these annotations.

import os;

var total: i64 = 0;

fn clamp(x: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi                          // contract:proved
    ensures result >= lo && result <= hi       // contract:proved
{
    if x < lo { return lo; }
    if x > hi { return hi; }
    x
}

// u8 wraps: 255 + 1 is 0, still not 255.
fn inc(x: u8) -> u8
    ensures result != x                        // contract:proved
{
    x + 1
}

// Called with a value only known at run time: a = -1 breaks the requires, and i64 wraps,
// so a = i64 max makes a - (-a) negative.
fn diff(a: i64, b: i64) -> i64
    requires a >= b                            // contract:kept
    ensures result >= 0                        // contract:kept
{
    a - b
}

// Called with a for loop's counter: 0 <= i < 3 is known in the body.
fn below(i: i64, n: i64) -> i64
    requires i >= 0 && i < n                   // contract:proved
{
    n - i
}

// Says nothing: a length is never negative. Proved, and flagged as vacuous.
fn width(xs: i64[>..]) -> i64
    ensures xs.len >= 0                        // contract:vacuous
{
    xs.len
}

// A u32 shifted by an i64 count: the count is masked to 0..31, as Goose defines shifts.
fn top_clear(x: u32) -> u32
    ensures result >> 31 == 0                  // contract:proved
{
    x >> 33
}

fn maxi(a: i64, b: i64) -> i64
    ensures result >= a && result >= b         // contract:proved
{
    if a > b { a } else { b }
}

// The global may start anywhere: nothing bounds it before the call.
fn add(n: i64)
    requires n >= 0                            // contract:kept
    ensures total >= n                         // contract:kept
{
    total += n;
}

// A loop invariant: holds on entry (len 0, i 0), kept by each pass (one push, i + 1), so
// after the loop len == n, which proves the ensures.
fn squares(n: i64) -> i64[>..]
    requires n >= 0                            // contract:proved
    ensures result.len == n                    // contract:proved
{
    var xs: i64[>..] = [];
    for i in n
        invariant xs.len == i                  // contract:proved
    {
        xs.push(i * i);
    }
    return xs;
}

// A while loop's invariant: k*1000 is nonlinear in form, linear for Z3 (a constant factor).
fn sum_to(n: i64) -> i64
    requires n >= 0 && n < 1000                // contract:kept
{
    var s: i64 = 0;
    var k: i64 = 0;
    while k < n
        invariant s >= 0 && k >= 0 && k <= n && s <= k * 1000   // contract:proved
    {
        k += 1;
        s += k;
    }
    s
}

fn main() {
    var x: i64 = 0;
    for i in 3 { x += clamp(i * 5, 0, 7) + below(i, 3) + maxi(i, 2); }
    let k = arg_count();
    x += diff(k, -k);
    var y: u8 = 250;
    for i in 3 { y = inc(y); }
    add(x);
    print(x, " ", y, " ", total, " ", squares(3), " ", sum_to(k + 3), " ", width([7, 8]), " ", top_clear(4));
}
