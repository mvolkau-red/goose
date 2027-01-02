// Modular calls (src/z3prove.h): a call that stays a call judges the callee's requires in the
// caller, assumes its ensures with `result` bound to the call's value, and forgets only what
// the callee may write. `recursive fn` is never inlined, so these annotations hold at -O0 and
// at -O1. A compiler built without Z3 keeps every check and does not verify them.

import os;

var count: i64 = 0;
var other: i64 = 0;

// Every call passes a count it has proved: from a constant, from the caller's own requires, and
// from the ensures of the call before (twice).
recursive fn bump(n: i64) -> i64
    requires n >= 0                            // contract:proved
    ensures result == n + 1                    // contract:proved
{
    count += 1;
    n + 1
}

// The second bump's argument is only known non-negative from the first one's ensures.
fn twice(n: i64) -> i64
    requires n >= 0 && n < 100                 // contract:proved
    ensures result == n + 2                    // contract:proved
{
    bump(bump(n))
}

// The callee writes `count`: `other` keeps the value assigned before the call.
fn frame()
    ensures other == 5                         // contract:proved
{
    other = 5;
    bump(1);
}

recursive fn touch(n: i64) -> i64
    ensures result > 0                         // contract:kept
{
    if n > 100 { other = n; }
    n & 255
}

// This callee may write `other`: nothing is known of it afterwards.
fn broken_frame()
    ensures other == 5                         // contract:kept
{
    other = 5;
    touch(1);
}

// A call whose requires the caller cannot show keeps the callee's own check.
recursive fn positive(n: i64) -> i64
    requires n > 0                             // contract:kept
{
    n
}

// A recursive call is judged like any other: the clause holds for n / 2 from n >= 0, and
// the ensures assumed at the recursive call gives the one the body needs.
recursive fn halvings(n: i64) -> i64
    requires n >= 0                            // contract:proved
    ensures result >= 1                        // contract:proved
{
    if n < 2 { 1 } else { halvings(n / 2) }
}

// old(e) is e at entry: the callee grows the array by one, and the caller learns the new length
// from it. Without the ensures the call would leave the length unknown.
recursive fn grow(xs: i64[>..]&, v: i64)
    ensures xs.len == old(xs.len) + 1          // contract:proved
{
    xs.push(v);
}

fn grown() -> i64
    ensures result == 3                        // contract:proved
{
    var xs: i64[>..] = [1, 2];
    grow(xs, 7);
    return xs.len + (xs[2] & 0);               // z3:elide
}

fn main() {
    let k = arg_count();
    print(bump(5), " ", twice(k % 50), " ", touch(k + 5), " ", positive(k + 1), " ", halvings(1000), "\n");
    frame();
    broken_frame();
    print(grown(), "\n");
}
