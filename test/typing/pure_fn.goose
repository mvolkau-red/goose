// `pure fn` (src/purity.h): checked purity, and what it is used for. Calls in contract
// clauses must be pure; a call of a pure function in a clause is the same value for the same
// arguments to the prover. Functions that are not declared pure are inferred (--stats).
import math;

var total: i64 = 0;

pure fn square(x: i64) -> i64 { x * x }

pure fn hypot2(a: f64, b: f64) -> f64 { sqrt(a * a + b * b) }

// Its own locals, a growing array of its own, a loop: all local state.
pure fn squares(n: i64) -> i64[>..] {
    var xs: i64[>..] = [];
    for i in n { xs.push(square(i)); }
    xs
}

pure recursive fn fact(n: i64) -> i64 {
    if n <= 1 { 1 } else { n * fact(n - 1) }
}

// Nothing says pure, and the compiler finds it is: square is.
fn twice(x: i64) -> i64 { square(x) + square(x) }

// Writes a global, so it is not pure, and a pure fn could not call it.
fn bump(n: i64) { total += n; }

// A clause may call a pure function.
fn small_square(x: i64) -> i64
    requires square(x) < 100
    ensures result == square(x)
{
    x * x
}

// The parameter is a copy: writing it is writing a local.
pure fn clamp_add(var x: i64, d: i64) -> i64 {
    x += d;
    if x > 100 { x = 100; }
    x
}

// An assert is a crash, not a value, and a contract check is not an effect.
pure fn checked(x: i64) -> i64
    requires x >= 0
    ensures result >= x
{
    assert(x < 1000000);
    x + 1
}

fn main() {
    bump(twice(3));
    print(total, " ", hypot2(3.0, 4.0), " ", squares(4), " ", fact(5), " ", small_square(9),
          " ", clamp_add(95, 10), " ", checked(4));
}
