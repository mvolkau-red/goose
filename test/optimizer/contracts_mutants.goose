// Mutants of contract functions (--contracts-mutate, design note 1.6 V2): each operator is
// flipped and each integer literal moved by one, and the clauses proved again. A mutant is
// killed when a check that held now fails. These describe -O0, where each function is proved
// by itself. A compiler built without Z3 makes no mutants and does not verify these.

// A clause that pins the result kills both mutants: x - 1, and x + 2.
fn next(x: i64) -> i64
    requires x < 100
    ensures result == x + 1                    // mutants:broken
{
    x + 1                                      // mutants:killed
}

// A weaker clause: x - 1 is killed, but x + 2 is still greater than x.
fn bigger(x: i64) -> i64
    requires x < 100
    ensures result > x                         // mutants:broken
{
    x + 1                                      // mutants:survive
}

// An equivalent mutant: `a >= b` picks b over an equal a, the same value. It survives, as
// such mutants do, so no mutant breaks this clause (Vx's rule: each clause seen to fail on its
// own); here that is because the body has no other operator to flip, not a weak clause.
fn max2(a: i64, b: i64) -> i64
    ensures result >= a && result >= b && (result == a || result == b)   // mutants:unbroken
{
    if a > b { a } else { b }                  // mutants:survive
}

// Deleting a statement is a mutant too: each push is what makes the length grow by two, so the
// clause is broken without either, and each deletion is killed.
fn push_two(xs: i64[>..]&, v: i64)
    ensures xs.len == old(xs.len) + 2          // mutants:broken
{
    xs.push(v);                                // mutants:killed
    xs.push(v);                                // mutants:killed
}

fn main() {
    var xs: i64[>..] = [];
    push_two(xs, 1);
    print(next(1), " ", bigger(1), " ", max2(3, 4), " ", xs.len);
}
