// Contract functions for bench/contracts_prop_vs_z3.py: the clauses are the oracle, and the
// bodies are what the mutants break. Z3 does not model array contents, so the array ones
// are where a generated test is the only judge.

fn abs_diff(a: i64, b: i64) -> i64
    requires a > -1000000 && b > -1000000 && a < 1000000 && b < 1000000
    ensures result >= 0 && (result == a - b || result == b - a)
{
    if a > b { a - b } else { b - a }
}

fn clamp(x: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi
    ensures result >= lo && result <= hi && (result == x || result == lo || result == hi)
{
    if x < lo { return lo; }
    if x > hi { return hi; }
    x
}

// Sum of the first n elements: the postcondition is the loop's own arithmetic.
fn sum_first(xs: i64[:], n: i64) -> i64
    requires n >= 0 && n <= xs.len
    requires xs.len < 8
{
    var s = 0;
    for i in n { s += xs[i]; }
    s
}

// An array result: its length is provable, its content is not.
fn doubled(xs: i64[:]) -> i64[>..]
    ensures result.len == xs.len
{
    var r: i64[>..] = [];
    for i in xs.len { r.push(xs[i] * 2); }
    r
}

// The position of the largest element: the content clause needs the array.
fn argmax(xs: i64[:]) -> i64
    requires xs.len > 0 && xs.len < 8
    ensures result >= 0 && result < xs.len
    ensures xs[result] >= xs[0]
{
    var best = 0;
    for i in xs.len {
        if xs[i] > xs[best] { best = i; }
    }
    best
}

fn is_sorted(xs: i64[:]) -> bool {
    for i in xs.len {
        if i > 0 && xs[i - 1] > xs[i] { return false; }
    }
    true
}

// Insertion sort: sortedness of the result is a clause that calls a pure function.
fn sorted(xs: i64[:]) -> i64[>..]
    requires xs.len < 8
    ensures is_sorted(result) && result.len == xs.len
{
    var r: i64[>..] = [];
    for i in xs.len {
        r.push(xs[i]);
        var j = r.len - 1;
        while j > 0 && r[j - 1] > r[j] {
            let t = r[j - 1];
            r[j - 1] = r[j];
            r[j] = t;
            j -= 1;
        }
    }
    r
}

// Wraps on purpose: u8 arithmetic, where the clause is about the wrapped value.
fn add_sat(a: u8, b: u8) -> u8
    ensures result >= a && result >= b
{
    let s = a + b;
    let top: u8 = 255;
    if s < a { return top; }
    s
}

fn main() {
    print(abs_diff(3, 5), " ", clamp(9, 0, 4), " ", argmax([1, 5, 2]), " ", add_sat(200, 100));
    print(sum_first([1, 2, 3], 2), " ", doubled([1, 2]), " ", sorted([3, 1, 2]));
}
