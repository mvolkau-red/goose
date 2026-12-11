// `e?` and `a ?? d` (docs/goose_spec.md 6.7): the failure of a call's last bool result, as an
// early return of the enclosing function or as a default.
fn half(n: i64) -> i64, bool {
    if n % 2 != 0 { return 0, false; }
    return n / 2, true;
}

// Each `?` returns 0, false from here when its call fails.
fn quarter(n: i64) -> i64, bool {
    let h = half(n)?;
    let q = half(h)?;
    return q, true;
}

// The results before the last are zeros, and an empty array for a growable one.
fn halves(n: i64) -> i64[>..], i64, bool {
    var xs: i64[>..] = [];
    var k = n;
    while k > 1 {
        k = half(k)?;
        xs.push(k);
    }
    return xs, xs.len, true;
}

// A bool result alone: the failure is false, and the ensures check also runs on that return.
fn all_halve(a: i64, b: i64) -> bool
    ensures result == (a % 2 == 0 && b % 2 == 0)
{
    half(a)?;
    half(b)?;
    return true;
}

fn eighth(n: i64) -> i64, bool {
    let q = quarter(n)?;
    return half(q)?, true;
}

var evaluated = 0;
fn note() -> i64 { evaluated += 1; -1 }

fn main() {
    let q1, ok1 = quarter(12);
    let q2, ok2 = quarter(6);
    let q3, ok3 = quarter(5);
    print(q1, " ", ok1, ", ", q2, " ", ok2, ", ", q3, " ", ok3);
    let xs, n, ok = halves(8);
    let ys, m, bad = halves(6);
    print(xs, " ", n, " ", ok, ", ", ys, " ", m, " ", bad);
    print(all_halve(2, 4), " ", all_halve(2, 3));
    let e1, eok1 = eighth(16);
    let e2, eok2 = eighth(12);
    print(e1, " ", eok1, ", ", e2, " ", eok2);
    // `??` evaluates its default only where the call fails.
    let a = half(10) ?? 99;
    let b = half(7) ?? note();
    let c = half(half(7) ?? 4) ?? 0;
    print(a, " ", b, " ", c, " ", evaluated);
}
