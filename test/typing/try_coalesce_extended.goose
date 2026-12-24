// Extended `?` and `??`: optional references `T?`, `dictionary.get(k) ?? default`,
// and 2-variant `Ok`/`Err` and `Some`/`None` enums.
import dictionary;

enum Result<T, E> {
    Ok { v: T },
    Err { e: E },
}

enum Maybe<T> {
    Some { val: T },
    None,
}

enum Status {
    Ok,
    Err { code: i64 },
}

fn parse_pos(n: i64) -> Result<i64, i64> {
    if n <= 0 { return Result<i64, i64>.Err { e: -n }; }
    return Result<i64, i64>.Ok { v: n * 2 };
}

fn add_pos(a: i64, b: i64) -> Result<i64, i64> {
    let x = parse_pos(a)?;
    let y = parse_pos(b)?;
    return Result<i64, i64>.Ok { v: x + y };
}

fn find_even(xs: i64[:]) -> Maybe<i64> {
    for x in xs {
        if x % 2 == 0 { return Maybe<i64>.Some { val: x }; }
    }
    return Maybe<i64>.None;
}

fn double_even(xs: i64[:]) -> Maybe<i64> {
    let v = find_even(xs)?;
    return Maybe<i64>.Some { val: v * 2 };
}

fn check_nonzero(n: i64) -> Status {
    if n == 0 { return Status.Err { code: 42 }; }
    return Status.Ok;
}

fn run_checks(a: i64, b: i64) -> Status {
    check_nonzero(a)?;
    check_nonzero(b)?;
    return Status.Ok;
}

// Optional reference `?` propagation into `T?` and `(T, bool)` and `Maybe<T>`.
fn lookup_plus(d: dictionary<i64, i64>&, k: i64) -> i64, bool {
    let v = d.get(k)?;
    return v + 10, true;
}

fn lookup_ref(d: dictionary<i64, i64>&, k: i64) -> i64? {
    let p .= d.get(k)?;
    return p;
}

fn lookup_maybe(d: dictionary<i64, i64>&, k: i64) -> Maybe<i64> {
    let v = d.get(k)?;
    return Maybe<i64>.Some { val: v };
}

// `ensures` runs on `?` early failure return for Result enums too.
fn safe_pos(n: i64) -> Result<i64, i64>
    ensures match result { Ok v => v.v > 0, Err => true }
{
    let x = parse_pos(n)?;
    return Result<i64, i64>.Ok { v: x };
}

var evals = 0;
fn fallback_val() -> i64 { evals += 1; -99 }

fn main() {
    // 1. Result<T, E> `?` and `??`
    match add_pos(3, 4) {
        Ok v => print(v.v),
        Err e => print("err:", e.e),
    }
    match add_pos(3, -5) {
        Ok v => print(v.v),
        Err e => print("err:", e.e),
    }
    let r1 = parse_pos(6) ?? fallback_val();
    let r2 = parse_pos(-2) ?? fallback_val();
    print(r1, " ", r2, " ", evals);

    // 2. Maybe<T> `?` and `??`
    let a = [1, 3, 8, 5];
    let b = [1, 3, 5];
    print(double_even(a) ?? -1, " ", double_even(b) ?? -1);

    // 3. Unit `Ok` status enum in statement position
    match run_checks(1, 2) { Ok => print("ok"), Err e => print("err:", e.code) }
    match run_checks(1, 0) { Ok => print("ok"), Err e => print("err:", e.code) }

    // 4. Optional reference `T?` with `?` and `??` (including dictionary.get(k) ?? default!)
    var d = dictionary<i64, i64> {};
    d.insert(1, 100);
    d.insert(2, 200);
    print(d.get(1) ?? 0, " ", d.get(99) ?? -1);
    let lp1, ok1 = lookup_plus(d, 2);
    let lp2, ok2 = lookup_plus(d, 99);
    print(lp1, " ", ok1, " ", lp2, " ", ok2);
    var fb = 777;
    let p1: i64& = lookup_ref(d, 1) ?? fb;
    let p2: i64& = lookup_ref(d, 99) ?? fb;
    print(p1, " ", p2);
    let o1: i64? = lookup_ref(d, 99) ?? d.get(2);
    print(o1 ?? 0);
    print(lookup_maybe(d, 1) ?? 0, " ", lookup_maybe(d, 99) ?? -5);

    // 5. ensures on Result `?`
    print(safe_pos(5) ?? 0, " ", safe_pos(-1) ?? -7);
}
