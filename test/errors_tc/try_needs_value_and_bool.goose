// error: `?` expects a `(T, bool)` call, an optional `T?`, or an `Ok`/`Err` or `Some`/`None` enum, got bool
// `e?` takes `(T, bool)`, an optional `T?`, or a Result/Option enum: a bool alone is written with guard.
fn ok(n: i64) -> bool { n > 0 }
fn f(n: i64) -> bool {
    let h = ok(n)?;
    h
}
fn main() { print(f(4)); }
