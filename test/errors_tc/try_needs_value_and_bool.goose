// error: 2 names need that many values, and the call gives 1
// `e?` takes a call with a value and a bool: a bool alone is written with guard.
fn ok(n: i64) -> bool { n > 0 }
fn f(n: i64) -> bool {
    let h = ok(n)?;
    h
}
fn main() { print(f(4)); }
