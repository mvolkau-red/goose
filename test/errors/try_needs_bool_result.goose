// error: `?` needs a function that returns a bool as its last result, or an optional
fn half(n: i64) -> i64, bool { if n % 2 != 0 { return 0, false; } return n / 2, true; }
fn f(n: i64) -> i64 {
    let h = half(n)?;
    h
}
fn main() { print(f(4)); }
