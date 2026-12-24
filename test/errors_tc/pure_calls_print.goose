// error: pure fn noisy is not pure: calls print, which does I/O
pure fn noisy(n: i64) -> i64 { print(n); n }
fn main() { print(noisy(1)); }
