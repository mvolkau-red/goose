// error: pure fn peek is not pure: reads the global var total
// A mutable global is an input the arguments do not name.
var total: i64 = 0;
pure fn peek(n: i64) -> i64 { n + total }
fn main() { print(peek(1)); }
