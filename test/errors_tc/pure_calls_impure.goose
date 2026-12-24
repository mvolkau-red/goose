// error: pure fn outer is not pure: calls middle (pure_calls_impure.goose:
// error: which calls bump (pure_calls_impure.goose:
// error: which writes the global total
// The chain of calls down to the operation is in the message.
var total: i64 = 0;
fn bump(n: i64) { total += n; }
fn middle(n: i64) -> i64 { bump(n); n }
pure fn outer(n: i64) -> i64 { middle(n) }
fn main() { print(outer(1)); }
