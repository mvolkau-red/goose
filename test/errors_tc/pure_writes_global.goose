// error: pure fn bump is not pure: writes the global total
var total: i64 = 0;
pure fn bump(n: i64) { total += n; }
fn main() { bump(1); print(total); }
