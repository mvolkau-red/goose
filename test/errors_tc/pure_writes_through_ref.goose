// error: pure fn fill is not pure: writes through out, a reference or slice
pure fn fill(out: i64[>..]&) { out.push(1); }
fn main() { var xs: i64[>..] = []; fill(xs); print(xs.len); }
