// error: a pure extern fn takes no reference parameter: out could be written by C
pure extern fn fill(out: i64&) = "fill";
fn main() { var x: i64 = 0; fill(x); print(x); }
