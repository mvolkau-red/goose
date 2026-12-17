// error: an extern fn has no body to check its contract in
extern fn cbrt(x: f64) -> f64
    requires x >= 0.0;
fn main() { }
