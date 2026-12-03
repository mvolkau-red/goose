// error: reduce(+) requires an integer body type
// Floating-point reduction order depends on chunk/vector width and is rejected.
fn main() {
    let xs: f64[4] = [1.0, 2.0, 3.0, 4.0];
    let s = par for i in xs.len reduce(+) { xs[i] };
    print(s);
}
