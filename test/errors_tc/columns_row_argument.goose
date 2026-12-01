// error: has no address, its fields being columns
// Nor can a call bind a row to a reference parameter.
columns struct Row { a: u32, b: f64 }
fn bump(r: Row&) { r.a += 1; }
fn main() {
    var xs: Row[>..<] = [];
    xs.push(Row { 1, 2.0 });
    bump(xs[0]);
}
