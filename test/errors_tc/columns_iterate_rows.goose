// error: cannot iterate the rows of Row[>..<]
columns struct Row { a: u32, b: f64 }
fn main() {
    var xs: Row[>..<] = [];
    xs.push(Row { 1, 2.0 });
    for &r in xs { r.a += 1; }
}
