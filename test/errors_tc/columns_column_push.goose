// error: is not available on
// A column cannot grow on its own: the rows grow together.
columns struct Row { a: u32, b: f64 }
fn main() {
    var xs: Row[>..<] = [];
    xs.a.push(1);
}
