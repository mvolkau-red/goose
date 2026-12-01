// error: does not render an array of a columns struct
columns struct Row { a: u32, b: f64 }
fn main() {
    var xs: Row[>..<] = [];
    print(xs);
}
