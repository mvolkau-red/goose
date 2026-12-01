// error: is growable
columns struct Row { a: u32, b: f64 }
fn main() {
    var xs: Row[4];
    print(xs.len);
}
