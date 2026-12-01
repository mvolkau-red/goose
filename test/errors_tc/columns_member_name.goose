// error: is named like an array member
columns struct Row { len: u32, b: f64 }
fn main() {
    var xs: Row[>..<] = [];
    print(xs.len);
}
