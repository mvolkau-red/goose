// error: is named like an array member
soa struct Row { len: u32, b: f64 }
fn main() {
    var xs: Row[>..<] = [];
    print(xs.len);
}
