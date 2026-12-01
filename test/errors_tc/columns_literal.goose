// error: starts empty
columns struct Row { a: u32, b: f64 }
fn main() {
    var xs: Row[>..<] = [Row { 1, 2.0 }];
    print(xs.len);
}
