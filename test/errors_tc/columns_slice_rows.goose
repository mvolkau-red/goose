// error: cannot slice Row[>..<]: its rows are scattered over its columns
columns struct Row { a: u32, b: f64 }
fn main() {
    var xs: Row[>..<] = [];
    xs.push(Row { 1, 2.0 });
    let s = xs[0..1];
    print(s.len);
}
