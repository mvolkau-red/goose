// error: has no address, its fields being columns
// A row is scattered over the columns: no reference can stand for it.
columns struct Row { a: u32, b: f64 }
fn main() {
    var xs: Row[>..<] = [];
    xs.push(Row { 1, 2.0 });
    let r = &xs[0];
    print(r.a);
}
