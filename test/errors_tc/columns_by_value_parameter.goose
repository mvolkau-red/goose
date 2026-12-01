// error: is not copied implicitly
columns struct Row { a: u32, b: f64 }
fn count(rows: Row[>..<]) -> i64 { rows.len }
fn main() {
    var xs: Row[>..<] = [];
    print(count(xs));
}
