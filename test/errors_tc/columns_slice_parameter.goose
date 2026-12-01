// error: cannot pass Row[>..<]& as Row[:]
// The array is no slice of rows either; a column is the slice to pass.
columns struct Row { a: u32, b: f64 }
fn count(rows: Row[:]) -> i64 { rows.len }
fn main() {
    var xs: Row[>..<] = [];
    xs.push(Row { 1, 2.0 });
    print(count(xs));
}
