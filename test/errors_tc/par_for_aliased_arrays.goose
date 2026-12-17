// error: cannot show that `a`, which the loop stores to, and `b` are different arrays
// f(x, x) hands both parameters one array, so an iteration may read what another stores.
fn f(a: i64[>..]&, b: i64[>..]&) {
    par for i in a.len { a[i] = b[i + 1] + 1; }
}
fn main() {
    var x: i64[>..] = [1, 2, 3, 4];
    f(x, x);
    print(x[0]);
}
