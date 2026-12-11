// error: cannot show that `a`, which the loop stores to, and `b` are different arrays
fn f(a: i64[>..]&, b: i64[>..]&) {
    simd for i in a.len - 1 { a[i] = b[i + 1]; }
}
fn main() {
    var x: i64[>..] = [1, 2, 3, 4];
    f(x, x);
    print(x[0]);
}
