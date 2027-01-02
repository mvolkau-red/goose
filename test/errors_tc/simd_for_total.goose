// error: a simd for body may store only to its own locals and to the element of an array at the loop's own index, and this assignment stores elsewhere: `t` belongs to the enclosing function, not the loop
// A running total is a reduction, which the lanes of one loop cannot share without the compiler
// knowing it; keep a partial result per iteration instead.
fn main() {
    var xs: i64[>..] = [1, 2, 3];
    var t = 0;
    simd for i in xs.len { t += xs[i]; }
    print(t);
}
