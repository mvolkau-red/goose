// error: stores elsewhere: the element `out[...]` is not at the loop's own index
// out[i + 1] of one iteration is out[i] of the next.
fn main() {
    var xs: i64[>..] = [1, 2, 3, 4];
    var out: i64[>..] = [0, 0, 0, 0, 0];
    par for i in xs.len { out[i + 1] = xs[i]; }
    print(out[1]);
}
