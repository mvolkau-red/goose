// error: `xs` is stored to by the loop, so it may be read only at the loop's own index, not here
fn main() {
    var xs: i64[>..] = [1, 2, 3, 4];
    par for i in xs.len - 1 { xs[i] = xs[i + 1]; }
    print(xs[0]);
}
