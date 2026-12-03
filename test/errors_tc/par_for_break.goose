// error: a break cannot leave a par for: end the iteration with `continue`
fn main() {
    var xs: i64[>..] = [1, 2, 3, 4];
    par for i in xs.len {
        if xs[i] == 3 { break; }
        xs[i] = 0;
    }
    print(xs[0]);
}
