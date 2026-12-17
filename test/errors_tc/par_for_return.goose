// error: a return cannot leave a par for: end the iteration with `continue`
fn clear(xs: i64[>..]&) {
    par for i in xs.len {
        if xs[i] == 3 { return; }
        xs[i] = 0;
    }
}
fn main() {
    var xs: i64[>..] = [1, 2, 3, 4];
    clear(xs);
    print(xs[0]);
}
