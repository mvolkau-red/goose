// error: stores elsewhere: `total` belongs to the enclosing function, not the loop
// A par for body stores only to its own locals and to the element at the loop's own index:
// a variable of the enclosing function is read-only in it, so iterations cannot race on it.
fn main() {
    var xs: i64[>..] = [1, 2, 3];
    var total = 0;
    par for i in xs.len { total += xs[i]; }
    print(total);
}
