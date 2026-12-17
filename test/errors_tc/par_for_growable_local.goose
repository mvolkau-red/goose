// error: a par for body cannot make the growable local `t`: no data stack stands behind a pool thread
fn main() {
    var xs: i64[>..] = [1, 2, 3, 4];
    par for i in xs.len {
        var t: i64[>..] = [];
        t.push(i);
        xs[i] = t[0];
    }
    print(xs[0]);
}
