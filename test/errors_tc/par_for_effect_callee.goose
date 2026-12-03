// error: it calls mark, but line 4 stores to a place that is not its own
var hits = 0;
fn mark(i: i64) -> i64 {
    hits += 1;
    return i;
}
fn main() {
    var xs: i64[>..] = [1, 2, 3, 4];
    par for i in xs.len { xs[i] = mark(i); }
    print(hits);
}
