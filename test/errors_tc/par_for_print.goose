// error: a par for body may call only what has no effect, and it calls print, which has effects of its own
// The order of the lines would depend on the schedule.
fn main() {
    var xs: i64[>..] = [1, 2, 3, 4];
    par for i in xs.len { print(xs[i]); }
}
