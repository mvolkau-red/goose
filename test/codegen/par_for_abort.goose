// An abort in a par for chunk ends the program as it would in the plain loop: the same
// message, whichever thread's chunk it came in. Which abort is reported when several
// chunks fail is unspecified, so this one iteration alone fails.
fn crash(xs: i64[>..]&) {
    par for i in xs.len {
        if i == 5000 { abort("par body stops at 5000"); }
        xs[i] = i;
    }
}
fn main() {
    var xs: i64[>..] = [];
    for i in 20000 { xs.push(0); }
    print("before");
    crash(xs);
    print("after");
}
