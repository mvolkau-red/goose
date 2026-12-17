// error: stores elsewhere: `total` belongs to the enclosing function, not the loop
// par for ... reduce(+) still forbids racy writes to captured outer variables.
fn main() {
    var total = 0;
    let s = par for i in 100 reduce(+) {
        total += i;
        i
    };
    print(s, " ", total);
}
