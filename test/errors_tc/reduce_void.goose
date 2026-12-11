// error: reduce(+) body must produce a machine integer value
fn main() {
    let s = for i in 4 reduce(+) {
        let x = i;
    };
    print(s);
}
