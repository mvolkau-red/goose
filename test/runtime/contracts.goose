// requires / ensures (docs/design/contracts_smt_comptime.md, step C1): each clause holds here,
// on every return path, in a function without a result, and in a nested function. The words stay
// ordinary names outside a function's signature.

var total: i64 = 0;

fn clamp(x: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi
    ensures result >= lo && result <= hi
{
    if x < lo { return lo; }
    if x > hi { return hi; }
    x
}

fn add(n: i64)
    requires n >= 0
    ensures total >= n
{
    if n == 0 { return; }
    total += n;
}

// A non-fixed result: checked through a reference, still built in place where it is returned.
fn squares(n: i64) -> i64[>..]
    requires n >= 0
    ensures result.len == n
{
    var xs: i64[>..] = [];
    for i in n { xs.push(i * i); }
    return xs;
}

fn twice_nested(x: i64) -> i64 {
    fn dbl(y: i64) -> i64
        ensures result == y + y
    { y * 2 }
    dbl(x)
}

fn main() {
    let requires = 1;
    var ensures = requires + 1;
    ensures += 1;
    print(clamp(5, 0, 3), " ", clamp(-2, 0, 3), " ", clamp(2, 0, 3));
    add(0);
    add(4);
    print(total, " ", twice_nested(21), " ", ensures);
    print(squares(4));
}
