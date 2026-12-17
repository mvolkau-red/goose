// error: ensures on a function with several results is not supported yet
fn divmod(a: i64, b: i64) -> i64, i64
    ensures b != 0
{
    return a / b, a % b;
}
fn main() { }
