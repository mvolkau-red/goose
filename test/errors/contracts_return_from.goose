// error: return ... from inside a function with ensures is not supported yet
fn outer() -> i64
    ensures result > 0
{
    return 1 from outer;
}
fn main() { print(outer()); }
