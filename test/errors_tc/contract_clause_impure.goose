// error: a contract clause calls tick, which is not pure
// A clause is an assumption about the program: running it must change nothing.
var count: i64 = 0;
fn tick() -> i64 { count += 1; count }
fn f(x: i64) -> i64
    requires x > tick()
{
    x
}
fn main() { print(f(5)); }
