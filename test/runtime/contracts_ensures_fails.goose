// A return that breaks an ensures clause aborts with the clause and its line (step C1).
// Expected to abort.

fn not_abs(x: i64) -> i64
    ensures result >= 0
{
    if x > 100 { return x; }
    x
}

fn main() {
    print(not_abs(7), " ", not_abs(200));
    print(not_abs(-1));
}
