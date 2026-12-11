// A call that breaks a requires clause aborts with the clause and its line (step C1).
// Expected to abort.

fn clamp(x: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi
{
    if x < lo { lo } else if x > hi { hi } else { x }
}

fn main() {
    print(clamp(2, 0, 3));
    print(clamp(1, 5, 2));
}
