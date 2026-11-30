// rand_range aborts for a range whose last result would pass i64.max, and
// accepts the ranges that end at either limit.
import std;
fn main() {
    var r = rng { 1 };
    let top = 9223372036854775807;
    print(r.rand_range(top, 1), " ", r.rand_range(top - 1, 2) >= top - 1,
          " ", r.rand_range(-top - 1, 2) <= -top);
    print(r.rand_range(top, 2));
}
