// set asserts 0 <= i < len: a bit set past len would break the zero tail count and each_set read.
import std;
import bits;
fn main() {
    var m = bits::from([1, 2, 3]) { x => x > 1 };
    m.set(2, false);
    print(m.count());
    m.set(-1, true);
}
