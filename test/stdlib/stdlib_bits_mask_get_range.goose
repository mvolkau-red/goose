// get asserts 0 <= i < len: the bits past len in the last word are padding, not elements.
import std;
import bits;
fn main() {
    let m = bits::from([1, 2, 3]) { x => x > 1 };
    print(m.get(2));
    print(m.get(3));
}
