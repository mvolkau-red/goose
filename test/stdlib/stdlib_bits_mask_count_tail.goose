// count asserts the tail of the last word is zero; a trusted fn is the only way to break it.
import std;
import bits;
trusted fn dirty(m: bits::mask&) { m.words[m.words.len - 1] |= 0x8000000000000000; }
fn main() {
    var m = bits::from([1, 2, 3]) { x => x > 1 };
    print(m.count());
    dirty(m);
    print(m.count());
}
