// each_set asserts the tail of the last word is zero, or it would name an index past len.
import std;
import bits;
trusted fn dirty(m: bits::mask&) { m.words[m.words.len - 1] |= 0x8000000000000000; }
fn main() {
    var m = bits::from([1, 2, 3]) { x => x > 1 };
    m.each_set() { i => print(i); };
    dirty(m);
    m.each_set() { i => print(i); };
}
