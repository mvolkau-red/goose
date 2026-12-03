// and/or/xor/andnot combine masks of one length: words of a longer mask would run past the shorter.
import std;
import bits;
fn main() {
    var a = bits::from([1, 2, 3]) { x => x > 1 };
    let b = bits::from([1, 2, 3]) { x => x > 2 };
    a.or(b);
    print(a.count());
    let c = bits::from([1, 2]) { x => x > 1 };
    a.and(c);
}
