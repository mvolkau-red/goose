// compile_cost.py: bits_compile_base.goose plus `import bits` and one use of each function.
import std;
import bits;

fn main() {
    var xs: i64[>..] = [3, 1, 4, 1, 5, 9, 2, 6];
    let big = xs.filter() { it > 2 };
    xs.retain() { it < 5 };
    print(big, " ", xs);
    var a = bits::from(big) { it > 4 };
    let b = bits::from(big) { it < 9 };
    a.and(b); a.or(b); a.xor(b); a.andnot(b);
    a.set(0, true);
    var s = 0;
    a.each_set() { i => s += i; };
    print(a.get(1), " ", a.count(), " ", s);
}
