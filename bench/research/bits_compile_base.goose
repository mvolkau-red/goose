// compile_cost.py: std's filter and retain, nothing else; the base that bits_compile.goose adds `bits` to.
import std;

fn main() {
    var xs: i64[>..] = [3, 1, 4, 1, 5, 9, 2, 6];
    let big = xs.filter() { it > 2 };
    xs.retain() { it < 5 };
    print(big, " ", xs);
}
