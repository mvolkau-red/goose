// One program that instantiates sort and stable_sort for three element types
// (an integer, a float and a struct by a block), for the compile-time cost of
// the standard library's sorts: python3 bench/compile_cost.py --prog bench/research/sort_compile.goose
import std;

struct Rec { key: i64, a: i64, b: i64 }

fn main() {
    var xs: i64[>..] = [];
    var fs: f64[>..] = [];
    var rs: Rec[>..] = [];
    var r = rng { 1 };
    for i in 1000 {
        xs.push(r.rand_int(1000));
        fs.push(r.rand_flt());
        rs.push(Rec { key: r.rand_int(1000), a: i, b: 0 });
    }
    sort(xs);
    stable_sort(xs);
    sort(fs);
    stable_sort(fs);
    sort(rs) { x, y => x.key < y.key };
    stable_sort(rs) { x, y => x.key < y.key };
    print(xs[0], " ", fs[0], " ", rs[0].key);
}
