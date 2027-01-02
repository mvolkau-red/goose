// Self-check of the layout prototypes: random insert/remove/get on keys
// from a small range (many collisions, removes, width switches at 256 and
// 65536 slots) against a plain array model, for dictionary.goose (whichever
// variant dl_runs.py put next to it) and sdict.goose. Prints "ok" or aborts.
import std;
import dictionary;
import sdict;

fn xs(s: u64) -> u64 { var x = s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }

fn main() {
    var name: u8[>..] = [];
    for range in [40, 300, 70000] {
        var d = dictionary<u64, u64> {};
        var a = sdict<u64> {};
        var model: u64[>..<] = [];     // value + 1 per key, 0 = absent
        model.resize(range, 0);
        var s: u64 = 12345 + range as! u64;
        for step in 400000 {
            s = xs(s);
            let k = (s >> 8) % (range as! u64);
            name.clear();
            format(name, "k", k);
            let op = s % 8;
            if op < 4 {
                assert(d.insert(k, s) == (model[k as! i64] == 0));
                a.sd_insert(name, s);
                model[k as! i64] = s + 1;
            } else if op < 6 {
                assert(d.remove(k) == (model[k as! i64] != 0));
                assert(a.sd_remove(name) == (model[k as! i64] != 0));
                model[k as! i64] = 0;
            } else {
                let v = d.get(k);
                let w = a.sd_get(name);
                if model[k as! i64] == 0 { assert(!v); assert(!w); }
                else { assert(v && w); if v { assert(v == model[k as! i64] - 1); } if w { assert(w == model[k as! i64] - 1); } }
            }
        }
        var live = 0;
        for x in model { if x != 0 { live += 1; } }
        var seen = 0;
        d.each() { k, v => assert(model[k as! i64] == v + 1); seen += 1; };
        assert(seen == live);
        seen = 0;
        a.sd_each() { k, v => seen += 1; };
        assert(seen == live);
    }
    print("ok");
}
