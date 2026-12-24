// runtime-debug: stdlib/bits.goose against a plain bool array. Random arrays at the lengths that
// matter to 64-bit words (0, 1, 63, 64, 65, 127, 128, 129 and random ones), masks built by compare
// at random thresholds, every bit read back with get, counted, walked by each_set (ascending, only
// the set bits), changed by set, and combined by and/or/xor/andnot, each against the same on bools;
// after every operation the tail of the last word is zero (count asserts it).
import std;
import bits;

fn draw(r: rng&, n: i64) -> i64[>..] {
    var xs: i64[>..] = [];
    for i in n { xs.push(r.rand_int(100)); }
    return xs;
}

// True if the mask holds exactly the bools: length, every bit, the count and the walk.
fn same(m: const bits::mask&, b: bool[:]) -> bool {
    if m.len != b.len || m.words.len != (b.len + 63) / 64 { return false; }
    var n = 0;
    for i in b.len {
        if m.get(i) != b[i] { return false; }
        if b[i] { n++; }
    }
    var seen = 0;
    var prev = -1;
    var ok = true;
    m.each_set() { i =>
        if i <= prev || i >= b.len || !b[i] { ok = false; }
        prev = i;
        seen++;
    };
    return ok && seen == n && m.count() == n;
}

fn gt(xs: i64[:], t: i64) -> bool[>..] {
    var b: bool[>..] = [];
    for x in xs { b.push(x > t); }
    return b;
}

fn main() {
    var r = rng { 20261201 };
    let edges = [0, 1, 2, 63, 64, 65, 127, 128, 129, 191, 192, 193, 1000];
    var built = 0;
    var bad = 0;
    for round in 600 {
        let n = if round < 13 { edges[round] } else { r.rand_int(300) };
        let xs = draw(r, n);
        let ys = draw(r, n);
        let t = r.rand_int(101) - 1;           // -1: all set; 99: none
        let u = r.rand_int(101) - 1;
        let bx = gt(xs, t);
        let by = gt(ys, u);
        let m = bits::from(xs) { x => x > t };
        built++;
        if !same(m, bx) { bad++; }

        // set on a mask of the same length, each change mirrored
        var s = bits::from(xs) { x => false };
        var bs = gt(xs, 100);
        for step in 150 {
            if n == 0 { break; }
            let i = r.rand_int(n);
            let v = r.rand_int(2) == 1;
            s.set(i, v);
            bs[i] = v;
        }
        if !same(s, bs) { bad++; }

        for op in 4 {
            var a = bits::from(xs) { x => x > t };
            let b = bits::from(ys) { x => x > u };
            var want = gt(xs, t);
            for i in n {
                if op == 0 { want[i] = bx[i] && by[i]; }
                else if op == 1 { want[i] = bx[i] || by[i]; }
                else if op == 2 { want[i] = bx[i] != by[i]; }
                else { want[i] = bx[i] && !by[i]; }
            }
            if op == 0 { a.and(b); } else if op == 1 { a.or(b); }
            else if op == 2 { a.xor(b); } else { a.andnot(b); }
            if !same(a, want) { bad++; }
            if !same(b, by) { bad++; }          // the right operand is not touched
        }
    }
    print(built, " ", bad);                       // 600 0

    // a few by hand: bit i of word i / 64, least significant first
    let m = bits::from([5, 1, 9, 2, 7, 70]) { x => x > 4 };
    print(m.len, " ", m.words, " ", m.count(), " ", m.get(0), m.get(1), m.get(5));   // 6 [53] 4 truefalsetrue
    var w = bits::from([0; 65]) { x => true };
    print(w.words, " ", w.count());                // [18446744073709551615, 1] 65
    var z = bits::from([0; 0]) { x => true };
    print(z.len, " ", z.count(), " ", z.words.len);   // 0 0 0
    var seen = 0;
    z.each_set() { i => seen++; };
    print(seen);                                   // 0
    w.andnot(w);
    print(w.words, " ", w.count());                // [0, 0] 0
}
