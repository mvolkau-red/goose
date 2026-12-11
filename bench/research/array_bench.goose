// Mask against branch (docs/research_array_oriented.md section 3): std's filter and retain, which
// write every element and advance by the condition, against the branch per element they replaced
// (the old bodies, kept here), and bits (build from a compare, count, walk the set bits) against a
// bool array. Data: uniform 0..99 in an i64 array, kept where x < p, so p is the selectivity in %.
// The data is drawn afresh before every timed rep (the branch predictor learns a repeated random
// array), and a row is the least ns per element over the reps. array_bench.py runs it three times.
// Usage: array_bench   (prints `name n sel ns_per_element`)
import std;
import os;
import bits;

fn filter_branchy<T, F>(xs: T[:]) -> T[>..] {
    var out: T[>..] = [];
    for x in xs { if F(x) { out.push(copy(x)); } }
    return out;
}

fn retain_branchy<A, F>(xs: A&) {
    var w = 0;
    for i in xs.len {
        if F(xs[i]) {
            xs[w] .= xs[i];
            w += 1;
        }
    }
    xs.resize(w);
}

fn draw(data: i64[>..]&, n: i64, r: rng&) {
    data.clear();
    for i in n { data.push(r.rand_int(100)); }
}

fn row(name: u8[:], n: i64, sel: i64, best_ns: i64) {
    var o: u8[>..] = [];
    format(o, name, " ", n, " ", sel, " ");
    format_flt(o, best_ns / (n + 0.0), 3);
    format(o, "\n");
    write_stdout(o);
}

fn main() {
    var r = rng { 12345 };
    var data: i64[>..] = [];
    var flags: bool[>..] = [];
    var work: i64[>..] = [];
    var sink = 0;
    for n in [1000, 65536, 1048576] {
        let reps = if n == 1000 { 4000 } else if n == 65536 { 300 } else { 20 };
        for p in [1, 50, 99] {
            var best: i64[10] = [1 << 60; 10];
            for rep in reps {
                draw(data, n, r);
                var t = clock_ns();
                let a = filter_branchy(data) { it < p };
                best[0] = min(best[0], clock_ns() - t);
                sink += a.len;

                draw(data, n, r);
                t = clock_ns();
                let b = data.filter() { it < p };
                best[1] = min(best[1], clock_ns() - t);
                sink += b.len;

                draw(data, n, r);
                work.clear();
                work.append(data);
                t = clock_ns();
                retain_branchy(work) { it < p };
                best[2] = min(best[2], clock_ns() - t);
                sink += work.len;

                draw(data, n, r);
                work.clear();
                work.append(data);
                t = clock_ns();
                work.retain() { it < p };
                best[3] = min(best[3], clock_ns() - t);
                sink += work.len;

                // The bits side: the same draw, built, counted and walked both ways.
                draw(data, n, r);
                flags.clear();
                flags.resize(n, false);
                t = clock_ns();
                for i in n { flags[i] = data[i] < p; }
                best[4] = min(best[4], clock_ns() - t);
                t = clock_ns();
                let m = bits::from(data) { it < p };
                best[5] = min(best[5], clock_ns() - t);

                t = clock_ns();
                var c = 0;
                for f in flags { c += f as i64; }
                best[6] = min(best[6], clock_ns() - t);
                sink += c;
                t = clock_ns();
                sink += m.count();
                best[7] = min(best[7], clock_ns() - t);

                t = clock_ns();
                var s = 0;
                for i in n { if flags[i] { s += i; } }
                best[8] = min(best[8], clock_ns() - t);
                sink += s;
                t = clock_ns();
                var s2 = 0;
                m.each_set() { i => s2 += i; };
                best[9] = min(best[9], clock_ns() - t);
                sink += s2;
                assert(s == s2);
            }
            row("filter_branchy", n, p, best[0]);
            row("filter_mask", n, p, best[1]);
            row("retain_branchy", n, p, best[2]);
            row("retain_mask", n, p, best[3]);
            row("bool_build", n, p, best[4]);
            row("bits_build", n, p, best[5]);
            row("bool_count", n, p, best[6]);
            row("bits_count", n, p, best[7]);
            row("bool_walk", n, p, best[8]);
            row("bits_walk", n, p, best[9]);
        }
    }
    print("sink ", sink);
}
