import std;
import os;

// CPU time of the process: the laptop is shared and throttles, wall time swings 2-3x.
extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }

struct Rec { key: i64, a: i64, b: i64 }

fn gen(xs: i64[:], pat: i64) {
    var s: u64 = 0x9E3779B97F4A7C15;
    let n = xs.len;
    for i in n {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        var v = (s >> 1) as i64;
        if pat == 1 { v = i; }
        if pat == 2 { v = n - i; }
        if pat == 3 { v = v % 16; }
        xs[i] = v;
    }
}

fn report(label: u8[:], pat: i64, n: i64, ms: f64) {
    var o: u8[>..] = [];
    format(o, label, " pat=", pat, " n=", n, " ms=");
    format_flt(o, ms, 1);
    format(o, "\n");
    write_stdout(o);
}

fn main() {
    let a = args();
    let n = parse_int(a[1]);
    var xs: i64[>..] = [];
    xs.resize(n, 0);
    for pat in 4 {
        var best = 1e18;
        for rep in 5 {
            gen(xs, pat);
            let t = cpu();
            sort(xs);
            let d = (cpu() - t) * 1000.0;
            if d < best { best = d; }
        }
        for i in 1..n { if xs[i] < xs[i-1] { print("BAD"); } }
        report("goose_sort", pat, n, best);
        best = 1e18;
        for rep in 5 {
            gen(xs, pat);
            let t = cpu();
            stable_sort(xs);
            let d = (cpu() - t) * 1000.0;
            if d < best { best = d; }
        }
        report("goose_stable", pat, n, best);
    }
    var rs: Rec[>..] = [];
    rs.resize(n, Rec { key: 0, a: 0, b: 0 });
    var best = 1e18;
    for rep in 5 {
        gen(xs, 0);
        for i in n { rs[i] = Rec { key: xs[i], a: i, b: 0 }; }
        let t = cpu();
        sort(rs) { x, y => x.key < y.key };
        let d = (cpu() - t) * 1000.0;
        if d < best { best = d; }
    }
    report("goose_struct", 0, n, best);
    best = 1e18;
    for rep in 5 {
        gen(xs, 0);
        for i in n { rs[i] = Rec { key: xs[i], a: i, b: 0 }; }
        let t = cpu();
        stable_sort(rs) { x, y => x.key < y.key };
        let d = (cpu() - t) * 1000.0;
        if d < best { best = d; }
    }
    for i in 1..n { if rs[i].key < rs[i-1].key || (rs[i].key == rs[i-1].key && rs[i].a < rs[i-1].a) { print("BAD"); } }
    report("goose_stable_struct", 0, n, best);
}
