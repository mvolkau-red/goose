// The stdlib's three tables side by side: `dictionary`, `ordered_dictionary`
// and, for text keys, `string_dictionary` (docs/stdlib.md "Which table").
// dl_bench.goose's data and operations, each timing repeated over
// max(1, 1M / N) rounds, best of 5 in-process reps (CPU time); dl_stdlib.py
// runs it several times and keeps the least per row.
// Usage: dl_stdlib N   (ns per operation; bytes per entry)
import std;
import os;
import dictionary;
import ordered_dictionary;
import string_dictionary;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }

fn xs(s: u64) -> u64 { var x = s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }

// Bytes a table of its live entries holds (8-aligned slots or entries), the
// key text counted only for a table that owns it.
fn mem<K, V>(d: dictionary<K, V>&, kb: i64, vb: i64) -> i64 { d.slots.len * ((kb + vb + 4 + 7) / 8 * 8) }
fn mem<K, V>(d: ordered_dictionary<K, V>&, kb: i64, vb: i64) -> i64 {
    d.meta.len * 8 + d.entries.len * ((kb + vb + 7) / 8 * 8)
}
fn mem<V>(d: string_dictionary<V>&, kb: i64, vb: i64) -> i64 {
    d.meta.len * 8 + d.entries.len * ((8 + vb + 7) / 8 * 8) + d.bytes.len
}

struct Row { ins: f64, hit: f64, scat: f64, miss: f64, churn: f64, iter: f64, bytes: f64 }

fn best(b: f64&, t0: f64, ops: i64) {
    let ns = (cpu() - t0) * 1000000000.0 / ops;
    if ns < b { b = ns; }
}

// One table type over u64 keys, hit[] present and miss[] absent.
fn run_u64<D>(row: Row&, hit: u64[:], miss: u64[:], n: i64, r: i64, check: u64&) {
    let ops = n * r;
    var t = cpu();
    for k in r { var d0 = D {}; for i in n { d0.insert(hit[i], i as! u64); } if d0.contains(hit[0]) { check += 1; } }
    best(row.ins, t, ops);
    var d = D {};
    for i in n { d.insert(hit[i], i as! u64); }
    row.bytes = mem(d, 8, 8) / (n as f64);
    t = cpu();
    for k in r { for i in n { let v = d.get(hit[i]); if v { check += v; } } }
    best(row.hit, t, ops);
    t = cpu();   // a scattered order: (i * 2654435761) % n visits every i once
    for k in r { for i in n { let v = d.get(hit[(i * 2654435761) % n]); if v { check += v; } } }
    best(row.scat, t, ops);
    t = cpu();
    for k in r { for i in n { if d.contains(miss[i]) { check += 1; } } }
    best(row.miss, t, ops);
    t = cpu();
    for k in r {
        if k % 2 == 0 { for i in n { d.remove(hit[i]); d.insert(miss[i], 1); } }
        else { for i in n { d.remove(miss[i]); d.insert(hit[i], 1); } }
    }
    best(row.churn, t, ops);
    t = cpu();
    for k in max(r, 10) { d.each() { key, v => check += key ^ v; }; }
    best(row.iter, t, n * max(r, 10));
}

// One table type over short text keys: slices of text at offs[i] .. offs[i + 1],
// the first n present, the next n absent.
fn run_str<D>(row: Row&, text: u8[:], offs: i64[:], n: i64, r: i64, check: u64&) {
    let ops = n * r;
    var t = cpu();
    for k in r { var d0 = D {}; for i in n { d0.insert(text[offs[i]..offs[i + 1]], i as! u64); } if d0.contains(text[0..2]) { check += 1; } }
    best(row.ins, t, ops);
    var d = D {};
    for i in n { d.insert(text[offs[i]..offs[i + 1]], i as! u64); }
    row.bytes = mem(d, 16, 8) / (n as f64);
    t = cpu();
    for k in r { for i in n { let v = d.get(text[offs[i]..offs[i + 1]]); if v { check += v; } } }
    best(row.hit, t, ops);
    t = cpu();
    for k in r { for i in n { let j = (i * 2654435761) % n; let v = d.get(text[offs[j]..offs[j + 1]]); if v { check += v; } } }
    best(row.scat, t, ops);
    t = cpu();
    for k in r { for i in n { if d.contains(text[offs[n + i]..offs[n + i + 1]]) { check += 1; } } }
    best(row.miss, t, ops);
    t = cpu();
    for k in r {
        let a = if k % 2 == 0 { 0 } else { n };
        let c = n - a;
        for i in n { d.remove(text[offs[a + i]..offs[a + i + 1]]); d.insert(text[offs[c + i]..offs[c + i + 1]], 1); }
    }
    best(row.churn, t, ops);
    t = cpu();
    for k in max(r, 10) { d.each() { key, v => check += v + key.len as! u64; }; }
    best(row.iter, t, n * max(r, 10));
}

fn line(o: u8[>..]&, name: u8[:], what: u8[:], v: f64) {
    format(o, name, " ", what, " ns/op=");
    format_flt(o, v, 1);
    format(o, "\n");
}

fn report(name: u8[:], row: Row) {
    var o: u8[>..] = [];
    line(o, name, "insert", row.ins);
    line(o, name, "hit", row.hit);
    line(o, name, "hit scattered", row.scat);
    line(o, name, "miss", row.miss);
    line(o, name, "churn", row.churn);
    line(o, name, "iterate", row.iter);
    line(o, name, "bytes/entry", row.bytes);
    write_stdout(o);
}

fn main() {
    let n = parse_int(args()[1]);
    let r = max(1, 1000000 / n);
    var hit: u64[>..] = [];
    var miss: u64[>..] = [];
    var s: u64 = 0x9E3779B97F4A7C15;
    for i in n { s = xs(s); hit.push(s); s = xs(s); miss.push(s); }
    var text: u8[>..] = [];
    var offs: i64[>..] = [];
    for i in 2 * n {
        s = xs(s);
        offs.push(text.len);
        text.push('k');
        let len = 7 + (s % 9) as! i64;
        var q = s;
        for j in len { text.push(('a' + (q % 26)) as! u8); q = q / 26; if q == 0 { q = xs(s + j as! u64); } }
    }
    offs.push(text.len);

    var rows: Row[>..<] = [];
    rows.resize(5, Row { 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 0.0 });
    var check: u64 = 0;
    for rep in 5 {
        run_u64<dictionary<u64, u64>>(rows[0], hit, miss, n, r, check);
        run_u64<ordered_dictionary<u64, u64>>(rows[1], hit, miss, n, r, check);
        run_str<dictionary<u8[:], u64>>(rows[2], text, offs, n, r, check);
        run_str<ordered_dictionary<u8[:], u64>>(rows[3], text, offs, n, r, check);
        run_str<string_dictionary<u64>>(rows[4], text, offs, n, r, check);
    }
    report("u64 dictionary", rows[0]);
    report("u64 ordered", rows[1]);
    report("str dictionary", rows[2]);
    report("str ordered", rows[3]);
    report("str string_dictionary", rows[4]);
    print("check=", check % 1000);
}
