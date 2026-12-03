// Dictionary research bench (docs/design/research_dictionary.md): the stdlib
// dictionary for u64 and short string keys, plus a hand-rolled u64 set of the
// kind the TLA+ checker uses for fingerprints. Same xorshift64 data as dict_bench.cpp.
// Usage: dict_bench N [quick]   (prints ns per operation, best of 5 reps)
import std;
import os;
import dictionary;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }

struct E {}

fn xs(s: u64) -> u64 { var x = s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }

fn report(label: u8[:], n: i64, ms: f64) {
    var o: u8[>..] = [];
    format(o, label, " ns/op=");
    format_flt(o, ms * 1000000.0 / n, 1);
    format(o, "\n");
    write_stdout(o);
}

// 0 = no key: fingerprints are never 0 (the TLA+ checker's `engine.goose` fps_add).
fn set_add(t: u64[>..<]&, count: i64&, k: u64) -> bool {
    if (count + 1) * 2 > t.len {
        var old: u64[>..] = [];
        for x in t { if x != 0 { old.push(x); } }
        let n = if t.len == 0 { 1024 } else { t.len * 2 };
        t.clear();
        t.resize(n, 0);
        let m = n - 1;
        for x in old {
            var i = (hash_mix(x) & (m as! u64)) as! i64;
            while t[i] != 0 { i = (i + 1) & m; }
            t[i] = x;
        }
    }
    let mask = t.len - 1;
    var i = (hash_mix(k) & (mask as! u64)) as! i64;
    loop {
        let e = t[i];
        if e == k { return true; }
        if e == 0 { t[i] = k; count += 1; return false; }
        i = (i + 1) & mask;
    }
}
fn set_has(t: u64[>..<]&, k: u64) -> bool {
    let mask = t.len - 1;
    var i = (hash_mix(k) & (mask as! u64)) as! i64;
    loop {
        let e = t[i];
        if e == k { return true; }
        if e == 0 { return false; }
        i = (i + 1) & mask;
    }
}

fn main() {
    let a = args();
    let n = parse_int(a[1]);
    let quick = a.len > 2;   // a second argument: u64 keys only
    // keys: n hits, n misses (distinct streams of nonzero xorshift values)
    var hit: u64[>..] = [];
    var miss: u64[>..] = [];
    var s: u64 = 0x9E3779B97F4A7C15;
    for i in n { s = xs(s); hit.push(s); s = xs(s); miss.push(s); }
    // string keys: "k" + 7..15 lowercase letters drawn from the same stream
    var text: u8[>..] = [];
    var offs: i64[>..] = [];
    for i in 2 * n {
        s = xs(s);
        offs.push(text.len);
        text.push('k');
        let len = 7 + (s % 9) as! i64;
        var r = s;
        for j in len { text.push(('a' + (r % 26)) as! u8); r = r / 26; if r == 0 { r = xs(s + j as! u64); } }
    }
    offs.push(text.len);

    // the hits in a random order, so no layout is flattered by looking them up in the order they went in
    var perm: i64[>..] = [];
    for i in n { perm.push(i); }
    for i in n { s = xs(s); let j = i + (s % ((n - i) as! u64)) as! i64; let tmp = perm[i]; perm[i] = perm[j]; perm[j] = tmp; }

    var b = [1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18];
    var check: u64 = 0;
    var slots = 0;
    var sslots = 0;
    for rep in 5 {
        // ---- u64 -> u64
        var d = dictionary<u64, u64> {};
        var t = cpu();
        for i in n { d.insert(hit[i], i as! u64); }
        var ms = (cpu() - t) * 1000.0; if ms < b[0] { b[0] = ms; }
        t = cpu();
        for i in n { let v = d.get(hit[i]); if v { check += v; } }
        ms = (cpu() - t) * 1000.0; if ms < b[1] { b[1] = ms; }
        t = cpu();
        for i in n { let v = d.get(hit[perm[i]]); if v { check += v; } }
        ms = (cpu() - t) * 1000.0; if ms < b[13] { b[13] = ms; }
        t = cpu();
        for i in n { if d.contains(miss[i]) { check += 1; } }
        ms = (cpu() - t) * 1000.0; if ms < b[2] { b[2] = ms; }
        t = cpu();
        for i in n { d.remove(hit[i]); d.insert(miss[i], 1); }
        ms = (cpu() - t) * 1000.0; if ms < b[3] { b[3] = ms; }
        t = cpu();
        for r in 10 { d.each() { k, v => check += k ^ v; }; }
        ms = (cpu() - t) * 100.0; if ms < b[4] { b[4] = ms; }
        slots = d.slots.len;
        // ---- 100 entries: a window of 100 keys moving through the table, one removed and one added each step
        var dc = dictionary<u64, u64> {};
        for i in 100 { dc.insert(hit[i], 1); }
        t = cpu();
        for i in n { dc.remove(hit[i % n]); dc.insert(hit[(i + 100) % n], 1); }
        ms = (cpu() - t) * 1000.0; if ms < b[14] { b[14] = ms; }
        // ---- u64 -> u64 with reserve
        var dr = dictionary<u64, u64> {};
        t = cpu();
        dr.reserve(n);
        for i in n { dr.insert(hit[i], i as! u64); }
        ms = (cpu() - t) * 1000.0; if ms < b[5] { b[5] = ms; }
        if !quick {
        // ---- set: dictionary<u64, E> vs hand-rolled 8-byte-slot table
        var ds = dictionary<u64, E> {};
        t = cpu();
        for i in n { ds.insert(hit[i], E {}); }
        for i in n { if ds.contains(miss[i]) { check += 1; } }
        ms = (cpu() - t) * 1000.0; if ms < b[6] { b[6] = ms; }
        var hs: u64[>..<] = [];
        var hc = 0;
        t = cpu();
        for i in n { set_add(hs, hc, hit[i]); }
        for i in n { if set_has(hs, miss[i]) { check += 1; } }
        ms = (cpu() - t) * 1000.0; if ms < b[7] { b[7] = ms; }
        // ---- short string -> u64 (keys are slices into text)
        var sd = dictionary<u8[:], u64> {};
        t = cpu();
        for i in n { sd.insert(text[offs[i]..offs[i + 1]], i as! u64); }
        ms = (cpu() - t) * 1000.0; if ms < b[8] { b[8] = ms; }
        t = cpu();
        for i in n { let v = sd.get(text[offs[i]..offs[i + 1]]); if v { check += v; } }
        ms = (cpu() - t) * 1000.0; if ms < b[9] { b[9] = ms; }
        t = cpu();
        for i in n { if sd.contains(text[offs[n + i]..offs[n + i + 1]]) { check += 1; } }
        ms = (cpu() - t) * 1000.0; if ms < b[10] { b[10] = ms; }
        t = cpu();
        for i in n { sd.remove(text[offs[i]..offs[i + 1]]); sd.insert(text[offs[n + i]..offs[n + i + 1]], 1); }
        ms = (cpu() - t) * 1000.0; if ms < b[11] { b[11] = ms; }
        t = cpu();
        for r in 10 { sd.each() { k, v => check += v + k.len as! u64; }; }
        ms = (cpu() - t) * 100.0; if ms < b[12] { b[12] = ms; }
        sslots = sd.slots.len;
        }
    }
    report("u64 insert", n, b[0]);
    report("u64 insert(reserved)", n, b[5]);
    report("u64 hit", n, b[1]);
    report("u64 hit(random order)", n, b[13]);
    report("u64 miss", n, b[2]);
    report("u64 churn(100 entries)", n, b[14]);
    report("u64 churn(del+ins)", n, b[3]);
    report("u64 iterate", n, b[4]);
    if !quick {
    report("set dict<u64,E> ins+miss", n, b[6]);
    report("set hand 8B ins+miss", n, b[7]);
    report("str insert", n, b[8]);
    report("str hit", n, b[9]);
    report("str miss", n, b[10]);
    report("str churn(del+ins)", n, b[11]);
    report("str iterate", n, b[12]);
    }
    print("u64 slots=", slots, "  str slots=", sslots, "  check=", check % 1000);
}
