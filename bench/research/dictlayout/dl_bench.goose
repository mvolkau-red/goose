// Layout bench of docs/design/dictionary_layouts.md: dict_bench.goose's data
// and operations, each timing repeated over max(1, 1M / N) rounds so that
// N = 100 and 10K are measurable too. `import dictionary` takes the
// dictionary.goose next to this file (dl_runs.py puts each variant there).
// Usage: dl_bench N   (ns per operation, best of 5 reps; bytes per entry)
import std;
import os;
import dictionary;
import sdict;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }

struct E {}

fn xs(s: u64) -> u64 { var x = s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }

fn keep(b: f64[>..<]&, k: i64, ms: f64, ops: i64) {
    let ns = ms * 1000000.0 / ops;
    if ns < b[k] { b[k] = ns; }
}

fn report(label: u8[:], v: f64) {
    var o: u8[>..] = [];
    format(o, label, " ns/op=");
    format_flt(o, v, 1);
    format(o, "\n");
    write_stdout(o);
}

// The hand-rolled 8 B fingerprint set of dict_bench.goose: the control row.
fn set_add(t: u64[>..<]&, count: i64&, k: u64) {
    if (count + 1) * 2 > t.len {
        var old: u64[>..] = [];
        for x in t { if x != 0 { old.push(x); } }
        let n = if t.len == 0 { 16 } else { t.len * 2 };
        t.clear();
        t.resize(n, 0);
        for x in old {
            var i = (hash_mix(x) & ((n - 1) as! u64)) as! i64;
            while t[i] != 0 { i = (i + 1) & (n - 1); }
            t[i] = x;
        }
    }
    let mask = t.len - 1;
    var i = (hash_mix(k) & (mask as! u64)) as! i64;
    loop {
        if t[i] == k { return; }
        if t[i] == 0 { t[i] = k; count += 1; return; }
        i = (i + 1) & mask;
    }
}
fn set_has(t: u64[>..<]&, k: u64) -> bool {
    let mask = t.len - 1;
    var i = (hash_mix(k) & (mask as! u64)) as! i64;
    loop {
        if t[i] == k { return true; }
        if t[i] == 0 { return false; }
        i = (i + 1) & mask;
    }
}

fn main() {
    let n = parse_int(args()[1]);
    let r = max(1, 1000000 / n);
    let ops = n * r;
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

    var b: f64[>..<] = [];
    b.resize(20, 1e18);
    var check: u64 = 0;
    var mem = [0.0, 0.0, 0.0, 0.0];
    for rep in 5 {
        // ---- u64 -> u64
        var t = cpu();
        for k in r { var d0 = dictionary<u64, u64> {}; for i in n { d0.insert(hit[i], i as! u64); } if d0.contains(hit[0]) { check += 1; } }
        keep(b, 0, (cpu() - t) * 1000.0, ops);
        var d = dictionary<u64, u64> {};
        for i in n { d.insert(hit[i], i as! u64); }
        mem[0] = dl_bytes(d, 8, 8) / (n as f64);
        t = cpu();
        for k in r { for i in n { let v = d.get(hit[i]); if v { check += v; } } }
        keep(b, 1, (cpu() - t) * 1000.0, ops);
        t = cpu();   // hits in a scattered order: (i * 2654435761) % n visits every i once
        for k in r { for i in n { let v = d.get(hit[(i * 2654435761) % n]); if v { check += v; } } }
        keep(b, 17, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r { for i in n { if d.contains(miss[i]) { check += 1; } } }
        keep(b, 2, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r {
            if k % 2 == 0 { for i in n { d.remove(hit[i]); d.insert(miss[i], 1); } }
            else { for i in n { d.remove(miss[i]); d.insert(hit[i], 1); } }
        }
        keep(b, 3, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in max(r, 10) { d.each() { key, v => check += key ^ v; }; }
        keep(b, 4, (cpu() - t) * 1000.0, n * max(r, 10));
        // ---- set: dictionary<u64, E> insert + miss, and the hand 8 B table
        t = cpu();
        for k in r {
            var ds = dictionary<u64, E> {};
            for i in n { ds.insert(hit[i], E {}); }
            for i in n { if ds.contains(miss[i]) { check += 1; } }
            if k == 0 { mem[1] = dl_bytes(ds, 8, 1) / (n as f64); }
        }
        keep(b, 5, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r {
            var hs: u64[>..<] = [];
            var hc = 0;
            for i in n { set_add(hs, hc, hit[i]); }
            for i in n { if set_has(hs, miss[i]) { check += 1; } }
        }
        keep(b, 6, (cpu() - t) * 1000.0, ops);
        // ---- short string -> u64, keys are slices into text
        t = cpu();
        for k in r { var s0 = dictionary<u8[:], u64> {}; for i in n { s0.insert(text[offs[i]..offs[i + 1]], i as! u64); } if s0.contains(text[0..2]) { check += 1; } }
        keep(b, 7, (cpu() - t) * 1000.0, ops);
        var sd = dictionary<u8[:], u64> {};
        for i in n { sd.insert(text[offs[i]..offs[i + 1]], i as! u64); }
        mem[2] = dl_bytes(sd, 16, 8) / (n as f64);
        t = cpu();
        for k in r { for i in n { let v = sd.get(text[offs[i]..offs[i + 1]]); if v { check += v; } } }
        keep(b, 8, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r { for i in n { let j = (i * 2654435761) % n; let v = sd.get(text[offs[j]..offs[j + 1]]); if v { check += v; } } }
        keep(b, 18, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r { for i in n { if sd.contains(text[offs[n + i]..offs[n + i + 1]]) { check += 1; } } }
        keep(b, 9, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r {
            let a = if k % 2 == 0 { 0 } else { n };
            let c = n - a;
            for i in n { sd.remove(text[offs[a + i]..offs[a + i + 1]]); sd.insert(text[offs[c + i]..offs[c + i + 1]], 1); }
        }
        keep(b, 10, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in max(r, 10) { sd.each() { key, v => check += v + key.len as! u64; }; }
        keep(b, 11, (cpu() - t) * 1000.0, n * max(r, 10));
        // ---- short string -> u64, keys copied into the table's arena (sdict.goose)
        t = cpu();
        for k in r { var a0 = sdict<u64> {}; for i in n { a0.sd_insert(text[offs[i]..offs[i + 1]], i as! u64); } if a0.sd_contains(text[0..2]) { check += 1; } }
        keep(b, 12, (cpu() - t) * 1000.0, ops);
        var ad = sdict<u64> {};
        for i in n { ad.sd_insert(text[offs[i]..offs[i + 1]], i as! u64); }
        mem[3] = sd_bytes(ad, 8) / (n as f64);
        t = cpu();
        for k in r { for i in n { let v = ad.sd_get(text[offs[i]..offs[i + 1]]); if v { check += v; } } }
        keep(b, 13, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r { for i in n { let j = (i * 2654435761) % n; let v = ad.sd_get(text[offs[j]..offs[j + 1]]); if v { check += v; } } }
        keep(b, 19, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r { for i in n { if ad.sd_contains(text[offs[n + i]..offs[n + i + 1]]) { check += 1; } } }
        keep(b, 14, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in r {
            let a = if k % 2 == 0 { 0 } else { n };
            let c = n - a;
            for i in n { ad.sd_remove(text[offs[a + i]..offs[a + i + 1]]); ad.sd_insert(text[offs[c + i]..offs[c + i + 1]], 1); }
        }
        keep(b, 16, (cpu() - t) * 1000.0, ops);
        t = cpu();
        for k in max(r, 10) { ad.sd_each() { key, v => check += v + key.len as! u64; }; }
        keep(b, 15, (cpu() - t) * 1000.0, n * max(r, 10));
    }
    report("u64 insert", b[0]);
    report("u64 hit", b[1]);
    report("u64 hit scattered", b[17]);
    report("u64 miss", b[2]);
    report("u64 churn(del+ins)", b[3]);
    report("u64 iterate", b[4]);
    report("set<u64,E> ins+miss", b[5]);
    report("set hand 8B ins+miss", b[6]);
    report("str insert", b[7]);
    report("str hit", b[8]);
    report("str hit scattered", b[18]);
    report("str miss", b[9]);
    report("str churn(del+ins)", b[10]);
    report("str iterate", b[11]);
    report("arena str insert", b[12]);
    report("arena str hit", b[13]);
    report("arena str hit scattered", b[19]);
    report("arena str miss", b[14]);
    report("arena str churn(del+ins)", b[16]);
    report("arena str iterate", b[15]);
    print("bytes/entry u64=", mem[0], " set=", mem[1], " str=", mem[2], " arena str=", mem[3], " check=", check % 1000);
}
