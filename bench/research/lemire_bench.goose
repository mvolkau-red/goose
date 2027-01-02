// Lemire-technique probes for docs/design/research_lemire.md: rand_int vs the
// nearly divisionless method, parse_int / parse_flt, UTF-8 validation.
// Data files and the C++ baselines come from lemire_bench.cpp (gen DIR; -DLEMIRE_LIB).
// Usage: lemire_bench DIR   (ns per item, or ns per KB for utf8; best of 5)
import std;
import os;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000.0 }   // ms

fn report(label: u8[:], per: f64, ms: f64) {
    var o: u8[>..] = [];
    format(o, label, " ");
    format_flt(o, ms * 1000000.0 / per, 2);
    format(o, "\n");
    write_stdout(o);
}

// Lemire, "Fast Random Integer Generation in an Interval" (2019), for n < 2^32:
// the top 32 random bits times n; its high word is the result, and only a
// low word below n can be biased, so the one division is that rare case's.
fn rand_lemire32(r: rng&, n: u64) -> u64 {
    var m = (rand_u64(r) >> 32) * n;
    if m & 0xFFFFFFFF < n {
        let t = (0x100000000 - n) % n;   // 2^32 % n
        while m & 0xFFFFFFFF < t { m = (rand_u64(r) >> 32) * n; }
    }
    return m >> 32;
}

// The same with a 64x64 -> 128 product; Goose has no mulhi, so float_text's
// four-multiply mul_wide stands in.
fn rand_lemire64(r: rng&, n: u64) -> u64 {
    let h, l = float_text::mul_wide(rand_u64(r), n);
    if l >= n { return h; }
    let t = (~n + 1) % n;
    if l >= t { return h; }
    loop {
        let h2, l2 = float_text::mul_wide(rand_u64(r), n);
        if l2 >= t { return h2; }
    }
}

// Validating scan: 16 ASCII bytes per step by word tests (simdutf's scalar
// fallback idea), else one sequence by Unicode Table 3-7, as each_utf8.
fn valid_utf8(s: u8[:]) -> bool {
    var i = 0;
    loop {
        while i + 16 <= s.len && (hash_le64(s, i) | hash_le64(s, i + 8)) & 0x8080808080808080 == 0 { i += 16; }
        if i >= s.len { return true; }
        let c = s[i];
        if c < 0x80 { i += 1; continue; }
        var k = 0;
        var lo: u8 = 0x80;
        var hi: u8 = 0xBF;
        if c >= 0xC2 && c <= 0xDF { k = 2; }
        else if c >= 0xE0 && c <= 0xEF { k = 3; if c == 0xE0 { lo = 0xA0; } else if c == 0xED { hi = 0x9F; } }
        else if c >= 0xF0 && c <= 0xF4 { k = 4; if c == 0xF0 { lo = 0x90; } else if c == 0xF4 { hi = 0x8F; } }
        else { return false; }
        if i + k > s.len { return false; }
        if s[i + 1] < lo || s[i + 1] > hi { return false; }
        for j in 2..k { if s[i + j] < 0x80 || s[i + j] > 0xBF { return false; } }
        i += k;
    }
}

fn line_offsets(t: u8[:], offs: i64[>..]&) {
    offs.push(0);
    for i in t.len { if t[i] == '\n' { offs.push(i + 1); } }
}

// The C++ baselines (lemire_bench.cpp built with -DLEMIRE_LIB), each one call.
extern fn cpp_from_chars_i64(s: const u8[:]) -> i64;
extern fn cpp_from_chars_f64(s: const u8[:]) -> f64;
extern fn cpp_strtod(s: const u8[:]) -> f64;
extern fn cpp_valid_utf8(s: const u8[:]) -> bool;
extern fn cpp_rand_mod_sum(n: u64, k: i64) -> u64;
extern fn cpp_rand_lemire_sum(n: u64, k: i64) -> u64;

// Best of 5 per column; every column of a row runs once per rep, in turn.
var best: f64[>..] = [];
var col = 0;
var t0 = 0.0;
fn start() { t0 = cpu(); }
fn stop() {
    let ms = cpu() - t0;
    if col == best.len { best.push(1e18); }
    if ms < best[col] { best[col] = ms; }
    col += 1;
}

fn main() {
    let dir = args()[1];
    var check: u64 = 0;
    var ti: u8[>..] = [];
    var tf: u8[>..] = [];
    var tp: u8[>..] = [];
    var ta: u8[>..] = [];
    var tm: u8[>..] = [];
    assert(read_file(str(dir, "/ints.txt"), ti) && read_file(str(dir, "/floats.txt"), tf) &&
           read_file(str(dir, "/prices.txt"), tp) && read_file(str(dir, "/ascii.txt"), ta) &&
           read_file(str(dir, "/mixed.txt"), tm));
    var oi: i64[>..] = [];
    var of: i64[>..] = [];
    var op: i64[>..] = [];
    line_offsets(ti, oi);
    line_offsets(tf, of);
    line_offsets(tp, op);
    let n = oi.len - 1;
    // simdjson's string scan: the next '"', '\' or control byte, as json's
    // scan_string loops for it today, vs the runtime's 16-byte find_any. In
    // ascii.txt a '\n' (a control byte) comes every ~50 bytes, like short JSON strings.
    var stop_at: bool[256] = [false; 256];
    for c in 32 { stop_at[c] = true; }
    stop_at['"'] = true;
    stop_at['\\'] = true;
    let set = byte_set(stop_at);
    let R = 10000000;
    let sizes: u64[4] = [6, 1000, 1000003, 3000000000000000000];
    for rep in 5 {
        col = 0;
        for k in 4 {
            let m = sizes[k];
            var r = rng { s: 42 };
            start(); for i in R { check += rand_int(r, m as! i64) as! u64; } stop();
            r = rng { s: 42 };
            start(); if m < 0x100000000 { for i in R { check += rand_lemire32(r, m); } } stop();
            r = rng { s: 42 };
            start(); for i in R { check += rand_lemire64(r, m); } stop();
            start(); check += cpp_rand_mod_sum(m, R); stop();
            start(); check += cpp_rand_lemire_sum(m, R); stop();
        }
        start(); for i in n { let v, ok = parse_int(ti[oi[i]..oi[i + 1] - 1]); check += v as! u64; } stop();
        start(); for i in n { check += cpp_from_chars_i64(ti[oi[i]..oi[i + 1] - 1]) as! u64; } stop();
        start(); for i in n { let v, ok = parse_flt(tf[of[i]..of[i + 1] - 1]); check += v as u64; } stop();
        start(); for i in n { check += cpp_from_chars_f64(tf[of[i]..of[i + 1] - 1]) as u64; } stop();
        start(); for i in n { check += cpp_strtod(tf[of[i]..of[i + 1]]) as u64; } stop();
        start(); for i in n { let v, ok = parse_flt(tp[op[i]..op[i + 1] - 1]); check += v as u64; } stop();
        start(); for i in n { check += cpp_from_chars_f64(tp[op[i]..op[i + 1] - 1]) as u64; } stop();
        start(); for i in n { check += cpp_strtod(tp[op[i]..op[i + 1]]) as u64; } stop();
        start(); if valid_utf8(ta) { check += 1; } stop();
        start(); if cpp_valid_utf8(ta) { check += 1; } stop();
        var bad = 0;
        start(); each_utf8(ta) { if it == 0xFFFD { bad += 1; } }; stop();
        start(); if valid_utf8(tm) { check += 1; } stop();
        start(); if cpp_valid_utf8(tm) { check += 1; } stop();
        start(); each_utf8(tm) { if it == 0xFFFD { bad += 1; } }; stop();
        check += bad as! u64;
        var hits = 0;
        start();
        var i = 0;
        while i < ta.len {
            let c = ta[i];
            if c == '"' || c == '\\' || c < 0x20 { hits += 1; }
            i += 1;
        }
        stop();
        start();
        var at = 0;
        loop {
            let k = find_any(ta[at..], set);
            if k < 0 { break; }
            hits += 1;
            at += k + 1;
        }
        stop();
        check += hits as! u64;
    }
    var c = 0;
    for k in 4 {
        var l: u8[>..] = [];
        format(l, " n=", sizes[k], " ns");
        report(str("rand_int (goose %)", l), R, best[c]);
        if sizes[k] < 0x100000000 { report(str("rand_lemire32 (goose)", l), R, best[c + 1]); }
        report(str("rand_lemire64 mul_wide (goose)", l), R, best[c + 2]);
        report(str("rand % (c++)", l), R, best[c + 3]);
        report(str("rand lemire __int128 (c++)", l), R, best[c + 4]);
        c += 5;
    }
    let KA = ta.len / 1024.0;
    let KM = tm.len / 1024.0;
    report("parse_int ns", n, best[c]);
    report("from_chars i64 ns", n, best[c + 1]);
    report("parse_flt floats ns", n, best[c + 2]);
    report("from_chars f64 floats ns", n, best[c + 3]);
    report("strtod floats ns", n, best[c + 4]);
    report("parse_flt prices ns", n, best[c + 5]);
    report("from_chars f64 prices ns", n, best[c + 6]);
    report("strtod prices ns", n, best[c + 7]);
    report("valid_utf8 goose ascii ns/KB", KA, best[c + 8]);
    report("valid_utf8 c++ ascii ns/KB", KA, best[c + 9]);
    report("each_utf8 ascii ns/KB", KA, best[c + 10]);
    report("valid_utf8 goose mixed ns/KB", KM, best[c + 11]);
    report("valid_utf8 c++ mixed ns/KB", KM, best[c + 12]);
    report("each_utf8 mixed ns/KB", KM, best[c + 13]);
    report("string scan byte loop ns/KB", KA, best[c + 14]);
    report("string scan find_any ns/KB", KA, best[c + 15]);
    var o: u8[>..] = [];
    format(o, "check ", check, "\n");
    write_stderr(o);
}
