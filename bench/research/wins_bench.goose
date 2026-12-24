// Timings of the stdlib wins of docs/design/research_lemire.md (rand_int, parse_int,
// parse_flt, hash of short strings, valid_utf8, each_split) in one program, built with the
// stdlib before and after a change (goose build --stdlib DIR) and run side by side by
// dict_runs.py. Lines ending in //NEW use what only the new stdlib has: delete them for
// the old build (sed '/\/\/NEW/d'). ascii_old is valid_utf8's ASCII loop over the
// byte-at-a-time word load std had as hash_le64, to show what load_le64 changes.
// Usage: wins_bench N S1 S2 S3   (ns per item; best of 5; the ascii rows ns per KB; S1-S3 are
// the rand_int sizes, run-time values so that the C compiler cannot fold the division)
import std;
import os;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }
fn xs(s: u64) -> u64 { var x = s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }

fn report(label: u8[:], per: f64, ms: f64) {
    var o: u8[>..] = [];
    format(o, label, " ns/op=");
    format_flt(o, ms * 1000000.0 / per, 2);
    format(o, "\n");
    write_stdout(o);
}

// The byte-at-a-time word load that std had as hash_le64.
fn old_le64(s: u8[:], i: i64) -> u64 {
    let c = s[i..i + 8];
    c[0] | (c[1] as u64) << 8 | (c[2] as u64) << 16 | (c[3] as u64) << 24 |
        (c[4] as u64) << 32 | (c[5] as u64) << 40 | (c[6] as u64) << 48 | (c[7] as u64) << 56
}

// valid_utf8's ASCII loop over old_le64: what the same code costs without load_le64.
fn ascii_old(s: u8[:]) -> bool {
    var i = 0;
    while i + 16 <= s.len && (old_le64(s, i) | old_le64(s, i + 8)) & 0x8080808080808080 == 0 { i += 16; }
    return i + 16 > s.len;
}

fn main() {
    let n = parse_int(args()[1]);
    let sz1, ok1 = parse_int(args()[2]);
    let sz2, ok2 = parse_int(args()[3]);
    let sz3, ok3 = parse_int(args()[4]);
    var s: u64 = 0x9E3779B97F4A7C15;
    var ints: u8[>..] = [];
    var floats: u8[>..] = [];
    var io: i64[>..] = [];
    var fo: i64[>..] = [];
    for i in n {
        s = xs(s);
        io.push(ints.len);
        format(ints, (s >> 20) as! i64 - 1000000000);
        ints.push('\n');
        s = xs(s);
        fo.push(floats.len);
        format(floats, (s >> 11) as f64 * 1.1102230246251565e-16);
        floats.push('\n');
    }
    io.push(ints.len);
    fo.push(floats.len);
    var ascii: u8[>..] = [];
    for i in 1 << 22 { ascii.push('a' + (i % 26) as! u8); }
    var words: u8[>..] = [];
    var wo: i64[>..] = [];
    for i in n {
        s = xs(s);
        wo.push(words.len);
        let len = 7 + (s % 9) as! i64;
        var r = s;
        for j in len { words.push(('a' + (r % 26)) as! u8); r = r / 26; if r == 0 { r = xs(s + j as! u64); } }
        words.push(' ');
    }
    wo.push(words.len);
    var b = [1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18, 1e18];
    var check: u64 = 0;
    for rep in 5 {
        var t = cpu();
        for i in n { let v, ok = parse_int(ints[io[i]..io[i + 1] - 1]); check += v as! u64; }
        var ms = (cpu() - t) * 1000.0; if ms < b[0] { b[0] = ms; }
        t = cpu();
        for i in n { let v, ok = parse_flt(floats[fo[i]..fo[i + 1] - 1]); check += v as u64; }
        ms = (cpu() - t) * 1000.0; if ms < b[1] { b[1] = ms; }
        var r = rng { 42 };
        t = cpu();
        for i in n { check += r.rand_int(sz1) as! u64; }
        ms = (cpu() - t) * 1000.0; if ms < b[2] { b[2] = ms; }
        t = cpu();
        for i in n { check += r.rand_int(sz2) as! u64; }
        ms = (cpu() - t) * 1000.0; if ms < b[3] { b[3] = ms; }
        t = cpu();
        for i in n { check += r.rand_int(sz3) as! u64; }
        ms = (cpu() - t) * 1000.0; if ms < b[4] { b[4] = ms; }
        t = cpu();
        for i in n { check += hash(words[wo[i]..wo[i + 1] - 1]); }
        ms = (cpu() - t) * 1000.0; if ms < b[5] { b[5] = ms; }
        t = cpu();
        if ascii_old(ascii) { check += 1; }
        ms = (cpu() - t) * 1000.0; if ms < b[6] { b[6] = ms; }
        t = cpu();
        each_split(words, ' ') { check += it.len as! u64; };
        ms = (cpu() - t) * 1000.0; if ms < b[7] { b[7] = ms; }
        t = cpu();                                                        //NEW
        if valid_utf8(ascii) { check += 1; }                              //NEW
        ms = (cpu() - t) * 1000.0; if ms < b[8] { b[8] = ms; }            //NEW
    }
    report("parse_int 10 digits", n, b[0]);
    report("parse_flt 16 digits", n, b[1]);
    report("rand_int(6)", n, b[2]);
    report("rand_int(1000003)", n, b[3]);
    report("rand_int(3e18)", n, b[4]);
    report("hash short str", n, b[5]);
    report("ascii scan 16B words, per KB (old load)", ascii.len / 1024.0, b[6]);
    report("each_split ' ' per word", n, b[7]);
    report("ascii valid_utf8 per KB", ascii.len / 1024.0, b[8]);       //NEW
    print("check=", check % 1000);
}
