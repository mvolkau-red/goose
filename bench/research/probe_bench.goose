// Probes of other stdlib foundations (docs/design/research_dictionary.md §5):
// short-string hash, each_split, integer and float text, byte-by-byte building.
// Same data as probe_bench.cpp. Usage: probe_bench N   (ns per item, best of 5)
import std;
import os;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }
fn xs(s: u64) -> u64 { var x = s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }

fn report(label: u8[:], n: i64, ms: f64) {
    var o: u8[>..] = [];
    format(o, label, " ns/op=");
    format_flt(o, ms * 1000000.0 / n, 2);
    format(o, "\n");
    write_stdout(o);
}

fn main() {
    let n = parse_int(args()[1]);
    var s: u64 = 0x9E3779B97F4A7C15;
    // the dict_bench string keys, space separated
    var text: u8[>..] = [];
    var offs: i64[>..] = [];
    for i in n {
        s = xs(s);
        offs.push(text.len);
        text.push('k');
        let len = 7 + (s % 9) as! i64;
        var r = s;
        for j in len { text.push(('a' + (r % 26)) as! u8); r = r / 26; if r == 0 { r = xs(s + j as! u64); } }
        text.push(' ');
    }
    offs.push(text.len);
    var b = [1e18, 1e18, 1e18, 1e18, 1e18, 1e18];
    var check: u64 = 0;
    for rep in 5 {
        var t = cpu();
        for i in n { check += hash(text[offs[i]..offs[i + 1] - 1]); }
        var ms = (cpu() - t) * 1000.0; if ms < b[0] { b[0] = ms; }
        t = cpu();
        each_split(text, ' ') { check += it.len as! u64; };
        ms = (cpu() - t) * 1000.0; if ms < b[1] { b[1] = ms; }
        var o: u8[>..] = [];
        t = cpu();
        for i in n { format(o, (xs(i as! u64 + 1) >> 1) as! i64); o.push(' '); }
        ms = (cpu() - t) * 1000.0; if ms < b[2] { b[2] = ms; }
        check += o.len as! u64;
        o.clear();
        t = cpu();
        for i in n { format(o, ((xs(i as! u64 + 1) >> 11) as f64) * 1.1102230246251565e-16); o.push(' '); }
        ms = (cpu() - t) * 1000.0; if ms < b[3] { b[3] = ms; }
        check += o.len as! u64;
        o.clear();
        t = cpu();
        for c in text { if c != ' ' { o.push(c); } else { o.push(','); } }
        ms = (cpu() - t) * 1000.0; if ms < b[4] { b[4] = ms; }
        check += o.len as! u64;
    }
    report("hash short str", n, b[0]);
    report("each_split ' ' per word", n, b[1]);
    report("format i64", n, b[2]);
    report("format f64 shortest", n, b[3]);
    report("push byte (per word ~12B)", n, b[4]);
    print("check=", check % 1000);
}
