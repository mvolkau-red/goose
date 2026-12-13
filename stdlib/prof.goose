// Reusable back-to-back A/B benchmark & profiling harness (`stdlib/prof.goose`).
// Measures wall latency percentiles (min/p50/p95/p99/mean), Linux `/proc/<pid>/stat`
// user/kernel CPU ticks and peak RSS, exact win/loss factors (`x` and `%`), and
// automatic regression alerts (`>3%` default threshold).
import std, os;

namespace prof;

struct CpuTicks {
    utime: i64 = 0,
    stime: i64 = 0,
    ok:    bool = false,
}

struct Stats {
    count:   i64 = 0,
    min_val: f64 = 0.0,
    p50_val: f64 = 0.0,
    p95_val: f64 = 0.0,
    p99_val: f64 = 0.0,
    max_val: f64 = 0.0,
    mean:    f64 = 0.0,
}

struct Delta {
    base:             f64 = 0.0,
    cand:             f64 = 0.0,
    factor:           f64 = 1.0, // >1.0 always means candidate is BETTER than baseline
    pct:              f64 = 0.0, // >0.0 always means candidate is BETTER than baseline
    regressed:        bool = false,
    higher_is_better: bool = true,
}

// Parses `/proc/<pid>/stat` fields 14 (utime) and 15 (stime) on Linux.
// Handles process names containing spaces/parentheses by scanning from the last `)`.
fn proc_cpu_ticks(target_pid: i64) -> CpuTicks {
    if TARGET_OS != "linux" || target_pid <= 0 { return CpuTicks {}; }
    let text, ok = read_file(str("/proc/", target_pid, "/stat")[..]);
    if !ok || text.len == 0 { return CpuTicks {}; }
    var rp: i64 = text.len - 1;
    while rp >= 0 && text[rp] != ')' { rp -= 1; }
    if rp < 0 || rp + 2 >= text.len { return CpuTicks {}; }
    // After ") ", field 3 is state, field 14 (utime) is index 11, field 15 (stime) is index 12.
    var pos = rp + 2;
    var field: i64 = 0;
    var ut: i64 = 0;
    var st: i64 = 0;
    var got_u = false;
    var got_s = false;
    while pos < text.len && field <= 12 {
        while pos < text.len && text[pos] == ' ' { pos += 1; }
        let start = pos;
        while pos < text.len && text[pos] != ' ' && text[pos] != '\n' { pos += 1; }
        if field == 11 {
            let v, vok = parse_int(text[start..pos]);
            if vok { ut = v; got_u = true; }
        } else if field == 12 {
            let v, vok = parse_int(text[start..pos]);
            if vok { st = v; got_s = true; }
        }
        field += 1;
    }
    return CpuTicks { utime: ut, stime: st, ok: got_u && got_s };
}

// Reads VmHWM (peak RSS in KiB) from `/proc/<pid>/status` on Linux; returns 0 elsewhere.
fn proc_peak_rss_kib(target_pid: i64) -> i64 {
    if TARGET_OS != "linux" || target_pid <= 0 { return 0; }
    let text, ok = read_file(str("/proc/", target_pid, "/status")[..]);
    if !ok { return 0; }
    var rss: i64 = 0;
    each_line(text) { line =>
        if line.len > 6 && line[..6] == "VmHWM:" {
            var p: i64 = 6;
            while p < line.len && (line[p] == ' ' || line[p] == '\t') { p += 1; }
            let s = p;
            while p < line.len && line[p] >= '0' && line[p] <= '9' { p += 1; }
            let v, vok = parse_int(line[s..p]);
            if vok { rss = v; }
        }
    };
    return rss;
}

fn summarize(samples: const f64[:]) -> Stats {
    if samples.len == 0 { return Stats {}; }
    var tmp: f64[>..] = [];
    var sum: f64 = 0.0;
    for x in samples {
        tmp.push(x);
        sum += x;
    }
    sort(tmp[..]);
    let n = tmp.len;
    let i50 = ((n * 50 + 99) / 100) - 1;
    let i95 = ((n * 95 + 99) / 100) - 1;
    let i99 = ((n * 99 + 99) / 100) - 1;
    return Stats {
        count:   n,
        min_val: tmp[0],
        p50_val: tmp[i50],
        p95_val: tmp[i95],
        p99_val: tmp[i99],
        max_val: tmp[n - 1],
        mean:    sum / n,
    };
}

// Measures `iters` runs of `F` after `warmup` unmeasured iterations, returning Stats in milliseconds.
fn bench_ms<F>(warmup: i64, iters: i64) -> Stats {
    for _ in 0..warmup { F(); }
    var xs: f64[>..] = [];
    for _ in 0..iters {
        let t0 = clock();
        F();
        let t1 = clock();
        xs.push((t1 - t0) * 1000.0);
    }
    return summarize(xs[..]);
}

// Compares `cand` against `base`. `factor > 1.0` and `pct > 0.0` always indicate improvement.
// Flags `regressed = true` when candidate is worse than baseline by more than `reg_pct` (default 3%).
pure fn compare(base: f64, cand: f64, higher_is_better: bool = true, reg_pct: f64 = 3.0) -> Delta {
    if base <= 0.0 || cand <= 0.0 {
        return Delta { base, cand, factor: 1.0, pct: 0.0, regressed: false, higher_is_better };
    }
    let factor = if higher_is_better { cand / base } else { base / cand };
    let pct = (factor - 1.0) * 100.0;
    let regressed = pct < -reg_pct;
    return Delta { base, cand, factor, pct, regressed, higher_is_better };
}

fn format_delta(out: u8[>..]&, d: const Delta&) {
    let f = if d.factor < 0.0 { 0.0 } else { d.factor };
    let f100 = (f * 100.0 + 0.5) as i64;
    let fi = f100 / 100;
    let ff = f100 % 100;
    let p_abs = if d.pct < 0.0 { -d.pct } else { d.pct };
    let p10 = (p_abs * 10.0 + 0.5) as i64;
    let pi = p10 / 10;
    let pf = p10 % 10;
    let sign = if d.pct < 0.0 && p10 > 0 { "-" } else { "+" };
    format(out, fi, ".", if ff < 10 { "0" } else { "" }, ff, "x (", sign, pi, ".", pf, "%)");
    if d.regressed { out.append(" REGRESSION"); }
}

fn format_row(out: u8[>..]&, name: const u8[:], unit: const u8[:], d: const Delta&) {
    format(out, "| ", name, " | ", d.base, " ", unit, " | ", d.cand, " ", unit, " | ");
    format_delta(out, d);
    out.append(" |\n");
}
