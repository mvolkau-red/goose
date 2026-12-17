// Reusable back-to-back A/B benchmark & profiling harness (`stdlib/prof.goose`).
// Measures wall latency percentiles (min/p50/p95/p99/mean), Linux `/proc/<pid>/stat`
// user/kernel CPU ticks and peak RSS, exact win/loss factors (`x` and `%`), and
// automatic regression alerts (`>3%` default threshold).
import std, os, math, json, sort_simd;

namespace prof;

struct CpuTicks {
    utime: i64  = 0,
    stime: i64  = 0,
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
    base:             f64  = 0.0,
    cand:             f64  = 0.0,
    factor:           f64  = 1.0, // >1.0 always means candidate is BETTER than baseline
    pct:              f64  = 0.0, // >0.0 always means candidate is BETTER than baseline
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
    var ut:    i64 = 0;
    var st:    i64 = 0;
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
    var sum: f64      = 0.0;
    var lo:  f64      = samples[0];
    var hi:  f64      = samples[0];
    for x in samples {
        tmp.push(x);
        sum += x;
        if x < lo { lo = x; }
        if x > hi { hi = x; }
    }
    let n = tmp.len;
    let i50 = ((n * 50 + 99) / 100) - 1;
    let i95 = ((n * 95 + 99) / 100) - 1;
    let i99 = ((n * 99 + 99) / 100) - 1;
    var p50: f64 = lo;
    var p95: f64 = lo;
    var p99: f64 = lo;
    if sum != sum {
        // NaN (or +Inf/-Inf) present: O(N) IEEE-754 totalOrder radix sort avoids NaN pivot hazards.
        radix_sort_f64(tmp[..]);
        lo = tmp[0];
        p50 = tmp[i50];
        p95 = tmp[i95];
        p99 = tmp[i99];
        hi = tmp[n - 1];
    } else if n <= 64 {
        sort(tmp[..]);
        lo = tmp[0];
        p50 = tmp[i50];
        p95 = tmp[i95];
        p99 = tmp[i99];
        hi = tmp[n - 1];
    } else {
        // O(N) Introselect on shrinking prefixes (no full O(N log N) sort).
        p99 = sort_simd::select_kth(tmp[..], i99);
        p95 = if i95 == i99 { p99 } else { sort_simd::select_kth(tmp[..i99], i95) };
        p50 = if i50 == i95 { p95 } else { sort_simd::select_kth(tmp[..i95], i50) };
    }
    return Stats {
        count:   n,
        min_val: lo,
        p50_val: p50,
        p95_val: p95,
        p99_val: p99,
        max_val: hi,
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
    // Reject NaN and ±inf in either value as a regression so broken measurements never pass CI silently
    // or trap on float-to-int conversion in `format_delta`.
    if base - base != 0.0 || cand - cand != 0.0 {
        return Delta { base, cand, factor: 0.0, pct: -100.0, regressed: true, higher_is_better };
    }
    if base <= 0.0 {
        return Delta { base, cand, factor: 1.0, pct: 0.0, regressed: cand < 0.0, higher_is_better };
    }
    if cand <= 0.0 {
        let reg = higher_is_better || cand < 0.0;
        let pct = if reg { -100.0 } else { 0.0 };
        return Delta { base, cand, factor: 0.0, pct, regressed: reg, higher_is_better };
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

// ---- JSON Baseline Save / Compare (`--save-baseline` / `--baseline` / `--max-regress`) ----
struct Metric {
    name:             const u8[:],
    unit:             const u8[:],
    value:            f64,
    higher_is_better: bool = true,
}

// Saves benchmark metrics as an RFC 8259 JSON baseline file for automated CI regression checks.
fn save_baseline(path: const u8[:], metrics: const Metric[:]) -> bool {
    var out: u8[>..] = [];
    out.append("{\"metrics\":[\n");
    for i in 0..metrics.len {
        out.append("  ");
        json::write_obj(out, metrics[i]);
        if i + 1 < metrics.len { out.push(','); }
        out.push('\n');
    }
    out.append("]}\n");
    return write_file(path, out[..]);
}

// Looks up `name` in an RFC 8259 JSON baseline (`{"metrics":[{"name":...,"value":...}, ...]}`).
// Returns `(value, found)`; strictly scoped per metric object so missing values never bleed.
fn baseline_lookup(json_text: const u8[:], name: const u8[:]) -> f64, bool {
    var r = json::reader(json_text);
    var res = 0.0;
    var found = false;
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "metrics" && !found {
            json::each_element(r) {
                var matched = false;
                var have_val = false;
                var val = 0.0;
                json::each_member(r) { mk =>
                    if mk == "name" {
                        scratch.clear();
                        let s = json::read_string(r, scratch);
                        if r.error.len == 0 && s == name { matched = true; }
                    } else if mk == "value" {
                        if json::peek(r) == 'n' {
                            json::skip(r);
                        } else {
                            let v = json::read_number(r);
                            if r.error.len == 0 {
                                val = v;
                                have_val = true;
                            }
                        }
                    } else {
                        json::skip(r);
                    }
                };
                if matched && have_val && !found {
                    res = val;
                    found = true;
                }
            };
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) { return 0.0, false; }
    return res, found;
}

// Compares `metrics` against saved JSON baseline `path` with `max_regress_pct` (e.g. `5.0` = 5%).
// Appends a Markdown table to `report` and returns `true` iff file loaded and 0 metrics regressed.
fn check_baseline(path: const u8[:], metrics: const Metric[:], max_regress_pct: f64,
                  report: u8[>..]&) -> bool {
    let text, ok_r = read_file(path);
    if !ok_r {
        format(report, "baseline error: cannot read `", path, "`\n");
        return false;
    }
    report.append("| Metric | Baseline | Candidate | Delta |\n|---|---:|---:|---:|\n");
    var all_ok = true;
    var matched: i64 = 0;
    for m in metrics {
        let bv, found = baseline_lookup(text[..], m.name);
        if !found { continue; }
        matched += 1;
        let d = compare(bv, m.value, m.higher_is_better, max_regress_pct);
        format_row(report, m.name, m.unit, d);
        if d.regressed { all_ok = false; }
    }
    if matched == 0 {
        format(report, "baseline error: no matching metrics found in `", path, "`\n");
        return false;
    }
    return all_ok;
}

// ---- Muratori-style Hardware Repetition Tester & PMU Counters (Stage 34B / 37C-Perf) ----
extern fn rdtscp() -> u64 = "gs_rdtscp";
extern fn pmu_begin_raw() -> i64 = "gs_pmu_begin";
extern fn pmu_end_raw(handle: i64, out64: u8[:]) = "gs_pmu_end";
extern fn pmu_group_open_raw() -> i64 = "gs_pmu_group_open";
extern fn pmu_group_begin_raw(handle: i64) = "gs_pmu_group_begin";
extern fn pmu_group_end_raw(handle: i64, out64: u8[:]) = "gs_pmu_group_end";
extern fn pmu_group_close_raw(handle: i64) = "gs_pmu_group_close";
pure extern fn black_box_u64_raw(x: u64) -> u64 = "gs_black_box_u64";
pure extern fn black_box_f64_raw(x: f64) -> f64 = "gs_black_box_f64";
pure extern fn clobber_memory() = "gs_clobber_memory";
pure extern fn mca_begin() = "gs_mca_begin";
pure extern fn mca_end() = "gs_mca_end";
extern fn alloc_prof_reset() = "gs_alloc_prof_reset";
extern fn alloc_prof_bytes() -> i64 = "gs_alloc_prof_bytes_get";
extern fn alloc_prof_ops() -> i64 = "gs_alloc_prof_ops_get";

// Generic optimization barrier (`prof::black_box<T>`): prevents LLVM/GCC from constant-folding
// or dead-code-eliminating benchmark inputs/outputs without manual `sink ^= ...` boilerplate!
fn black_box<T>(x: T) -> T {
    #if is_int<T> {
        return black_box_u64_raw(x as! u64) as! T;
    } else #if same<T, bool> {
        return black_box_u64_raw(if x { 1 } else { 0 }) != 0;
    } else #if same<T, f64> {
        return black_box_f64_raw(x);
    } else #if same<T, f32> {
        return black_box_f64_raw(x as f64) as f32;
    } else {
        clobber_memory();
        return x;
    }
}

// Linear sealed PMU handle & reusable `PERF_FORMAT_GROUP` handle (0 calloc / 0 per-iter FD churn!).
struct PmuHandle {
    sealed raw: i64,
}

struct PmuGroup {
    sealed raw: i64,
}

struct PmuSample {
    elapsed_ns:    i64  = 0,
    cycles:        i64  = 0,
    instructions:  i64  = 0,
    branch_misses: i64  = 0,
    cache_misses:  i64  = 0,
    minor_faults:  i64  = 0,
    major_faults:  i64  = 0,
    hw_pmu_ok:     bool = false,
}

fn decode_pmu_sample(raw: const u8[64]&) -> PmuSample {
    return PmuSample {
        elapsed_ns:    load_le64(raw[..], 0) as! i64,
        cycles:        load_le64(raw[..], 8) as! i64,
        instructions:  load_le64(raw[..], 16) as! i64,
        branch_misses: load_le64(raw[..], 24) as! i64,
        cache_misses:  load_le64(raw[..], 32) as! i64,
        minor_faults:  load_le64(raw[..], 40) as! i64,
        major_faults:  load_le64(raw[..], 48) as! i64,
        hw_pmu_ok:     load_le64(raw[..], 56) != 0,
    };
}

trusted fn pmu_group_open() -> linear PmuGroup {
    return PmuGroup { raw: pmu_group_open_raw() };
}

trusted fn pmu_group_begin(g: const PmuGroup&) {
    pmu_group_begin_raw(g.raw);
}

trusted fn pmu_group_end(g: const PmuGroup&) -> PmuSample {
    var raw: u8[64] = [0; 64];
    pmu_group_end_raw(g.raw, raw[..]);
    return decode_pmu_sample(raw);
}

trusted fn pmu_group_close(g: linear PmuGroup) {
    if g.raw != 0 { pmu_group_close_raw(g.raw); }
}

trusted fn pmu_begin() -> linear PmuHandle {
    return PmuHandle { raw: pmu_begin_raw() };
}

trusted fn pmu_end(h: linear PmuHandle) -> PmuSample {
    var raw: u8[64] = [0; 64];
    pmu_end_raw(h.raw, raw[..]);
    return decode_pmu_sample(raw);
}

struct RepResult {
    iters:            i64  = 0,
    bytes_per_iter:   i64  = 0,
    min_ns:           i64  = 0,
    min_cycles:       i64  = 0,
    cycles_per_byte:  f64  = 0.0,
    gb_per_sec:       f64  = 0.0,
    ipc:              f64  = 0.0,
    br_miss_per_ki:   f64  = 0.0,
    llc_miss_per_ki:  f64  = 0.0,
    minor_faults:     i64  = 0,
    major_faults:     i64  = 0,
    hw_pmu_ok:        bool = false,
}

pure fn sample_is_better(s: const PmuSample&, best: const PmuSample&) -> bool {
    // Prefer serialized RDTSCP/HW cycles when both are positive (avoids coarse-timer 0 ns traps).
    if s.cycles > 0 && best.cycles > 0 {
        if s.cycles != best.cycles { return s.cycles < best.cycles; }
        return s.elapsed_ns > 0 && (best.elapsed_ns == 0 || s.elapsed_ns < best.elapsed_ns);
    }
    if s.cycles > 0 && best.cycles <= 0 { return true; }
    if best.cycles > 0 { return false; }
    if s.elapsed_ns > 0 && (best.elapsed_ns <= 0 || s.elapsed_ns < best.elapsed_ns) { return true; }
    return false;
}

// Runs `F()` repeatedly until at least `min_iters` iterations complete and no new minimum
// is observed within `max_ms` milliseconds (or `max_iters` is reached), recording the
// best-run wall time, serialized RDTSCP cycles, GB/s, cycles/byte, page faults, and
// (on bare-metal Linux with perf_event_open) IPC, branch-misses/Kinst, and LLC misses/Kinst.
fn repeat_test<F>(bytes_per_iter: i64, min_iters: i64 = 16, max_ms: i64 = 500, max_iters: i64 = 2000) -> RepResult {
    var best = PmuSample {};
    var have = false;
    var iters: i64 = 0;
    let clamped_ms = clamp(max_ms, 0, 3600000);
    let deadline_ns = clamped_ms * 1000000;
    let grp = pmu_group_open();
    defer pmu_group_close(grp);
    var last_improve = clock_ns();
    while iters < max_iters {
        pmu_group_begin(grp);
        F();
        let s = pmu_group_end(grp);
        iters += 1;
        if !have || sample_is_better(s, best) {
            best = s;
            have = true;
            last_improve = clock_ns();
        }
        if iters >= min_iters && (clock_ns() - last_improve) >= deadline_ns { break; }
    }
    var r = RepResult {
        iters:          iters,
        bytes_per_iter: bytes_per_iter,
        min_ns:         best.elapsed_ns,
        min_cycles:     best.cycles,
        minor_faults:   best.minor_faults,
        major_faults:   best.major_faults,
        hw_pmu_ok:      best.hw_pmu_ok,
    };
    if bytes_per_iter > 0 {
        if best.cycles > 0 { r.cycles_per_byte = (best.cycles as f64) / (bytes_per_iter as f64); }
        if best.elapsed_ns > 0 { r.gb_per_sec = (bytes_per_iter as f64) / (best.elapsed_ns as f64); }
    }
    if best.hw_pmu_ok && best.cycles > 0 && best.instructions > 0 {
        r.ipc = (best.instructions as f64) / (best.cycles as f64);
        let kinst = (best.instructions as f64) / 1000.0;
        r.br_miss_per_ki = (best.branch_misses as f64) / kinst;
        r.llc_miss_per_ki = (best.cache_misses as f64) / kinst;
    }
    return r;
}

fn format_rep(out: u8[>..]&, label: const u8[:], r: const RepResult&) {
    format(out, label, ": min=", r.min_ns, "ns cyc=", r.min_cycles, " iters=", r.iters);
    if r.bytes_per_iter > 0 {
        format(out, " gb/s=", r.gb_per_sec, " cyc/B=", r.cycles_per_byte);
    }
    if r.hw_pmu_ok {
        format(out, " ipc=", r.ipc, " brmiss/Ki=", r.br_miss_per_ki, " llcmiss/Ki=", r.llc_miss_per_ki);
    }
    format(out, " flt=", r.minor_faults, "/", r.major_faults, "\n");
}

fn match_cli_opt(av: const (const u8[:])[:], i: i64&, flag: const u8[:], out: u8[>..]&) -> bool {
    let a = av[i];
    if a == flag && i + 1 < av.len {
        out.clear();
        out.append(av[i + 1]);
        i += 2;
        return true;
    }
    if a.len > flag.len + 1 && a[..flag.len] == flag && a[flag.len] == '=' {
        out.clear();
        out.append(a[flag.len + 1..]);
        i += 1;
        return true;
    }
    return false;
}

// Parses standard `--baseline <file>`, `--save-baseline <file>`, and `--max-regress <pct>[%]` CLI args
// into caller-owned buffers `base_out`, `save_out`, and `max_regress`.
fn parse_baseline_args(av: const (const u8[:])[:], base_out: u8[>..]&, save_out: u8[>..]&,
                       max_regress: f64&, default_regress_pct: f64 = 5.0) {
    base_out.clear();
    save_out.clear();
    max_regress = default_regress_pct;
    var tmp: u8[>..] = [];
    var i:   i64     = 1;
    while i < av.len {
        if match_cli_opt(av, i, "--baseline", base_out) { continue; }
        if match_cli_opt(av, i, "--save-baseline", save_out) { continue; }
        if match_cli_opt(av, i, "--max-regress", tmp) {
            var raw = tmp[..];
            if raw.len > 0 && raw[raw.len - 1] == '%' { raw = raw[..raw.len - 1]; }
            let v, vok = parse_flt(raw);
            if vok && v >= 0.0 && v - v == 0.0 { max_regress = v; }
            continue;
        }
        i += 1;
    }
}

// ---- Stage 37A: Silicon Constant-Time Timing-Leak Gate (`prof::dudect_t_stat`) ----
// Canonical Reparaz et al. `dudect` cropped interleaved Welch t-test:
// randomly interleaves class-0 (`F0`) vs class-1 (`F1`) trials 1-by-1 using `rdtscp()`,
// discards warmup, computes Welch |t| at raw, p95-cropped, and p90-cropped upper tails
// (defeating Hyper-V/WSL2 VM-exit spikes), plus two-sided normal-tail p-value via `erfc`.
struct DudectResult {
    trials_per_class: i64  = 0,
    t_raw:            f64  = 0.0,
    t_p95:            f64  = 0.0,
    t_p90:            f64  = 0.0,
    max_abs_t:        f64  = 0.0,
    p_value:          f64  = 1.0,
    leaked_warn:      bool = false, // |t| > 4.5
    leaked_ci:        bool = false, // |t| > 10.0 (hard CI fail)
}

pure fn dudect_welch_t(s0: const f64[:], s1: const f64[:], cap: f64) -> f64 {
    var n0: i64 = 0; var m0: f64 = 0.0; var m2_0: f64 = 0.0;
    for x in s0 {
        if cap > 0.0 && x > cap { continue; }
        n0 += 1;
        let d = x - m0;
        m0 += d / n0;
        m2_0 += d * (x - m0);
    }
    var n1: i64 = 0; var m1: f64 = 0.0; var m2_1: f64 = 0.0;
    for x in s1 {
        if cap > 0.0 && x > cap { continue; }
        n1 += 1;
        let d = x - m1;
        m1 += d / n1;
        m2_1 += d * (x - m1);
    }
    if n0 < 10 || n1 < 10 { return 0.0; }
    let v0 = m2_0 / (n0 - 1);
    let v1 = m2_1 / (n1 - 1);
    let denom = sqrt(v0 / n0 + v1 / n1);
    let diff = m0 - m1;
    if denom <= 1e-12 {
        if diff > 1e-12 { return 1e9; }
        if diff < -1e-12 { return -1e9; }
        return 0.0;
    }
    return diff / denom;
}

fn dudect_t_stat<F0: fn(), F1: fn()>(n_trials: i64 = 4000, warmup: i64 = 400) -> DudectResult {
    let _ = pin_thread(0);
    for _ in 0..warmup { F0(); F1(); }
    var s0: f64[>..] = [];
    var s1: f64[>..] = [];
    var all: f64[>..] = [];
    var state: u64 = 0x9e3779b97f4a7c15;
    let total = n_trials * 2;
    var c0: i64 = 0;
    var c1: i64 = 0;
    for _ in 0..total {
        // Xorshift64* unbiased class coin (MSB bit 63) with exact quota completion.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let pick1 = if c0 >= n_trials { true }
                    else if c1 >= n_trials { false }
                    else { ((state * 0x2545f4914f6cdd1d) >> 63) != 0 };
        if !pick1 {
            let t0 = rdtscp();
            F0();
            let t1 = rdtscp();
            let dt = if t1 >= t0 { (t1 - t0) as f64 } else { 0.0 };
            s0.push(dt);
            all.push(dt);
            c0 += 1;
        } else {
            let t0 = rdtscp();
            F1();
            let t1 = rdtscp();
            let dt = if t1 >= t0 { (t1 - t0) as f64 } else { 0.0 };
            s1.push(dt);
            all.push(dt);
            c1 += 1;
        }
    }
    let na = all.len;
    let i95 = ((na * 95) / 100);
    let i90 = ((na * 90) / 100);
    let cap95 = if i95 < na { sort_simd::select_kth(all[..], i95) } else { 0.0 };
    let cap90 = if i90 < i95 { sort_simd::select_kth(all[..i95], i90) } else { cap95 };
    let t_raw = dudect_welch_t(s0[..], s1[..], 0.0);
    let t_p95 = dudect_welch_t(s0[..], s1[..], cap95);
    let t_p90 = dudect_welch_t(s0[..], s1[..], cap90);
    let a95 = if t_p95 < 0.0 { -t_p95 } else { t_p95 };
    let a90 = if t_p90 < 0.0 { -t_p90 } else { t_p90 };
    let max_t = if a95 > a90 { a95 } else { a90 };
    let pv = erfc(max_t * 0.70710678118654752440);
    return DudectResult {
        trials_per_class: n_trials,
        t_raw:            t_raw,
        t_p95:            t_p95,
        t_p90:            t_p90,
        max_abs_t:        max_t,
        p_value:          pv,
        leaked_warn:      max_t > 4.5,
        leaked_ci:        max_t > 10.0,
    };
}

// ---- Stage 37C-Perf: Adaptive `Bench` Harness (used by `#platform bench;` / `goose bench`) ----
struct Bench {
    bytes:             i64  = 0,
    min_ns:            f64  = 0.0,
    p50_ns:            f64  = 0.0,
    p99_ns:            f64  = 0.0,
    gb_per_sec:        f64  = 0.0,
    ipc:               f64  = 0.0,
    cycles_per_byte:   f64  = 0.0,
    insns_per_op:      f64  = 0.0,
    bump_bytes_per_op: f64  = 0.0,
    alloc_ops_per_op:  f64  = 0.0,
    peak_bytes:        i64  = 0,
    hw_pmu_ok:         bool = false,
    batch_size:        i64  = 1,
    epochs:            i64  = 0,
    gpu_ms:            f64  = 0.0,
    host_overhead_us:  f64  = 0.0,
    pennycook_phi:     f64  = 0.0,
}

// Runs `F()` with adaptive batching targeting >= 100 us per timed epoch (eliminating timer
// quantization), reusable `PmuGroup` (0 calloc / 0 FD churn), and opt-in `-DGS_ALLOC_PROF=1` tracking.
fn bench_run<F>(b: Bench&, min_epochs: i64 = 16, max_ms: i64 = 250) {
    // 1. Warmup + calibrate batch size so one epoch takes >= 100 us.
    F();
    var batch: i64 = 1;
    while batch < 1048576 {
        let t0 = clock_ns();
        for _ in 0..batch { F(); }
        let dt = clock_ns() - t0;
        if dt >= 100000 { break; }
        batch *= 4;
    }
    b.batch_size = batch;

    // 2. Measure bump allocations over one clean batch (0 overhead unless `-DGS_ALLOC_PROF=1`).
    alloc_prof_reset();
    for _ in 0..batch { F(); }
    let tot_b = alloc_prof_bytes();
    b.bump_bytes_per_op = (tot_b as f64) / (batch as f64);
    b.alloc_ops_per_op  = (alloc_prof_ops() as f64) / (batch as f64);
    b.peak_bytes        = tot_b;

    // 3. Collect timed epochs with a single reusable `PmuGroup` (0 per-epoch heap allocations so
    //    `@bench_zero_alloc` passes Axiom A3 `#assert !effects<F>().has(Alloc)`!).
    let grp = pmu_group_open();
    defer pmu_group_close(grp);
    var ns_samples: f64[128] = [0.0; 128];
    var best = PmuSample {};
    var have = false;
    let deadline = clock_ns() + clamp(max_ms, 10, 60000) * 1000000;
    var ep: i64 = 0;
    while ep < 128 {
        pmu_group_begin(grp);
        for _ in 0..batch { F(); }
        let s = pmu_group_end(grp);
        let ns_op = (s.elapsed_ns as f64) / (batch as f64);
        ns_samples[ep] = ns_op;
        if !have || sample_is_better(s, best) { best = s; have = true; }
        ep += 1;
        if ep >= min_epochs && clock_ns() >= deadline { break; }
    }
    if ep > 0 {
        // In-place insertion sort (ep <= 128): 0 heap allocations so `@bench_zero_alloc` passes Axiom A3!
        for i in 1..ep {
            let v = ns_samples[i];
            var j = i;
            while j > 0 && ns_samples[j - 1] > v {
                ns_samples[j] = ns_samples[j - 1];
                j -= 1;
            }
            ns_samples[j] = v;
        }
        b.min_ns = ns_samples[0];
        b.p50_ns = ns_samples[ep >> 1];
        b.p99_ns = ns_samples[((ep - 1) * 99) / 100];
    }
    b.epochs = ep;
    b.hw_pmu_ok = best.hw_pmu_ok;
    if b.bytes > 0 {
        let total_b = (b.bytes as f64) * (batch as f64);
        if best.elapsed_ns > 0 { b.gb_per_sec = total_b / (best.elapsed_ns as f64); }
        if best.cycles > 0 { b.cycles_per_byte = (best.cycles as f64) / total_b; }
    }
    if best.hw_pmu_ok && best.instructions > 0 {
        b.insns_per_op = (best.instructions as f64) / (batch as f64);
        if best.cycles > 0 { b.ipc = (best.instructions as f64) / (best.cycles as f64); }
    }
}

// ---- Stage 37C-Perf-2 Wave 1: Process I/O Accounting (`/proc/self/io` / Win32 `GetProcessIoCounters`) ----
extern fn prof_detail::os_proc_io(out48: u8[:]) -> bool = "gs_os_proc_io";

struct ProcIoStats {
    rchar:       i64  = 0,
    wchar:       i64  = 0,
    syscr:       i64  = 0,
    syscw:       i64  = 0,
    read_bytes:  i64  = 0,
    write_bytes: i64  = 0,
    ok:          bool = false,
}

fn proc_io_stats() -> ProcIoStats {
    var raw: u8[48] = [0; 48];
    if !prof_detail::os_proc_io(raw[..]) { return ProcIoStats {}; }
    return ProcIoStats {
        rchar:       load_le64(raw[..], 0) as! i64,
        wchar:       load_le64(raw[..], 8) as! i64,
        syscr:       load_le64(raw[..], 16) as! i64,
        syscw:       load_le64(raw[..], 24) as! i64,
        read_bytes:  load_le64(raw[..], 32) as! i64,
        write_bytes: load_le64(raw[..], 40) as! i64,
        ok:          true,
    };
}

pure fn proc_io_delta(a: const ProcIoStats&, b: const ProcIoStats&) -> ProcIoStats {
    if !a.ok || !b.ok { return ProcIoStats {}; }
    return ProcIoStats {
        rchar:       if b.rchar >= a.rchar { b.rchar - a.rchar } else { 0 },
        wchar:       if b.wchar >= a.wchar { b.wchar - a.wchar } else { 0 },
        syscr:       if b.syscr >= a.syscr { b.syscr - a.syscr } else { 0 },
        syscw:       if b.syscw >= a.syscw { b.syscw - a.syscw } else { 0 },
        read_bytes:  if b.read_bytes >= a.read_bytes { b.read_bytes - a.read_bytes } else { 0 },
        write_bytes: if b.write_bytes >= a.write_bytes { b.write_bytes - a.write_bytes } else { 0 },
        ok:          true,
    };
}

fn format_proc_io(out: u8[>..]&, label: const u8[:], s: const ProcIoStats&) {
    if !s.ok { format(out, label, ": proc_io=unavailable\n"); return; }
    format(out, label, ": rchar=", s.rchar, " wchar=", s.wchar,
           " syscr=", s.syscr, " syscw=", s.syscw,
           " read_B=", s.read_bytes, " write_B=", s.write_bytes, "\n");
}
