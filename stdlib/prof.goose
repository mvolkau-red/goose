// Reusable back-to-back A/B benchmark & profiling harness (`stdlib/prof.goose`).
// Measures wall latency percentiles (min/p50/p95/p99/mean), cross-OS
// (Linux `/proc/<pid>/stat` & Win32 `GetProcessTimes`/`GetProcessMemoryInfo`)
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
    count:        i64  = 0,
    min_val:      f64  = 0.0,
    p50_val:      f64  = 0.0,
    p95_val:      f64  = 0.0,
    p99_val:      f64  = 0.0,
    max_val:      f64  = 0.0,
    mean:         f64  = 0.0,
    stddev:       f64  = 0.0,
    trimmed_mean: f64  = 0.0,
    iqr:          f64  = 0.0,
    sarle_b:      f64  = 0.0,
    bimodal:      bool = false,
}

struct Delta {
    base:             f64  = 0.0,
    cand:             f64  = 0.0,
    factor:           f64  = 1.0, // >1.0 always means candidate is BETTER than baseline
    pct:              f64  = 0.0, // >0.0 always means candidate is BETTER than baseline
    regressed:        bool = false,
    higher_is_better: bool = true,
}

// Reads process user/kernel CPU ticks (10 ms units): `/proc/<pid>/stat` on Linux, `GetProcessTimes` on Win32 (`CP-158`).
fn proc_cpu_ticks(target_pid: i64) -> CpuTicks {
    if target_pid <= 0 { return CpuTicks {}; }
    if TARGET_OS != "linux" {
        var ut: i64 = 0;
        var st: i64 = 0;
        let ok = proc_cpu_ticks_raw(target_pid, ut, st);
        return CpuTicks { utime: ut, stime: st, ok: ok };
    }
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

// Reads peak RSS in KiB: `/proc/<pid>/status` VmHWM on Linux, `GetProcessMemoryInfo` on Win32 (`CP-158`).
fn proc_peak_rss_kib(target_pid: i64) -> i64 {
    if target_pid <= 0 { return 0; }
    if TARGET_OS != "linux" {
        let kib = proc_peak_rss_kib_raw(target_pid);
        return if kib > 0 { kib } else { 0 };
    }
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
    let i25 = ((n * 25 + 99) / 100) - 1;
    let i50 = ((n * 50 + 99) / 100) - 1;
    let i75 = ((n * 75 + 99) / 100) - 1;
    let i95 = ((n * 95 + 99) / 100) - 1;
    let i99 = ((n * 99 + 99) / 100) - 1;
    var p25: f64 = lo;
    var p50: f64 = lo;
    var p75: f64 = lo;
    var p95: f64 = lo;
    var p99: f64 = lo;
    if sum != sum {
        // NaN (or +Inf/-Inf) present: O(N) IEEE-754 totalOrder radix sort avoids NaN pivot hazards.
        radix_sort_f64(tmp[..]);
        lo = tmp[0];
        p25 = tmp[i25];
        p50 = tmp[i50];
        p75 = tmp[i75];
        p95 = tmp[i95];
        p99 = tmp[i99];
        hi = tmp[n - 1];
    } else if n <= 64 {
        sort_simd::sort_f64(tmp[..]);
        lo = tmp[0];
        p25 = tmp[i25];
        p50 = tmp[i50];
        p75 = tmp[i75];
        p95 = tmp[i95];
        p99 = tmp[i99];
        hi = tmp[n - 1];
    } else {
        // O(N) Introselect on shrinking prefixes (no full O(N log N) sort).
        p99 = sort_simd::select_kth(tmp[..], i99);
        p95 = if i95 == i99 { p99 } else { sort_simd::select_kth(tmp[..i99], i95) };
        p75 = if i75 == i95 { p95 } else { sort_simd::select_kth(tmp[..i95], i75) };
        p50 = if i50 == i75 { p75 } else { sort_simd::select_kth(tmp[..i75], i50) };
        p25 = if i25 == i50 { p50 } else { sort_simd::select_kth(tmp[..i50], i25) };
    }
    let iqr_v = if is_finite(p75) && is_finite(p25) && p75 >= p25 { p75 - p25 } else { 0.0 };
    let mean = sum / n;
    var var_sum: f64 = 0.0;
    var m3_sum:  f64 = 0.0;
    var m4_sum:  f64 = 0.0;
    for x in samples {
        let d = x - mean;
        let d2 = d * d;
        var_sum += d2;
        m3_sum += d2 * d;
        m4_sum += d2 * d2;
    }
    let sd = if n > 1 { sqrt(var_sum / (n - 1)) } else { 0.0 };
    // Non-parametric bimodality guard (`53C-BENCH-REAVAL-RIVALS`): population Sarle's b = (g1^2 + 1) / k_raw in [0, 1];
    // b > 0.68 catches equal-mean bimodal timing mixtures (e.g. [100, 900] -> b = 1.0 vs ~0.556 uniform).
    var sarle_b: f64 = 0.0;
    var bimodal = false;
    if n >= 4 && is_finite(var_sum) && var_sum > 1e-18 {
        let v_pop = var_sum / n;
        let m3 = m3_sum / n;
        let m4 = m4_sum / n;
        let s3 = v_pop * sqrt(v_pop);
        let g1 = if s3 > 1e-30 { m3 / s3 } else { 0.0 };
        let k_raw = if v_pop > 1e-30 { m4 / (v_pop * v_pop) } else { 0.0 };
        if is_finite(g1) && is_finite(k_raw) && k_raw > 1e-18 {
            sarle_b = (g1 * g1 + 1.0) / k_raw;
            bimodal = n >= 8 && is_finite(sarle_b) && sarle_b > 0.68;
        }
    }
    var tmean = mean;
    if n >= 5 && !(sum != sum) {
        let trim = n / 10;
        let lo_i = if trim > 0 { trim } else { 1 };
        let hi_i = n - lo_i;
        if hi_i > lo_i {
            if n > 64 {
                // O(N) Introselect partitioning (keeps summarize strictly O(N), zero O(N log N) sort!).
                let _ = sort_simd::select_kth(tmp[..i95], hi_i);
                let _ = sort_simd::select_kth(tmp[..hi_i], lo_i);
            }
            var tsum: f64 = 0.0;
            for ti in lo_i..hi_i { tsum += tmp[ti]; }
            tmean = tsum / (hi_i - lo_i);
        }
    }
    return Stats {
        count:        n,
        min_val:      lo,
        p50_val:      p50,
        p95_val:      p95,
        p99_val:      p99,
        max_val:      hi,
        mean:         mean,
        stddev:       sd,
        trimmed_mean: tmean,
        iqr:          iqr_v,
        sarle_b:      sarle_b,
        bimodal:      bimodal,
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
        json::encode(out, metrics[i]);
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

// ---- Stage 54B (`54B-PROF-DEFER-ALLOC`): Zero-Alloc Metaprogramming Profiler (`ProfSlot` + `defer`) ----
// Uses per-frame `(prev_slot, depth)` stack + saturating subtraction so `0 <= self_cyc <= incl_cyc` holds
// even under recursion, mutual recursion, or TSC migration/skew, with 0 hot-path heap allocs or string hashes.
const PROF_MAX_SLOTS: i64 = 512;
const PROF_MAX_DEPTH: i64 = 128;

struct ProfSlot {
    calls:       u64 = 0,
    incl_cyc:    u64 = 0,
    self_cyc:    u64 = 0,
    max_cyc:     u64 = 0,
    alloc_bytes: u64 = 0,
    alloc_ops:   u64 = 0,
}

struct ProfFrame {
    slot_id:   i32 = -1,
    depth:     i32 = -1,
    prev_slot: i32 = -1,
    t0_cyc:    u64 = 0,
    a0_bytes:  i64 = 0,
    a0_ops:    i64 = 0,
}

root struct ProfTable {
    slots:     ProfSlot[PROF_MAX_SLOTS] = [ProfSlot {}; PROF_MAX_SLOTS],
    child_cyc: u64[PROF_MAX_DEPTH]      = [0; PROF_MAX_DEPTH],
    in_flight: u32[PROF_MAX_SLOTS]      = [0; PROF_MAX_SLOTS],
    cur_slot:  i32                      = -1,
    cur_depth: i32                      = 0,
    num_slots: i32                      = 0,
    overflows: u64                      = 0,
    name_pool: u8[>..]                  = [],
    name_offs: i32[PROF_MAX_SLOTS]      = [0; PROF_MAX_SLOTS],
    name_lens: i32[PROF_MAX_SLOTS]      = [0; PROF_MAX_SLOTS],
}

fn prof_reset(tbl: ProfTable&) {
    for i in 0..PROF_MAX_SLOTS {
        tbl.slots[i] = ProfSlot {};
        tbl.in_flight[i] = 0;
    }
    for d in 0..PROF_MAX_DEPTH { tbl.child_cyc[d] = 0; }
    tbl.cur_slot = -1;
    tbl.cur_depth = 0;
    tbl.overflows = 0;
}

fn prof_register_slot(tbl: ProfTable&, slot_id: i32, name: const u8[:]) {
    if slot_id < 0 || slot_id >= PROF_MAX_SLOTS || name.len == 0 { return; }
    if prof_slot_name(tbl, slot_id) == name {
        if slot_id + 1 > tbl.num_slots { tbl.num_slots = slot_id + 1; }
        return;
    }
    let sid = slot_id as i64;
    let off = tbl.name_pool.len as! i32;
    tbl.name_pool.append(name);
    tbl.name_offs[sid] = off;
    tbl.name_lens[sid] = name.len as! i32;
    if slot_id + 1 > tbl.num_slots { tbl.num_slots = slot_id + 1; }
}

pure fn prof_slot_name(tbl: const ProfTable&, slot_id: i32) -> const u8[:] {
    if slot_id < 0 || slot_id >= PROF_MAX_SLOTS { return ""; }
    let sid = slot_id as i64;
    let off = tbl.name_offs[sid] as i64;
    let len = tbl.name_lens[sid] as i64;
    if off < 0 || len <= 0 || off > tbl.name_pool.len || len > tbl.name_pool.len - off { return ""; }
    return tbl.name_pool[off..off + len];
}

pure fn prof_find_slot(tbl: const ProfTable&, name: const u8[:]) -> i32 {
    if name.len == 0 || tbl.num_slots <= 0 { return -1; }
    let lim = if tbl.num_slots > PROF_MAX_SLOTS { PROF_MAX_SLOTS } else { tbl.num_slots as i64 };
    for i in 0..lim {
        let off = tbl.name_offs[i] as i64;
        let len = tbl.name_lens[i] as i64;
        if len == name.len && off >= 0 && off <= tbl.name_pool.len - len &&
           tbl.name_pool[off..off + len] == name {
            return i as! i32;
        }
    }
    return -1;
}

inline fn prof_enter(tbl: ProfTable&, slot_id: i32) -> ProfFrame {
    if slot_id < 0 || slot_id >= PROF_MAX_SLOTS { return ProfFrame {}; }
    let sid = slot_id as i64;
    let d = tbl.cur_depth;
    if d >= 0 && d < PROF_MAX_DEPTH {
        tbl.child_cyc[d] = 0;
    } else {
        tbl.overflows += 1;
    }
    if tbl.cur_depth < 2147483647 { tbl.cur_depth = d + 1; }
    let prev = tbl.cur_slot;
    tbl.cur_slot = slot_id;
    if tbl.in_flight[sid] < 0xFFFFFFFF { tbl.in_flight[sid] += 1; }
    if slot_id + 1 > tbl.num_slots { tbl.num_slots = slot_id + 1; }
    let a0_b = alloc_prof_bytes();
    let a0_o = alloc_prof_ops();
    let t0 = rdtscp();
    return ProfFrame {
        slot_id: slot_id, depth: d, prev_slot: prev,
        t0_cyc: t0, a0_bytes: a0_b, a0_ops: a0_o,
    };
}

inline fn prof_exit(tbl: ProfTable&, f: ProfFrame) {
    let t1 = rdtscp();
    let a1_b = alloc_prof_bytes();
    let a1_o = alloc_prof_ops();
    if f.slot_id < 0 || f.slot_id >= PROF_MAX_SLOTS { return; }
    let sid = f.slot_id as i64;
    let dt: u64 = if t1 >= f.t0_cyc { t1 - f.t0_cyc } else { 0 };
    let db: u64 = if a1_b >= f.a0_bytes { (a1_b - f.a0_bytes) as! u64 } else { 0 };
    let do_: u64 = if a1_o >= f.a0_ops { (a1_o - f.a0_ops) as! u64 } else { 0 };
    let d = f.depth as i64;
    let ch: u64 = if d >= 0 && d < PROF_MAX_DEPTH { tbl.child_cyc[d] } else { 0 };
    if d > 0 && d - 1 < PROF_MAX_DEPTH {
        let prev_ch = tbl.child_cyc[d - 1];
        tbl.child_cyc[d - 1] = if prev_ch <= 0xFFFFFFFFFFFFFFFF - dt { prev_ch + dt } else { 0xFFFFFFFFFFFFFFFF };
    }
    if tbl.cur_depth > 0 { tbl.cur_depth -= 1; }
    tbl.cur_slot = f.prev_slot;
    // Overflow frames (`d >= PROF_MAX_DEPTH`) have untracked children; clamp self_dt=0 to prevent O(K^2) inflation.
    let self_dt: u64 = if d >= 0 && d < PROF_MAX_DEPTH && dt > ch { dt - ch } else { 0 };
    if tbl.in_flight[sid] > 0 { tbl.in_flight[sid] -= 1; }
    tbl.slots[sid].calls += 1;
    tbl.slots[sid].self_cyc += self_dt;
    if dt > tbl.slots[sid].max_cyc { tbl.slots[sid].max_cyc = dt; }
    if tbl.in_flight[sid] == 0 {
        tbl.slots[sid].incl_cyc += dt;
        tbl.slots[sid].alloc_bytes += db;
        tbl.slots[sid].alloc_ops += do_;
        if tbl.slots[sid].self_cyc > tbl.slots[sid].incl_cyc {
            tbl.slots[sid].incl_cyc = tbl.slots[sid].self_cyc;
        }
    }
}

fn prof_dump_folded(tbl: const ProfTable&, out: u8[>..]&) {
    if tbl.num_slots <= 0 { return; }
    let lim = if tbl.num_slots > PROF_MAX_SLOTS { PROF_MAX_SLOTS } else { tbl.num_slots as i64 };
    for i in 0..lim {
        let s = tbl.slots[i];
        if s.calls == 0 { continue; }
        let nm = prof_slot_name(tbl, i as! i32);
        format(out, i, "\t", if nm.len > 0 { nm } else { "<anon>" },
               "\t", s.calls, "\t", s.incl_cyc, "\t", s.self_cyc, "\t", s.max_cyc,
               "\t", s.alloc_bytes, "\t", s.alloc_ops, "\n");
    }
}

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
    iters:           i64  = 0,
    bytes_per_iter:  i64  = 0,
    min_ns:          i64  = 0,
    min_cycles:      i64  = 0,
    cycles_per_byte: f64  = 0.0,
    gb_per_sec:      f64  = 0.0,
    ipc:             f64  = 0.0,
    br_miss_per_ki:  f64  = 0.0,
    llc_miss_per_ki: f64  = 0.0,
    minor_faults:    i64  = 0,
    major_faults:    i64  = 0,
    hw_pmu_ok:       bool = false,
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
    ks_stat:          f64  = 0.0,
    leaked_warn:      bool = false, // |t| > 4.5 or ks > 0.25
    leaked_ci:        bool = false, // |t| > 10.0 or ks > 0.40 (hard CI fail)
}

pure fn dudect_welch_t(s0: const f64[:], s1: const f64[:], cap: f64, min_n: i64 = 10) -> f64 {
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
    let req_n = if min_n < 2 { 2 } else { min_n };
    if n0 < req_n || n1 < req_n { return 0.0; }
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
    // Avoid IRQ-heavy core 0 (`53A-VERIF-SOUNDNESS`): prefer core 1 when available!
    if !pin_thread(1) { let _ = pin_thread(0); }
    for _ in 0..warmup { F0(); F1(); }
    var s0:    f64[>..] = [];
    var s1:    f64[>..] = [];
    var all:   f64[>..] = [];
    var state: u64      = 0x9e3779b97f4a7c15;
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
    // Non-parametric KS statistic over zero-alloc `HdrHist` catches equal-mean bimodal leaks where Welch |t| == 0!
    var h0 = HdrHist {};
    var h1 = HdrHist {};
    for x in s0 { hdr_record(h0, if x > 0.0 { x as! i64 } else { 0 }); }
    for x in s1 { hdr_record(h1, if x > 0.0 { x as! i64 } else { 0 }); }
    let ks = hdr_ks(h0, h1);
    return DudectResult {
        trials_per_class: n_trials,
        t_raw:            t_raw,
        t_p95:            t_p95,
        t_p90:            t_p90,
        max_abs_t:        max_t,
        p_value:          pv,
        ks_stat:          ks,
        leaked_warn:      max_t > 4.5 || ks > 0.25,
        leaked_ci:        max_t > 10.0 || ks > 0.40,
    };
}

// Single-code-path Dudect Welch t-test (`F(cls)` where `cls` is 0 or 1):
// Eliminates Intel/AMD DSB/JCC-alignment & taken-vs-fallthrough false positives caused by
// inlining two separate closures `F0`/`F1` at different code addresses!
fn dudect_t_stat_cls<F: fn(i64)>(n_trials: i64 = 4000, warmup: i64 = 400) -> DudectResult {
    if !pin_thread(1) { let _ = pin_thread(0); }
    for _ in 0..warmup { F(0); F(1); }
    var s0:    f64[>..] = [];
    var s1:    f64[>..] = [];
    var all:   f64[>..] = [];
    var state: u64      = 0x9e3779b97f4a7c15;
    let total = n_trials * 2;
    var c0: i64 = 0;
    var c1: i64 = 0;
    for _ in 0..total {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let pick1 = if c0 >= n_trials { true }
                    else if c1 >= n_trials { false }
                    else { ((state * 0x2545f4914f6cdd1d) >> 63) != 0 };
        let cls: i64 = if pick1 { 1 } else { 0 };
        let t0 = rdtscp();
        F(cls);
        let t1 = rdtscp();
        let dt = if t1 >= t0 { (t1 - t0) as f64 } else { 0.0 };
        all.push(dt);
        if !pick1 {
            s0.push(dt);
            c0 += 1;
        } else {
            s1.push(dt);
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
    // Non-parametric KS statistic over zero-alloc `HdrHist` catches equal-mean bimodal leaks where Welch |t| == 0!
    var h0 = HdrHist {};
    var h1 = HdrHist {};
    for x in s0 { hdr_record(h0, if x > 0.0 { x as! i64 } else { 0 }); }
    for x in s1 { hdr_record(h1, if x > 0.0 { x as! i64 } else { 0 }); }
    let ks = hdr_ks(h0, h1);
    return DudectResult {
        trials_per_class: n_trials,
        t_raw:            t_raw,
        t_p95:            t_p95,
        t_p90:            t_p90,
        max_abs_t:        max_t,
        p_value:          pv,
        ks_stat:          ks,
        leaked_warn:      max_t > 4.5 || ks > 0.25,
        leaked_ci:        max_t > 10.0 || ks > 0.40,
    };
}

// `53C-BENCH-REAVAL-RIVALS`: Full two-sample statistical comparator wiring `dudect_welch_t`,
// median `Delta`, p-value, & Sarle bimodality warnings in one call.
struct SampleCompare {
    base_stats:   Stats = Stats {},
    cand_stats:   Stats = Stats {},
    delta:        Delta = Delta {},
    welch_t:      f64   = 0.0,
    p_value:      f64   = 1.0,
    significant:  bool  = false,
    bimodal_warn: bool  = false,
}

fn compare_samples(base: const f64[:], cand: const f64[:], higher_is_better: bool = false,
                   reg_pct: f64 = 3.0, t_thresh: f64 = 2.0) -> SampleCompare {
    let bs = summarize(base);
    let cs = summarize(cand);
    let dl = compare(bs.p50_val, cs.p50_val, higher_is_better, reg_pct);
    let wt = dudect_welch_t(base, cand, 0.0, 2);
    let at = if wt < 0.0 { -wt } else { wt };
    let pv = if is_finite(at) { erfc(at * 0.70710678118654752440) } else { 0.0 };
    return SampleCompare {
        base_stats:   bs,
        cand_stats:   cs,
        delta:        dl,
        welch_t:      wt,
        p_value:      pv,
        significant:  is_finite(at) && at > t_thresh,
        bimodal_warn: bs.bimodal || cs.bimodal,
    };
}

// ---- Stage 37C-Perf: Adaptive `Bench` Harness (used by `#platform bench;` / `goose bench`) ----
// Note: `bench_run` is a closed-loop throughput micro-oracle (use open-loop `oha`/`k6` for real p99.9!).
struct Bench {
    bytes:              i64  = 0,
    min_ns:             f64  = 0.0,
    p50_ns:             f64  = 0.0,
    p99_ns:             f64  = 0.0,
    gb_per_sec:         f64  = 0.0,
    ipc:                f64  = 0.0,
    cycles_per_byte:    f64  = 0.0,
    cycles_per_op:      f64  = 0.0,
    insns_per_op:       f64  = 0.0,
    br_miss_per_ki:     f64  = 0.0,
    llc_miss_per_ki:    f64  = 0.0,
    minor_faults:       i64  = 0,
    major_faults:       i64  = 0,
    io_bytes_per_op:    f64  = 0.0,
    io_syscalls_per_op: f64  = 0.0,
    bump_bytes_per_op:  f64  = 0.0,
    alloc_ops_per_op:   f64  = 0.0,
    peak_bytes:         i64  = 0,
    hw_pmu_ok:          bool = false,
    batch_size:         i64  = 1,
    epochs:             i64  = 0,
    gpu_ms:             f64  = 0.0,
    host_overhead_us:   f64  = 0.0,
    pennycook_phi:      f64  = 0.0,
    drift_pct:          f64  = 0.0,
    stable:             bool = true,
}

// 53C-CROSS-PILLAR-TRANSPLANTS (T9): Zero-alloc chronological warmup/drift stability audit
// (Stefan Marr — MUST run on chronological samples BEFORE sorting; `#assert !effects.has(Alloc)`!).
struct StabilityAudit {
    early_mean:   f64  = 0.0,
    late_mean:    f64  = 0.0,
    drift_pct:    f64  = 0.0,
    slope_per_ep: f64  = 0.0,
    count:        i64  = 0,
    stable:       bool = true,
}

pure fn audit_stability(chrono_samples: const f64[:], max_drift_pct: f64 = 10.0) -> StabilityAudit {
    let n = chrono_samples.len;
    if !is_finite(max_drift_pct) || max_drift_pct < 0.0 {
        return StabilityAudit { count: n, stable: false };
    }
    for i in 0..n {
        if !is_finite(chrono_samples[i]) {
            return StabilityAudit { count: n, stable: false };
        }
    }
    if n < 4 { return StabilityAudit { count: n, stable: true }; }
    let half = n >> 1;
    var s_early: f64 = 0.0;
    var s_late:  f64 = 0.0;
    var sum_y:   f64 = 0.0;
    var sum_xy:  f64 = 0.0;
    for i in 0..n {
        let y = chrono_samples[i];
        if i < half { s_early += y; } else { s_late += y; }
        sum_y += y;
        sum_xy += i * y;
    }
    let nf = n as f64;
    let em = s_early / half;
    let lm = s_late / (n - half);
    let abs_em = if em < 0.0 { 0.0 - em } else { em };
    let diff = lm - em;
    let abs_diff = if diff < 0.0 { 0.0 - diff } else { diff };
    var drift: f64 = 0.0;
    var stable = true;
    if abs_em > 1e-12 {
        drift = (diff / em) * 100.0;
        let abs_d = if drift < 0.0 { 0.0 - drift } else { drift };
        stable = is_finite(drift) && abs_d <= max_drift_pct;
    } else if abs_diff > 1e-12 {
        drift = if diff > 0.0 { 100.0 } else { -100.0 };
        stable = false;
    }
    // Exact closed-form OLS slope for `x = 0..n-1` (zero catastrophic cancellation!).
    let sum_x = nf * (nf - 1.0) * 0.5;
    let denom = nf * (nf * nf - 1.0) / 12.0;
    let slope = if denom > 1e-12 { (sum_xy - (sum_x * sum_y) / nf) / denom } else { 0.0 };
    return StabilityAudit {
        early_mean:   em,
        late_mean:    lm,
        drift_pct:    drift,
        slope_per_ep: slope,
        count:        n,
        stable:       stable,
    };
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

    // 2. Measure bump allocations & OS I/O over one clean batch (0 alloc overhead unless `-DGS_ALLOC_PROF=1`).
    // Calibrate `proc_io_stats()` self-overhead once so Linux `/proc/self/io` reads never trigger false `IO_OFFCPU`!
    let c0 = proc_io_stats();
    let c1 = proc_io_stats();
    let io_self = proc_io_delta(c0, c1);
    let io0 = proc_io_stats();
    alloc_prof_reset();
    for _ in 0..batch { F(); }
    let tot_b = alloc_prof_bytes();
    let tot_ops = alloc_prof_ops();
    let io1 = proc_io_stats();
    let iod_raw = proc_io_delta(io0, io1);
    let iod = if io_self.ok { proc_io_delta(io_self, iod_raw) } else { iod_raw };
    b.bump_bytes_per_op = (tot_b as f64) / (batch as f64);
    b.alloc_ops_per_op = (tot_ops as f64) / (batch as f64);
    b.peak_bytes = tot_b;
    if iod.ok && (iod.syscr > 0 || iod.syscw > 0) {
        b.io_bytes_per_op = ((iod.rchar + iod.wchar) as f64) / (batch as f64);
        b.io_syscalls_per_op = ((iod.syscr + iod.syscw) as f64) / (batch as f64);
    }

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
        // Compute chronological stability BEFORE in-place sort (0 heap allocations)!
        let stab = audit_stability(ns_samples[..ep]);
        b.drift_pct = stab.drift_pct;
        b.stable = stab.stable;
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
    b.minor_faults = best.minor_faults;
    b.major_faults = best.major_faults;
    if best.cycles > 0 { b.cycles_per_op = (best.cycles as f64) / (batch as f64); }
    if b.bytes > 0 {
        let total_b = (b.bytes as f64) * (batch as f64);
        if best.elapsed_ns > 0 { b.gb_per_sec = total_b / (best.elapsed_ns as f64); }
        if best.cycles > 0 { b.cycles_per_byte = (best.cycles as f64) / total_b; }
    }
    if best.hw_pmu_ok && best.instructions > 0 {
        b.insns_per_op = (best.instructions as f64) / (batch as f64);
        if best.cycles > 0 { b.ipc = (best.instructions as f64) / (best.cycles as f64); }
        let kinst = (best.instructions as f64) / 1000.0;
        b.br_miss_per_ki = (best.branch_misses as f64) / kinst;
        b.llc_miss_per_ki = (best.cache_misses as f64) / kinst;
    }
}

// ---- Track 37C-Perf-3B: 7-Class Roofline/PMU/IO/GPU Triage & Gunther USL Fit ----
enum BottleneckClass { Compute, MemBw, LlcLat, Branch, Alloc, IoOffCpu, GpuOvh }

pure fn bottleneck_name(c: BottleneckClass) -> const u8[:] {
    return match c {
        .Compute => "COMPUTE",
        .MemBw => "MEM_BW",
        .LlcLat => "LLC_LAT",
        .Branch => "BRANCH",
        .Alloc => "ALLOC",
        .IoOffCpu => "IO_OFFCPU",
        .GpuOvh => "GPU_OVH",
    };
}

// Classifies a `Bench` measurement into one of 7 physical constraints for ToC / Roofline triage.
pure fn triage_bottleneck(b: Bench, peak_mem_gbs: f64 = 30.0) -> BottleneckClass {
    if b.gpu_ms > 0.0 && b.host_overhead_us > b.gpu_ms * 250.0 {
        return BottleneckClass.GpuOvh;
    }
    if b.major_faults > 0 || b.io_syscalls_per_op >= 0.5 || b.io_bytes_per_op >= 512.0 {
        return BottleneckClass.IoOffCpu;
    }
    if b.alloc_ops_per_op >= 1.0 || b.bump_bytes_per_op >= 256.0 {
        return BottleneckClass.Alloc;
    }
    if b.hw_pmu_ok && b.br_miss_per_ki >= 5.0 {
        return BottleneckClass.Branch;
    }
    if b.hw_pmu_ok && b.llc_miss_per_ki >= 5.0 {
        return BottleneckClass.LlcLat;
    }
    if b.bytes > 0 && peak_mem_gbs > 0.0 && b.gb_per_sec >= peak_mem_gbs * 0.65 {
        return BottleneckClass.MemBw;
    }
    if b.hw_pmu_ok && b.ipc > 0.0 && b.ipc < 0.8 && b.bytes > 0 {
        return BottleneckClass.LlcLat;
    }
    return BottleneckClass.Compute;
}

// CP-199 / Stage 54A (`54A-ANTI-OVERFIT-BENCH-GATE`): Calibrates peak memory bandwidth (GB/s)
// via canonical `metal_caps()` (`allcore_dram_gbps` > `hw_stream_gbps` > `nt_copy_gbps` > `default_gbs`).
fn calibrated_peak_mem_gbs(default_gbs: f64 = 30.0) -> f64 {
    let mc = metal_caps();
    if (mc.flags & METAL_FLAG_DRAM) != 0 && mc.dram_gbps > 1.0 && mc.dram_gbps < 10000.0 {
        return mc.dram_gbps;
    }
    return default_gbs;
}

fn triage_bottleneck_calibrated(b: Bench, default_gbs: f64 = 30.0) -> BottleneckClass {
    return triage_bottleneck(b, calibrated_peak_mem_gbs(default_gbs));
}

struct UslFit {
    alpha:      f64  = 0.0, // Contention / serialization fraction
    beta:       f64  = 0.0, // Coherency / crosstalk quadratic drag (>0 => retrograde!)
    t1:         f64  = 0.0, // Fitted 1-worker throughput
    n_peak:     f64  = 0.0, // Predicted peak concurrency `sqrt((1 - alpha) / beta)` when beta > 0
    r2:         f64  = 0.0, // Coefficient of determination on throughput T(N)
    retrograde: bool = false,
    ok:         bool = false,
}

// Fits Gunther's Universal Scalability Law `T(N) = T1 * N / (1 + alpha*(N-1) + beta*N*(N-1))`
// via exact 3x3 scaled normal-equation least squares on `Y(N) = N / T(N) = c0 + c1*(N-1) + c2*N*(N-1)`.
// Requires >= 3 distinct finite positive concurrency points `(N_i, T_i)` with finite `T_i > 0`.
pure fn usl_fit(ns: const f64[:], ts: const f64[:]) -> UslFit {
    let m = ns.len;
    if m < 3 || ts.len != m { return UslFit {}; }
    var d0:    f64 = 0.0; var d1: f64 = 0.0; var d2: f64 = 0.0;
    var ndist: i64 = 0;
    var max_n: f64 = 0.0;
    for i in 0..m {
        let n = ns[i];
        let t = ts[i];
        if !(n > 0.0 && n - n == 0.0) || !(t > 0.0 && t - t == 0.0) { return UslFit {}; }
        if n > max_n { max_n = n; }
        if ndist == 0 { d0 = n; ndist = 1; }
        else if ndist == 1 && n != d0 { d1 = n; ndist = 2; }
        else if ndist == 2 && n != d0 && n != d1 { d2 = n; ndist = 3; }
    }
    let _ = d2;
    if ndist < 3 || !(max_n > 0.0) { return UslFit {}; }
    let inv_s = 1.0 / max_n;
    let inv_s2 = inv_s * inv_s;
    var aug: f64[12] = [0.0; 12];
    for i in 0..m {
        let n = ns[i];
        let t = ts[i];
        let x1: f64    = (n - 1.0) * inv_s;
        let x2: f64    = n * (n - 1.0) * inv_s2;
        let y:  f64    = n / t;
        let xs: f64[3] = [1.0, x1, x2];
        for r in 0..3 {
            aug[r * 4 + 3] += xs[r] * y;
            for c in 0..3 { aug[r * 4 + c] += xs[r] * xs[c]; }
        }
    }
    var max_diag: f64 = 0.0;
    for d in 0..3 {
        let v = abs(aug[d * 4 + d]);
        if !(v - v == 0.0) { return UslFit {}; }
        if v > max_diag { max_diag = v; }
    }
    let tol = max(1e-18, max_diag * 1e-12);
    // Gaussian elimination with partial pivoting on scaled 3x3 normal equations.
    for col in 0..3 {
        var piv = col;
        var best = abs(aug[col * 4 + col]);
        for r in (col + 1)..3 {
            let v = abs(aug[r * 4 + col]);
            if v > best { best = v; piv = r; }
        }
        if !(best > tol && best - best == 0.0) { return UslFit {}; }
        if piv != col {
            for c in col..4 {
                let tmp = aug[col * 4 + c];
                aug[col * 4 + c] = aug[piv * 4 + c];
                aug[piv * 4 + c] = tmp;
            }
        }
        let diag = aug[col * 4 + col];
        for r in (col + 1)..3 {
            let fac = aug[r * 4 + col] / diag;
            for c in col..4 { aug[r * 4 + c] -= fac * aug[col * 4 + c]; }
        }
    }
    var coef: f64[3] = [0.0; 3];
    var row:  i64    = 2;
    while row >= 0 {
        var rhs = aug[row * 4 + 3];
        for c in (row + 1)..3 { rhs -= aug[row * 4 + c] * coef[c]; }
        coef[row] = rhs / aug[row * 4 + row];
        row -= 1;
    }
    let c0 = coef[0];
    let c1 = coef[1] * inv_s;
    let c2 = coef[2] * inv_s2;
    if !(c0 > 0.0 && c0 - c0 == 0.0) { return UslFit {}; }
    let t1 = 1.0 / c0;
    let alpha = c1 / c0;
    let beta = c2 / c0;
    if !(t1 > 0.0 && t1 - t1 == 0.0 && alpha - alpha == 0.0 && beta - beta == 0.0) { return UslFit {}; }
    let retrograde = beta > 1e-6;
    let n_peak = if retrograde && (1.0 - alpha) > 0.0 {
        sqrt((1.0 - alpha) / beta)
    } else {
        0.0
    };
    var mean_t: f64 = 0.0;
    for i in 0..m { mean_t += ts[i]; }
    mean_t /= m;
    var ss_res: f64 = 0.0;
    var ss_tot: f64 = 0.0;
    for i in 0..m {
        let n = ns[i];
        let denom = 1.0 + alpha * (n - 1.0) + beta * n * (n - 1.0);
        let pred = if denom > 1e-12 { (t1 * n) / denom } else { 0.0 };
        let dr = ts[i] - pred;
        let dt = ts[i] - mean_t;
        ss_res += dr * dr;
        ss_tot += dt * dt;
    }
    let r2 = if ss_tot > 1e-18 { 1.0 - (ss_res / ss_tot) } else { 1.0 };
    if !(r2 - r2 == 0.0) { return UslFit {}; }
    return UslFit {
        alpha:      alpha,
        beta:       beta,
        t1:         t1,
        n_peak:     n_peak,
        r2:         r2,
        retrograde: retrograde,
        ok:         true,
    };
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

// ---- Stage 38B F1: Canonical `ProfileRecord` JSONL Schema (`gfork.profile.v1`) ----
// Unified machine-readable telemetry record shared across `goose bench`, `stdlib/prof.goose`,
// `stdlib/spec.goose` budgets, and Phase 39 `GforkOpt` / `GforkLedger`.
struct ProfileRecord {
    name:              const u8[:] = "",
    min_ns:            f64         = 0.0,
    p50_ns:            f64         = 0.0,
    p99_ns:            f64         = 0.0,
    gb_per_sec:        f64         = 0.0,
    ipc:               f64         = 0.0,
    br_miss_per_ki:    f64         = 0.0,
    hw_pmu_ok:         bool        = false,
    cycles_per_op:     f64         = 0.0,
    alloc_ops_per_op:  f64         = 0.0,
    bump_bytes_per_op: f64         = 0.0,
    gpu_ms:            f64         = 0.0,
    host_overhead_us:  f64         = 0.0,
    epochs:            i64         = 0,
    batch_size:        i64         = 1,
    bottleneck:        const u8[:] = "COMPUTE",
}

pure fn profile_record_from_bench(name: const u8[:], b: Bench, peak_mem_gbs: f64 = 30.0) -> ProfileRecord {
    return ProfileRecord {
        name:              name,
        min_ns:            b.min_ns,
        p50_ns:            b.p50_ns,
        p99_ns:            b.p99_ns,
        gb_per_sec:        b.gb_per_sec,
        ipc:               b.ipc,
        br_miss_per_ki:    b.br_miss_per_ki,
        hw_pmu_ok:         b.hw_pmu_ok,
        cycles_per_op:     b.cycles_per_op,
        alloc_ops_per_op:  b.alloc_ops_per_op,
        bump_bytes_per_op: b.bump_bytes_per_op,
        gpu_ms:            b.gpu_ms,
        host_overhead_us:  b.host_overhead_us,
        epochs:            b.epochs,
        batch_size:        b.batch_size,
        bottleneck:        bottleneck_name(triage_bottleneck(b, peak_mem_gbs)),
    };
}

fn format_json_f64(out: u8[>..]&, x: f64) {
    if x - x != 0.0 { out.append("null"); }
    else { format(out, x); }
}

fn emit_profile_record_jsonl(out: u8[>..]&, r: const ProfileRecord&) {
    out.append("{\"schema\":\"gfork.profile.v1\",\"name\":");
    json::format_string(out, r.name);
    out.append(",\"min_ns\":"); format_json_f64(out, r.min_ns);
    out.append(",\"p50_ns\":"); format_json_f64(out, r.p50_ns);
    out.append(",\"p99_ns\":"); format_json_f64(out, r.p99_ns);
    out.append(",\"gb_per_sec\":"); format_json_f64(out, r.gb_per_sec);
    out.append(",\"ipc\":"); format_json_f64(out, r.ipc);
    out.append(",\"br_miss_per_ki\":"); format_json_f64(out, r.br_miss_per_ki);
    out.append(if r.hw_pmu_ok { ",\"hw_pmu_ok\":true" } else { ",\"hw_pmu_ok\":false" });
    out.append(",\"cycles_per_op\":"); format_json_f64(out, r.cycles_per_op);
    out.append(",\"alloc_ops_per_op\":"); format_json_f64(out, r.alloc_ops_per_op);
    out.append(",\"bump_bytes_per_op\":"); format_json_f64(out, r.bump_bytes_per_op);
    out.append(",\"gpu_ms\":"); format_json_f64(out, r.gpu_ms);
    out.append(",\"host_overhead_us\":"); format_json_f64(out, r.host_overhead_us);
    format(out, ",\"epochs\":", r.epochs, ",\"batch_size\":", r.batch_size, ",\"bottleneck\":");
    json::format_string(out, r.bottleneck);
    out.append("}\n");
}

// ---- Phase 43B (`CP-015`): Pure Zero-Alloc Spearman Rank Correlation & `ProxyGate` Calibration ----
// Shared by `stdlib/gpu_hybrid.goose` AND `packages/gfork_opt/` with 0 `stdlib/ -> packages/` imports!

pure fn spearman_rho(a: const f64[:], b: const f64[:]) -> f64 {
    let n = min(a.len, b.len);
    if n < 2 { return 0.0; }
    for i in 0..n {
        if !is_finite(a[i]) || !is_finite(b[i]) { return 0.0; }
    }
    let mean = 0.5 * (n - 1);
    var num = 0.0;
    var da = 0.0;
    var db = 0.0;
    for i in 0..n {
        var lt_a = 0.0;
        var eq_a = 0.0;
        var lt_b = 0.0;
        var eq_b = 0.0;
        let ai = a[i];
        let bi = b[i];
        for j in 0..n {
            if a[j] < ai { lt_a += 1.0; } else if a[j] == ai { eq_a += 1.0; }
            if b[j] < bi { lt_b += 1.0; } else if b[j] == bi { eq_b += 1.0; }
        }
        let xa = (lt_a + 0.5 * (eq_a - 1.0)) - mean;
        let xb = (lt_b + 0.5 * (eq_b - 1.0)) - mean;
        num += xa * xb;
        da += xa * xa;
        db += xb * xb;
    }
    if !(da > 0.0) || !(db > 0.0) { return 0.0; }
    return clamp(num / sqrt(da * db), -1.0, 1.0);
}

// Stage 54A (`54A-SAVI-ONS-KELLY-TAIL-GOODHART`): Karwowski et al. (ICLR 2024) Tail Inverted-U
// ProxyGate check with flat-plateau guard. Permutation-invariant over top quartile `q = max(4, n/4)`
// (engaged for `n >= 12`): trips when `rho_tail < min_tail_rho` AND `max_drop_b > 5% * spread_all(b)`
// (measuring peak-to-trough drop from `ord[t0 - 1]` through the top quartile; 0 heap allocs for `n <= 64`).
pure inline fn proxy_pair_gt(a: const f64[:], b: const f64[:], x: i64, y: i64) -> bool {
    if a[x] != a[y] { return a[x] > a[y]; }
    if b[x] != b[y] { return b[x] > b[y]; }
    return x > y;
}

pure fn proxy_eval_sorted_tail(a: const f64[:], b: const f64[:], ord: const i64[:],
                               n: i64, min_b_all: f64, max_b_all: f64,
                               min_tail_rho: f64) -> bool, f64 {
    let q = max(4, n / 4);
    let t0 = n - q;
    let half_spread_a = 0.5 * a[ord[n - 1]] - 0.5 * a[ord[t0]];
    // Seed peak from `ord[t0 - 1]` (always >= 7 since n >= 12) to catch top-quartile cliff collapses
    // while keeping 0 FP on ramp-into-plateau / jittered-plateau curves!
    var peak_b_t = b[ord[t0 - 1]];
    var half_max_drop = 0.0;
    for k in 0..q {
        let bv = b[ord[t0 + k]];
        if bv > peak_b_t { peak_b_t = bv; }
        // Half-scaled differences never overflow f64 even for +/-1e308 inputs!
        let hd = 0.5 * peak_b_t - 0.5 * bv;
        if hd > half_max_drop { half_max_drop = hd; }
    }
    let half_spread_b = 0.5 * max_b_all - 0.5 * min_b_all;
    if half_spread_a <= 5e-13 || half_spread_b <= 5e-13 || half_max_drop <= 0.05 * half_spread_b {
        return true, 1.0;
    }
    if q <= 16 {
        var ta_s: f64[16] = [0.0; 16];
        var tb_s: f64[16] = [0.0; 16];
        for k in 0..q {
            let idx = ord[t0 + k];
            ta_s[k] = a[idx];
            tb_s[k] = b[idx];
        }
        let rho_t = spearman_rho(ta_s[0..q], tb_s[0..q]);
        return is_finite(rho_t) && rho_t >= min_tail_rho, rho_t;
    }
    var ta: f64[>..] = [];
    var tb: f64[>..] = [];
    ta.resize(q, 0.0);
    tb.resize(q, 0.0);
    for k in 0..q {
        let idx = ord[t0 + k];
        ta[k] = a[idx];
        tb[k] = b[idx];
    }
    let rho_t = spearman_rho(ta[..], tb[..]);
    return is_finite(rho_t) && rho_t >= min_tail_rho, rho_t;
}

pure fn proxy_tail_ok(a: const f64[:], b: const f64[:], min_tail_rho: f64 = 0.25) -> bool, f64 {
    let n = min(a.len, b.len);
    if !is_finite(min_tail_rho) || min_tail_rho > 1.0 { return false, 0.0; }
    for i in 0..n {
        if !is_finite(a[i]) || !is_finite(b[i]) { return false, 0.0; }
    }
    if n < 12 { return true, 1.0; }
    var min_b_all = b[0];
    var max_b_all = b[0];
    for i in 1..n {
        if b[i] < min_b_all { min_b_all = b[i]; }
        if b[i] > max_b_all { max_b_all = b[i]; }
    }
    // Zero-heap-alloc stack fast path for `n <= 64` (covers 100% of `ProxyGate`'s 32-pair ring!).
    if n <= 64 {
        var ord_s: i64[64] = [0; 64];
        for i in 0..n { ord_s[i] = i; }
        var st = n / 2 - 1;
        while st >= 0 {
            var root = st;
            while root * 2 + 1 < n {
                var ch = root * 2 + 1;
                if ch + 1 < n && proxy_pair_gt(a, b, ord_s[ch + 1], ord_s[ch]) { ch += 1; }
                if proxy_pair_gt(a, b, ord_s[ch], ord_s[root]) {
                    let tmp = ord_s[root]; ord_s[root] = ord_s[ch]; ord_s[ch] = tmp;
                    root = ch;
                } else { break; }
            }
            st -= 1;
        }
        var en = n - 1;
        while en > 0 {
            let tmp = ord_s[0]; ord_s[0] = ord_s[en]; ord_s[en] = tmp;
            var root: i64 = 0;
            while root * 2 + 1 < en {
                var ch = root * 2 + 1;
                if ch + 1 < en && proxy_pair_gt(a, b, ord_s[ch + 1], ord_s[ch]) { ch += 1; }
                if proxy_pair_gt(a, b, ord_s[ch], ord_s[root]) {
                    let t2 = ord_s[root]; ord_s[root] = ord_s[ch]; ord_s[ch] = t2;
                    root = ch;
                } else { break; }
            }
            en -= 1;
        }
        return proxy_eval_sorted_tail(a, b, ord_s[0..n], n, min_b_all, max_b_all, min_tail_rho);
    }
    var ord: i64[>..] = [];
    ord.resize(n, 0);
    for i in 0..n { ord[i] = i; }
    var st = n / 2 - 1;
    while st >= 0 {
        var root = st;
        while root * 2 + 1 < n {
            var ch = root * 2 + 1;
            if ch + 1 < n && proxy_pair_gt(a, b, ord[ch + 1], ord[ch]) { ch += 1; }
            if proxy_pair_gt(a, b, ord[ch], ord[root]) {
                let tmp = ord[root]; ord[root] = ord[ch]; ord[ch] = tmp;
                root = ch;
            } else { break; }
        }
        st -= 1;
    }
    var en = n - 1;
    while en > 0 {
        let tmp = ord[0]; ord[0] = ord[en]; ord[en] = tmp;
        var root: i64 = 0;
        while root * 2 + 1 < en {
            var ch = root * 2 + 1;
            if ch + 1 < en && proxy_pair_gt(a, b, ord[ch + 1], ord[ch]) { ch += 1; }
            if proxy_pair_gt(a, b, ord[ch], ord[root]) {
                let t2 = ord[root]; ord[root] = ord[ch]; ord[ch] = t2;
                root = ch;
            } else { break; }
        }
        en -= 1;
    }
    return proxy_eval_sorted_tail(a, b, ord[..], n, min_b_all, max_b_all, min_tail_rho);
}

// Extended calibration gate returning `(ok, rho, worst_err, rho_tail)` in a single pass.
pure fn proxy_gate_eval_ex(sim_vals: const f64[:], live_vals: const f64[:],
                           min_rho: f64 = 0.6, max_rel_err: f64 = 0.25,
                           min_pairs: i64 = 6, min_tail_rho: f64 = 0.25) -> bool, f64, f64, f64 {
    let n = sim_vals.len;
    let min_req = max(min_pairs, 2);
    if n < min_req || n != live_vals.len || !is_finite(max_rel_err) || max_rel_err < 0.0 ||
       !is_finite(min_rho) || !is_finite(min_tail_rho) || min_tail_rho > 1.0 {
        return false, 0.0, 1e30, 0.0;
    }
    var worst_err = 0.0;
    for i in 0..n {
        let sv = sim_vals[i];
        let lv = live_vals[i];
        if !is_finite(sv) || !is_finite(lv) || sv <= 0.0 || lv <= 0.0 {
            return false, 0.0, 1e30, 0.0;
        }
        let ratio = sv / lv;
        if !is_finite(ratio) { return false, 0.0, 1e30, 0.0; }
        let rel = abs(ratio - 1.0);
        if rel > worst_err { worst_err = rel; }
    }
    let rho = spearman_rho(sim_vals, live_vals);
    let tail_ok, rho_t = proxy_tail_ok(sim_vals, live_vals, min_tail_rho);
    let ok = is_finite(rho) && rho >= min_rho && worst_err <= max_rel_err && tail_ok;
    return ok, rho, worst_err, rho_t;
}

// Permutation-invariant sim-vs-live fidelity gate: certifies global rank correlation
// (`Spearman rho >= min_rho`, default 0.6), top-quartile tail consistency (`rho_tail >= min_tail_rho`
// w/ flat-plateau guard), AND magnitude error (`|sim/live - 1| <= max_rel_err`, default 0.25).
pure fn proxy_gate_eval(sim_vals: const f64[:], live_vals: const f64[:],
                        min_rho: f64 = 0.6, max_rel_err: f64 = 0.25,
                        min_pairs: i64 = 6, min_tail_rho: f64 = 0.25) -> bool, f64, f64 {
    let ok, rho, worst_err, _ = proxy_gate_eval_ex(sim_vals, live_vals, min_rho, max_rel_err, min_pairs, min_tail_rho);
    return ok, rho, worst_err;
}

// ============================================================================
// Stage 51A (`CP-202` Law 2 & Law 3): Canonical 64B POD `MetalCaps`,
// Pure Physics Dispatch Laws, & Automated Cliff / Big-O Scaling Auditors
// ============================================================================

// Single 64-byte POD hardware capability profile (fits 1 cache line, 0 heap allocs!).
const METAL_FLAG_LOADED: u8 = 1;
const METAL_FLAG_L1D:    u8 = 2;
const METAL_FLAG_PEXT:   u8 = 4;
const METAL_FLAG_C2C:    u8 = 8;
const METAL_FLAG_DRAM:   u8 = 16;

const THP_DEFRAG_UNKNOWN:       u8 = 0;
const THP_DEFRAG_NEVER:         u8 = 1;
const THP_DEFRAG_DEFER:         u8 = 2;
const THP_DEFRAG_DEFER_MADVISE: u8 = 3;
const THP_DEFRAG_MADVISE:       u8 = 4;
const THP_DEFRAG_ALWAYS:        u8 = 5;

struct MetalCaps {
    vcpus:       u32 = 2,
    l1i_kb:      u32 = 32,
    l1d_kb:      u32 = 32,
    l2_kb:       u32 = 512,
    l3_kb:       u32 = 16384,
    pext_cyc:    f32 = 3.0,      // >10.0 on AMD Zen 1/2 microcoded PEXT cliff!
    par_fork_us: f32 = 6.0,      // empirical `par for` wakeup cost in microseconds
    dram_gbps:   f32 = 20.0,     // all-core DRAM streaming bandwidth (GB/s)
    is_intel:    u8  = 0,
    has_avx2:    u8  = 1,
    has_thp:     u8  = 0,
    flags:       u8  = 0,        // METAL_FLAG_* presence mask (0 = defaults, file absent)
    // Packed into the 28 previously unused `_pad` bytes (`53C-BENCH-REAVAL-RIVALS`, 0 B struct growth!):
    c2c_ns:        f32 = 0.0,    // core-to-core CAS ping-pong latency (ns; ~80-98 Intel, ~246-298 Zen2 cross-CCX)
    clock_cost_ns: f32 = 0.0,    // vDSO `clock_ns()` call cost (ns; >100 ns = slow clocksource alarm)
    anon_huge_kib: u32 = 0,      // `/proc/meminfo` `AnonHugePages` (KiB)
    thp_defrag:    u8  = 0,      // THP_DEFRAG_* enum code
    env_flags:     u8  = 0,      // ENV_HYGIENE_* alarm bitmask
    _pad1:         u16 = 0,
    _pad2:         u32 = 0,
    _pad3:         u64 = 0,
}

#assert sizeof<MetalCaps> == 64, "MetalCaps must fit exactly 1 64-byte cache line";

fn parse_metal_f64(buf: const u8[:], key: const u8[:]) -> f64, bool {
    let p = find_bytes(buf, key);
    if p < 0 { return 0.0, false; }
    var i = p + key.len;
    while i < buf.len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == ':') { i += 1; }
    let s = i;
    while i < buf.len && ((buf[i] >= '0' && buf[i] <= '9') || buf[i] == '.' || buf[i] == '-' || buf[i] == 'e' || buf[i] == 'E' || buf[i] == '+') {
        i += 1;
    }
    if i <= s { return 0.0, false; }
    return parse_flt(buf[s..i]);
}

// Loads canonical `.gfork/local/metal_profile.json` once into a 64B POD `MetalCaps` (safe defaults if absent).
fn metal_caps(profile_path: const u8[:] = ".gfork/local/metal_profile.json") -> MetalCaps {
    var mc = MetalCaps {};
    var buf: u8[>..] = [];
    if !read_file(profile_path, buf) { return mc; }
    mc.flags |= METAL_FLAG_LOADED;
    let vc, ok_vc = parse_metal_f64(buf[..], "\"vcpus\":");
    if ok_vc && is_finite(vc) && vc >= 1.0 && vc <= 1024.0 { mc.vcpus = vc as! u32; }
    var l1d, ok_l1d = parse_metal_f64(buf[..], "\"l1_kib\":");
    if !ok_l1d { l1d, ok_l1d = parse_metal_f64(buf[..], "\"l1d_kb\":"); }
    if ok_l1d && is_finite(l1d) && l1d >= 8.0 && l1d <= 4096.0 {
        mc.l1d_kb = l1d as! u32;
        mc.flags |= METAL_FLAG_L1D;
    }
    var l2, ok_l2 = parse_metal_f64(buf[..], "\"l2_kib\":");
    if !ok_l2 { l2, ok_l2 = parse_metal_f64(buf[..], "\"l2_kb\":"); }
    if ok_l2 && is_finite(l2) && l2 >= 64.0 && l2 <= 65536.0 { mc.l2_kb = l2 as! u32; }
    var l3, ok_l3 = parse_metal_f64(buf[..], "\"l3_kib\":");
    if !ok_l3 { l3, ok_l3 = parse_metal_f64(buf[..], "\"l3_kb\":"); }
    if ok_l3 && is_finite(l3) && l3 >= 512.0 && l3 <= 4194304.0 { mc.l3_kb = l3 as! u32; }
    let px, ok_px = parse_metal_f64(buf[..], "\"pext_cyc\":");
    if ok_px && is_finite(px) && px > 0.0 && px <= 10000.0 {
        mc.pext_cyc = px as! f32;
        mc.flags |= METAL_FLAG_PEXT;
    }
    let pf, ok_pf = parse_metal_f64(buf[..], "\"par_fork_us\":");
    if ok_pf && is_finite(pf) && pf > 0.0 && pf <= 100000.0 { mc.par_fork_us = pf as! f32; }
    var bw, ok_bw = parse_metal_f64(buf[..], "\"allcore_dram_gbps\":");
    if !ok_bw || !is_finite(bw) || !(bw > 1.0 && bw < 10000.0) {
        bw, ok_bw = parse_metal_f64(buf[..], "\"hw_stream_gbps\":");
    }
    if !ok_bw || !is_finite(bw) || !(bw > 1.0 && bw < 10000.0) {
        bw, ok_bw = parse_metal_f64(buf[..], "\"nt_copy_gbps\":");
    }
    if ok_bw && is_finite(bw) && bw > 1.0 && bw < 10000.0 {
        mc.dram_gbps = bw as! f32;
        mc.flags |= METAL_FLAG_DRAM;
    }
    if find_bytes(buf[..], "GenuineIntel") >= 0 { mc.is_intel = 1; }
    if find_bytes(buf[..], "\"thp_mode\":\"always\"") >= 0 || find_bytes(buf[..], "\"thp_mode\":\"madvise\"") >= 0 {
        mc.has_thp = 1;
    }
    let c2c, ok_c2c = parse_metal_f64(buf[..], "\"c2c_ns\":");
    if ok_c2c && is_finite(c2c) && c2c > 0.0 && c2c <= 100000.0 {
        mc.c2c_ns = c2c as! f32;
        mc.flags |= METAL_FLAG_C2C;
    }
    let ah, ok_ah = parse_metal_f64(buf[..], "\"anon_huge_kib\":");
    if ok_ah && is_finite(ah) && ah >= 0.0 && ah <= 4294967295.0 { mc.anon_huge_kib = ah as! u32; }
    if find_bytes(buf[..], "\"thp_defrag\":\"never\"") >= 0 { mc.thp_defrag = THP_DEFRAG_NEVER; }
    else if find_bytes(buf[..], "\"thp_defrag\":\"defer+madvise\"") >= 0 { mc.thp_defrag = THP_DEFRAG_DEFER_MADVISE; }
    else if find_bytes(buf[..], "\"thp_defrag\":\"defer\"") >= 0 { mc.thp_defrag = THP_DEFRAG_DEFER; }
    else if find_bytes(buf[..], "\"thp_defrag\":\"madvise\"") >= 0 { mc.thp_defrag = THP_DEFRAG_MADVISE; }
    else if find_bytes(buf[..], "\"thp_defrag\":\"always\"") >= 0 { mc.thp_defrag = THP_DEFRAG_ALWAYS; }
    return mc;
}

// Law 2 Physics Dispatch Primitives (pure, 0 heap allocs, calibrated against Zen 2 `M2`/`M4a`!):
pure fn should_par(caps: MetalCaps, est_serial_us: f64, actual_bytes: i64, min_bytes: i64 = 1024) -> bool {
    if caps.vcpus <= 1 || actual_bytes < min_bytes || !is_finite(est_serial_us) { return false; }
    return est_serial_us >= (caps.par_fork_us as f64) * 2.5;
}

// Zen 2 `M4a`-calibrated quantization crossover law:
//   - `Q8_0` beats FP32 once weight footprint `>= L2` (`rows * cols * 4 >= l2_kb * 1024`)
//   - `int4` E2E (incl. LUT build) beats FP32 once `rows >= 512` (or `>= 256` if `pure` pre-built LUT)
pure fn quant_beats_fp32(caps: MetalCaps, rows: i64, cols: i64, is_int4: bool, include_lut_build: bool = true) -> bool {
    if rows <= 0 || cols <= 0 { return false; }
    let l2_bytes = (caps.l2_kb as i64) * 1024;
    let exceeds_l2 = if cols > (0x7FFFFFFFFFFFFFFF / 4) / rows { true } else { (rows * cols * 4) >= l2_bytes };
    if !is_int4 { return exceeds_l2; }
    if include_lut_build { return rows >= 512 && exceeds_l2; }
    return rows >= 64;
}

pure fn opcache_ok(caps: MetalCaps, code_bytes: i64, is_hot_loop: bool = true) -> bool {
    let lim = if is_hot_loop { 4096 } else { min(16384, (caps.l1i_kb as i64) * 512) };
    return code_bytes > 0 && code_bytes <= lim;
}

pure fn amac_coro_width(is_branchy_chase: bool) -> i64 {
    return if is_branchy_chase { 16 } else { 1 };
}

// Law 3 Automated Dispatch-Cliff Auditor (`audit_crossover`):
// Enforces strictly interleaved alternating AB/BA pairs (AR(1) drift immune!) and verifies
// runtime ratio across a dispatch boundary (`t_hi / t_lo`) stays `<= max_ratio` (default 1.5x)!
struct CrossoverAudit {
    t_lo_ns: f64  = 0.0,
    t_hi_ns: f64  = 0.0,
    ratio:   f64  = 1.0,
    passed:  bool = false,
}

fn audit_crossover<FLo: fn(), FHi: fn()>(iters: i64 = 200, max_ratio: f64 = 1.5) -> CrossoverAudit {
    if !is_finite(max_ratio) || !(max_ratio > 0.0) { return CrossoverAudit {}; }
    let n = max(16, iters);
    for _ in 0..8 { FLo(); FHi(); }
    var sum_lo: i64 = 0;
    var sum_hi: i64 = 0;
    for i in 0..n {
        if (i & 1) == 0 {
            let t0 = clock_ns(); FLo(); let t1 = clock_ns();
            FHi(); let t2 = clock_ns();
            if t1 > t0 { sum_lo += t1 - t0; }
            if t2 > t1 { sum_hi += t2 - t1; }
        } else {
            let t0 = clock_ns(); FHi(); let t1 = clock_ns();
            FLo(); let t2 = clock_ns();
            if t1 > t0 { sum_hi += t1 - t0; }
            if t2 > t1 { sum_lo += t2 - t1; }
        }
    }
    let lo_ns = max(1.0, (sum_lo as f64) / n);
    let hi_ns = max(1.0, (sum_hi as f64) / n);
    let r = hi_ns / lo_ns;
    return CrossoverAudit {
        t_lo_ns: lo_ns, t_hi_ns: hi_ns, ratio: r,
        passed:  is_finite(r) && r <= max_ratio,
    };
}

// Law 3 Empirical Big-O Scaling Auditor (`audit_scaling`):
// Interleaved alternating AB/BA pairs measuring empirical exponent `log(t2 / t1) / log(n2 / n1)`.
struct ScalingAudit {
    t1_ns:   f64  = 0.0,
    t2_ns:   f64  = 0.0,
    emp_exp: f64  = 0.0,
    passed:  bool = false,
}

fn audit_scaling<F1: fn(), F2: fn()>(n1: f64, n2: f64, max_exp: f64, iters: i64 = 32) -> ScalingAudit {
    if !is_finite(n1) || !is_finite(n2) || !(n2 > n1) || !(n1 > 0.0) || !is_finite(max_exp) { return ScalingAudit {}; }
    let k = max(4, iters);
    for _ in 0..4 { F1(); F2(); }
    var sum1: i64 = 0;
    var sum2: i64 = 0;
    for i in 0..k {
        if (i & 1) == 0 {
            let t0 = clock_ns(); F1(); let t1 = clock_ns();
            F2(); let t2 = clock_ns();
            if t1 > t0 { sum1 += t1 - t0; }
            if t2 > t1 { sum2 += t2 - t1; }
        } else {
            let t0 = clock_ns(); F2(); let t1 = clock_ns();
            F1(); let t2 = clock_ns();
            if t1 > t0 { sum2 += t1 - t0; }
            if t2 > t1 { sum1 += t2 - t1; }
        }
    }
    let d1 = max(1.0, (sum1 as f64) / k);
    let d2 = max(1.0, (sum2 as f64) / k);
    let ex = log(d2 / d1) / log(n2 / n1);
    return ScalingAudit {
        t1_ns:  d1, t2_ns: d2, emp_exp: ex,
        passed: is_finite(ex) && ex <= max_exp,
    };
}

// `53A-ZEDC-HARDEN` (#3 / `EXP-Z4`): Anti-vacuity Big-O scaling auditor!
// Passes `black_box(n)` IN and sinks `black_box(ret)` OUT so LLVM/GCC cannot DCE or hoist `F(n)`,
// prefers hardware retired instructions (`PmuSample.instructions`) when available with `clock_ns`
// fallback, and optionally enforces `alloc_prof_ops() <= max_alloc_ops` per invocation!
struct ScalingPmuAudit {
    metric1:      f64  = 0.0,
    metric2:      f64  = 0.0,
    emp_exp:      f64  = 0.0,
    used_hw_pmu:  bool = false,
    alloc_ops_n2: i64  = 0,
    sink:         u64  = 0,
    passed:       bool = false,
}

fn audit_scaling_pmu<F: fn(i64) -> u64>(n1: i64, n2: i64, max_exp: f64,
                                        iters: i64 = 16, max_alloc_ops: i64 = -1,
                                        min_exp: f64 = -1.0) -> ScalingPmuAudit {
    if n1 <= 0 || n2 <= n1 || !is_finite(max_exp) || !is_finite(min_exp) { return ScalingPmuAudit {}; }
    if min_exp > 0.0 && max_exp < min_exp { return ScalingPmuAudit {}; }
    let k = max(4, iters);
    var sink: u64 = 0;
    for _ in 0..4 {
        sink ^= black_box(F(black_box(n1)));
        sink ^= black_box(F(black_box(n2)));
    }
    let pg = pmu_group_open();
    defer { pmu_group_close(pg); }
    var i1_s: i64[>..] = []; var i2_s: i64[>..] = [];
    var t1_s: i64[>..] = []; var t2_s: i64[>..] = [];
    var pmu_ok = true;
    var alloc_n2: i64 = 0;
    for i in 0..k {
        var s1 = PmuSample {};
        var s2 = PmuSample {};
        if (i & 1) == 0 {
            pmu_group_begin(pg);
            let r1 = F(black_box(n1));
            s1 = pmu_group_end(pg);
            sink ^= black_box(r1);
            alloc_prof_reset();
            pmu_group_begin(pg);
            let r2 = F(black_box(n2));
            s2 = pmu_group_end(pg);
            alloc_n2 += alloc_prof_ops();
            sink ^= black_box(r2);
        } else {
            alloc_prof_reset();
            pmu_group_begin(pg);
            let r2 = F(black_box(n2));
            s2 = pmu_group_end(pg);
            alloc_n2 += alloc_prof_ops();
            sink ^= black_box(r2);
            pmu_group_begin(pg);
            let r1 = F(black_box(n1));
            s1 = pmu_group_end(pg);
            sink ^= black_box(r1);
        }
        if !s1.hw_pmu_ok || !s2.hw_pmu_ok || s1.instructions <= 0 || s2.instructions <= 0 { pmu_ok = false; }
        i1_s.push(s1.instructions); i2_s.push(s2.instructions);
        t1_s.push(max(1, s1.elapsed_ns)); t2_s.push(max(1, s2.elapsed_ns));
    }
    sort_simd::sort_i64(i1_s[..]); sort_simd::sort_i64(i2_s[..]);
    sort_simd::sort_i64(t1_s[..]); sort_simd::sort_i64(t2_s[..]);
    let mid = k / 2;
    let m1 = if pmu_ok { max(1.0, i1_s[mid] as f64) } else { max(1.0, t1_s[mid] as f64) };
    let m2 = if pmu_ok { max(1.0, i2_s[mid] as f64) } else { max(1.0, t2_s[mid] as f64) };
    let ex = log(m2 / m1) / log((n2 as f64) / (n1 as f64));
    let avg_alloc = alloc_n2 / k;
    let alloc_ok = max_alloc_ops < 0 || alloc_n2 <= max_alloc_ops * k;
    let min_ok = min_exp <= 0.0 || ex >= min_exp;
    return ScalingPmuAudit {
        metric1:     m1, metric2: m2, emp_exp: ex,
        used_hw_pmu: pmu_ok, alloc_ops_n2: avg_alloc, sink: sink,
        passed:      is_finite(ex) && ex <= max_exp && min_ok && alloc_ok,
    };
}

// ============================================================================
// Stage 54A (`54A-ANTI-OVERFIT-BENCH-GATE`, Neumann / Prout V1..V4):
//   1. `audit_roofline`: Auto-tags [L1D|L2|L3|DRAM|O_DIRECT], separates phys vs logical GB/s,
//      and fails closed on uncalibrated `MetalCaps` or DRAM roofline violation (>1.15x).
//   2. `audit_overfit_cliff`: Shifted round-robin 0-heap perturbation-cliff auditor enforcing
//      exact parity, bounded fallback ratio, and strict ns/ns `prep_ns / med_ns[0]` accounting.
//   3. `BenchCard` (`gfork.bench_card.v1`): Mandatory mechanism + `when_rival_wins` attribution receipt.
// ============================================================================

enum CacheTier {
    L1D,
    L2,
    L3,
    Dram,
    ODirect,
}

pure fn cache_tier_name(t: CacheTier) -> const u8[:] {
    return match t {
        .L1D => "L1D",
        .L2 => "L2",
        .L3 => "L3",
        .Dram => "DRAM",
        .ODirect => "O_DIRECT",
    };
}

const ROOFLINE_OK:               u8 = 0;
const ROOFLINE_BAD_INPUT:        u8 = 1;
const ROOFLINE_UNCALIBRATED:     u8 = 2;
const ROOFLINE_EXCEEDS_DRAM:     u8 = 4;
const ROOFLINE_LOGICAL_INFLATED: u8 = 8;

struct RooflineAudit {
    tier:          CacheTier = CacheTier.Dram,
    phys_gbps:     f64       = 0.0,
    logical_gbps:  f64       = 0.0,
    dram_roof_gbs: f64       = 0.0,
    roofline_pct:  f64       = 0.0,
    flags:         u8        = ROOFLINE_BAD_INPUT,
    passed:        bool      = false,
}

pure fn audit_roofline(caps: MetalCaps, working_set_bytes: i64, phys_bytes: i64,
                       logical_bytes: i64, elapsed_ns: f64,
                       is_o_direct: bool = false) -> RooflineAudit {
    if working_set_bytes <= 0 || phys_bytes <= 0 || logical_bytes < phys_bytes ||
       !is_finite(elapsed_ns) || !(elapsed_ns > 0.0) {
        return RooflineAudit { flags: ROOFLINE_BAD_INPUT, passed: false };
    }
    var tier = CacheTier.Dram;
    if is_o_direct {
        tier = CacheTier.ODirect;
    } else if working_set_bytes <= (caps.l1d_kb as i64) * 1024 {
        tier = CacheTier.L1D;
    } else if working_set_bytes <= (caps.l2_kb as i64) * 1024 {
        tier = CacheTier.L2;
    } else if working_set_bytes <= (caps.l3_kb as i64) * 1024 {
        tier = CacheTier.L3;
    }
    let phys_gbps = phys_bytes / elapsed_ns;
    let logical_gbps = logical_bytes / elapsed_ns;
    if !is_finite(phys_gbps) || !is_finite(logical_gbps) {
        return RooflineAudit { tier: tier, flags: ROOFLINE_BAD_INPUT, passed: false };
    }
    var flags: u8 = if logical_bytes > phys_bytes * 1.25 { ROOFLINE_LOGICAL_INFLATED } else { ROOFLINE_OK };
    let need_mask: u8 = METAL_FLAG_LOADED | METAL_FLAG_DRAM;
    let roof = caps.dram_gbps as f64;
    if (caps.flags & need_mask) != need_mask || !is_finite(roof) || !(roof > 0.0) {
        return RooflineAudit {
            tier:  tier, phys_gbps: phys_gbps, logical_gbps: logical_gbps,
            flags: flags | ROOFLINE_UNCALIBRATED, passed: false,
        };
    }
    let rpct = 100.0 * (phys_gbps / roof);
    if !is_finite(rpct) {
        return RooflineAudit { tier: tier, flags: ROOFLINE_BAD_INPUT, passed: false };
    }
    if tier == CacheTier.Dram && phys_gbps > roof * 1.15 {
        flags |= ROOFLINE_EXCEEDS_DRAM;
    }
    let ok = (flags & (ROOFLINE_BAD_INPUT | ROOFLINE_UNCALIBRATED | ROOFLINE_EXCEEDS_DRAM)) == 0;
    return RooflineAudit {
        tier:          tier, phys_gbps: phys_gbps, logical_gbps: logical_gbps,
        dram_roof_gbs: roof, roofline_pct: rpct, flags: flags, passed: ok,
    };
}

const OVERFIT_OK:             u8 = 0;
const OVERFIT_BAD_INPUT:      u8 = 1;
const OVERFIT_PARITY_FAIL:    u8 = 2;
const OVERFIT_CLIFF_EXCEEDED: u8 = 4;
const OVERFIT_PREP_EXCEEDED:  u8 = 8;

struct OverfitAudit {
    n_regimes:    i64    = 0,
    med_ns:       f64[8] = [0.0; 8], // strictly nanoseconds (for prep_ns / med_ns[0])
    med_metric:   f64[8] = [0.0; 8], // HW retired insns if pmu_ok else ns (for cliff ratio)
    checksums:    u64[8] = [0; 8],
    worst_cliff:  f64    = 1.0,
    worst_regime: i64    = 0,
    prep_ns:      f64    = 0.0,
    prep_ratio:   f64    = 0.0,
    used_hw_pmu:  bool   = false,
    parity_ok:    bool   = false,
    flags:        u8     = OVERFIT_BAD_INPUT,
    sink:         u64    = 0,
    passed:       bool   = false,
}

fn prof_ins_sort_i64(a: i64[:]) {
    for i in 1..a.len {
        let key = a[i];
        var j = i - 1;
        while j >= 0 && a[j] > key {
            a[j + 1] = a[j];
            j -= 1;
        }
        a[j + 1] = key;
    }
}

fn audit_overfit_cliff<F: fn(i64) -> u64>(
    n_regimes:            i64,
    iters:                i64  = 11,
    max_cliff_ratio:      f64  = 3.0,
    prep_ns:              f64  = 0.0,
    max_prep_ratio:       f64  = 10.0,
    require_exact_parity: bool = true,
) -> OverfitAudit {
    if n_regimes < 2 || n_regimes > 8 || !is_finite(max_cliff_ratio) || !(max_cliff_ratio >= 1.0) ||
       !is_finite(prep_ns) || prep_ns < 0.0 || !is_finite(max_prep_ratio) || !(max_prep_ratio > 0.0) {
        return OverfitAudit { flags: OVERFIT_BAD_INPUT, passed: false };
    }
    let k = clamp(iters, 3, 64);
    var res = OverfitAudit { n_regimes: n_regimes, prep_ns: prep_ns, flags: OVERFIT_OK };
    var sink: u64 = 0;
    for _ in 0..2 {
        for r in 0..n_regimes { sink ^= black_box(F(black_box(r))); }
    }
    let pg = pmu_group_open();
    defer { pmu_group_close(pg); }
    var ns_buf:  i64[512] = [0; 512];
    var ins_buf: i64[512] = [0; 512];
    var pmu_ok = true;
    var parity_ok = true;
    for i in 0..k {
        for j in 0..n_regimes {
            let r = (i + j) % n_regimes;
            pmu_group_begin(pg);
            let h = F(black_box(r));
            let s = pmu_group_end(pg);
            sink ^= black_box(h);
            if i == 0 { res.checksums[r] = h; }
            else if h != res.checksums[r] { parity_ok = false; }
            if !s.hw_pmu_ok || s.instructions <= 0 { pmu_ok = false; }
            ns_buf[r * k + i] = max(1, s.elapsed_ns);
            ins_buf[r * k + i] = max(1, s.instructions);
        }
    }
    let mid = k / 2;
    for r in 0..n_regimes {
        let base = r * k;
        prof_ins_sort_i64(ns_buf[base..(base + k)]);
        prof_ins_sort_i64(ins_buf[base..(base + k)]);
        res.med_ns[r] = max(1.0, ns_buf[base + mid] as f64);
        res.med_metric[r] = if pmu_ok { max(1.0, ins_buf[base + mid] as f64) } else { res.med_ns[r] };
    }
    if require_exact_parity {
        for r in 1..n_regimes {
            if res.checksums[r] != res.checksums[0] { parity_ok = false; }
        }
    }
    var worst_c = 1.0;
    var worst_r: i64 = 0;
    let base_m = max(1.0, res.med_metric[0]);
    let base_ns = max(1.0, res.med_ns[0]);
    for r in 1..n_regimes {
        let m_ratio = res.med_metric[r] / base_m;
        let ns_ratio = res.med_ns[r] / base_ns;
        // Under HW PMU, retired instructions alone miss IPC/cache/branch-mispredict cliffs (same insns, 2-6x slower wall ns).
        // Take max(ins_ratio, ns_ratio) whenever base_ns >= 500ns so micro-jitter immunity stays intact while catching real IPC cliffs.
        let ratio = if pmu_ok && res.med_ns[0] >= 500.0 && (!is_finite(ns_ratio) || ns_ratio > m_ratio) {
            ns_ratio
        } else {
            m_ratio
        };
        if !is_finite(ratio) || ratio > worst_c {
            worst_c = ratio;
            worst_r = r;
        }
    }
    // Strictly ns / ns (`med_ns[0]`), NEVER mixing `prep_ns` with HW retired instruction counts!
    let prep_r = prep_ns / max(1.0, res.med_ns[0]);
    var flags: u8 = OVERFIT_OK;
    if !parity_ok { flags |= OVERFIT_PARITY_FAIL; }
    if !is_finite(worst_c) || worst_c > max_cliff_ratio { flags |= OVERFIT_CLIFF_EXCEEDED; }
    if !is_finite(prep_r) || prep_r > max_prep_ratio { flags |= OVERFIT_PREP_EXCEEDED; }
    res.worst_cliff = worst_c;
    res.worst_regime = worst_r;
    res.prep_ratio = prep_r;
    res.used_hw_pmu = pmu_ok;
    res.parity_ok = parity_ok;
    res.flags = flags;
    res.sink = sink;
    res.passed = flags == OVERFIT_OK;
    return res;
}

const BCARD_OK:              u8 = 0;
const BCARD_EMPTY_NAME:      u8 = 1;
const BCARD_EMPTY_MECH:      u8 = 2;
const BCARD_EMPTY_RIVAL_WIN: u8 = 4;
const BCARD_PHYSICS_FAIL:    u8 = 8;
const BCARD_CLIFF_FAIL:      u8 = 16;
const BCARD_PARITY_FAIL:     u8 = 32;
const BCARD_BAD_NUMBERS:     u8 = 64;

struct BenchCard {
    bench_name:         const u8[:] = "",
    mechanism_tag:      const u8[:] = "",
    scope_tag:          const u8[:] = "",
    when_rival_wins:    const u8[:] = "",
    mem_tier:           CacheTier   = CacheTier.Dram,
    phys_gbps:          f64         = 0.0,
    logical_gbps:       f64         = 0.0,
    roofline_pct:       f64         = 0.0,
    prep_ns:            f64         = 0.0,
    exec_ns:            f64         = 0.0,
    perturbation_cliff: f64         = 1.0,
    rival_speedup:      f64         = 1.0,
    physics_ok:         bool        = false,
    perturbation_ok:    bool        = false,
    parity_ok:          bool        = false,
}

pure fn validate_bench_card(c: BenchCard) -> bool, u8 {
    var f: u8 = BCARD_OK;
    if trim(c.bench_name).len == 0 { f |= BCARD_EMPTY_NAME; }
    if trim(c.mechanism_tag).len == 0 { f |= BCARD_EMPTY_MECH; }
    if trim(c.when_rival_wins).len == 0 { f |= BCARD_EMPTY_RIVAL_WIN; }
    if !c.physics_ok { f |= BCARD_PHYSICS_FAIL; }
    if !c.perturbation_ok { f |= BCARD_CLIFF_FAIL; }
    if !c.parity_ok { f |= BCARD_PARITY_FAIL; }
    if !is_finite(c.phys_gbps) || c.phys_gbps < 0.0 ||
       !is_finite(c.logical_gbps) || c.logical_gbps < 0.0 ||
       !is_finite(c.roofline_pct) || c.roofline_pct < 0.0 ||
       !is_finite(c.prep_ns) || c.prep_ns < 0.0 ||
       !is_finite(c.exec_ns) || !(c.exec_ns > 0.0) ||
       !is_finite(c.perturbation_cliff) || !(c.perturbation_cliff >= 0.0) ||
       !is_finite(c.rival_speedup) || !(c.rival_speedup > 0.0) {
        f |= BCARD_BAD_NUMBERS;
    }
    return f == BCARD_OK, f;
}

fn emit_bench_card_jsonl(out: u8[>..]&, c: BenchCard) -> bool {
    let ok, fmask = validate_bench_card(c);
    out.append("{\"schema\":\"gfork.bench_card.v1\",\"bench\":");
    json::format_string(out, c.bench_name);
    out.append(",\"mechanism_tag\":");
    json::format_string(out, c.mechanism_tag);
    out.append(",\"scope_tag\":");
    json::format_string(out, c.scope_tag);
    out.append(",\"when_rival_wins\":");
    json::format_string(out, c.when_rival_wins);
    out.append(",\"mem_tier\":");
    json::format_string(out, cache_tier_name(c.mem_tier));
    out.append(",\"phys_gbps\":"); format_json_f64(out, c.phys_gbps);
    out.append(",\"logical_gbps\":"); format_json_f64(out, c.logical_gbps);
    out.append(",\"roofline_pct\":"); format_json_f64(out, c.roofline_pct);
    out.append(",\"prep_ns\":"); format_json_f64(out, c.prep_ns);
    out.append(",\"exec_ns\":"); format_json_f64(out, c.exec_ns);
    out.append(",\"perturbation_cliff\":"); format_json_f64(out, c.perturbation_cliff);
    out.append(",\"rival_speedup\":"); format_json_f64(out, c.rival_speedup);
    format(out, ",\"physics_ok\":", if c.physics_ok { "true" } else { "false" },
                ",\"perturbation_ok\":", if c.perturbation_ok { "true" } else { "false" },
                ",\"parity_ok\":", if c.parity_ok { "true" } else { "false" },
                ",\"valid\":", if ok { "true" } else { "false" },
                ",\"fail_mask\":", fmask, "}\n");
    return ok;
}

// `53C-BENCH-REAVAL-RIVALS`: Deterministic `qiti`-style counter budget gate (`instructions`, `alloc_ops`, `branch_misses`).
const BUDGET_FAIL_INSNS:     u8 = 1;
const BUDGET_FAIL_ALLOCS:    u8 = 2;
const BUDGET_FAIL_BR_MISSES: u8 = 4;
const BUDGET_FAIL_NO_HW_PMU: u8 = 8;

struct BudgetLimits {
    max_instructions:  i64  = -1,
    max_alloc_ops:     i64  = -1,
    max_branch_misses: i64  = -1,
    require_hw_pmu:    bool = false,
}

struct BudgetResult {
    instructions:  i64  = 0,
    alloc_ops:     i64  = 0,
    branch_misses: i64  = 0,
    hw_pmu_ok:     bool = false,
    passed:        bool = true,
    failed_mask:   u8   = 0,
}

pure fn check_budget(s: const PmuSample&, alloc_ops: i64, lim: BudgetLimits) -> BudgetResult {
    var fmask: u8 = 0;
    if lim.require_hw_pmu && !s.hw_pmu_ok { fmask |= BUDGET_FAIL_NO_HW_PMU; }
    if s.hw_pmu_ok && lim.max_instructions >= 0 && s.instructions > lim.max_instructions { fmask |= BUDGET_FAIL_INSNS; }
    if lim.max_alloc_ops >= 0 && alloc_ops > lim.max_alloc_ops { fmask |= BUDGET_FAIL_ALLOCS; }
    if s.hw_pmu_ok && lim.max_branch_misses >= 0 && s.branch_misses > lim.max_branch_misses { fmask |= BUDGET_FAIL_BR_MISSES; }
    return BudgetResult {
        instructions:  if s.hw_pmu_ok { s.instructions } else { 0 },
        alloc_ops:     alloc_ops,
        branch_misses: if s.hw_pmu_ok { s.branch_misses } else { 0 },
        hw_pmu_ok:     s.hw_pmu_ok,
        passed:        fmask == 0,
        failed_mask:   fmask,
    };
}

fn assert_budget<F>(lim: BudgetLimits) -> BudgetResult {
    let g = pmu_group_open();
    defer { pmu_group_close(g); }
    alloc_prof_reset();
    pmu_group_begin(g);
    F();
    let s = pmu_group_end(g);
    let aops = alloc_prof_ops();
    return check_budget(s, aops, lim);
}

// ============================================================================
// CP-203: Natural Open-Loop & Storage Instrumentation (`HdrHist`, `OpenLoopPacer`,
// `proc_sched_stats`, & `io_amp_report` — 0 allocs, <= 8 KiB!)
// ============================================================================

const HDR_SUB_BITS:    i64 = 6;    // 64 sub-buckets per power-of-2 octave (<= 1.56% resolution!)
const HDR_SUB_COUNT:   i64 = 64;
const HDR_OCTAVES:     i64 = 31;   // Covers 0 ns .. 2^36 - 1 ns (~68.72 seconds; overflow clamped to max_ns)
const HDR_NUM_BUCKETS: i64 = 1984; // 31 * 64 = 1984 -> 7,936 B counts + 32 B meta = 7,968 B <= 8 KiB!

struct HdrHist {
    counts:    u32[1984] = [0; 1984],
    total:     u64       = 0,                   // Exact sum(counts[..]) ALWAYS (never diverges on u32 sat!)
    min_ns:    i64       = 9223372036854775807,
    max_ns:    i64       = 0,
    sat_drops: u64       = 0,                   // Reuses former _pad (0 B growth): samples dropped on u32::MAX bucket sat
}
#assert sizeof<HdrHist> <= 8192;

pure fn hdr_bucket_idx(val_ns: i64) -> i64 {
    if val_ns <= 0 { return 0; }
    if val_ns < HDR_SUB_COUNT { return val_ns; }
    let u = val_ns as! u64;
    let msb = 63 - clz(u);
    let shift = msb - HDR_SUB_BITS;
    let oct = shift + 1;
    if oct >= HDR_OCTAVES { return HDR_NUM_BUCKETS - 1; }
    let sub = ((u >> (shift as! u64)) as i64) & (HDR_SUB_COUNT - 1);
    return oct * HDR_SUB_COUNT + sub;
}

pure fn hdr_bucket_val(idx: i64) -> i64 {
    if idx <= 0 { return 0; }
    if idx < HDR_SUB_COUNT { return idx; }
    let ci = if idx >= HDR_NUM_BUCKETS { HDR_NUM_BUCKETS - 1 } else { idx };
    let oct = ci / HDR_SUB_COUNT;
    let sub = ci - oct * HDR_SUB_COUNT;
    let shift = oct - 1;
    return (((HDR_SUB_COUNT + sub) as u64) << (shift as! u64)) as! i64;
}

// Conservative Gil Tene bucket upper edge (inclusive) eliminating -1.56% systematic under-reporting bias.
pure fn hdr_bucket_hi(idx: i64) -> i64 {
    if idx <= 0 { return 0; }
    if idx < HDR_SUB_COUNT { return idx; }
    let ci = if idx >= HDR_NUM_BUCKETS { HDR_NUM_BUCKETS - 1 } else { idx };
    let oct = ci / HDR_SUB_COUNT;
    let sub = ci - oct * HDR_SUB_COUNT;
    let shift = oct - 1;
    let lo = ((HDR_SUB_COUNT + sub) as u64) << (shift as! u64);
    let step = (1 as u64) << (shift as! u64);
    return (lo + step - 1) as! i64;
}

fn hdr_reset(h: HdrHist&) {
    for i in 0..HDR_NUM_BUCKETS { h.counts[i] = 0; }
    h.total = 0;
    h.min_ns = 9223372036854775807;
    h.max_ns = 0;
    h.sat_drops = 0;
}

fn hdr_record(h: HdrHist&, val_ns: i64) {
    let v = if val_ns < 0 { 0 } else { val_ns };
    let bi = hdr_bucket_idx(v);
    if h.counts[bi] < 4294967295 {
        h.counts[bi] += 1;
        h.total += 1;
    } else {
        h.sat_drops += 1;
    }
    if v < h.min_ns { h.min_ns = v; }
    if v > h.max_ns { h.max_ns = v; }
}

// Lossless saturating monoid merge across workers (`dst.total == sum(dst.counts)` preserved even on u32::MAX sat!).
fn hdr_merge(dst: HdrHist&, src: const HdrHist&) {
    if src.total == 0 && src.sat_drops == 0 { return; }
    let src_drops = src.sat_drops; // Snapshot before loop so self-alias `hdr_merge(h, h)` never double-counts sat_drops!
    let src_min = src.min_ns;
    let src_max = src.max_ns;
    for i in 0..HDR_NUM_BUCKETS {
        let s = src.counts[i] as u64;
        if s == 0 { continue; }
        let cur = dst.counts[i] as u64;
        let room = 4294967295 - cur;
        if s <= room {
            dst.counts[i] = (cur + s) as! u32;
            dst.total += s;
        } else {
            dst.counts[i] = 4294967295;
            dst.total += room;
            dst.sat_drops += s - room;
        }
    }
    dst.sat_drops += src_drops;
    if src_min < dst.min_ns { dst.min_ns = src_min; }
    if src_max > dst.max_ns { dst.max_ns = src_max; }
}

// Gil Tene Coordinated-Omission (CO) corrected recorder for CLOSED-LOOP service times ONLY:
// whenever a stall exceeds `expected_interval_ns`, backfills omitted samples `val - interval, ...`.
// WARNING: NEVER pass open-loop sojourn (`done_ns - exp_ns`) here (causes quadratic O(N^2) double-CO);
// use `DualHdr` + `hdr_record_open_loop` for open-loop schedules!
fn hdr_record_co(h: HdrHist&, val_ns: i64, expected_interval_ns: i64) {
    let v = if val_ns < 0 { 0 } else { val_ns };
    hdr_record(h, v);
    if expected_interval_ns > 0 && v > expected_interval_ns {
        var missing = v - expected_interval_ns;
        var steps: i64 = 0;
        while missing >= expected_interval_ns && steps < 1000000 {
            hdr_record(h, missing);
            missing -= expected_interval_ns;
            steps += 1;
        }
    }
}

pure fn hdr_percentile(h: const HdrHist&, p: f64) -> i64 {
    if h.total == 0 || !is_finite(p) { return 0; }
    let pc = clamp(p, 0.0, 100.0);
    if pc <= 0.0 { return h.min_ns; }
    if pc >= 100.0 { return h.max_ns; }
    let target_f = (pc / 100.0) * h.total;
    let target = max(1, ceil(target_f) as! u64);
    var acc: u64 = 0;
    for i in 0..HDR_NUM_BUCKETS {
        let c = h.counts[i] as u64;
        if c == 0 { continue; }
        acc += c;
        if acc >= target {
            let hi = if i == HDR_NUM_BUCKETS - 1 { h.max_ns } else { hdr_bucket_hi(i) };
            return clamp(hi, h.min_ns, h.max_ns);
        }
    }
    return h.max_ns;
}

pure fn hdr_p50(h: const HdrHist&) -> i64 = hdr_percentile(h, 50.0);
pure fn hdr_p95(h: const HdrHist&) -> i64 = hdr_percentile(h, 95.0);
pure fn hdr_p99(h: const HdrHist&) -> i64 = hdr_percentile(h, 99.0);
pure fn hdr_p999(h: const HdrHist&) -> i64 = hdr_percentile(h, 99.9);
pure fn hdr_p9999(h: const HdrHist&) -> i64 = hdr_percentile(h, 99.99);

pure fn hdr_bucket_mid_clamped(h: const HdrHist&, idx: i64) -> f64 {
    let raw_lo = hdr_bucket_val(idx);
    let raw_hi = if idx == HDR_NUM_BUCKETS - 1 { h.max_ns } else { hdr_bucket_hi(idx) };
    let lo = max(h.min_ns, raw_lo);
    let hi = min(h.max_ns, raw_hi);
    if lo >= hi { return hi; }
    // `lo + 0.5 * (hi - lo)` avoids signed `i64` `(lo + hi)` overflow for latencies > i64::MAX / 2!
    return lo + 0.5 * (hi - lo);
}

pure fn hdr_mean_ns(h: const HdrHist&) -> f64 {
    if h.total == 0 { return 0.0; }
    var sum: f64 = 0.0;
    for i in 0..HDR_NUM_BUCKETS {
        let c = h.counts[i];
        if c == 0 { continue; }
        sum += hdr_bucket_mid_clamped(h, i) * c;
    }
    return sum / h.total;
}

// Bessel-corrected sample standard deviation (`N - 1` denominator; 0.0 when `total < 2`).
pure fn hdr_stddev_ns(h: const HdrHist&) -> f64 {
    if h.total < 2 { return 0.0; }
    let mu = hdr_mean_ns(h);
    var m2: f64 = 0.0;
    for i in 0..HDR_NUM_BUCKETS {
        let c = h.counts[i];
        if c == 0 { continue; }
        let d = hdr_bucket_mid_clamped(h, i) - mu;
        m2 += d * d * c;
    }
    let denom = (h.total - 1) as f64;
    return if m2 > 0.0 && denom > 0.0 { sqrt(m2 / denom) } else { 0.0 };
}

// Zero-alloc two-sample Kolmogorov-Smirnov statistic `sup |F_a(x) - F_b(x)|` in `[0.0, 1.0]`.
// Catches equal-mean bimodal timing mixtures where Welch |t| == 0.000!
pure fn hdr_ks(a: const HdrHist&, b: const HdrHist&) -> f64 {
    if a.total == 0 || b.total == 0 { return 0.0; }
    let inv_a = 1.0 / (a.total as f64);
    let inv_b = 1.0 / (b.total as f64);
    var ca:    u64 = 0;
    var cb:    u64 = 0;
    var max_d: f64 = 0.0;
    for i in 0..HDR_NUM_BUCKETS {
        ca += a.counts[i];
        cb += b.counts[i];
        let diff = ca * inv_a - cb * inv_b;
        let ad = if diff < 0.0 { -diff } else { diff };
        if ad > max_d { max_d = ad; }
    }
    return max_d;
}

// Closed-form K-way fan-out tail predictor: `P(max_{1..K} X_i <= x) = F(x)^K` -> invert `p^(1/K)`.
pure fn hdr_fanout_percentile(h: const HdrHist&, fanout_k: i64, p: f64) -> i64 {
    if h.total == 0 || fanout_k <= 0 || !is_finite(p) || p <= 0.0 { return 0; }
    if fanout_k == 1 { return hdr_percentile(h, p); }
    let p_single = pow(clamp(p, 0.0, 100.0) / 100.0, 1.0 / fanout_k) * 100.0;
    return hdr_percentile(h, p_single);
}

// `54A-PROF-HDR-PACER-CO-FIX`: Dual raw service-time + open-loop CO sojourn histogram (`<= 16 KiB` L1d-safe).
// Structurally eliminates quadratic double-CO inflation by recording each open-loop arrival ONCE in `raw` and ONCE in `co`!
struct DualHdr {
    raw:              HdrHist = HdrHist {},
    co:               HdrHist = HdrHist {},
    dropped_arrivals: u64     = 0,
}
#assert sizeof<DualHdr> <= 16384;

fn dual_hdr_reset(d: DualHdr&) {
    hdr_reset(d.raw);
    hdr_reset(d.co);
    d.dropped_arrivals = 0;
}

fn dual_hdr_merge(dst: DualHdr&, src: const DualHdr&) {
    hdr_merge(dst.raw, src.raw);
    hdr_merge(dst.co, src.co);
    dst.dropped_arrivals += src.dropped_arrivals;
}

// Canonical open-loop recorder: `raw` captures service time (`done - start`), `co` captures full open-loop
// sojourn (`done - min(start, scheduled)`). Never backfills synthetic samples onto sojourn times!
fn hdr_record_open_loop(d: DualHdr&, scheduled_ns: i64, start_ns: i64, done_ns: i64) {
    let raw_ns = max(1, done_ns - start_ns);
    let sojourn_ns = max(1, done_ns - min(start_ns, scheduled_ns));
    hdr_record(d.raw, raw_ns);
    hdr_record(d.co, sojourn_ns);
}

// CI SLA Threshold Gate (`prof::hdr_check_sla`) — fail-closed on empty hist or invalid limits!
const SLA_OK:        u8 = 0;
const SLA_BAD_INPUT: u8 = 1;
const SLA_EMPTY:     u8 = 2;
const SLA_P50_FAIL:  u8 = 4;
const SLA_P95_FAIL:  u8 = 8;
const SLA_P99_FAIL:  u8 = 16;
const SLA_P999_FAIL: u8 = 32;
const SLA_MAX_FAIL:  u8 = 64;
const SLA_MEAN_FAIL: u8 = 128;

struct SlaLimits {
    max_p50_ns:  i64 = 0, // 0 disables individual check; <0 fails closed with SLA_BAD_INPUT!
    max_p95_ns:  i64 = 0,
    max_p99_ns:  i64 = 0,
    max_p999_ns: i64 = 0,
    max_max_ns:  i64 = 0,
    max_mean_ns: f64 = 0.0,
}

struct SlaReport {
    passed:  bool = false,
    flags:   u8   = SLA_BAD_INPUT,
    p50_ns:  i64  = 0,
    p95_ns:  i64  = 0,
    p99_ns:  i64  = 0,
    p999_ns: i64  = 0,
    max_ns:  i64  = 0,
    mean_ns: f64  = 0.0,
}

pure fn hdr_check_sla(h: const HdrHist&, lim: SlaLimits) -> SlaReport {
    if lim.max_p50_ns < 0 || lim.max_p95_ns < 0 || lim.max_p99_ns < 0 ||
       lim.max_p999_ns < 0 || lim.max_max_ns < 0 ||
       !is_finite(lim.max_mean_ns) || lim.max_mean_ns < 0.0 {
        return SlaReport { passed: false, flags: SLA_BAD_INPUT };
    }
    if h.total == 0 {
        return SlaReport { passed: false, flags: SLA_EMPTY };
    }
    let p50 = hdr_p50(h);
    let p95 = hdr_p95(h);
    let p99 = hdr_p99(h);
    let p999 = hdr_p999(h);
    let mean = hdr_mean_ns(h);
    var flags: u8 = SLA_OK;
    if lim.max_p50_ns > 0 && p50 > lim.max_p50_ns { flags |= SLA_P50_FAIL; }
    if lim.max_p95_ns > 0 && p95 > lim.max_p95_ns { flags |= SLA_P95_FAIL; }
    if lim.max_p99_ns > 0 && p99 > lim.max_p99_ns { flags |= SLA_P99_FAIL; }
    if lim.max_p999_ns > 0 && p999 > lim.max_p999_ns { flags |= SLA_P999_FAIL; }
    if lim.max_max_ns > 0 && h.max_ns > lim.max_max_ns { flags |= SLA_MAX_FAIL; }
    if lim.max_mean_ns > 0.0 && mean > lim.max_mean_ns { flags |= SLA_MEAN_FAIL; }
    return SlaReport {
        passed:  flags == SLA_OK,
        flags:   flags,
        p50_ns:  p50,
        p95_ns:  p95,
        p99_ns:  p99,
        p999_ns: p999,
        max_ns:  h.max_ns,
        mean_ns: mean,
    };
}

// Gil Tene HdrHistogram `.hgrm` logarithmic spectrum exporter (`unit_scale = 1000.0` -> us, `1.0` -> ns).
// Returns false fail-closed on empty histogram or invalid `unit_scale`.
fn hdr_format_hgrm(out: u8[>..]&, h: const HdrHist&, unit_scale: f64 = 1000.0) -> bool {
    if h.total == 0 || !is_finite(unit_scale) || !(unit_scale > 0.0) || !is_finite(h.max_ns / unit_scale) {
        return false;
    }
    let pcts: f64[18] = [
        0.0, 10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0,
        95.0, 97.5, 99.0, 99.5, 99.9, 99.95, 99.99, 100.0,
    ];
    format(out, "       Value     Percentile TotalCount 1/(1-Percentile)\n\n");
    for pi in 0..pcts.len {
        let p = pcts[pi];
        let v_scaled = hdr_percentile(h, p) / unit_scale;
        let frac = p / 100.0;
        let cnt = if p <= 0.0 {
            1 as u64
        } else if p >= 100.0 {
            h.total
        } else {
            max(1, ceil(frac * h.total) as! u64)
        };
        format(out, v_scaled, " ", frac, " ", cnt, " ");
        if p >= 100.0 {
            format(out, "Infinity\n");
        } else {
            format(out, 1.0 / (1.0 - frac), "\n");
        }
    }
    let mu = hdr_mean_ns(h) / unit_scale;
    let sd = hdr_stddev_ns(h) / unit_scale;
    let mx = h.max_ns / unit_scale;
    format(out, "#[Mean    = ", mu, ", StdDeviation   = ", sd, "]\n");
    format(out, "#[Max     = ", mx, ", Total count    = ", h.total, ", SatDrops = ", h.sat_drops, "]\n");
    return true;
}

// Open-loop arrival-schedule pacer (`expected_ns = start_ns + seq * interval_ns`),
// decoupling intended arrival times from server stalls so tail latency is measured honestly!
struct OpenLoopPacer {
    start_ns:    i64 = 0,
    interval_ns: i64 = 1000,
    seq:         i64 = 0,
}

fn pacer_init(target_tps: f64, now_ns: i64 = 0) -> OpenLoopPacer {
    let t0 = if now_ns > 0 { now_ns } else { clock_ns() };
    let iv = if is_finite(target_tps) && target_tps > 0.0 {
        let iv_f = min(3600000000000.0, 1000000000.0 / target_tps);
        max(1, iv_f as! i64)
    } else {
        1000
    };
    return OpenLoopPacer { start_ns: t0, interval_ns: iv, seq: 0 };
}

fn pacer_next_expected_ns(p: OpenLoopPacer&) -> i64 {
    let exp = p.start_ns + p.seq * p.interval_ns;
    p.seq += 1;
    return exp;
}

// `54A-PROF-HDR-PACER-CO-FIX`: Exact Closed-Form Piecewise-Linear Citardauq StagePacer (`Constant` & `Poisson`).
// Solves `int_{t0}^{t1} r(t) dt = E` (`E = 1` constant, `E = -ln(U)` Poisson) across arbitrary ramp-up, plateau,
// ramp-down, and `0 -> 0` pause segments with ZERO catastrophic cancellation, ZERO NaN, and unbounded CO default!
enum ArrivalMode {
    Constant,
    Poisson,
}

struct StageSeg {
    duration_s: f64 = 0.0,
    start_rps:  f64 = 0.0,
    end_rps:    f64 = 0.0,
}

const STAGE_PACER_MAX_SEGS: i64 = 16;

struct StagePacer {
    segs:             StageSeg[16] = [StageSeg {}; 16],
    n_segs:           i64          = 0,
    cur_seg:          i64          = 0,
    mode:             ArrivalMode  = ArrivalMode.Constant,
    start_ns:         i64          = 0,
    seg_start_s:      f64          = 0.0,
    t_in_seg:         f64          = 0.0,
    rng_state:        u64          = 0x9E3779B97F4A7C15,
    max_backlog_ns:   i64          = 0, // 0 = unbounded CO default (never silently caps stalls!)
    dropped_arrivals: u64          = 0,
    total_scheduled:  u64          = 0,
    valid:            bool         = false,
    done:             bool         = true,
}

fn stage_pacer_init(segs: const StageSeg[:], mode: ArrivalMode = ArrivalMode.Constant,
                    start_ns: i64 = 0, seed: u64 = 0x54A9ACE1,
                    max_backlog_ns: i64 = 0) -> StagePacer {
    if segs.len <= 0 || segs.len > STAGE_PACER_MAX_SEGS || start_ns < 0 || max_backlog_ns < 0 {
        return StagePacer { valid: false, done: true };
    }
    let t0 = if start_ns > 0 { start_ns } else { clock_ns() };
    var p = StagePacer {
        n_segs:         segs.len,
        mode:           mode,
        start_ns:       t0,
        rng_state:      if seed != 0 { seed } else { 0x9E3779B97F4A7C15 },
        max_backlog_ns: max_backlog_ns,
        valid:          true,
        done:           false,
    };
    var total_dur_s: f64 = 0.0;
    for i in 0..segs.len {
        let sg = segs[i];
        // Bound `duration_s >= 1e-9` (1 ns) & `rps <= 1e9` (1 req/ns) so `r^2`/`slope` never overflow and `dt` never ULP-stagnates!
        if !is_finite(sg.duration_s) || !(sg.duration_s >= 1e-9) ||
           !is_finite(sg.start_rps) || sg.start_rps < 0.0 || sg.start_rps > 1e9 ||
           !is_finite(sg.end_rps) || sg.end_rps < 0.0 || sg.end_rps > 1e9 {
            return StagePacer { valid: false, done: true };
        }
        total_dur_s += sg.duration_s;
        p.segs[i] = sg;
    }
    // Bound total schedule <= 8,000,000 s (~92.5 days, `<= 8e15 ns < 2^53` exact) and prevent `start_ns + total_ns` i64 overflow!
    let rem_ns = 9223372036854775807 - t0;
    if !is_finite(total_dur_s) || total_dur_s > 8000000.0 || rem_ns <= 0 || (ceil(total_dur_s * 1e9) as! i64) > rem_ns {
        return StagePacer { valid: false, done: true };
    }
    return p;
}

// Advances the pacer by one arrival (`E = 1` or `E = -ln(U)`).
// Returns `(scheduled_ns, true)` while within the schedule, or `(0, false)` when exhausted/invalid.
fn stage_pacer_next_ns(p: StagePacer&, now_ns: i64 = 0) -> i64, bool {
    if !p.valid || p.done { return 0, false; }
    loop {
        var rem: f64 = 1.0;
        if p.mode == ArrivalMode.Poisson {
            p.rng_state += 0x9E3779B97F4A7C15;
            let bits = mix64(p.rng_state);
            let u_raw = ((bits >> 11) as f64) * (1.0 / 9007199254740992.0);
            let u = clamp(u_raw, 1e-12, 0.999999999999);
            rem = clamp(-log(u), 1e-6, 16.0);
        }
        var found = false;
        var sched_ns: i64 = 0;
        while p.cur_seg < p.n_segs {
            let sg = p.segs[p.cur_seg];
            let dur = sg.duration_s;
            let rem_t = dur - p.t_in_seg;
            if !(rem_t > 0.0) {
                p.seg_start_s += dur;
                p.cur_seg += 1;
                p.t_in_seg = 0.0;
                continue;
            }
            let slope = (sg.end_rps - sg.start_rps) / dur;
            let r = max(0.0, sg.start_rps + slope * p.t_in_seg);
            let area = 0.5 * (r + sg.end_rps) * rem_t;
            if !(area > 0.0) || area < rem {
                if area > 0.0 { rem -= area; }
                p.seg_start_s += dur;
                p.cur_seg += 1;
                p.t_in_seg = 0.0;
                continue;
            }
            // Citardauq root: `dt = 2*rem / (r + sqrt(max(0, r^2 + 2*slope*rem)))` (0 NaN, 0 cancellation!).
            let disc = max(0.0, r * r + 2.0 * slope * rem);
            let denom = r + sqrt(disc);
            let dt = if denom > 0.0 { clamp((2.0 * rem) / denom, 0.0, rem_t) } else { rem_t };
            p.t_in_seg = min(dur, p.t_in_seg + dt);
            let total_s = p.seg_start_s + p.t_in_seg;
            sched_ns = p.start_ns + ((total_s * 1e9) as! i64);
            found = true;
            break;
        }
        if !found {
            p.done = true;
            return 0, false;
        }
        if p.max_backlog_ns > 0 && now_ns > 0 && now_ns - sched_ns > p.max_backlog_ns {
            p.dropped_arrivals += 1;
            continue;
        }
        p.total_scheduled += 1;
        return sched_ns, true;
    }
}

// Reads `/proc/self/status` context switches AND `/proc/self/schedstat` (`cpu_time_ns`,
// `runq_wait_ns`, `timeslices` — 1,932x SNR on Zen 2!) on Linux (graceful zeros on non-Linux).
struct ProcSchedStats {
    vol_csw:      i64  = 0,
    invol_csw:    i64  = 0,
    cpu_time_ns:  i64  = 0,
    runq_wait_ns: i64  = 0,
    timeslices:   i64  = 0,
    schedstat_ok: bool = false,
    ok:           bool = false,
}

fn parse_proc_status_i64(buf: const u8[:], key: const u8[:]) -> i64, bool {
    let pos = find_bytes(buf, key);
    if pos < 0 { return 0, false; }
    var i = pos + key.len;
    while i < buf.len && (buf[i] == ' ' || buf[i] == '\t') { i += 1; }
    let s = i;
    while i < buf.len && buf[i] >= '0' && buf[i] <= '9' { i += 1; }
    if i <= s { return 0, false; }
    return parse_int(buf[s..i]);
}

pure fn parse_schedstat_3i64(buf: const u8[:]) -> i64, i64, i64, bool {
    var vals: i64[3] = [0, 0, 0];
    var vi:   i64    = 0;
    var i:    i64    = 0;
    while i < buf.len && vi < 3 {
        while i < buf.len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\n' || buf[i] == '\r') { i += 1; }
        let s = i;
        while i < buf.len && buf[i] >= '0' && buf[i] <= '9' { i += 1; }
        if i <= s { break; }
        let v, ok = parse_int(buf[s..i]);
        if !ok { return 0, 0, 0, false; }
        vals[vi] = v;
        vi += 1;
    }
    return vals[0], vals[1], vals[2], vi == 3;
}

fn proc_sched_stats() -> ProcSchedStats {
    if TARGET_OS != "linux" { return ProcSchedStats {}; }
    var out = ProcSchedStats {};
    var buf: u8[>..] = [];
    if read_file("/proc/self/status", buf) {
        let v, okv = parse_proc_status_i64(buf[..], "voluntary_ctxt_switches:");
        let iv, okiv = parse_proc_status_i64(buf[..], "nonvoluntary_ctxt_switches:");
        out.vol_csw = v;
        out.invol_csw = iv;
        out.ok = okv || okiv;
    }
    buf.clear();
    if read_file("/proc/self/schedstat", buf) {
        let ct, rw, ts, oks = parse_schedstat_3i64(buf[..]);
        if oks {
            out.cpu_time_ns = ct;
            out.runq_wait_ns = rw;
            out.timeslices = ts;
            out.schedstat_ok = true;
            out.ok = true;
        }
    }
    return out;
}

pure fn proc_sched_delta(a: const ProcSchedStats&, b: const ProcSchedStats&) -> ProcSchedStats {
    return ProcSchedStats {
        vol_csw:      if b.vol_csw >= a.vol_csw { b.vol_csw - a.vol_csw } else { 0 },
        invol_csw:    if b.invol_csw >= a.invol_csw { b.invol_csw - a.invol_csw } else { 0 },
        cpu_time_ns:  if b.cpu_time_ns >= a.cpu_time_ns { b.cpu_time_ns - a.cpu_time_ns } else { 0 },
        runq_wait_ns: if b.runq_wait_ns >= a.runq_wait_ns { b.runq_wait_ns - a.runq_wait_ns } else { 0 },
        timeslices:   if b.timeslices >= a.timeslices { b.timeslices - a.timeslices } else { 0 },
        schedstat_ok: a.schedstat_ok && b.schedstat_ok,
        ok:           a.ok && b.ok,
    };
}

pure fn runq_sat_pct(d: const ProcSchedStats&, wall_ns: i64) -> f64 {
    if !d.schedstat_ok || wall_ns <= 0 { return 0.0; }
    return ((d.runq_wait_ns as f64) / wall_ns) * 100.0;
}

// Coarse 0%-hot-tax on-CPU ratio using `proc_cpu_ticks` (10 ms ticks; NEVER `CLOCK_THREAD_CPUTIME_ID`!).
pure fn on_cpu_ratio(c0: const CpuTicks&, c1: const CpuTicks&, wall_ns: i64) -> f64 {
    if !c0.ok || !c1.ok || wall_ns <= 0 { return 0.0; }
    let du = if c1.utime >= c0.utime { c1.utime - c0.utime } else { 0 };
    let ds = if c1.stime >= c0.stime { c1.stime - c0.stime } else { 0 };
    let cpu_ns = ((du + ds) as f64) * 10000000.0; // 1 tick = 10 ms = 1e7 ns
    return clamp(cpu_ns / wall_ns, 0.0, 1024.0);
}

// `53C-BENCH-REAVAL-RIVALS`: Unprivileged Host & Container Environment Audit (`prof::env_audit`).
// Checks Linux PSI (`/proc/pressure/{cpu,io,memory}`), cgroup CFS throttling (`/sys/fs/cgroup/cpu.stat`),
// clocksource (`xen`/`hpet` alarm), scaling governor (`powersave` alarm), & vDSO `clock_ns()` cost (`>100 ns` alarm).
const ENV_HYGIENE_PSI_CONTENDED:   u8 = 1;
const ENV_HYGIENE_CGROUP_THROTTLE: u8 = 2;
const ENV_HYGIENE_SLOW_CLOCKSRC:   u8 = 4;
const ENV_HYGIENE_SLOW_CLOCK_NS:   u8 = 8;
const ENV_HYGIENE_POWERSAVE_GOV:   u8 = 16;

struct EnvAudit {
    psi_cpu_avg10:     f64  = 0.0,
    psi_io_avg10:      f64  = 0.0,
    psi_mem_avg10:     f64  = 0.0,
    cgroup_throttled:  i64  = 0,
    cgroup_throt_usec: i64  = 0,
    clock_cost_ns:     f64  = 0.0,
    slow_clocksource:  bool = false,
    powersave_gov:     bool = false,
    hygiene_flags:     u8   = 0,
    clean:             bool = true,
}

fn parse_psi_avg10(path: const u8[:]) -> f64 {
    var buf: u8[>..] = [];
    if !read_file(path, buf) { return 0.0; }
    let p = find_bytes(buf[..], "avg10=");
    if p < 0 { return 0.0; }
    let s = p + 6;
    var e = s;
    while e < buf.len && ((buf[e] >= '0' && buf[e] <= '9') || buf[e] == '.') { e += 1; }
    if e <= s { return 0.0; }
    let v, ok = parse_flt(buf[s..e]);
    return if ok && is_finite(v) && v >= 0.0 { v } else { 0.0 };
}

fn parse_kv_i64_line(buf: const u8[:], key: const u8[:]) -> i64 {
    let p = find_bytes(buf, key);
    if p < 0 { return 0; }
    var i = p + key.len;
    while i < buf.len && (buf[i] == ' ' || buf[i] == '\t') { i += 1; }
    let s = i;
    while i < buf.len && buf[i] >= '0' && buf[i] <= '9' { i += 1; }
    if i <= s { return 0; }
    let v, ok = parse_int(buf[s..i]);
    return if ok && v >= 0 { v } else { 0 };
}

fn env_audit() -> EnvAudit {
    var ea = EnvAudit {};
    // 1. Cross-OS vDSO `clock_ns()` cost probe (1024 calls, <0.2 ms; >100 ns = slow non-vDSO/syscall clock!).
    let t0 = clock_ns();
    var sink: i64 = 0;
    for _ in 0..1024 { sink ^= clock_ns(); }
    let dt = clock_ns() - t0;
    black_box(sink);
    ea.clock_cost_ns = if dt > 0 { dt / 1024.0 } else { 0.0 };
    if ea.clock_cost_ns > 100.0 { ea.hygiene_flags |= ENV_HYGIENE_SLOW_CLOCK_NS; }

    if TARGET_OS == "linux" {
        ea.psi_cpu_avg10 = parse_psi_avg10("/proc/pressure/cpu");
        ea.psi_io_avg10 = parse_psi_avg10("/proc/pressure/io");
        ea.psi_mem_avg10 = parse_psi_avg10("/proc/pressure/memory");
        if ea.psi_cpu_avg10 > 2.0 || ea.psi_io_avg10 > 5.0 || ea.psi_mem_avg10 > 2.0 {
            ea.hygiene_flags |= ENV_HYGIENE_PSI_CONTENDED;
        }
        var cstat: u8[>..] = [];
        if read_file("/sys/fs/cgroup/cpu.stat", cstat) {
            ea.cgroup_throttled = parse_kv_i64_line(cstat[..], "nr_throttled");
            ea.cgroup_throt_usec = parse_kv_i64_line(cstat[..], "throttled_usec");
            if ea.cgroup_throttled > 0 { ea.hygiene_flags |= ENV_HYGIENE_CGROUP_THROTTLE; }
        }
        var cs: u8[>..] = [];
        if read_file("/sys/devices/system/clocksource/clocksource0/current_clocksource", cs) {
            let ct = trim(cs[..]);
            if ct.len > 0 && ct != "tsc" && ct != "hyperv_tsc_page" && ct != "kvm-clock" && ct != "arch_sys_counter" {
                ea.slow_clocksource = true;
                ea.hygiene_flags |= ENV_HYGIENE_SLOW_CLOCKSRC;
            }
        }
        var gov: u8[>..] = [];
        if read_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", gov) {
            if trim(gov[..]) == "powersave" {
                ea.powersave_gov = true;
                ea.hygiene_flags |= ENV_HYGIENE_POWERSAVE_GOV;
            }
        }
    }
    ea.clean = ea.hygiene_flags == 0;
    return ea;
}

// Storage & io_uring amplification report (`write_amp`, `read_amp`, `space_amp`, `bytes/fsync`, `sqes/syscall`).
struct IoAmpReport {
    write_amp:        f64 = 0.0,
    read_amp:         f64 = 0.0,
    space_amp:        f64 = 0.0,
    bytes_per_fsync:  f64 = 0.0,
    sqes_per_syscall: f64 = 0.0,
}

pure fn io_amp_report(logical_bytes: i64, write_bytes: i64, fsyncs: i64,
                      sqes: i64 = 0, syscalls: i64 = 0,
                      read_bytes: i64 = 0, disk_bytes: i64 = 0) -> IoAmpReport {
    let wa = if logical_bytes > 0 { (write_bytes as f64) / logical_bytes } else { 0.0 };
    let ra = if logical_bytes > 0 && read_bytes > 0 { (read_bytes as f64) / logical_bytes } else { 0.0 };
    let sa = if logical_bytes > 0 && disk_bytes > 0 { (disk_bytes as f64) / logical_bytes } else { 0.0 };
    let bpf = if fsyncs > 0 { (write_bytes as f64) / fsyncs } else { 0.0 };
    let sps = if syscalls > 0 { (sqes as f64) / syscalls } else { 0.0 };
    return IoAmpReport {
        write_amp:       wa, read_amp: ra, space_amp: sa,
        bytes_per_fsync: bpf, sqes_per_syscall: sps,
    };
}

// ============================================================================
// 53C-CROSS-PILLAR-TRANSPLANTS (T5): Paired Anti-Noise `--confirm-rounds 3/5/9`
// + `IdleGate` + `effective_cores` / `parallel_batches` Verification.
// ============================================================================
struct IdleGateCfg {
    max_load_per_cpu: f64 = 0.75,
    max_runq_sat_pct: f64 = 5.0,
    max_jitter_ratio: f64 = 2.0,
    max_wait_ms:      i64 = 2000,
    poll_ms:          i64 = 50,
}

struct IdleGateResult {
    quiet:        bool = true,
    load_1m:      f64  = 0.0,
    runq_sat_pct: f64  = 0.0,
    jitter_ratio: f64  = 1.0,
    waits:        i64  = 0,
}

fn read_linux_load1m() -> f64, bool {
    if TARGET_OS != "linux" { return 0.0, false; }
    var buf: u8[>..] = [];
    if !read_file("/proc/loadavg", buf) { return 0.0, false; }
    var i: i64 = 0;
    while i < buf.len && buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\n' { i += 1; }
    if i <= 0 { return 0.0, false; }
    return parse_flt(buf[..i]);
}

fn idle_gate_check(cfg: IdleGateCfg = IdleGateCfg {}) -> IdleGateResult {
    let wait_ms = if cfg.max_wait_ms <= 0 { 0 } else if cfg.max_wait_ms > 600000 { 600000 } else { cfg.max_wait_ms };
    let deadline = clock_ns() + wait_ms * 1000000;
    let mc = metal_caps();
    let eff_cpus: f64 = if mc.vcpus > 0 { mc.vcpus } else { 1.0 };
    var waits: i64 = 0;
    var res = IdleGateResult {};
    loop {
        let s0 = proc_sched_stats();
        // Cross-OS 8-slice spin jitter probe (`black_box`-anchored so `-O3` never folds it,
        // and 4096 iters so each slice clears 100 ns Win32 QPC tick quantization).
        var min_dt: i64 = 9223372036854775807;
        var max_dt: i64 = 0;
        let t_all0 = clock_ns();
        for _ in 0..8 {
            let t0 = clock_ns();
            var acc: u64 = black_box(0x9e3779b97f4a7c15);
            for _ in 0..4096 { acc = (acc ^ (acc >> 13)) * 0xbf58476d1ce4e5b9; }
            let _ = black_box(acc);
            let dt = clock_ns() - t0;
            if dt > 0 && dt < min_dt { min_dt = dt; }
            if dt > max_dt { max_dt = dt; }
        }
        let wall = clock_ns() - t_all0;
        let s1 = proc_sched_stats();
        let sd = proc_sched_delta(s0, s1);
        let rq = runq_sat_pct(sd, wall);
        let l1, has_l1 = read_linux_load1m();
        let jr = if max_dt > 0 && min_dt > 0 && min_dt < 9223372036854775807 { (max_dt as f64) / min_dt } else { 1.0 };
        let load_ok = !has_l1 || (l1 / eff_cpus) <= cfg.max_load_per_cpu;
        let rq_ok = !sd.schedstat_ok || rq <= cfg.max_runq_sat_pct;
        let j_ok = jr <= cfg.max_jitter_ratio;
        res = IdleGateResult {
            quiet:        load_ok && rq_ok && j_ok,
            load_1m:      l1,
            runq_sat_pct: rq,
            jitter_ratio: jr,
            waits:        waits,
        };
        if res.quiet || clock_ns() >= deadline { break; }
        sleep_ms(if cfg.poll_ms > 0 { cfg.poll_ms } else { 25 });
        waits += 1;
    }
    return res;
}

fn parse_confirm_rounds(av: const (const u8[:])[:], default_rounds: i64 = 3) -> i64 {
    var out = default_rounds;
    var val: u8[>..] = [];
    var i:   i64     = 0;
    while i < av.len {
        if match_cli_opt(av, i, "--confirm-rounds", val) {
            let n, ok = parse_int(val[..]);
            if ok && n >= 1 {
                if n <= 3 { out = 3; }
                else if n <= 5 { out = 5; }
                else { out = 9; }
            }
            continue;
        }
        i += 1;
    }
    return out;
}

struct PairedConfirmCfg {
    confirm_rounds:       i64  = 3,
    max_regress_pct:      f64  = 3.0,
    use_idle_gate:        bool = false,
    min_effective_cores:  f64  = 0.0,
    min_parallel_batches: i64  = 0,
}

struct PairedConfirmResult {
    rounds:           i64  = 0,
    base_med_ns:      f64  = 0.0,
    cand_med_ns:      f64  = 0.0,
    median_ratio:     f64  = 1.0,
    cand_wins:        i64  = 0,
    base_wins:        i64  = 0,
    confirmed:        bool = false,
    regressed:        bool = false,
    effective_cores:  f64  = 0.0,
    parallel_batches: i64  = 0,
    idle_ok:          bool = true,
}

// Trailing block `F(is_cand: bool)` runs baseline when `false` and candidate when `true`.
fn paired_confirm<F>(cfg: PairedConfirmCfg = PairedConfirmCfg {},
                     parallel_batches: i64 = 0) -> PairedConfirmResult {
    var res = PairedConfirmResult { parallel_batches: parallel_batches };
    if cfg.use_idle_gate {
        let ig = idle_gate_check();
        res.idle_ok = ig.quiet;
    }
    var n_rounds = cfg.confirm_rounds;
    if n_rounds < 1 { n_rounds = 3; }
    if n_rounds > 15 { n_rounds = 15; }
    res.rounds = n_rounds;
    // Warmup both arms once before interleaved AB/BA measurement.
    F(false);
    F(true);
    var base_ns: f64[15] = [0.0; 15];
    var cand_ns: f64[15] = [0.0; 15];
    var ratios:  f64[15] = [1.0; 15];
    let my_pid = pid();
    // Sample process CPU ticks (`10 ms` OS jiffies) across the candidate arm to avoid slow-baseline dilution.
    var cand_ticks:   i64 = 0;
    var cand_wall_ns: i64 = 0;
    var ticks_ok = true;
    for r in 0..n_rounds {
        var tb: i64 = 0;
        var tc: i64 = 0;
        if (r & 1) == 0 {
            let t0 = clock_ns(); F(false); tb = clock_ns() - t0;
            let c0 = proc_cpu_ticks(my_pid);
            let t1 = clock_ns(); F(true); tc = clock_ns() - t1;
            let c1 = proc_cpu_ticks(my_pid);
            if c0.ok && c1.ok && (c1.utime + c1.stime) >= (c0.utime + c0.stime) {
                cand_ticks += (c1.utime + c1.stime) - (c0.utime + c0.stime);
                cand_wall_ns += tc;
            } else { ticks_ok = false; }
        } else {
            let c0 = proc_cpu_ticks(my_pid);
            let t1 = clock_ns(); F(true); tc = clock_ns() - t1;
            let c1 = proc_cpu_ticks(my_pid);
            if c0.ok && c1.ok && (c1.utime + c1.stime) >= (c0.utime + c0.stime) {
                cand_ticks += (c1.utime + c1.stime) - (c0.utime + c0.stime);
                cand_wall_ns += tc;
            } else { ticks_ok = false; }
            let t0 = clock_ns(); F(false); tb = clock_ns() - t0;
        }
        let bf = if tb > 0 { tb as f64 } else { 1.0 };
        let cf = if tc > 0 { tc as f64 } else { 1.0 };
        base_ns[r] = bf;
        cand_ns[r] = cf;
        ratios[r] = cf / bf;
        if cf < bf { res.cand_wins += 1; } else if bf < cf { res.base_wins += 1; }
    }
    if ticks_ok && cand_wall_ns > 0 && cand_ticks >= 0 {
        res.effective_cores = (cand_ticks * 0.01) / (cand_wall_ns / 1e9);
    }
    // Insertion sort all 3 fixed arrays (0 heap allocs) to extract medians.
    for i in 1..n_rounds {
        let vb = base_ns[i]; var jb = i;
        while jb > 0 && base_ns[jb - 1] > vb { base_ns[jb] = base_ns[jb - 1]; jb -= 1; }
        base_ns[jb] = vb;
        let vc = cand_ns[i]; var jc = i;
        while jc > 0 && cand_ns[jc - 1] > vc { cand_ns[jc] = cand_ns[jc - 1]; jc -= 1; }
        cand_ns[jc] = vc;
        let vr = ratios[i]; var jr = i;
        while jr > 0 && ratios[jr - 1] > vr { ratios[jr] = ratios[jr - 1]; jr -= 1; }
        ratios[jr] = vr;
    }
    let mid = n_rounds >> 1;
    res.base_med_ns = base_ns[mid];
    res.cand_med_ns = cand_ns[mid];
    res.median_ratio = ratios[mid];
    let maj = (n_rounds >> 1) + 1;
    let valid_thresh = is_finite(cfg.max_regress_pct) && cfg.max_regress_pct >= 0.0;
    let thresh = if valid_thresh { 1.0 + (cfg.max_regress_pct / 100.0) } else { 1.0 };
    res.regressed = !valid_thresh || (res.median_ratio > thresh && res.base_wins >= maj);
    let cores_ok = cfg.min_effective_cores <= 0.0 || res.effective_cores >= cfg.min_effective_cores;
    let par_ok = cfg.min_parallel_batches <= 0 || parallel_batches >= cfg.min_parallel_batches;
    res.confirmed = valid_thresh && !res.regressed && res.idle_ok && cores_ok && par_ok;
    return res;
}
