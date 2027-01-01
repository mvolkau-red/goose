// Track 37C-Perf-2 Wave 3B: Reproducible TLA+ Model-Checker Benchmark Suite
// (`bench/tla/tla_bench.goose`).
//
// Measures interpreter (`tools/tla/tlc.goose`) and Tier-2 compiled (`tools/tla/tla2goose.goose`)
// throughput (`states_generated/sec`, `states_distinct/sec`, `wall_ms`) across representative
// Gfork formal specs with `stdlib/prof.goose` `--save-baseline` / `--baseline` regression gating.
//
// Usage:
//   goose run bench/tla/tla_bench.goose -- [--goose <exe>] [--workers N] [--iters N]
//                                          [--smoke] [--no-tier2] [--work-dir <dir>]
//                                          [--save-baseline <file>] [--baseline <file>]
import std, os, fs, proc, prof, json, gfork_mem;

fn req(cond: bool, msg: const u8[:]) {
    if !cond { abort(msg); }
}

fn json_report_counts(s: const u8[:]) -> bool, i64, i64 {
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, err = json::parse(s, doc, dec);
    if err.len > 0 { return false, 0, 0; }
    let vs, vok = json::as_string(json::member(root, "verdict"));
    let g, gok = json::as_i64(json::member(root, "states_generated"));
    let d, dok = json::as_i64(json::member(root, "states_distinct"));
    return vok && vs == "PASS" && gok && dok && g >= 0 && d > 0, g, d;
}

fn detect_goose_exe(out: u8[>..]&) {
    var tmp: u8[>..] = [];
    if env("GOOSE_EXE", tmp) && tmp.len > 0 && file_exists(tmp[..]) { out.append(tmp[..]); return; }
    tmp.clear();
    if env("GOOSE_BIN", tmp) && tmp.len > 0 && file_exists(tmp[..]) { out.append(tmp[..]); return; }
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if TARGET_OS != "windows" && file_exists("build/goose") { out.append("build/goose"); return; }
    out.append("goose");
}

fn bin_path(work_dir: const u8[:], stem: const u8[:], out: u8[>..]&) {
    out.clear();
    fs::join(out, work_dir, stem);
    if TARGET_OS == "windows" { out.append(".exe"); }
}

fn build_release(goose_exe: const u8[:], src: const u8[:], dst: const u8[:]) {
    var o: u8[>..] = [];
    var e: u8[>..] = [];
    let rc = proc::run_args([goose_exe, "build", "--release", "-o", dst, src], o, e);
    if rc != 0 {
        abort(str("tla_bench: failed to build ", src, " (rc=", rc, "): ", e[..], o[..]));
    }
}

struct TlaBenchRow {
    states_gen:  i64 = 0,
    states_dist: i64 = 0,
    min_ms:      f64 = 0.0,
    gen_per_s:   f64 = 0.0,
}

fn run_checker_iters(exe: const u8[:], extra_args: const (const u8[:])[:],
                     iters: i64, row: TlaBenchRow&) {
    var argv: (const u8[:])[>..] = [];
    argv.push(exe);
    argv.push("--format=json");
    for a in extra_args { argv.push(a); }

    var o: u8[>..] = [];
    var e: u8[>..] = [];
    var best_s: f64 = 1e30;
    var gen: i64 = 0;
    var dist: i64 = 0;
    for _ in 0..max(iters, 1) {
        o.clear();
        e.clear();
        let t0 = clock();
        let rc = proc::run_args(argv[..], o, e);
        let dt = clock() - t0;
        if rc != 0 {
            abort(str("tla_bench: checker failed (rc=", rc, ") exe=", exe, " err=", e[..], " out=", o[..]));
        }
        let ok_j, g, d = json_report_counts(o[..]);
        req(ok_j, str("tla_bench: expected PASS JSON with state counts, got: ", o[..]));
        gen = g;
        dist = d;
        if dt < best_s { best_s = dt; }
    }
    let ms = max(best_s * 1000.0, 0.001);
    row.states_gen = gen;
    row.states_dist = dist;
    row.min_ms = ms;
    row.gen_per_s = gen / max(best_s, 1e-6);
}

fn bench_spec_interp(tlc_bin: const u8[:], name: const u8[:], metric_name: const u8[:],
                     tla_path: const u8[:], cfg_path: const u8[:],
                     workers_str: const u8[:], iters: i64,
                     metrics: prof::Metric[>..]&) -> TlaBenchRow {
    var row = TlaBenchRow {};
    if workers_str.len > 0 && workers_str != "0" {
        run_checker_iters(tlc_bin, ["--workers", workers_str, tla_path, cfg_path], iters, row);
    } else {
        run_checker_iters(tlc_bin, [tla_path, cfg_path], iters, row);
    }
    print("  [interp] ", name, ": gen=", row.states_gen, " distinct=", row.states_dist,
          " min_ms=", row.min_ms, " gen/s=", row.gen_per_s);
    metrics.push(prof::Metric {
        name: metric_name,
        unit: "states/s",
        value: row.gen_per_s,
        higher_is_better: true,
    });
    return row;
}

fn bench_spec_tier2(goose_exe: const u8[:], t2g_bin: const u8[:], work_dir: const u8[:],
                    name: const u8[:], metric_name: const u8[:],
                    tla_path: const u8[:], cfg_path: const u8[:],
                    workers_str: const u8[:], iters: i64,
                    metrics: prof::Metric[>..]&) -> TlaBenchRow {
    var gen_src: u8[>..] = [];
    fs::join(gen_src, work_dir, str("tier2_", name, ".goose"));
    var o: u8[>..] = [];
    var e: u8[>..] = [];
    let rc = proc::run_args([t2g_bin, tla_path, cfg_path], o, e);
    if rc != 0 {
        abort(str("tla_bench: tla2goose failed on ", tla_path, " (rc=", rc, "): ", e[..]));
    }
    req(write_file(gen_src[..], o[..]), "tla_bench: write generated tier2 checker failed");

    var bin: u8[>..] = [];
    bin_path(work_dir, str("tier2_", name), bin);
    build_release(goose_exe, gen_src[..], bin[..]);

    var row = TlaBenchRow {};
    if workers_str.len > 0 && workers_str != "0" {
        run_checker_iters(bin[..], ["--workers", workers_str], iters, row);
    } else {
        run_checker_iters(bin[..], [], iters, row);
    }
    print("  [tier-2] ", name, ": gen=", row.states_gen, " distinct=", row.states_dist,
          " min_ms=", row.min_ms, " gen/s=", row.gen_per_s);
    metrics.push(prof::Metric {
        name: metric_name,
        unit: "states/s",
        value: row.gen_per_s,
        higher_is_better: true,
    });
    return row;
}

fn main() {
    let av = args();
    var av_c: (const u8[:])[>..] = [];
    for a in av { av_c.push(a); }
    var goose_exe: u8[>..] = [];
    var work_dir: u8[>..] = [];
    work_dir.append(".work/bench_tla");
    var workers_str: u8[>..] = [];
    workers_str.append("0");
    var iters: i64 = 3;
    var iters_set = false;
    var smoke = false;
    var heavy = false;
    var do_tier2 = true;
    var rivals_arg: u8[>..] = [];

    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--goose" && i + 1 < av.len {
            goose_exe.clear();
            goose_exe.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--work-dir" && i + 1 < av.len {
            work_dir.clear();
            work_dir.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--workers" && i + 1 < av.len {
            workers_str.clear();
            workers_str.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--rivals" && i + 1 < av.len {
            rivals_arg.clear();
            rivals_arg.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i].len > 9 && av[i][..9] == "--rivals=" {
            rivals_arg.clear();
            rivals_arg.append(av[i][9..]);
            i += 1; continue;
        }
        if av[i] == "--iters" && i + 1 < av.len {
            let n, ok = parse_int(av[i + 1]);
            if ok && n > 0 { iters = n; iters_set = true; }
            i += 2; continue;
        }
        if av[i] == "--smoke" { smoke = true; if !iters_set { iters = 1; } i += 1; continue; }
        if av[i] == "--heavy" { heavy = true; i += 1; continue; }
        if av[i] == "--no-tier2" { do_tier2 = false; i += 1; continue; }
        i += 1;
    }
    if goose_exe.len == 0 { detect_goose_exe(goose_exe); }
    req(fs::make_dirs(work_dir[..]), str("tla_bench: make_dirs failed: ", work_dir[..]));

    var base_path: u8[>..] = [];
    var save_path: u8[>..] = [];
    var max_reg: f64 = 5.0;
    prof::parse_baseline_args(av_c[..], base_path, save_path, max_reg, 5.0);

    var tlc_bin: u8[>..] = [];
    bin_path(work_dir[..], "tlc_bench", tlc_bin);
    build_release(goose_exe[..], "tools/tla/tlc.goose", tlc_bin[..]);

    var metrics: prof::Metric[>..] = [];
    print("TLA+ Benchmark Suite (workers=", workers_str[..], ", iters=", iters, ", smoke=", smoke, "):");

    let r_h2 = bench_spec_interp(tlc_bin[..], "http2_conn", "tla_interp_http2_conn_gen_s", "docs/design/http2_conn.tla", "docs/design/http2_conn.cfg", workers_str[..], iters, metrics);
    var r_aq = TlaBenchRow {};
    var r_fc = TlaBenchRow {};
    var r_io = TlaBenchRow {};
    if !smoke {
        let _ = bench_spec_interp(tlc_bin[..], "gpu_stream", "tla_interp_gpu_stream_gen_s", "docs/design/gpu_stream.tla", "docs/design/gpu_stream.cfg", workers_str[..], iters, metrics);
        r_aq = bench_spec_interp(tlc_bin[..], "addressed_queues", "tla_interp_addressed_queues_gen_s", "docs/design/addressed_queues.tla", "docs/design/addressed_queues.cfg", workers_str[..], iters, metrics);
        r_fc = bench_spec_interp(tlc_bin[..], "fourneau_conn", "tla_interp_fourneau_conn_gen_s", "docs/design/fourneau_conn.tla", "docs/design/fourneau_conn.cfg", workers_str[..], iters, metrics);
    }
    if heavy {
        r_io = bench_spec_interp(tlc_bin[..], "io_ring", "tla_interp_io_ring_gen_s", "docs/design/io_ring.tla", "docs/design/io_ring.cfg", workers_str[..], iters, metrics);
    }

    if do_tier2 {
        for m in ["vals.goose", "engine.goose", "live.goose"] {
            var mod_buf: u8[>..] = [];
            var msrc: u8[>..] = [];
            fs::join(msrc, "tools/tla", m);
            var mdst: u8[>..] = [];
            fs::join(mdst, work_dir[..], m);
            req(read_file(msrc[..], mod_buf), str("tla_bench: read failed: ", msrc[..]));
            req(write_file(mdst[..], mod_buf[..]), str("tla_bench: write failed: ", mdst[..]));
        }
        var t2g_bin: u8[>..] = [];
        bin_path(work_dir[..], "tla2goose_bench", t2g_bin);
        build_release(goose_exe[..], "tools/tla/tla2goose.goose", t2g_bin[..]);
        let t2_h2 = bench_spec_tier2(goose_exe[..], t2g_bin[..], work_dir[..], "http2_conn", "tla_tier2_http2_conn_gen_s",
                                     "docs/design/http2_conn.tla", "docs/design/http2_conn.cfg",
                                     workers_str[..], iters, metrics);
        req(t2_h2.states_dist == r_h2.states_dist, "tier2 vs interp distinct state mismatch on http2_conn");
        if !smoke {
            let t2_aq = bench_spec_tier2(goose_exe[..], t2g_bin[..], work_dir[..], "addressed_queues", "tla_tier2_addressed_queues_gen_s",
                                         "docs/design/addressed_queues.tla", "docs/design/addressed_queues.cfg",
                                         workers_str[..], iters, metrics);
            req(t2_aq.states_dist == r_aq.states_dist, "tier2 vs interp distinct state mismatch on addressed_queues");
            let t2_fc = bench_spec_tier2(goose_exe[..], t2g_bin[..], work_dir[..], "fourneau_conn", "tla_tier2_fourneau_conn_gen_s",
                                         "docs/design/fourneau_conn.tla", "docs/design/fourneau_conn.cfg",
                                         workers_str[..], iters, metrics);
            req(t2_fc.states_dist == r_fc.states_dist, "tier2 vs interp distinct state mismatch on fourneau_conn");
        }
        if heavy {
            let t2_io = bench_spec_tier2(goose_exe[..], t2g_bin[..], work_dir[..], "io_ring", "tla_tier2_io_ring_gen_s",
                                         "docs/design/io_ring.tla", "docs/design/io_ring.cfg",
                                         workers_str[..], iters, metrics);
            req(t2_io.states_dist == r_io.states_dist, "tier2 vs interp distinct state mismatch on io_ring");
        }
    }

    // `53C-BENCH-REAVAL-RIVALS`: Semantic merge (`sem_merge`) paired micro-row + optional `--rivals=tlc,warpspec,stlaplus` probe.
    {
        let base_u: gfork_mem::DeclUnit[2] = [
            gfork_mem::DeclUnit { id: 1, sig_hash: 11, body_hash: 100, expr_kind: 0, expr_imm: 1, .. },
            gfork_mem::DeclUnit { id: 2, sig_hash: 22, body_hash: 200, expr_kind: 0, expr_imm: 2, .. },
        ];
        let ours_u: gfork_mem::DeclUnit[2] = [
            gfork_mem::DeclUnit { id: 1, sig_hash: 11, body_hash: 110, expr_kind: 0, expr_imm: 10, .. },
            gfork_mem::DeclUnit { id: 2, sig_hash: 22, body_hash: 200, expr_kind: 0, expr_imm: 2, .. },
        ];
        let theirs_u: gfork_mem::DeclUnit[2] = [
            gfork_mem::DeclUnit { id: 1, sig_hash: 11, body_hash: 100, expr_kind: 0, expr_imm: 1, .. },
            gfork_mem::DeclUnit { id: 2, sig_hash: 22, body_hash: 220, expr_kind: 0, expr_imm: 20, .. },
        ];
        var mres = gfork_mem::SemMergeResult {};
        var sm_sink: i64 = 0;
        let sm_rep = prof::repeat_test(128, 16, 150, 500) {
            gfork_mem::sem_merge_3way(base_u[..], ours_u[..], theirs_u[..], mres);
            if mres.ok { sm_sink += 1; }
        };
        print("  [sem_merge] 3-way AST merge min_us=", sm_rep.min_ns / 1e3, " (sink=", sm_sink, ")");
        metrics.push(prof::Metric { name: "sem_merge_3way_us", unit: "us", value: sm_rep.min_ns / 1e3, higher_is_better: false });
    }
    if rivals_arg.len > 0 {
        // Probe installed external TLA+ rivals (`tlc` / `warpspec` / `stlaplus`) without skipping silently!
        var ro: u8[>..] = [];
        var re: u8[>..] = [];
        if find_bytes(rivals_arg[..], "tlc") >= 0 {
            let t0 = clock();
            let rc = proc::run_args(["java", "-XX:+UseParallelGC", "-cp", "tla2tools.jar", "tlc2.TLC",
                                     "-workers", "1", "-config", "docs/design/http2_conn.cfg", "docs/design/http2_conn.tla"], ro, re);
            let ms = (clock() - t0) * 1000.0;
            if rc == 0 {
                print("  [rival:tlc] wall_ms=", ms, " (gfork_interp_ms=", r_h2.min_ms, ")");
            } else {
                print("  [rival:tlc] unavailable/failed (rc=", rc, ")");
            }
        }
        if find_bytes(rivals_arg[..], "warpspec") >= 0 {
            ro.clear(); re.clear();
            let rc = proc::run_args(["warpspec", "--version"], ro, re);
            print("  [rival:warpspec] installed=", rc == 0, " out=", ro[..]);
        }
        if find_bytes(rivals_arg[..], "stlaplus") >= 0 {
            ro.clear(); re.clear();
            let rc = proc::run_args(["stlaplus", "--version"], ro, re);
            print("  [rival:stlaplus] installed=", rc == 0, " out=", ro[..]);
        }
    }

    if save_path.len > 0 {
        req(prof::save_baseline(save_path[..], metrics[..]), "save_baseline failed");
        print("Saved baseline to ", save_path[..]);
    }
    if base_path.len > 0 {
        var rpt: u8[>..] = [];
        let ok = prof::check_baseline(base_path[..], metrics[..], max_reg, rpt);
        print(rpt[..]);
        req(ok, "TLA+ benchmark regression detected");
    }
}
