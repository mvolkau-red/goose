// Pure-Goose Cross-Platform CLI Suite Benchmark & Regression Harness (`bench/cli/compare.goose`).
// Compiles all 5 Stage 32B/32C tools (`ggrep`, `gfd`, `gdu`, `gjq`, `gawk`) with
// `--release --cpu=x86-64-v3 --lto=thin`, generates deterministic local corpora, measures
// median wall time (ms), optional Linux PMU `instructions:u`, BLAKE3 stdout
// parity hash, and binary sizes across all 5 tools, and supports `stdlib/prof.goose`
// `--baseline` / `--save-baseline` / `--max-regress` CI gates on both Windows 11 and Linux/WSL2.
import std, os, fs, proc, prof, blake3;

// Parses `perf stat -x , -e instructions:u` CSV stderr (`<count>,,instructions:u,...`),
// summing across hybrid P+E cores (`cpu_core` + `cpu_atom`) when multiple rows are reported.
pure fn parse_perf_insns(err_txt: const u8[:]) -> i64 {
    var total: i64 = 0;
    var found = false;
    var pos: i64 = 0;
    while pos < err_txt.len {
        let nl = find_byte(err_txt[pos..], '\n');
        let line = if nl >= 0 { err_txt[pos..pos + nl] } else { err_txt[pos..] };
        pos = if nl >= 0 { pos + nl + 1 } else { err_txt.len };
        if find_bytes(line, "instructions") >= 0 {
            let c1 = find_byte(line, ',');
            if c1 > 0 {
                let v, ok = parse_int(trim(line[..c1]));
                if ok && v > 0 { total += v; found = true; }
            }
        }
    }
    return if found { total } else { -1 };
}

fn measure_pmu_insns(av: (const u8[:])[:]) -> i64 {
    #if TARGET_OS != "linux" { return -1; }
    var pav: (const u8[:])[>..] = ["perf", "stat", "-x", ",", "-e", "instructions:u", "--"];
    for a in av { pav.push(a); }
    let r = proc::run(pav[..]);
    if r.code != 0 && r.code != 1 { return -1; }
    return parse_perf_insns(r.err[..]);
}

// Warmup + `runs` timed trials + BLAKE3-256 stdout parity hash!
fn run_median_ms(av: (const u8[:])[:], runs: i64) -> f64, i64, i64, u8[>..] {
    var out_hash: u8[>..] = [];
    // 1 warmup + capture canonical stdout BLAKE3 parity hash.
    let w = proc::run(av);
    if w.code != 0 && w.code != 1 { return -1.0, w.code, 0, out_hash; }
    blake3::hash_hex(w.out[..], out_hash);
    var times: f64[>..] = [];
    for _ in 0..runs {
        let t0 = time_ns();
        let r = proc::run(av);
        let dt = (time_ns() - t0) / 1000000.0;
        if r.code != 0 && r.code != 1 { return -1.0, r.code, 0, out_hash; }
        times.push(dt);
    }
    sort(times[..]) { a, b => a < b };
    return times[times.len / 2], w.code, w.out.len, out_hash;
}

fn main() {
    let av = args();
    var av_c: (const u8[:])[>..] = [];
    for a in av { av_c.push(a); }
    var base_path:   u8[>..] = [];
    var save_path:   u8[>..] = [];
    var max_regress: f64     = 5.0;
    prof::parse_baseline_args(av_c[..], base_path, save_path, max_regress);
    var runs:      i64     = 5;
    var goose_bin: u8[>..] = [];
    if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
        goose_bin.clear();
        goose_bin.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
    }
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--runs" && i + 1 < av.len {
            let n, ok = parse_int(av[i + 1]);
            if ok && n > 0 { runs = n; }
            i += 2;
            continue;
        }
        if av[i] == "--goose" && i + 1 < av.len {
            goose_bin.clear();
            goose_bin.append(av[i + 1]);
            i += 2;
            continue;
        }
        i += 1;
    }

    let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    let root = fs::join(td[..], "gfork_cli_bench_native");
    let bin_dir = fs::join(root[..], "bin");
    let corp = fs::join(root[..], "corpus");
    assert(fs::make_dirs(bin_dir[..]));
    assert(fs::make_dirs(corp[..]));

    let tools: (const u8[:])[5] = ["ggrep", "gfd", "gdu", "gjq", "gawk"];
    let gb_s:  const u8[:]      = goose_bin[..];
    var gh_val: u8[>..] = [];
    let env_s = if env("GOOSE_HOME", gh_val) && gh_val.len > 0 {
        str("GOOSE_HOME=", gh_val[..])
    } else {
        let ghd = fs::join(root[..], "gh");
        let _ = fs::make_dirs(ghd[..]);
        str("GOOSE_HOME=", ghd[..])
    };

    let use_v3 = TARGET_ARCH == "x86_64";
    print("=== Building 5 Pure-Goose CLI Tools (--release ", if use_v3 { "--cpu=x86-64-v3 " } else { "" }, "--lto=thin) ===");
    for nm in tools {
        let src = str("tools/cli/", nm, ".goose");
        let dst = str(bin_dir[..], "/", nm, ext);
        let src_s: const u8[:] = src[..];
        let dst_s: const u8[:] = dst[..];
        let r = if use_v3 {
            proc::run([gb_s, "build", "--release", "--cpu=x86-64-v3", "--lto=thin", src_s, "-o", dst_s], "", env_s[..])
        } else {
            proc::run([gb_s, "build", "--release", "--lto=thin", src_s, "-o", dst_s], "", env_s[..])
        };
        if r.code != 0 {
            eprint("FAILED building ", nm, ": ", r.err[..]);
            exit(1);
        }
        let info, ok_st = stat(dst_s);
        let kib = if ok_st { info.size / 1024 } else { 0 };
        print("  built ", nm, ext, " (", kib, " KiB)");
    }

    // Generate deterministic local corpora once.
    let marker = fs::join(corp[..], ".ready_v1");
    let grep_dir = fs::join(corp[..], "grep_corpus");
    let tree_dir = fs::join(corp[..], "tree_4k");
    let ndjson_p = fs::join(corp[..], "events_25m.ndjson");
    let csv_p = fs::join(corp[..], "sales_30m.csv");

    if !file_exists(marker[..]) {
        print("Generating deterministic corpora in ", corp[..], "...");
        // 1. Grep corpus (~24 MB across 240 files)
        assert(fs::make_dirs(grep_dir[..]));
        var blob: u8[>..] = [];
        for k in 0..1600 {
            format(blob, "fn worker_step_", k, "(x: i64, y: i64) -> i64 { return (x * 31 + y) ^ 0x5A5A; }\n");
        }
        for d in 0..12 {
            let dd = fs::join(grep_dir[..], str("pkg_", d)[..]);
            assert(fs::make_dirs(dd[..]));
            for fi in 0..20 {
                let fp = fs::join(dd[..], str("mod_", fi, ".goose")[..]);
                if (d * 20 + fi) % 23 == 0 {
                    var extra: u8[>..] = [];
                    extra.append(blob[..]);
                    format(extra, "// marker err_", 1000 + d * 20 + fi, " VOPR_NEEDLE_77 ok\n");
                    let _ = write_file(fp[..], extra[..]);
                } else {
                    let _ = write_file(fp[..], blob[..]);
                }
            }
        }
        // 2. Directory tree (4,000 files across 100 dirs for gfd / gdu)
        assert(fs::make_dirs(tree_dir[..]));
        let exts: (const u8[:])[5] = [".goose", ".txt", ".json", ".md", ".c"];
        var p2k: u8[>..] = [];
        p2k.resize(2048, 'x');
        for a in 0..10 {
            for b in 0..10 {
                let db = fs::join(tree_dir[..], str("m", a, "/s", b)[..]);
                assert(fs::make_dirs(db[..]));
                for c in 0..40 {
                    let fp = fs::join(db[..], str("f", c, exts[(a + b + c) % 5])[..]);
                    let _ = write_file(fp[..], if c % 5 == 0 { p2k[..] } else { "" });
                }
            }
        }
        // 3. 25 MB NDJSON (200,000 objects)
        let depts: (const u8[:])[8] = ["eng", "sales", "ops", "sec", "ml", "infra", "data", "core"];
        var fh_j, ok_j = open_file(ndjson_p[..], FILE_WRITE);
        assert(ok_j);
        var jbuf: u8[>..] = [];
        for k in 0..200000 {
            let sc = (k * 73) % 100;
            let act: const u8[:] = if k % 3 != 0 { "true" } else { "false" };
            format(jbuf, "{\"id\":", k, ",\"name\":\"user_", k, "\",\"dept\":\"", depts[k & 7],
                   "\",\"score\":", sc, ",\"active\":", act, ",\"bytes\":", 1024 + (k % 8192), "}\n");
            if jbuf.len >= 131072 { let _ = file_write(fh_j, jbuf[..]); jbuf.clear(); }
        }
        if jbuf.len > 0 { let _ = file_write(fh_j, jbuf[..]); }
        let _ = close_file(fh_j);

        // 4. 30 MB CSV (750,000 rows)
        var fh_c, ok_c = open_file(csv_p[..], FILE_WRITE);
        assert(ok_c);
        var cbuf: u8[>..] = [];
        for k in 0..750000 {
            format(cbuf, depts[k & 7], ",item_", k % 500, ",", (k % 19) + 1, ",",
                   ((k * 37) % 1000) + 1, ",us-", (k % 4) + 1, ",ok\n");
            if cbuf.len >= 131072 { let _ = file_write(fh_c, cbuf[..]); cbuf.clear(); }
        }
        if cbuf.len > 0 { let _ = file_write(fh_c, cbuf[..]); }
        let _ = close_file(fh_c);
        let _ = write_file(marker[..], "ok\n");
    }

    let ggrep_b = str(bin_dir[..], "/ggrep", ext);
    let gfd_b = str(bin_dir[..], "/gfd", ext);
    let gdu_b = str(bin_dir[..], "/gdu", ext);
    let gjq_b = str(bin_dir[..], "/gjq", ext);
    let gawk_b = str(bin_dir[..], "/gawk", ext);
    let ggrep_s: const u8[:] = ggrep_b[..];
    let gfd_s:   const u8[:] = gfd_b[..];
    let gdu_s:   const u8[:] = gdu_b[..];
    let gjq_s:   const u8[:] = gjq_b[..];
    let gawk_s:  const u8[:] = gawk_b[..];
    let gd_s:    const u8[:] = grep_dir[..];
    let td_s:    const u8[:] = tree_dir[..];
    let nj_s:    const u8[:] = ndjson_p[..];
    let cs_s:    const u8[:] = csv_p[..];

    var metrics: prof::Metric[>..] = [];

    fn record(label: const u8[:], av_cmd: (const u8[:])[:], runs: i64, metrics: prof::Metric[>..]&) {
        let ms, rc, out_b, b3 = run_median_ms(av_cmd, runs);
        if ms < 0.0 {
            eprint("FAILED benchmark ", label, " (rc=", rc, ")");
            exit(1);
        }
        let insns = measure_pmu_insns(av_cmd);
        let b3_short = if b3.len >= 16 { b3[..16] } else { b3[..] };
        if insns > 0 {
            print("  ", label, ": ", ms, " ms (rc=", rc, ", out=", out_b, " B, b3=", b3_short, ", insns_u=", insns, ")");
        } else {
            print("  ", label, ": ", ms, " ms (rc=", rc, ", out=", out_b, " B, b3=", b3_short, ")");
        }
        metrics.push(prof::Metric { name: label, unit: "ms", value: ms, higher_is_better: false });
    }

    print("\n=== Pure-Goose CLI Suite Benchmarks (median of ", runs, " runs, ", TARGET_OS, ") ===");
    record("ggrep_literal_24m", [ggrep_s, "--no-ignore", "-n", "VOPR_NEEDLE_77", gd_s], runs, metrics);
    record("ggrep_regex_24m", [ggrep_s, "--no-ignore", "-n", "err_[0-9]+", gd_s], runs, metrics);
    record("gfd_ext_4k", [gfd_s, "-I", "-e", "goose", "", td_s], runs, metrics);
    record("gdu_sum_4k", [gdu_s, "-s", td_s], runs, metrics);
    record("gjq_field_25m", [gjq_s, "-r", ".name", nj_s], runs, metrics);
    record("gjq_select_field_25m", [gjq_s, "-r", "select(.score > 90) | .name", nj_s], runs, metrics);
    record("gjq_select_obj_25m", [gjq_s, "-c", "select(.score > 90) | {id: .id, name: .name}", nj_s], runs, metrics);
    record("gawk_csv_sum_30m", [gawk_s, "-F", ",", "{ s += $4 } END { print s }", cs_s], runs, metrics);
    record("gawk_regex_flt_30m", [gawk_s, "-F", ",", "/^eng,/ && $4 > 500 { c++ } END { print c }", cs_s], runs, metrics);
    record("gawk_groupby_30m", [gawk_s, "-F", ",", "{ tot[$1] += $4 } END { print tot[\"eng\"], tot[\"sales\"] }", cs_s], runs, metrics);

    if save_path.len > 0 {
        let ok_sv = prof::save_baseline(save_path[..], metrics[..]);
        if !ok_sv { eprint("failed to save baseline"); exit(1); }
        print("Saved baseline -> ", save_path[..]);
    }
    if base_path.len > 0 {
        var rep: u8[>..] = [];
        let ok_cmp = prof::check_baseline(base_path[..], metrics[..], max_regress, rep);
        write_stdout(rep[..]);
        if !ok_cmp { exit(1); }
    }
}
