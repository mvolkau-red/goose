// `53C-TRACE-DIFF-HEATMAP-COZ` Verification:
// 1. `trace_ir::diff_flamegraph` red/blue A/B delta + deterministic <=30-token Agent Digest + zero-diff parity
// 2. Tail-only jank FlameGraph filter (`--tail-min-ns` & `--tail-p99` / `trace_p99_dur_ns`) isolating 1% jank
// 3. Exact 960 B POD `FlameHeatmap960` (`20x24` 50ms cols x log2-128ns rows) exposing periodic subsecond bursts
//    hidden by overall p99 + ASCII/JSON export + saturating u16 counter
// 4. Portable Offline CSR-DAG Critical-Path COZ (`causal_coz_sensitivity`): parallel branch off-critical-path == 0,
//    on-critical-path exact 10%/25%/50% savings, bottleneck-shift knee cap, and cyclic-graph fail-closed
// 5. End-to-end `tools/replay.goose` CLI (`--diff-flame`, `--heatmap`, `--coz`, `--tail-min-ns`, `--tail-p99`, `--json`)
import std, os, fs, csr, proc, trace_ir;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn count_ws_tokens(s: const u8[:]) -> i64 {
    var cnt: i64 = 0;
    var in_tok = false;
    for b in s {
        let ws = b == ' ' || b == '\t' || b == '\n' || b == '\r';
        if !ws && !in_tok { cnt += 1; in_tok = true; }
        else if ws { in_tok = false; }
    }
    return cnt;
}

fn test_1_diff_flamegraph_and_tail_jank() {
    var base = trace_ir::TraceLog {};
    var curr = trace_ir::TraceLog {};
    // Baseline: 99 fast `ok_path` (100us) + 1 `db_query` (2ms) + 1 `cache_hit` (5ms)
    for i in 0..99 {
        trace_ir::record(base, (i * 1000000) as! u64, (i + 1) as! u64, 1, (i + 1) as! u64,
                         trace_ir::EventKind.Call, "web", "", "ok_path", 0, 0, 0, 100000);
        trace_ir::record(curr, (i * 1000000) as! u64, (i + 1) as! u64, 1, (i + 1) as! u64,
                         trace_ir::EventKind.Call, "web", "", "ok_path", 0, 0, 0, 100000);
    }
    trace_ir::record(base, 100000000, 100, 1, 100, trace_ir::EventKind.Call, "web", "db", "db_query", 0, 0, 0, 2000000);
    trace_ir::record(base, 105000000, 101, 1, 101, trace_ir::EventKind.Call, "web", "", "cache_hit", 0, 0, 0, 5000000);
    // Current: `db_query` regressed 2ms -> 12ms (+10ms red!), `cache_hit` improved 5ms -> 2ms (-3ms blue!)
    trace_ir::record(curr, 100000000, 100, 1, 100, trace_ir::EventKind.Call, "web", "db", "db_query", 0, 0, 0, 12000000);
    trace_ir::record(curr, 105000000, 101, 1, 101, trace_ir::EventKind.Call, "web", "", "cache_hit", 0, 0, 0, 2000000);

    var diff: u8[>..] = [];
    var dig: u8[>..] = [];
    let chg = trace_ir::diff_flamegraph(base, curr, diff, dig, 3, 0);
    check(chg == 2, "diff_flamegraph reports exact 2 changed stacks (unchanged ok_path excluded)");
    check(find_bytes(diff[..], "web;call;db;db_query 2000000 12000000 +10000000\n") == 0,
          "red regression ranked #1 with exact signed delta");
    check(find_bytes(diff[..], "web;call;cache_hit 5000000 2000000 -3000000\n") > 0,
          "blue speedup ranked #2 with exact negative delta");
    check(find_bytes(dig[..], "DIFF_DIGEST") == 0 &&
          find_bytes(dig[..], "db_query:+10000us,cache_hit:-3000us") >= 0 &&
          count_ws_tokens(dig[..]) <= 15,
          "agent digest <=30 tokens & deterministic");

    // Zero-diff identity check
    let chg0 = trace_ir::diff_flamegraph(base, base, diff, dig, 3, 0);
    check(chg0 == 0 && diff.len == 0 && find_bytes(dig[..], "net=+0us top=[]") >= 0,
          "identical A==B emits 0 diff lines");

    // Tail-only jank filter (`trace_p99_dur_ns` + `emit_flamegraph_folded(..., min_dur_ns)`):
    // 99 x 100us + 1 x 2ms + 1 x 12ms = 101 events -> p99 index = min(100, (101 * 99) / 100) = 99 -> 2ms!
    let p99 = trace_ir::trace_p99_dur_ns(curr);
    check(p99 == 2000000, "exact p99 dur_ns == 2ms");
    var fg_tail: u8[>..] = [];
    trace_ir::emit_flamegraph_folded(curr, fg_tail, p99);
    check(find_bytes(fg_tail[..], "db_query") >= 0 &&
          find_bytes(fg_tail[..], "cache_hit") >= 0 &&
          find_bytes(fg_tail[..], "ok_path") < 0,
          "tail-only p99 filter isolates budget-breaching jank stacks & drops 99 fast spans");

    // `trace_p99_dur_ns` edge cases: n=0, n=1, n=2, and exact n=100 (99 fast + 1 jank!)
    var p_empty = trace_ir::TraceLog {};
    check(trace_ir::trace_p99_dur_ns(p_empty) == 0, "p99(n=0) == 0");
    var p_one = trace_ir::TraceLog {};
    trace_ir::record(p_one, 1, 1, 1, 1, trace_ir::EventKind.Call, "a", "", "x", 0, 0, 0, 777);
    check(trace_ir::trace_p99_dur_ns(p_one) == 777, "p99(n=1) == 777");
    var p_two = trace_ir::TraceLog {};
    trace_ir::record(p_two, 1, 1, 1, 1, trace_ir::EventKind.Call, "a", "", "x", 0, 0, 0, 100);
    trace_ir::record(p_two, 2, 2, 1, 2, trace_ir::EventKind.Call, "a", "", "y", 0, 0, 0, 900);
    check(trace_ir::trace_p99_dur_ns(p_two) == 900, "p99(n=2) picks max (900), never min");
    var p_100 = trace_ir::TraceLog {};
    for i in 0..99 {
        trace_ir::record(p_100, i as! u64, 0, 1, 0, trace_ir::EventKind.Call, "a", "", "f", 0, 0, 0, 100);
    }
    trace_ir::record(p_100, 99, 0, 1, 0, trace_ir::EventKind.Call, "a", "", "jank", 0, 0, 0, 9000);
    check(trace_ir::trace_p99_dur_ns(p_100) == 9000, "p99(n=100) catches 1% jank at index 99");

    // Sub-microsecond (+/-500ns), huge u64 (> i64::MAX), control-byte sanitization, & verbose leaf cap!
    var sub_a = trace_ir::TraceLog {};
    var sub_b = trace_ir::TraceLog {};
    let huge_base: u64 = 10000000000000000000; // > i64::MAX (9.22e18)!
    let huge_curr: u64 = 10000000000005000000; // +500us exact without sign flip!
    trace_ir::record(sub_a, 1, 1, 1, 1, trace_ir::EventKind.Call, "w", "", "tiny_drop", 0, 0, 0, 800);
    trace_ir::record(sub_b, 1, 1, 1, 1, trace_ir::EventKind.Call, "w", "", "tiny_drop", 0, 0, 0, 300);
    trace_ir::record(sub_a, 2, 2, 1, 2, trace_ir::EventKind.Call, "w", "", "huge_lbl_with_very_long_verbose_name_1234567890", 0, 0, 0, huge_base);
    trace_ir::record(sub_b, 2, 2, 1, 2, trace_ir::EventKind.Call, "w", "", "huge_lbl_with_very_long_verbose_name_1234567890", 0, 0, 0, huge_curr);
    trace_ir::record(sub_b, 3, 3, 1, 3, trace_ir::EventKind.Call, "w", "", "ctrl\x1b;lbl", 0, 0, 0, 400);
    let chg_s = trace_ir::diff_flamegraph(sub_a, sub_b, diff, dig, 3, 0);
    check(chg_s == 3 &&
          find_bytes(diff[..], "10000000000000000000 10000000000005000000 +5000000\n") >= 0 &&
          find_bytes(diff[..], "w;call;tiny_drop 800 300 -500\n") >= 0 &&
          find_bytes(diff[..], "w;call;ctrl__lbl 0 400 +400\n") >= 0 &&
          find_bytes(dig[..], "tiny_drop:-500ns") >= 0 &&
          find_bytes(dig[..], "ctrl__lbl:+400ns") >= 0 &&
          find_bytes(dig[..], "huge_lbl_with_very_long_:+5000us") >= 0 &&
          count_ws_tokens(dig[..]) <= 15,
          "diff_flamegraph handles >i64::MAX u64, preserves sub-us signs, sanitizes ctrl bytes & bounds leaf");
}

fn test_2_subsecond_heatmap_960b() {
    #assert sizeof<trace_ir::FlameHeatmap960> == 960;
    var log = trace_ir::TraceLog {};
    // Steady fast background traffic (500ns) across all 20 subsecond columns (0..950ms)
    for sec in 0..5 {
        for col in 0..20 {
            let ts = (sec * 1000000000 + col * 50000000 + 1000) as! u64;
            trace_ir::record(log, ts, 0, 1, 0, trace_ir::EventKind.Call, "srv", "", "fast", 0, 0, 0, 500);
        }
        // Periodic 50ms GC/checkpoint burst strictly at subsecond offset 350ms (col 7!) with 20ms latency!
        for burst in 0..4 {
            let ts = (sec * 1000000000 + 350000000 + burst * 1000) as! u64;
            trace_ir::record(log, ts, 0, 1, 0, trace_ir::EventKind.Call, "srv", "", "gc_pause", 0, 0, 0, 20000000);
        }
    }
    var hm = trace_ir::FlameHeatmap960 {};
    let cnt = trace_ir::build_subsecond_heatmap(log, hm, 0);
    check(cnt == 120, "heatmap bucketed all 120 events");
    let pc, pr, pv = trace_ir::heatmap_peak_cell(hm);
    let burst_row = trace_ir::heatmap_row_of_dur(20000000);
    check(pc == 7 && pr == burst_row && pv == 20,
          "heatmap pinpoints periodic 350ms burst at col=7 (5x4=20 hits) in high-latency row");

    // Tail-filtered heatmap excludes 500ns background completely!
    var hm_tail = trace_ir::FlameHeatmap960 {};
    let cnt_t = trace_ir::build_subsecond_heatmap(log, hm_tail, 1000000);
    let pc2, pr2, pv2 = trace_ir::heatmap_peak_cell(hm_tail);
    check(cnt_t == 20 && pc2 == 7 && pr2 == burst_row && pv2 == 20,
          "tail-filtered heatmap retains strictly the 20 burst events");

    var asc: u8[>..] = [];
    trace_ir::emit_heatmap_ascii(hm, asc);
    check(find_bytes(asc[..], "peak=c7@350ms") >= 0 && find_bytes(asc[..], "0ms     500ms   950ms") >= 0,
          "ASCII heatmap formats peak column & subsecond axis");

    var js: u8[>..] = [];
    trace_ir::emit_heatmap_json(hm, js);
    check(find_bytes(js[..], "\"schema\":\"gfork.heatmap.v1\"") >= 0 &&
          find_bytes(js[..], "\"peak_col\":7") >= 0 &&
          find_bytes(js[..], "\"peak_cnt\":20") >= 0,
          "JSON heatmap emits exact peak_col & peak_cnt");

    // Boundary bucket checks + empty heatmap + u16 saturation at 65535!
    check(trace_ir::heatmap_row_of_dur(0) == 0 && trace_ir::heatmap_row_of_dur(127) == 0 &&
          trace_ir::heatmap_row_of_dur(128) == 0 && trace_ir::heatmap_row_of_dur(255) == 0 &&
          trace_ir::heatmap_row_of_dur(256) == 1 && trace_ir::heatmap_row_of_dur(0xFFFFFFFFFFFFFFFF) == 23 &&
          trace_ir::heatmap_col_of_ts(0) == 0 && trace_ir::heatmap_col_of_ts(999999999) == 19 &&
          trace_ir::heatmap_col_of_ts(0xFFFFFFFFFFFFFFFF) < 20,
          "heatmap row/col boundaries & u64::MAX stay in [0..23] x [0..19]");
    var hm_empty = trace_ir::FlameHeatmap960 {};
    var e_asc: u8[>..] = []; trace_ir::emit_heatmap_ascii(hm_empty, e_asc);
    var e_js: u8[>..] = []; trace_ir::emit_heatmap_json(hm_empty, e_js);
    check(find_bytes(e_asc[..], "cnt=0)") >= 0 && find_bytes(e_js[..], "\"nonzero\":[]") >= 0,
          "empty heatmap ASCII & JSON render cleanly");
    var sat_log = trace_ir::TraceLog {};
    for _ in 0..65540 {
        trace_ir::record(sat_log, 0, 0, 1, 0, trace_ir::EventKind.Call, "s", "", "x", 0, 0, 0, 100);
    }
    var hm_sat = trace_ir::FlameHeatmap960 {};
    let sat_cnt = trace_ir::build_subsecond_heatmap(sat_log, hm_sat, 0);
    let _, _, sat_pv = trace_ir::heatmap_peak_cell(hm_sat);
    check(sat_cnt == 65540 && sat_pv == 65535, "heatmap u16 cell saturates at 65535 without wrapping");
}

fn test_3_offline_csr_dag_coz() {
    // Causal DAG with parallel branches + bottleneck-shift knee:
    //   root (span=1, lsn=1, dur=10ms)
    //     ├── branch_slow (span=2, parent=1, lsn=2, dur=100ms)  <- CRITICAL PATH!
    //     ├── branch_mid  (span=3, parent=1, lsn=3, dur=80ms)   <- 20ms slack -> knee at 20% shrink!
    //     └── branch_fast (span=4, parent=1, lsn=4, dur=30ms)   <- OFF CRITICAL PATH (0 savings)!
    //   join (span=5, parent=2, cause_lsn=3, dur=5ms) -> depends on branch_slow (100ms) AND branch_mid (80ms)!
    //   Also add an unrelated noise event (span=99, dur=500ms) NOT in causal cone of `join`!
    var log = trace_ir::TraceLog {};
    trace_ir::record(log, 1000, 1, 1, 1, trace_ir::EventKind.Call, "api", "", "root", 0, 0, 0, 10000000);
    trace_ir::record(log, 2000, 2, 1, 2, trace_ir::EventKind.Call, "api", "", "branch_slow", 1, 0, 0, 100000000);
    trace_ir::record(log, 2000, 3, 1, 3, trace_ir::EventKind.Call, "api", "", "branch_mid",  1, 0, 0, 80000000);
    trace_ir::record(log, 2000, 4, 1, 4, trace_ir::EventKind.Call, "api", "", "branch_fast", 1, 0, 0, 30000000);
    trace_ir::record(log, 3000, 99, 2, 99, trace_ir::EventKind.Call, "bg", "", "unrelated_noise", 0, 0, 0, 500000000);
    trace_ir::record(log, 5000, 5, 1, 5, trace_ir::EventKind.Commit, "api", "", "join", 2, 3, 0, 5000000);

    var lbls = csr::CsrBytes {};
    var ents: trace_ir::CozEntry[>..] = [];
    let base_cp, ok = trace_ir::causal_coz_sensitivity(log, -1, lbls, ents);
    // Baseline critical path = root(10) + max(branch_slow(100), branch_mid(80)) + join(5) = 115ms!
    check(ok && base_cp == 115000000, "exact baseline critical path == 115ms (ignores 500ms unrelated noise!)");
    check(ents.len == 4, "cone contains exactly 4 labels (root, branch_slow, branch_mid, join)");
    // #1 rank: `branch_slow` -> 10% saves 10ms, 25% caps at branch_mid knee = 20ms, 50% ALSO caps at 20ms!
    check(csr::csr_get(lbls, ents[0].label_id) == "branch_slow" &&
          ents[0].save10_ns == 10000000 &&
          ents[0].save25_ns == 20000000 &&
          ents[0].save50_ns == 20000000,
          "COZ captures exact 10ms / 20ms-knee / 20ms-knee savings on branch_slow");
    // `root` (10ms on critical path): saves 1ms / 2.5ms / 5ms
    // `join` (5ms on critical path): saves 0.5ms / 1.25ms / 2.5ms
    // `branch_mid` (80ms off critical path): saves 0 / 0 / 0!
    var saw_mid_zero = false;
    var saw_root_ok = false;
    for e in ents {
        let nm = csr::csr_get(lbls, e.label_id);
        check(nm != "unrelated_noise" && nm != "branch_fast", "off-cone labels excluded");
        if nm == "branch_mid" && e.save10_ns == 0 && e.save25_ns == 0 && e.save50_ns == 0 { saw_mid_zero = true; }
        if nm == "root" && e.save10_ns == 1000000 && e.save50_ns == 5000000 { saw_root_ok = true; }
    }
    check(saw_mid_zero && saw_root_ok, "off-critical-path branch_mid==0 savings & critical root exact savings");

    // Cyclic causal graph MUST fail closed (`ok == false`) without hanging!
    var cyc = trace_ir::TraceLog {};
    trace_ir::record(cyc, 1, 10, 1, 10, trace_ir::EventKind.Call, "a", "", "x", 20, 0, 0, 100);
    trace_ir::record(cyc, 2, 20, 1, 20, trace_ir::EventKind.Call, "a", "", "y", 10, 0, 0, 100);
    let _, ok_cyc = trace_ir::causal_coz_sensitivity(cyc, 1, lbls, ents);
    check(!ok_cyc, "cyclic causal graph fails closed without hanging");

    // Multi-node shared label + duplicate parent_span/cause_lsn + self-loop + huge u64 (> u64::MAX/90) + invalid target_idx!
    var big = trace_ir::TraceLog {};
    let big_d: u64 = 1000000000000000000; // 1e18 (> u64::MAX / 90!)
    trace_ir::record(big, 1, 1, 1, 1, trace_ir::EventKind.Call, "a", "", "shared", 1, 1, 0, big_d); // self-loop ignored
    trace_ir::record(big, 2, 2, 1, 2, trace_ir::EventKind.Call, "a", "", "shared", 1, 1, 0, big_d); // duplicate parent deduped
    let big_cp, ok_big = trace_ir::causal_coz_sensitivity(big, 1, lbls, ents);
    check(ok_big && big_cp == 2000000000000000000 && ents.len == 1 &&
          ents[0].save10_ns == 200000000000000000 &&
          ents[0].save25_ns == 500000000000000000 &&
          ents[0].save50_ns == 1000000000000000000,
          "COZ handles multi-node shared label, self-loop, dup parent & >u64::MAX/90 without overflow");
    let _, ok_neg2 = trace_ir::causal_coz_sensitivity(big, -2, lbls, ents);
    let _, ok_oob = trace_ir::causal_coz_sensitivity(big, 2, lbls, ents);
    check(!ok_neg2 && !ok_oob, "COZ rejects target_idx == -2 and out-of-bounds target_idx");
}

fn test_4_replay_cli_e2e() {
    var tmp_dir: u8[>..] = [];
    check(fs::make_temp_dir("gfork_trace_obs", tmp_dir), "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    // Write synthetic A/B trace JSONL files + COZ DAG JSONL
    var base = trace_ir::TraceLog {};
    var curr = trace_ir::TraceLog {};
    trace_ir::record(base, 100000000, 1, 1, 1, trace_ir::EventKind.Call, "api", "", "step_a", 0, 0, 0, 1000000);
    trace_ir::record(base, 350000000, 2, 1, 2, trace_ir::EventKind.Call, "api", "", "step_b", 1, 0, 0, 2000000);
    trace_ir::record(curr, 100000000, 1, 1, 1, trace_ir::EventKind.Call, "api", "", "step_a", 0, 0, 0, 1000000);
    trace_ir::record(curr, 350000000, 2, 1, 2, trace_ir::EventKind.Call, "api", "", "step_b", 1, 0, 0, 9000000);

    var b_js: u8[>..] = []; trace_ir::emit_jsonl(base, b_js);
    var c_js: u8[>..] = []; trace_ir::emit_jsonl(curr, c_js);
    let f_base = fs::join(tmp_dir[..], "base.jsonl");
    let f_curr = fs::join(tmp_dir[..], "curr.jsonl");
    let fb_s: const u8[:] = f_base[..];
    let fc_s: const u8[:] = f_curr[..];
    check(write_file(fb_s, b_js[..]) && write_file(fc_s, c_js[..]), "write trace files");

    var goose_bin: u8[>..] = [];
    if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
        if TARGET_OS == "windows" { goose_bin.append("build_win/goose.exe"); }
        else { goose_bin.append("/home/dadhi/goose_wsl_mod/goose"); }
    }
    let rep_bin = fs::join(tmp_dir[..], if TARGET_OS == "windows" { "replay_t.exe" } else { "replay_t" });
    let gbin_s: const u8[:] = goose_bin[..];
    let rep_s: const u8[:] = rep_bin[..];
    let br = proc::run([gbin_s, "build", "tools/replay.goose", "-o", rep_s], ".", [], 180000);
    if br.code != 0 { write_stderr(br.err[..]); }
    check(br.code == 0, "build tools/replay.goose");

    let r_df = proc::run([rep_s, "--diff-flame", fb_s, fc_s, "--json"], ".", [], 15000);
    check(r_df.code == 0 && find_bytes(r_df.out[..], "\"schema\":\"gfork.diff_flame.v1\"") >= 0 &&
          find_bytes(r_df.out[..], "step_b:+7000us") >= 0,
          "replay --diff-flame --json emits diff & digest");

    let r_hm = proc::run([rep_s, "--heatmap", fc_s, "--json"], ".", [], 15000);
    check(r_hm.code == 0 && find_bytes(r_hm.out[..], "\"schema\":\"gfork.heatmap.v1\"") >= 0 &&
          find_bytes(r_hm.out[..], "\"peak_col\":") >= 0,
          "replay --heatmap --json emits heatmap JSON");

    let r_cz = proc::run([rep_s, "--coz", fc_s, "--json"], ".", [], 15000);
    check(r_cz.code == 0 && find_bytes(r_cz.out[..], "\"schema\":\"gfork.coz.v1\"") >= 0 &&
          find_bytes(r_cz.out[..], "\"base_cp_ns\":10000000") >= 0 &&
          find_bytes(r_cz.out[..], "\"save50_ns\":4500000") >= 0,
          "replay --coz --json emits exact 10ms CP & 4.5ms save50");

    let r_tf = proc::run([rep_s, "--trace-in", fc_s, "--flamegraph", "-", "--tail-min-ns=5000000"], ".", [], 15000);
    check(r_tf.code == 0 && find_bytes(r_tf.out[..], "step_b") >= 0 &&
          find_bytes(r_tf.out[..], "step_a") < 0,
          "replay --trace-in --flamegraph --tail-min-ns filters out fast spans");

    let r_tp = proc::run([rep_s, "--trace-in", fc_s, "--flamegraph", "-", "--tail-p99"], ".", [], 15000);
    check(r_tp.code == 0 && find_bytes(r_tp.out[..], "step_b") >= 0 &&
          find_bytes(r_tp.out[..], "step_a") < 0,
          "replay --trace-in --flamegraph --tail-p99 isolates 9ms step_b and drops 1ms step_a");

    // Text modes, `=` flag forms, `--diff-flame --tail-p99` (uses baseline p99=2ms so both 2ms->9ms stay!), `--coz-target=0`, & fail-closed errors!
    var df_eq_arg: u8[>..] = [];
    df_eq_arg.append("--diff-flame="); df_eq_arg.append(fb_s); df_eq_arg.push(','); df_eq_arg.append(fc_s);
    let r_df_txt = proc::run([rep_s, df_eq_arg[..], "--tail-p99"], ".", [], 15000);
    check(r_df_txt.code == 0 && find_bytes(r_df_txt.out[..], "DIFF_DIGEST") == 0 &&
          find_bytes(r_df_txt.out[..], "step_b:+7000us") >= 0 &&
          find_bytes(r_df_txt.out[..], "step_a") < 0,
          "--diff-flame=a,b --tail-p99 uses baseline p99 (2ms) so step_b delta is +7ms (not +9ms!)");

    var hm_eq_arg: u8[>..] = []; hm_eq_arg.append("--heatmap="); hm_eq_arg.append(fc_s);
    let r_hm_txt = proc::run([rep_s, hm_eq_arg[..]], ".", [], 15000);
    check(r_hm_txt.code == 0 && find_bytes(r_hm_txt.out[..], "HEATMAP 20x24") == 0,
          "--heatmap=<f> text mode renders ASCII heatmap");

    var cz_eq_arg: u8[>..] = []; cz_eq_arg.append("--coz="); cz_eq_arg.append(fc_s);
    let r_cz_t0 = proc::run([rep_s, cz_eq_arg[..], "--coz-target=0"], ".", [], 15000);
    check(r_cz_t0.code == 0 && find_bytes(r_cz_t0.out[..], "COZ base_cp=1000000ns") == 0,
          "--coz=<f> --coz-target=0 text mode slices to event 0 (1ms)");

    // Fail-closed CLI error checks: missing 2nd --diff-flame arg, --coz-target=u64::MAX, OOB target, cyclic --coz, JSON label escaping!
    let r_bad_df = proc::run([rep_s, "--diff-flame", fb_s, "--json"], ".", [], 15000);
    check(r_bad_df.code == 2, "--diff-flame missing 2nd path fails closed with exit 2");
    let r_bad_ct1 = proc::run([rep_s, "--coz", fc_s, "--coz-target", "18446744073709551615"], ".", [], 15000);
    check(r_bad_ct1.code == 2, "--coz-target u64::MAX fails closed with exit 2 (no wrap to -1!)");
    let r_bad_ct2 = proc::run([rep_s, "--coz", fc_s, "--coz-target", "99"], ".", [], 15000);
    check(r_bad_ct2.code == 2, "--coz-target OOB fails closed with exit 2");

    var cyc_log = trace_ir::TraceLog {};
    trace_ir::record(cyc_log, 1, 10, 1, 10, trace_ir::EventKind.Call, "a", "", "x", 20, 0, 0, 100);
    trace_ir::record(cyc_log, 2, 20, 1, 20, trace_ir::EventKind.Call, "a", "", "y", 10, 0, 0, 100);
    var cyc_js: u8[>..] = []; trace_ir::emit_jsonl(cyc_log, cyc_js);
    let f_cyc = fs::join(tmp_dir[..], "cyc.jsonl");
    let fcyc_s: const u8[:] = f_cyc[..];
    check(write_file(fcyc_s, cyc_js[..]), "write cyclic trace");
    let r_cyc = proc::run([rep_s, "--coz", fcyc_s, "--json"], ".", [], 15000);
    check(r_cyc.code == 2, "cyclic --coz fails closed with exit 2");

    var esc_log = trace_ir::TraceLog {};
    trace_ir::record(esc_log, 1, 1, 1, 1, trace_ir::EventKind.Call, "a", "", "q\"b\\c", 0, 0, 0, 10000000000000000000);
    var esc_js: u8[>..] = []; trace_ir::emit_jsonl(esc_log, esc_js);
    let f_esc = fs::join(tmp_dir[..], "esc.jsonl");
    let fesc_s: const u8[:] = f_esc[..];
    check(write_file(fesc_s, esc_js[..]), "write escaped+huge trace");
    let r_esc = proc::run([rep_s, "--coz", fesc_s, "--json"], ".", [], 15000);
    check(r_esc.code == 0 && find_bytes(r_esc.out[..], "\"label\":\"q\\\"b\\\\c\"") >= 0 &&
          find_bytes(r_esc.out[..], "\"base_cp_ns\":10000000000000000000") >= 0,
          "replay --coz --json escapes quotes/backslashes & writes unsigned >i64::MAX u64 cleanly");
}

fn main() {
    test_1_diff_flamegraph_and_tail_jank();
    test_2_subsecond_heatmap_960b();
    test_3_offline_csr_dag_coz();
    test_4_replay_cli_e2e();
    write_stdout("PHASE53C_TRACE_OBS_VERIFY: 4/4 PASS\n");
}
