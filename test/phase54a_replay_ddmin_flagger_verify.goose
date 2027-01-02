// `54A-REPLAY-DDMIN-FLAGGER` Verification:
// 1. `trace_ir` SrcLoc emitters (`emit_chrome_trace`, `emit_otlp_json`, `format_folded_stack` + `diff_flamegraph` + `flight_check_spike_immune`)
//    with JSON escaping & 100% backward compatibility when `file_len == 0`
// 2. `tools/sympathy.goose` `sympathy_join` (`--trace-in`, `--budget-p999-ns`): 0% FP on clean trace, skips `file_len == 0`, joins `GFTBLv1` `EF_ALLOC`
// 3. `tools/replay.goose` `flight_flag` (`--flight-flag`, `--target`, `--log-friction`): 0% FP, skips `file_len == 0`, joins `GFTBLv1`, BLAKE3 dedup
// 4. `tools/replay.goose` `cmd_shrink`: multi-profile `check` shrink, argv/env-only custom oracle (0 shell interp), `--max-iters` budget cap
// 5. Fail-closed hazards: pre-shrink & mid-shrink flaky oracle (`FLAKY_ORACLE`, never shrinks to 0B), timeout (`ORACLE_ERROR`), invalid env/cmd
import std, os, fs, proc, json, trace_ir;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    var env_b: u8[>..] = [];
    if env("GOOSE_BIN", env_b) && env_b.len > 0 && file_exists(env_b[..]) {
        out.append(env_b[..]);
        return;
    }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        if file_exists("build_win_fast/goose.exe") { out.append("build_win_fast/goose.exe"); return; }
        out.append("goose.exe");
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
        if file_exists("build/goose") { out.append("build/goose"); return; }
        out.append("goose");
    }
}

fn assert_valid_json(raw: const u8[:], ctx: const u8[:]) {
    var jr = json::reader(raw);
    json::skip(jr);
    check(json::finish(jr), str("invalid JSON in ", ctx, ": ", raw)[..]);
}

fn t1_trace_ir_srcloc_emitters() {
    // (a) No SrcLoc (`file_len == 0`): 100% backward-compatible output, zero SrcLoc keys!
    var plain = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(plain, 64);
    trace_ir::record(plain, 1000, 1, 10, 20, trace_ir::EventKind.Call, "web", "db", "get_user", 0, 0, 0, 5000);
    var ch0: u8[>..] = []; trace_ir::emit_chrome_trace(plain, ch0);
    assert_valid_json(ch0[..], "chrome plain");
    check(find_bytes(ch0[..], "\"file\":") < 0 && find_bytes(ch0[..], "\"func\":") < 0,
          "chrome omits SrcLoc when file_len==0");
    var ot0: u8[>..] = []; trace_ir::emit_otlp_json(plain, "svc", ot0);
    assert_valid_json(ot0[..], "otlp plain");
    check(find_bytes(ot0[..], "code.filepath") < 0 && find_bytes(ot0[..], "code.function") < 0,
          "otlp omits SrcLoc when file_len==0");
    var fg0: u8[>..] = []; trace_ir::emit_flamegraph_folded(plain, fg0);
    check(fg0[..] == "web;call;db;get_user 5000\n", str("folded plain mismatch: ", fg0[..])[..]);

    // (b) With adversarial SrcLoc (quotes, backslash, semicolon) -> escaped JSON & sanitized folded stack!
    var loc_log = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(loc_log, 64);
    let bad_file = "src/a\"b\\c;d e\nf.goose";
    let bad_func = "hot\"fn;1";
    trace_ir::record_loc(loc_log, 2000, 2, 10, 21, trace_ir::EventKind.Call, "web", "db", "get_user",
                         true, 20, 1, 0, 12000, SrcLoc { file: bad_file, line: 42, func: bad_func });
    var ch1: u8[>..] = []; trace_ir::emit_chrome_trace(loc_log, ch1);
    assert_valid_json(ch1[..], "chrome with SrcLoc");
    check(find_bytes(ch1[..], "\"file\":\"src/a\\\"b\\\\c;d e\\nf.goose\"") >= 0 &&
          find_bytes(ch1[..], "\"line\":42") >= 0 &&
          find_bytes(ch1[..], "\"func\":\"hot\\\"fn;1\"") >= 0,
          str("chrome SrcLoc missing/unescaped: ", ch1[..])[..]);

    var ot1: u8[>..] = []; trace_ir::emit_otlp_json(loc_log, "svc", ot1);
    assert_valid_json(ot1[..], "otlp with SrcLoc");
    check(find_bytes(ot1[..], "\"key\":\"code.filepath\",\"value\":{\"stringValue\":\"src/a\\\"b\\\\c;d e\\nf.goose\"}") >= 0 &&
          find_bytes(ot1[..], "\"key\":\"code.lineno\",\"value\":{\"intValue\":\"42\"}") >= 0 &&
          find_bytes(ot1[..], "\"key\":\"code.function\",\"value\":{\"stringValue\":\"hot\\\"fn;1\"}") >= 0,
          str("otlp SrcLoc missing/unescaped: ", ot1[..])[..]);

    var fg1: u8[>..] = []; trace_ir::emit_flamegraph_folded(loc_log, fg1);
    check(fg1[..] == "web;call;db;get_user;src/a\"b\\c_d_e_f.goose:42:hot\"fn_1 12000\n",
          str("folded SrcLoc mismatch: ", fg1[..])[..]);

    // `flight_check_spike_immune` and `diff_flamegraph` inherit SrcLoc automatically!
    var sp_fg: u8[>..] = []; var sp_tit: u8[>..] = [];
    check(trace_ir::flight_check_spike_immune(loc_log, "api", 12000, 5000, sp_fg, sp_tit) &&
          find_bytes(sp_fg[..], "src/a\"b\\c_d_e_f.goose:42:hot\"fn_1") >= 0,
          "flight_check_spike_immune inherits SrcLoc");
    var df: u8[>..] = []; var dig: u8[>..] = [];
    check(trace_ir::diff_flamegraph(plain, loc_log, df, dig, 3, 0) == 2 &&
          find_bytes(df[..], "src/a\"b\\c_d_e_f.goose:42:hot\"fn_1") >= 0,
          "diff_flamegraph inherits SrcLoc");

    // (c) `collect_trace_flags`: `p999_ns > i64::MAX`, negative `trace_percentile_dur_ns` guard,
    //     and spike-then-fault dedup severity upgrade (`P999_SPIKE_SRCLOC -> RUNTIME_FAULT_SRCLOC`)!
    check(trace_ir::trace_percentile_dur_ns(loc_log, -1, 100) == 0, "negative num returns 0 safely");
    var huge_log = trace_ir::TraceLog {};
    let huge_ns: u64 = 10000000000000000000; // > i64::MAX!
    trace_ir::record_loc(huge_log, 1, 1, 1, 1, trace_ir::EventKind.Call, "w", "", "sp",
                         true, 0, 0, 0, huge_ns, SrcLoc { file: "a.goose", line: 7, func: "f" });
    trace_ir::record_loc(huge_log, 2, 2, 1, 2, trace_ir::EventKind.Fault, "w", "", "boom",
                         true, 0, 0, 0, 100, SrcLoc { file: "a.goose", line: 7, func: "f" });
    var hpool: u8[>..] = []; var hfl: trace_ir::TraceFlag[>..] = [];
    let hp999, hsp = trace_ir::collect_trace_flags(huge_log, 5000, 0, hpool, hfl);
    check(hp999 == huge_ns && hsp && hfl.len == 1 && hfl[0].count == 2 &&
          hfl[0].has_fault && hfl[0].fix_class == "RUNTIME_FAULT_SRCLOC",
          "u64 > i64::MAX spike + spike->fault severity upgrade");
    check(trace_ir::func_short_eq("hot_alloc", "ns::hot_alloc") &&
          trace_ir::func_short_eq("ns::hot_alloc", "hot_alloc") &&
          !trace_ir::func_short_eq("a::f", "b::f"),
          "symmetric func_short_eq matches 1-sided ns and rejects distinct namespaces");
    print("  [1/5] trace_ir SrcLoc emitters (Chrome/OTLP/Folded/Immune/Diff + u64>i64::MAX + fault upgrade) OK\n");
}

fn t2_sympathy_join(tmp: const u8[:], sym_bin: const u8[:], target_src: const u8[:]) {
    let rst = proc::run([sym_bin, "--self-test", "--format=json"], "", "", 15000);
    check(rst.code == 0, str("sympathy --self-test failed: ", rst.err[..])[..]);

    // (a) Clean trace (all dur_ns <= budget, no Fault/Crash) -> 0 flags!
    var clean_log = trace_ir::TraceLog {};
    trace_ir::record_loc(clean_log, 1000, 1, 1, 1, trace_ir::EventKind.Call, "api", "", "req",
                         true, 0, 0, 0, 1000, SrcLoc { file: target_src, line: 5, func: "hot_alloc" });
    var clean_j: u8[>..] = []; trace_ir::emit_jsonl(clean_log, clean_j);
    let clean_p = fs::join(tmp, "clean_trace.jsonl");
    check(write_file(clean_p[..], clean_j[..]), "write clean_trace.jsonl");

    let r_cl = proc::run([sym_bin, target_src, "--trace-in", clean_p[..],
                          "--budget-p999-ns", "50000", "--format=json"], "", "", 20000);
    check(r_cl.code == 0, str("sympathy clean failed: ", r_cl.err[..])[..]);
    assert_valid_json(r_cl.out[..], "sympathy clean json");
    check(find_bytes(r_cl.out[..], "\"trace_flag_count\":0") >= 0 &&
          find_bytes(r_cl.out[..], "\"trace_flags\":[]") >= 0,
          str("clean trace must produce 0 sympathy flags: ", r_cl.out[..])[..]);

    // (b) Fault trace with missing SrcLoc (`file_len == 0`) -> fail-closed 0 flags!
    var noloc_log = trace_ir::TraceLog {};
    trace_ir::record(noloc_log, 2000, 2, 1, 2, trace_ir::EventKind.Fault, "api", "", "anon_fault", 0, 0, 0, 900000);
    var noloc_j: u8[>..] = []; trace_ir::emit_jsonl(noloc_log, noloc_j);
    let noloc_p = fs::join(tmp, "noloc_trace.jsonl");
    check(write_file(noloc_p[..], noloc_j[..]), "write noloc_trace.jsonl");
    let r_nl = proc::run([sym_bin, target_src, "--trace-in", noloc_p[..],
                          "--budget-p999-ns", "50000", "--format=json"], "", "", 20000);
    check(r_nl.code == 0 && find_bytes(r_nl.out[..], "\"trace_flag_count\":0") >= 0,
          str("missing SrcLoc must be skipped by sympathy_join: ", r_nl.out[..])[..]);

    // (c) Spike trace hitting `hot_alloc` -> joins GFTBLv1 `EF_ALLOC` -> `ALLOC_ON_HOT_PATH`!
    var spike_log = trace_ir::TraceLog {};
    trace_ir::record_loc(spike_log, 1000, 1, 1, 1, trace_ir::EventKind.Call, "api", "", "ok",
                         true, 0, 0, 0, 1000, SrcLoc { file: target_src, line: 5, func: "hot_alloc" });
    trace_ir::record_loc(spike_log, 2000, 2, 1, 2, trace_ir::EventKind.Call, "api", "", "spike",
                         true, 0, 0, 0, 900000, SrcLoc { file: target_src, line: 5, func: "hot_alloc" });
    var spike_j: u8[>..] = []; trace_ir::emit_jsonl(spike_log, spike_j);
    let spike_p = fs::join(tmp, "spike_trace.jsonl");
    check(write_file(spike_p[..], spike_j[..]), "write spike_trace.jsonl");
    let r_sp = proc::run([sym_bin, target_src, "--trace-in", spike_p[..],
                          "--budget-p999-ns", "50000", "--format=json"], "", "", 20000);
    check(r_sp.code == 0, str("sympathy spike failed: ", r_sp.err[..])[..]);
    assert_valid_json(r_sp.out[..], "sympathy spike json");
    check(find_bytes(r_sp.out[..], "\"trace_flag_count\":1") >= 0 &&
          find_bytes(r_sp.out[..], "\"fix_class\":\"ALLOC_ON_HOT_PATH\"") >= 0 &&
          find_bytes(r_sp.out[..], "\"patch_kind\":\"hoist_alloc\"") >= 0,
          str("sympathy spike must flag ALLOC_ON_HOT_PATH: ", r_sp.out[..])[..]);

    // (d) Text-mode parity + empty `--trace-in=` fail-closed (exit 2)!
    let r_txt = proc::run([sym_bin, target_src, "--trace-in", spike_p[..], "--budget-p999-ns", "50000"], "", "", 20000);
    check(r_txt.code == 0 && find_bytes(r_txt.out[..], "[FLAG ALLOC_ON_HOT_PATH]") >= 0,
          str("sympathy text-mode --trace-in missing flag: ", r_txt.out[..])[..]);
    let r_emp = proc::run([sym_bin, target_src, "--trace-in="], "", "", 10000);
    check(r_emp.code == 2, "empty --trace-in= must exit 2");
    print("  [2/5] sympathy_join (0% FP clean + skip file_len==0 + GFTBLv1 EF_ALLOC + text-mode parity) OK\n");
}

fn t3_replay_flight_flag(tmp: const u8[:], rep_bin: const u8[:], target_src: const u8[:]) {
    let froot = fs::join(tmp, "flag_repo");
    let _ = fs::make_dirs(fs::join(froot[..], ".gfork")[..]);
    let clean_p = fs::join(tmp, "clean_trace.jsonl");
    let noloc_p = fs::join(tmp, "noloc_trace.jsonl");
    let spike_p = fs::join(tmp, "spike_trace.jsonl");

    // (a) Clean trace -> 0 flags, 0 friction!
    let r_cl = proc::run([rep_bin, "--flight-flag", clean_p[..], "--target", target_src,
                          "--budget-p999-ns", "50000", "--log-friction",
                          "--friction-root", froot[..], "--format=json"], "", "", 20000);
    check(r_cl.code == 0, str("replay flight-flag clean failed: ", r_cl.err[..])[..]);
    assert_valid_json(r_cl.out[..], "flight-flag clean");
    check(find_bytes(r_cl.out[..], "\"flag_count\":0") >= 0 &&
          find_bytes(r_cl.out[..], "\"friction_emitted\":0") >= 0,
          str("clean trace must emit 0 flight flags: ", r_cl.out[..])[..]);

    // (b) Missing SrcLoc fault trace -> fail-closed 0 flags!
    let r_nl = proc::run([rep_bin, "--flight-flag", noloc_p[..], "--target", target_src,
                          "--budget-p999-ns", "50000", "--log-friction",
                          "--friction-root", froot[..], "--format=json"], "", "", 20000);
    check(r_nl.code == 0 && find_bytes(r_nl.out[..], "\"flag_count\":0") >= 0,
          str("missing SrcLoc must emit 0 flight flags: ", r_nl.out[..])[..]);

    // (c) Spike trace -> emits 1 flag + 1 deduped FRICTION; 2nd run deduplicates (`friction_emitted: 0`)!
    let r_sp1 = proc::run([rep_bin, "--flight-flag", spike_p[..], "--target", target_src,
                           "--budget-p999-ns", "50000", "--log-friction",
                           "--friction-root", froot[..], "--format=json"], "", "", 20000);
    check(r_sp1.code == 0, str("replay flight-flag spike1 failed: ", r_sp1.err[..])[..]);
    assert_valid_json(r_sp1.out[..], "flight-flag spike1");
    check(find_bytes(r_sp1.out[..], "\"flag_count\":1") >= 0 &&
          find_bytes(r_sp1.out[..], "\"fix_class\":\"ALLOC_ON_HOT_PATH\"") >= 0 &&
          find_bytes(r_sp1.out[..], "\"friction_emitted\":1") >= 0,
          str("flight-flag spike1 mismatch: ", r_sp1.out[..])[..]);

    // Verify 2nd run on a DIFFERENT trace (different `max_dur_ns` & `count`!) STILL deduplicates via stable BLAKE3 key!
    var spike2_log = trace_ir::TraceLog {};
    trace_ir::record_loc(spike2_log, 3000, 3, 1, 3, trace_ir::EventKind.Call, "api", "", "spikeA",
                         true, 0, 0, 0, 1234567, SrcLoc { file: target_src, line: 5, func: "hot_alloc" });
    trace_ir::record_loc(spike2_log, 4000, 4, 1, 4, trace_ir::EventKind.Call, "api", "", "spikeB",
                         true, 0, 0, 0, 1500000, SrcLoc { file: target_src, line: 5, func: "hot_alloc" });
    var spike2_j: u8[>..] = []; trace_ir::emit_jsonl(spike2_log, spike2_j);
    let spike2_p = fs::join(tmp, "spike_trace_v2.jsonl");
    check(write_file(spike2_p[..], spike2_j[..]), "write spike_trace_v2.jsonl");
    let r_sp2 = proc::run([rep_bin, "--flight-flag", spike2_p[..], "--target", target_src,
                           "--budget-p999-ns", "50000", "--log-friction",
                           "--friction-root", froot[..], "--format=json"], "", "", 20000);
    check(r_sp2.code == 0 &&
          find_bytes(r_sp2.out[..], "\"flag_count\":1") >= 0 &&
          find_bytes(r_sp2.out[..], "\"count\":2") >= 0 &&
          find_bytes(r_sp2.out[..], "\"friction_emitted\":0") >= 0,
          str("flight-flag spike2 with different dur/count must dedup friction: ", r_sp2.out[..])[..]);

    // Pure target fn `clear` sharing name with stdlib `clear` MUST NOT get falsely attributed to stdlib EF_ALLOC!
    var pure_log = trace_ir::TraceLog {};
    trace_ir::record_loc(pure_log, 5000, 5, 1, 5, trace_ir::EventKind.Call, "api", "", "pure_sp",
                         true, 0, 0, 0, 900000, SrcLoc { file: target_src, line: 7, func: "clear" });
    var pure_j: u8[>..] = []; trace_ir::emit_jsonl(pure_log, pure_j);
    let pure_p = fs::join(tmp, "pure_clear_trace.jsonl");
    check(write_file(pure_p[..], pure_j[..]), "write pure_clear_trace.jsonl");
    let r_pc = proc::run([rep_bin, "--flight-flag", pure_p[..], "--target", target_src,
                          "--budget-p999-ns", "50000", "--format=json"], "", "", 20000);
    check(r_pc.code == 0 && find_bytes(r_pc.out[..], "\"fix_class\":\"P999_SPIKE_SRCLOC\"") >= 0,
          str("pure fn clear must not be misattributed to stdlib clear: ", r_pc.out[..])[..]);
    let r_ef = proc::run([rep_bin, "--flight-flag="], "", "", 10000);
    let r_es = proc::run([rep_bin, "--shrink="], "", "", 10000);
    check(r_ef.code == 2 && r_es.code == 2, "empty --flight-flag= / --shrink= must exit 2");
    print("  [3/5] replay flight_flag (0% FP + skip file_len==0 + GFTBLv1 + stable BLAKE3 FRICTION dedup + pure isolation) OK\n");
}

fn t4_replay_shrink_profiles_and_argv_env(tmp: const u8[:], gbin: const u8[:],
                                          rep_bin: const u8[:], helper_bin: const u8[:]) {
    // (a) Multi-profile `--oracle-profile=check --expect-err` shrinks 18-line Goose bug -> <= 4 lines!
    let bug_p = fs::join(tmp, "bug_check.goose");
    let min_p = fs::join(tmp, "bug_check_min.goose");
    let bug_src =
        "import std;\nfn noise_1() -> i64 { return 1; }\nfn noise_2() -> i64 { return 2; }\nfn noise_3() -> i64 { return 3; }\nfn noise_4() -> i64 { return 4; }\nfn noise_5() -> i64 { return 5; }\nfn noise_6() -> i64 { return 6; }\nfn noise_7() -> i64 { return 7; }\nfn noise_8() -> i64 { return 8; }\nfn main() {\n    let a: i64 = 10;\n    let b: i64 = 20;\n    let bad: i64 = \"not_an_int\";\n    print(a + b + bad);\n}\n";
    check(write_file(bug_p[..], bug_src), "write bug_check.goose");
    let r_chk = proc::run([rep_bin, "--shrink", bug_p[..], "--out-shrink", min_p[..],
                           "--oracle-profile", "check", "--expect-err", "i64",
                           "--max-iters", "80", "--timeout-ms", "15000", "--format=json"], "", "", 60000);
    check(r_chk.code == 0, str("shrink check failed: ", r_chk.out[..], r_chk.err[..])[..]);
    assert_valid_json(r_chk.out[..], "shrink check json");
    check(find_bytes(r_chk.out[..], "\"status\":\"SHRUNK\"") >= 0 &&
          find_bytes(r_chk.out[..], "\"flaky\":false") >= 0,
          str("shrink check status mismatch: ", r_chk.out[..])[..]);
    var min_raw: u8[>..] = [];
    check(read_file(min_p[..], min_raw) && min_raw.len > 0 && min_raw.len < bug_src.len / 2 &&
          find_bytes(min_raw[..], "\"not_an_int\"") >= 0,
          str("shrink check must retain bug & cut >50% bytes: ", min_raw[..])[..]);
    // Re-verify minimized output actually fails `goose check`!
    let rechk = proc::run([gbin, "check", "--no-cache", min_p[..]], "", "", 15000);
    check(rechk.code != 0, "minimized bug_check_min.goose must still fail goose check");

    // (b) Custom argv/env-only oracle (0 shell interp: env value contains `;` and `$` metacharacters!).
    let cust_p = fs::join(tmp, "custom_bug.goose");
    let cust_min = fs::join(tmp, "custom_bug_min.goose");
    let cust_src =
        "// line 1\n// line 2\n// line 3\n// line 4\n// line 5\n// BOOM_MARKER\n// line 7\n// line 8\n// line 9\n// line 10\n// line 11\n// line 12\n";
    check(write_file(cust_p[..], cust_src), "write custom_bug.goose");
    let r_cu = proc::run([rep_bin, "--shrink", cust_p[..], "--out-shrink", cust_min[..],
                          "--oracle-cmd", helper_bin, "--oracle-arg", "marker",
                          "--oracle-arg", "{FILE}",
                          "--oracle-env", "CUSTOM_TOK=safe;not_shell$1",
                          "--max-iters", "64", "--timeout-ms", "5000", "--format=json"], "", "", 30000);
    check(r_cu.code == 0, str("custom argv/env shrink failed: ", r_cu.out[..], r_cu.err[..])[..]);
    assert_valid_json(r_cu.out[..], "custom shrink json");
    check(find_bytes(r_cu.out[..], "\"min_lines\":1") >= 0 &&
          find_bytes(r_cu.out[..], "\"flaky\":false") >= 0,
          str("custom shrink must reach 1 line: ", r_cu.out[..])[..]);
    var cmin: u8[>..] = [];
    check(read_file(cust_min[..], cmin) && cmin[..] == "// BOOM_MARKER\n",
          str("custom shrink exact 1-line mismatch: ", cmin[..])[..]);

    // (c) `--max-iters` budget cap strictly enforces `iters <= max_iters` without shrinking to 0B!
    let cap_min = fs::join(tmp, "cap_min.goose");
    let r_cap = proc::run([rep_bin, "--shrink", cust_p[..], "--out-shrink", cap_min[..],
                           "--oracle-cmd", helper_bin, "--oracle-arg", "marker",
                           "--oracle-env", "CUSTOM_TOK=safe;not_shell$1",
                           "--max-iters", "4", "--timeout-ms", "5000", "--format=json"], "", "", 30000);
    check(r_cap.code == 0 &&
          find_bytes(r_cap.out[..], "\"budget_hit\":true") >= 0 &&
          (find_bytes(r_cap.out[..], "\"iters\":3,") >= 0 || find_bytes(r_cap.out[..], "\"iters\":4,") >= 0),
          str("max-iters=4 must set budget_hit=true and strictly keep iters<=4: ", r_cap.out[..])[..]);

    // (d) `--oracle-profile=run` with EMPTY `--expect-err` on a runtime abort MUST NOT collapse to a syntax error!
    let rt_p = fs::join(tmp, "rt_abort.goose");
    let rt_min = fs::join(tmp, "rt_abort_min.goose");
    let rt_src =
        "import std;\nfn unused1() -> i64 { return 1; }\nfn unused2() -> i64 { return 2; }\nfn unused3() -> i64 { return 3; }\nfn main() {\n    let x = 1;\n    abort(\"RT_BOOM\");\n    print(x);\n}\n";
    check(write_file(rt_p[..], rt_src), "write rt_abort.goose");
    let r_rt = proc::run([rep_bin, "--shrink", rt_p[..], "--out-shrink", rt_min[..],
                          "--oracle-profile", "run",
                          "--max-iters", "64", "--timeout-ms", "15000", "--format=json"], "", "", 60000);
    check(r_rt.code == 0 && find_bytes(r_rt.out[..], "\"status\":\"SHRUNK\"") >= 0,
          str("shrink profile=run failed: ", r_rt.out[..], r_rt.err[..])[..]);
    var rt_raw: u8[>..] = [];
    check(read_file(rt_min[..], rt_raw) && find_bytes(rt_raw[..], "abort(\"RT_BOOM\")") >= 0,
          str("profile=run collapsed runtime abort to syntax error: ", rt_raw[..])[..]);
    check(proc::run([gbin, "check", "--no-cache", rt_min[..]], "", "", 15000).code == 0,
          "minimized profile=run repro must remain valid compiling Goose");
    print("  [4/5] replay cmd_shrink (profile=check + profile=run anti-syntax-collapse + argv/env + strict --max-iters) OK\n");
}

fn t5_replay_shrink_flaky_and_timeout_fail_closed(tmp: const u8[:], rep_bin: const u8[:], helper_bin: const u8[:]) {
    let in_p = fs::join(tmp, "custom_bug.goose");

    // (a) Pre-shrink flaky oracle (call 1 fails, call 2 passes) -> immediate FLAKY_ORACLE abort!
    let st1 = fs::join(tmp, "flaky_pre.cnt");
    let out1 = fs::join(tmp, "flaky_pre_out.goose");
    let _ = delete_file(st1[..]); let _ = delete_file(out1[..]);
    let r_fp = proc::run([rep_bin, "--shrink", in_p[..], "--out-shrink", out1[..],
                          "--oracle-cmd", helper_bin, "--oracle-arg", "flaky_pre",
                          "--oracle-arg", st1[..], "--oracle-arg", "{FILE}",
                          "--max-iters", "32", "--timeout-ms", "5000", "--format=json"], "", "", 20000);
    check(r_fp.code != 0 &&
          find_bytes(r_fp.out[..], "\"status\":\"FLAKY_ORACLE\"") >= 0 &&
          find_bytes(r_fp.out[..], "\"flaky\":true") >= 0 &&
          !file_exists(out1[..]),
          str("pre-shrink flaky oracle must abort & not write output: ", r_fp.out[..])[..]);

    // (b) Mid-shrink flaky oracle (passes 2x pre-shrink, fails cand 1st check, passes cand 2nd check!) -> FLAKY_ORACLE abort!
    let st2 = fs::join(tmp, "flaky_mid.cnt");
    let out2 = fs::join(tmp, "flaky_mid_out.goose");
    let _ = delete_file(st2[..]); let _ = delete_file(out2[..]);
    let r_fm = proc::run([rep_bin, "--shrink", in_p[..], "--out-shrink", out2[..],
                          "--oracle-cmd", helper_bin, "--oracle-arg", "flaky_mid",
                          "--oracle-arg", st2[..], "--oracle-arg", "{FILE}",
                          "--max-iters", "32", "--timeout-ms", "5000", "--format=json"], "", "", 20000);
    check(r_fm.code != 0 &&
          find_bytes(r_fm.out[..], "\"status\":\"FLAKY_ORACLE\"") >= 0 &&
          find_bytes(r_fm.out[..], "\"flaky\":true") >= 0 &&
          !file_exists(out2[..]),
          str("mid-shrink flaky oracle must abort & never shrink to 0B: ", r_fm.out[..])[..]);

    // (c) Timeout oracle -> fail-closed ORACLE_ERROR (rc=2)!
    let r_to = proc::run([rep_bin, "--shrink", in_p[..],
                          "--oracle-cmd", helper_bin, "--oracle-arg", "sleep",
                          "--timeout-ms", "150", "--format=json"], "", "", 15000);
    check(r_to.code == 2 && find_bytes(r_to.out[..], "\"status\":\"ORACLE_ERROR\"") >= 0,
          str("timeout oracle must fail closed ORACLE_ERROR: ", r_to.out[..])[..]);

    // (d) NOT_REPRODUCED, invalid/conflicting flags, & --max-iters=1 rejected fail-closed!
    let ok_p = fs::join(tmp, "clean_ok.goose");
    check(write_file(ok_p[..], "import std;\nfn main() { print(1); }\n"), "write clean_ok.goose");
    let r_nr = proc::run([rep_bin, "--shrink", ok_p[..], "--oracle-profile", "check", "--format=json"], "", "", 20000);
    check(r_nr.code == 1 && find_bytes(r_nr.out[..], "\"status\":\"NOT_REPRODUCED\"") >= 0,
          str("passing input must report NOT_REPRODUCED: ", r_nr.out[..])[..]);
    let r_be = proc::run([rep_bin, "--shrink", in_p[..], "--oracle-env", "NO_EQUALS"], "", "", 10000);
    let r_bc = proc::run([rep_bin, "--shrink", in_p[..], "--oracle-cmd="], "", "", 10000);
    let r_bp = proc::run([rep_bin, "--shrink", in_p[..], "--oracle-profile", "bogus"], "", "", 10000);
    let r_cf = proc::run([rep_bin, "--shrink", in_p[..], "--oracle-cmd", helper_bin, "--oracle-profile", "check"], "", "", 10000);
    let r_oa = proc::run([rep_bin, "--shrink", in_p[..], "--oracle-arg", "orphan"], "", "", 10000);
    let r_mi = proc::run([rep_bin, "--shrink", in_p[..], "--max-iters", "1"], "", "", 10000);
    check(r_be.code == 2 && r_bc.code == 2 && r_bp.code == 2 && r_cf.code == 2 && r_oa.code == 2 && r_mi.code == 2,
          "invalid/conflicting shrink flags must exit 2");
    print("  [5/5] replay cmd_shrink fail-closed hazards (pre+mid FLAKY_ORACLE + timeout + NOT_REPRODUCED + bad flags) OK\n");
}

fn main() {
    var gbin: u8[>..] = [];
    find_goose_bin(gbin);
    let tmp, ok_t = fs::make_temp_dir("p54a_rep_ddmin_");
    check(ok_t, "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp[..]); }

    print("=== 54A-REPLAY-DDMIN-FLAGGER Verification ===\n");
    t1_trace_ir_srcloc_emitters();

    // Build target fixture + compiled `sympathy`, `replay`, & tiny `oracle_helper` once into `tmp`!
    let target_p = fs::join(tmp[..], "target_app.goose");
    let target_src =
        "import std;\nfn hot_alloc(n: i64) -> i64 {\n    var buf: u8[>..] = [];\n    for i in 0..n { buf.push((i & 255) as! u8); }\n    return buf.len;\n}\npure fn clear(x: u64) -> u64 = x ^ 1;\nfn main() { print(hot_alloc(8), clear(1)); }\n";
    check(write_file(target_p[..], target_src), "write target_app.goose");

    let helper_src_p = fs::join(tmp[..], "oracle_helper.goose");
    let helper_src =
        "import std, os;\nfn bump_cnt(p: const u8[:]) -> i64 {\n    var raw: u8[>..] = [];\n    var v: i64 = 0;\n    if read_file(p, raw) { let n, ok = parse_int(trim(raw[..])); if ok { v = n; } }\n    v += 1;\n    let _ = write_file(p, str(v)[..]);\n    return v;\n}\nfn main() {\n    let av = args();\n    if av.len < 2 { exit(2); }\n    let mode = av[1];\n    if mode == \"sleep\" { sleep_ms(2000); return; }\n    if mode == \"marker\" {\n        var tok: u8[>..] = []; var sf: u8[>..] = [];\n        if !env(\"CUSTOM_TOK\", tok) || tok[..] != \"safe;not_shell$1\" { exit(0); }\n        if !env(\"GOOSE_SHRINK_FILE\", sf) || sf.len == 0 { exit(0); }\n        var src: u8[>..] = [];\n        if !read_file(av[2], src) { exit(0); }\n        if find_bytes(src[..], \"BOOM_MARKER\") >= 0 { exit(1); }\n        return;\n    }\n    if mode == \"flaky_pre\" {\n        let c = bump_cnt(av[2]);\n        if (c % 2) == 1 { exit(1); }\n        return;\n    }\n    if mode == \"flaky_mid\" {\n        let c = bump_cnt(av[2]);\n        if c <= 3 { exit(1); }\n        return;\n    }\n}\n";
    check(write_file(helper_src_p[..], helper_src), "write oracle_helper.goose");

    let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
    let sym_bin = fs::join(tmp[..], str("sympathy_t", ext)[..]);
    let rep_bin = fs::join(tmp[..], str("replay_t", ext)[..]);
    let hlp_bin = fs::join(tmp[..], str("oracle_helper_t", ext)[..]);

    let gbin_s: const u8[:] = gbin[..];
    let b1 = proc::run([gbin_s, "build", "-O2", "--no-z3", "--no-bce", "tools/sympathy.goose", "-o", sym_bin[..]], "", "", 60000);
    check(b1.code == 0, str("build sympathy failed: ", b1.err[..])[..]);
    let b2 = proc::run([gbin_s, "build", "-O2", "--no-z3", "--no-bce", "tools/replay.goose", "-o", rep_bin[..]], "", "", 60000);
    check(b2.code == 0, str("build replay failed: ", b2.err[..])[..]);
    let b3 = proc::run([gbin_s, "build", "-O0", "--no-z3", "--no-bce", helper_src_p[..], "-o", hlp_bin[..]], "", "", 30000);
    check(b3.code == 0, str("build oracle_helper failed: ", b3.err[..])[..]);

    t2_sympathy_join(tmp[..], sym_bin[..], target_p[..]);
    t3_replay_flight_flag(tmp[..], rep_bin[..], target_p[..]);
    t4_replay_shrink_profiles_and_argv_env(tmp[..], gbin_s, rep_bin[..], hlp_bin[..]);
    t5_replay_shrink_flaky_and_timeout_fail_closed(tmp[..], rep_bin[..], hlp_bin[..]);

    print("PASS: 54A-REPLAY-DDMIN-FLAGGER (5/5)\n");
}
