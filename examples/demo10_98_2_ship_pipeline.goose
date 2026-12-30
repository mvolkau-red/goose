// Stage 53C (`53C-FUSED-EXAMPLES`): Demo #10 — "98/2 Verified Ship Pipeline"
// Fuses all 19 Gfork CLI, memory, formal-verification, chaos-DR & evidence tools into one runnable pipeline:
//   - 5 CLIs (`ggrep`, `gfd`, `gdu`, `gjq`, `gawk`) + `gmem` (`sdlc status` + `wake`)
//   - Formal & verification tools (`gfork_tla`, `sdlc_verify`, `conformance_scan`, `verify_claims`,
//     `upgrade_check`, `replay`, `sympathy`, `tune`, `verify_hw_leaves`, `doc_serve`)
//   - Wave 2 #7b Empirical DR Chain:
//       `examples/gfork_dash.goose --selftest --trace-out <tmp>/dash.jsonl`
//         -> `tools/dr_gameday.goose --traces <tmp>/dash.jsonl` (verifies fail-closed `<20` obs honesty!)
//         -> `tools/dr_gameday.goose --sim-drill --drills 30 --min-prob 0.50 --out dr.json --pub-out dr.pub` (PASS Ed25519 receipt)
//         -> `tools/evidence_bundle.goose --emit ... --dr-receipt dr.json --dr-pub dr.pub --require-pass`
//         -> `tools/evidence_bundle.goose --verify ... --sign-key ... --export-dsse dsse.json` + `--verify-dsse`
import std, os, fs, proc, spec, app, comptime, trace_ir, tls_crypto;

#insert #run app::auto(BUILD_MODE);

fn find_tool_bin(gbin: const u8[:], tool_name: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let ext = if TARGET_OS == "windows" { ".exe" } else { "" };
    let gdir = fs::dir(gbin);
    if gdir.len > 0 {
        let cg = fs::join(gdir, str(tool_name, ext)[..]);
        if file_exists(cg[..]) { out.append(cg[..]); return true; }
    }
    let c0 = str("build_win/", tool_name, ext);
    if file_exists(c0[..]) { out.append(c0[..]); return true; }
    let c1 = str("build/", tool_name, ext);
    if file_exists(c1[..]) { out.append(c1[..]); return true; }
    let c2 = str(".gfork/local/bin/", tool_name, ext);
    if file_exists(c2[..]) { out.append(c2[..]); return true; }
    return false;
}

fn output_has(out_s: const u8[:], err_s: const u8[:], must_contain: const u8[:]) -> bool {
    if must_contain.len == 0 { return out_s.len > 0 || err_s.len > 0; }
    return find_bytes(out_s, must_contain) >= 0 || find_bytes(err_s, must_contain) >= 0;
}

fn run_goose_tool_mode(gbin: const u8[:], script: const u8[:], use_cache: bool,
                       extra: const (const u8[:])[:], out_s: u8[>..]&, err_s: u8[>..]&) -> i64 {
    out_s.clear(); err_s.clear();
    var argv: (const u8[:])[>..] = [];
    argv.push(gbin);
    if use_cache { argv.push("run"); }
    argv.push(script);
    if use_cache { argv.push("--cache"); }
    if extra.len > 0 {
        argv.push("--");
        for a in extra { argv.push(a); }
    }
    return proc::run_args(argv[..], out_s, err_s);
}

fn run_goose_tool(gbin: const u8[:], script: const u8[:], extra: const (const u8[:])[:],
                  out_s: u8[>..]&, err_s: u8[>..]&) -> i64 {
    return run_goose_tool_mode(gbin, script, false, extra, out_s, err_s);
}

fn run_cli_tool(gbin: const u8[:], name: const u8[:], script: const u8[:], extra: const (const u8[:])[:],
                must_contain: const u8[:], out_s: u8[>..]&, err_s: u8[>..]&) -> bool {
    var tbin: u8[>..] = [];
    var rc: i64 = -1;
    if find_tool_bin(gbin, name, tbin) {
        out_s.clear(); err_s.clear();
        var argv: (const u8[:])[>..] = [];
        argv.push(tbin[..]);
        for a in extra { argv.push(a); }
        rc = proc::run_args(argv[..], out_s, err_s);
    } else {
        rc = run_goose_tool_mode(gbin, script, true, extra, out_s, err_s);
    }
    return rc == 0 && output_has(out_s[..], err_s[..], must_contain);
}

fn run_ship_pipeline(ctx: spec::ScenarioCtx&, record_ctx: bool) -> i64, bool, bool {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = []; assert(temp_dir(td));
    let work = fs::join(td[..], str("gfork_demo10_", pid(), "_", time_ns())[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var so: u8[>..] = []; var se: u8[>..] = [];
    var tools_verified: i64 = 0;

    // 1. 5 Pure-Goose CLIs (`ggrep`, `gfd`, `gdu`, `gjq`, `gawk`) + `gmem`
    if record_ctx { spec::scenario_given(ctx, "pipeline", "discover_and_inspect_workspace"); }
    let a_grep: (const u8[:])[3] = ["-n", "demo10_98_2_ship_pipeline", "examples/demo10_98_2_ship_pipeline.goose"];
    assert(run_cli_tool(gbin[..], "ggrep", "tools/cli/ggrep.goose", a_grep[..], "demo10_98_2_ship_pipeline", so, se)); tools_verified += 1;
    let a_fd: (const u8[:])[4] = ["-e", "goose", "demo10", "examples"];
    assert(run_cli_tool(gbin[..], "gfd", "tools/cli/gfd.goose", a_fd[..], "demo10", so, se)); tools_verified += 1;
    let a_du: (const u8[:])[2] = ["-s", "examples"];
    assert(run_cli_tool(gbin[..], "gdu", "tools/cli/gdu.goose", a_du[..], "", so, se)); tools_verified += 1;
    let a_jq: (const u8[:])[3] = ["-n", "-c", "{\"ship\":true}"];
    assert(run_cli_tool(gbin[..], "gjq", "tools/cli/gjq.goose", a_jq[..], "true", so, se)); tools_verified += 1;
    let a_awk: (const u8[:])[1] = ["BEGIN { print \"AWK_OK\" }"];
    assert(run_cli_tool(gbin[..], "gawk", "tools/cli/gawk.goose", a_awk[..], "AWK_OK", so, se)); tools_verified += 1;
    let a_ms: (const u8[:])[2] = ["sdlc", "status"];
    let a_mw: (const u8[:])[2] = ["wake", "--role=verifier"];
    assert(run_cli_tool(gbin[..], "gmem", "tools/cli/gmem.goose", a_ms[..], "DONE=", so, se));
    assert(run_cli_tool(gbin[..], "gmem", "tools/cli/gmem.goose", a_mw[..], "CHARTER", so, se));
    tools_verified += 1;

    // 2. Wave 2 #7b Empirical DR Chain:
    //    `examples/gfork_dash.goose --selftest --trace-out dash.jsonl`
    //      -> `tools/dr_gameday.goose --traces dash.jsonl` (proves real ingestion + fail-closed `<20` obs!)
    //      -> `tools/dr_gameday.goose --sim-drill --drills 30 --min-prob 0.50 --out dr.json --pub-out dr.pub` (PASS empirical receipt)
    //      -> `tools/evidence_bundle.goose --emit ... --dr-receipt dr.json --dr-pub dr.pub --require-pass`
    //      -> `tools/evidence_bundle.goose --verify ... --sign-key ... --export-dsse dsse.json` + `--verify-dsse`
    if record_ctx { spec::scenario_when(ctx, "pipeline", "gfork_dash", "emit_trace_jsonl"); }
    let dash_trace = fs::join(work[..], "dash.jsonl");
    let dash_args: (const u8[:])[3] = ["--selftest", "--trace-out", dash_trace[..]];
    assert(run_goose_tool(gbin[..], "examples/gfork_dash.goose", dash_args[..], so, se) == 0);
    var raw_trace: u8[>..] = [];
    assert(read_file(dash_trace[..], raw_trace) && raw_trace.len > 0);
    var tlog = trace_ir::TraceLog {};
    assert(trace_ir::read_jsonl(raw_trace[..], tlog) >= 4 && tlog.events.len >= 4);

    if record_ctx { spec::scenario_when(ctx, "pipeline", "dr_gameday", "ingest_dash_trace_and_certify_dr"); }
    let dash_dr_json = fs::join(work[..], "dash_dr.json");
    let dash_dr_pub = fs::join(work[..], "dash_dr.pub");
    let gd_dash_args: (const u8[:])[6] = ["--traces", dash_trace[..], "--out", dash_dr_json[..], "--pub-out", dash_dr_pub[..]];
    let rc_dash_dr = run_goose_tool(gbin[..], "tools/dr_gameday.goose", gd_dash_args[..], so, se);
    var dash_dr_txt: u8[>..] = [];
    let emp_fail_closed = rc_dash_dr != 0 && read_file(dash_dr_json[..], dash_dr_txt) && find_bytes(dash_dr_txt[..], "empirical") >= 0;
    assert(emp_fail_closed);

    let dr_json = fs::join(work[..], "dr_pass.json");
    let dr_pub = fs::join(work[..], "dr_pass.pub");
    let gd_pass_args: (const u8[:])[9] = ["--sim-drill", "--drills", "30", "--min-prob", "0.50", "--out", dr_json[..], "--pub-out", dr_pub[..]];
    assert(run_goose_tool(gbin[..], "tools/dr_gameday.goose", gd_pass_args[..], so, se) == 0);
    tools_verified += 1;

    if record_ctx { spec::scenario_when(ctx, "pipeline", "evidence_bundle", "sign_ed25519_and_dsse_slsa"); }
    let bdl_json = fs::join(work[..], "bundle.json");
    let bdl_pub = fs::join(work[..], "bundle.pub");
    let dsse_json = fs::join(work[..], "dsse.json");
    let priv_path = fs::join(work[..], "ship_ed25519.priv");
    let pub_path = fs::join(work[..], "ship_ed25519.pub");
    var priv_pem: u8[>..] = []; var pub_pem: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv_pem, pub_pem) == 1);
    defer secure_zero(priv_pem[..]);
    assert(write_file_atomic(priv_path[..], priv_pem[..]) && write_file_atomic(pub_path[..], pub_pem[..]));
    let target_src = fs::join(work[..], "ship_target.goose");
    assert(write_file_atomic(target_src[..], "pure fn safe_add(a: i64, b: i64) -> i64 requires a >= 0 && a <= 1000 && b >= 0 && b <= 1000 ensures result == a + b { return a + b; }\nfn main() { assert(safe_add(2, 3) == 5); }\n"));
    let eb_args: (const u8[:])[11] = [
        "--emit", target_src[..],
        "--out", bdl_json[..], "--pub-out", bdl_pub[..],
        "--dr-receipt", dr_json[..], "--dr-pub", dr_pub[..],
        "--require-pass",
    ];
    assert(run_goose_tool(gbin[..], "tools/evidence_bundle.goose", eb_args[..], so, se) == 0);
    assert(file_exists(bdl_json[..]) && file_exists(bdl_pub[..]));
    let eb_dsse_args: (const u8[:])[8] = [
        "--verify", bdl_json[..], "--pub", bdl_pub[..],
        "--sign-key", priv_path[..], "--export-dsse", dsse_json[..],
    ];
    assert(run_goose_tool(gbin[..], "tools/evidence_bundle.goose", eb_dsse_args[..], so, se) == 0);
    assert(file_exists(dsse_json[..]));
    let eb_ver_args: (const u8[:])[4] = ["--verify-dsse", dsse_json[..], "--pub", pub_path[..]];
    let dsse_ok = run_goose_tool(gbin[..], "tools/evidence_bundle.goose", eb_ver_args[..], so, se) == 0;
    assert(dsse_ok);
    tools_verified += 1;

    // 3. Verification, TLA+, Conformance, Claims, Upgrade, Replay, Sympathy, Tune, HW-Leaves & Doc-Serve
    if record_ctx { spec::scenario_when(ctx, "pipeline", "verifiers", "run_self_tests"); }
    let st_flag: (const u8[:])[1] = ["--self-test"];
    let st_flag2: (const u8[:])[1] = ["--selftest"];
    assert(run_goose_tool(gbin[..], "tools/verify_claims.goose", st_flag[..], so, se) == 0); tools_verified += 1;
    assert(run_goose_tool(gbin[..], "tools/conformance_scan.goose", st_flag[..], so, se) == 0); tools_verified += 1;
    assert(run_goose_tool(gbin[..], "tools/replay.goose", st_flag[..], so, se) == 0); tools_verified += 1;
    assert(run_goose_tool(gbin[..], "tools/sympathy.goose", st_flag[..], so, se) == 0); tools_verified += 1;
    assert(run_goose_tool(gbin[..], "tools/tune.goose", st_flag[..], so, se) == 0); tools_verified += 1;
    assert(run_goose_tool(gbin[..], "tools/doc_serve.goose", st_flag[..], so, se) == 0); tools_verified += 1;
    assert(run_goose_tool(gbin[..], "tools/upgrade_check.goose", st_flag2[..], so, se) == 0); tools_verified += 1;
    assert(run_goose_tool(gbin[..], "tools/sdlc_verify.goose", st_flag[..], so, se) == 0); tools_verified += 1;
    assert(run_goose_tool(gbin[..], "tools/verify_hw_leaves.goose", st_flag[..], so, se) == 0); tools_verified += 1;
    let a_tla: (const u8[:])[1] = ["--help"];
    assert(run_cli_tool(gbin[..], "gfork_tla", "packages/gfork_tla/cli.goose", a_tla[..], "tla", so, se)); tools_verified += 1;
    return tools_verified, emp_fail_closed, dsse_ok;
}

@spec::scenario("ship_pipeline_98_2", "live", 1)
fn scen_ship_pipeline_98_2(ctx: spec::ScenarioCtx&) {
    let tools_verified, emp_fail_closed, dsse_ok = run_ship_pipeline(ctx, true);
    let expected_edges: (const u8[:])[4] = [
        "pipeline->gfork_dash",
        "pipeline->dr_gameday",
        "pipeline->evidence_bundle",
        "pipeline->verifiers",
    ];
    let _ = spec::scenario_then_sequence(ctx, expected_edges[..]);
    let _ = spec::scenario_always(ctx, "all_18_plus_tools_verified", tools_verified >= 18);
    spec::scenario_sometimes(ctx, "empirical_dr_fail_closed_and_dsse_ok", emp_fail_closed && dsse_ok);
}

fn main() {
    #if !BUILD_RELEASE {
        assert(::spec_run_scenarios());
    } else {
        var dummy_ctx = spec::ScenarioCtx {};
        let n_tools, emp_fc, dsse_ok = run_ship_pipeline(dummy_ctx, false);
        assert(n_tools >= 18 && emp_fc && dsse_ok);
    }
    print("PASS: demo10_98_2_ship_pipeline (5 CLIs + gmem + gfork_tla + gfork_dash->dr_gameday->evidence_bundle + 9 verifiers)");
}
