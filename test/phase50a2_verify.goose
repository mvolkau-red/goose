// Stage 50A-2 Comprehensive Verification Suite (`test/phase50a2_verify.goose`).
// Covers EVERY 50A-2 gate item across Win11 & WSL2:
//   1. Unified 3-stage `types.goose` (`infer-types` `PROVED_INDUCTIVE`, `@typeAlias:`, `quint --target tlc` Apalache spec)
//   2. 6 Beyond-TLC Wins (`M7` `<><<A>>_v`, `M8` `InitCond => [][A]_v`, `M9` unordered `N_AND` Kahn topo sort,
//      `M10` Helwer `[Next]_v^+` vs `Next^+`, `M11` Machine-Closed Fairness Linter, Z3 `Reals` `QF_LRA` prove & refute)
//   3. 1000x Instrumentality (`repl`, `dap` O(1) `stepBack`, `studio` SSE/`AnimView`/Next-Witness, `lsp`, 7-lang `gen-tests`)
//   4. 46A Trace Validation (`trace --trace-coverage` + warm `tla_trace1` CAS)
//   5. `gfork_prism` `par simd for` bit-exact `[p_lo, p_hi]` parity & Certified TLA+ IMDP (`gfork_tla imdp`)
//   6. `CP-192a` Proof Spine (`E3` Z3 `distinct`/`TableBounds`, `E4` 12-lang FFI `distinct` overlap guards, `E5` `DT_CLAIM` DBSP ratchet)

#import checks;
import std, os, fs, proc, json, gfork_prism, gfork_mem, checks, comptime;

fn bin_path(env_name: const u8[:], win_def: const u8[:], posix_def: const u8[:], out: u8[>..]&) {
    out.clear();
    if env(env_name, out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if TARGET_OS == "windows" { out.append(win_def); } else { out.append(posix_def); }
}

fn framed(payload: const u8[:], out: u8[>..]&) {
    format(out, "Content-Length: ", payload.len, "\r\n\r\n", payload);
}

fn run_with_stdin(av: (const u8[:])[:], stdin_data: const u8[:], out: u8[>..]&) -> i64 {
    out.clear();
    let ch0, ok = proc::spawn(av);
    if !ok { let _ = proc::kill(ch0); return -1; }
    var ch: linear proc::Child = ch0;
    if stdin_data.len > 0 { let _ = proc::write(ch, stdin_data); }
    proc::close_stdin(ch);
    var ln: u8[>..] = [];
    loop {
        ln.clear();
        let r = proc::read_line_timeout(ch, ln, 15000);
        if r != 1 { break; }
        out.append(ln[..]);
        out.push('\n');
    }
    return proc::wait(ch);
}

// E3: Z3 `#verify` with `distinct` slice params + `const` global integer LUT (`TableBounds`)!
const LUT_BONUS: i64[4] = [1, 2, 3, 4];

#verify
fn e3_distinct_lut_step(a: distinct i64[:], b: distinct const i64[:], k: i64) -> i64 {
    if a.len < 2 || b.len < 2 || k < 0 || k >= 4 { return 0; }
    let b0 = b[0];
    a[0] = b0 + LUT_BONUS[k];
    // Because `a` and `b` are `distinct`, writing `a[0]` cannot clobber `b[0]`, and `LUT_BONUS[k] in [1, 4]`!
    assert(b[0] == b0);
    assert(a[0] >= b0 + 1 && a[0] <= b0 + 4);
    return a[0];
}

// E4 + E5: Comptime `export_distinct_audit` & `claim_ledger_digest` / `claim_ratchet`!
#check #run checks::export_distinct_audit();
#check #run checks::claim_ratchet(1000000, 0);
#check #run {
    var dig: u8[>..] = [];
    checks::claim_ledger_digest(dig);
    assert(dig.len == 64);
};

fn main() {
    var goose_bin: u8[>..] = [];
    var tlc_bin: u8[>..] = [];
    var tla2g_bin: u8[>..] = [];
    var gtla_bin: u8[>..] = [];
    bin_path("GOOSE_BIN", "build_win/goose.exe", "build/goose", goose_bin);
    bin_path("GOOSE_TLC_BIN", "build_win/tlc.exe", "build/tlc", tlc_bin);
    bin_path("GOOSE_TLA2GOOSE_BIN", "build_win/tla2goose.exe", "build/tla2goose", tla2g_bin);
    bin_path("GOOSE_GFORK_TLA_BIN", "build_win/gfork_tla.exe", "build/gfork_tla", gtla_bin);
    assert(file_exists(goose_bin[..]));
    assert(file_exists(tlc_bin[..]));
    assert(file_exists(tla2g_bin[..]));
    assert(file_exists(gtla_bin[..]));

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var work: u8[>..] = [];
    fs::join(work, td, str("gfork_50a2_verify_", clock_ns()));
    assert(make_dir(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var passed: i64 = 0;

    // ---- 1. E3 live runtime check ----
    var aa: i64[4] = [0, 0, 0, 0];
    let bb: i64[4] = [10, 20, 30, 40];
    assert(e3_distinct_lut_step(aa[..], bb[..], 2) == 13);
    passed += 1;

    // ---- 2. Unified 3-Stage `types.goose` (`PROVED_INDUCTIVE` + Snowcat `@typeAlias:` + `quint --target tlc` Apalache) ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "CounterType.tla");
        var p_cfg: u8[>..] = []; fs::join(p_cfg, work[..], "CounterType.cfg");
        let spec = "---- MODULE CounterType ----\nEXTENDS Integers\nVARIABLES x, flag\nInit == x = 0 /\\ flag = FALSE\nInc == x < 3 /\\ x' = x + 1 /\\ flag' = TRUE\nReset == x' = 0 /\\ flag' = FALSE\nNext == Inc \\/ Reset\nSafe == x >= 0\n====\n";
        let cfg = "INIT Init\nNEXT Next\nINVARIANT Safe\n";
        assert(write_file(p_tla[..], spec) && write_file(p_cfg[..], cfg));
        var out: u8[>..] = []; var err: u8[>..] = [];
        let av: (const u8[:])[6] = [gtla_bin[..], "infer-types", "--tlc", tlc_bin[..], p_tla[..], p_cfg[..]];
        let rc = proc::run_args(av[..], out, err, "", "", 20000);
        assert(rc == 0);
        assert(find(out[..], "PROVED_INDUCTIVE") >= 0);
        assert(find(out[..], "\"snowcat\":\"Bool\"") >= 0);

        // Quint/Apalache native execution (`EXTENDS Apalache`, `@typeAlias:`, `ApaFoldSet`, `ApaFoldSeqLeft`, `SetAsFun`, `Expand`, `Skolem`, `ConstCardinality`, `Guess`)
        var q_tla: u8[>..] = []; fs::join(q_tla, work[..], "QuintApa.tla");
        var q_cfg: u8[>..] = []; fs::join(q_cfg, work[..], "QuintApa.cfg");
        let qspec = "---- MODULE QuintApa ----\nEXTENDS Integers, Sequences, Apalache\n\\* @typeAlias: myInt = Int;\n\\* @type: s : $myInt;\nVARIABLES s, f\nAdd(a, b) == a + b\nInit == s = ApaFoldSet(Add, 0, {1, 2, 3}) /\\ f = SetAsFun({<<1, 10>>, <<2, 20>>})\nNext == s' = ApaFoldSeqLeft(Add, 0, <<1, 2, 3>>) /\\ f' = Expand(Skolem(f))\nInv == s = 6 /\\ f[1] = 10 /\\ ConstCardinality(TRUE) /\\ Guess({42}) = 42\n====\n";
        let qcfg = "INIT Init\nNEXT Next\nINVARIANT Inv\n";
        assert(write_file(q_tla[..], qspec) && write_file(q_cfg[..], qcfg));
        out.clear(); err.clear();
        let qav: (const u8[:])[4] = [tlc_bin[..], "--exact", q_tla[..], q_cfg[..]];
        let qrc = proc::run_args(qav[..], out, err, "", "", 15000);
        assert(qrc == 0);
        passed += 1;
    }

    // ---- 3. M7 (`<><<A>>_v` action-eventually & stutter-leak rejection) ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "M7.tla");
        var p_cfg_ok: u8[>..] = []; fs::join(p_cfg_ok, work[..], "M7_ok.cfg");
        var p_cfg_bad: u8[>..] = []; fs::join(p_cfg_bad, work[..], "M7_bad.cfg");
        let spec = "---- MODULE M7 ----\nEXTENDS Integers\nVARIABLES x\nInit == x = 0\nInc == x = 0 /\\ x' = 1\nStut == x = 0 /\\ x' = 0\nNext == Inc \\/ Stut\nSpecFair == Init /\\ [][Next]_x /\\ WF_x(Inc)\nSpecUnfair == Init /\\ [][Next]_x\nEvInc == <><<Inc>>_x\nEvStut == <><<Stut>>_x\n====\n";
        assert(write_file(p_tla[..], spec));
        assert(write_file(p_cfg_ok[..], "SPECIFICATION SpecFair\nCHECK_DEADLOCK FALSE\nPROPERTY EvInc\n"));
        assert(write_file(p_cfg_bad[..], "SPECIFICATION SpecFair\nCHECK_DEADLOCK FALSE\nPROPERTY EvStut\n"));
        var out: u8[>..] = []; var err: u8[>..] = [];
        let av1: (const u8[:])[4] = [tlc_bin[..], "--exact", p_tla[..], p_cfg_ok[..]];
        assert(proc::run_args(av1[..], out, err, "", "", 15000) == 0);
        out.clear(); err.clear();
        // `Stut` leaves `x' = x` unchanged so `<<Stut>>_x` is FALSE on stuttering -> MUST FAIL (rc=12)!
        let av2: (const u8[:])[4] = [tlc_bin[..], "--exact", p_tla[..], p_cfg_bad[..]];
        assert(proc::run_args(av2[..], out, err, "", "", 15000) == 12);
        passed += 1;
    }

    // ---- 4. M8 (`InitCond => [][A]_v` strictly gated on InitCond) ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "M8.tla");
        var p_cfg_ok: u8[>..] = []; fs::join(p_cfg_ok, work[..], "M8_ok.cfg");
        var p_cfg_bad: u8[>..] = []; fs::join(p_cfg_bad, work[..], "M8_bad.cfg");
        let spec = "---- MODULE M8 ----\nEXTENDS Integers\nVARIABLES x\nInit == x \\in {0, 10}\nNext == IF x = 0 THEN x' = 1 ELSE IF x = 1 THEN x' = 1 ELSE IF x = 10 THEN x' = 5 ELSE x' = 5\nPropOk == (x = 0) => [][x' >= x]_x\nPropBad == (x = 10) => [][x' >= x]_x\n====\n";
        assert(write_file(p_tla[..], spec));
        assert(write_file(p_cfg_ok[..], "INIT Init\nNEXT Next\nPROPERTY PropOk\n"));
        assert(write_file(p_cfg_bad[..], "INIT Init\nNEXT Next\nPROPERTY PropBad\n"));
        var out: u8[>..] = []; var err: u8[>..] = [];
        let av1: (const u8[:])[4] = [tlc_bin[..], "--exact", p_tla[..], p_cfg_ok[..]];
        assert(proc::run_args(av1[..], out, err, "", "", 15000) == 0);
        out.clear(); err.clear();
        let av2: (const u8[:])[4] = [tlc_bin[..], "--exact", p_tla[..], p_cfg_bad[..]];
        assert(proc::run_args(av2[..], out, err, "", "", 15000) == 12);
        passed += 1;
    }

    // ---- 5. M9 (Unordered `N_AND` Kahn topo sort + pure unprimed guard preservation) ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "M9.tla");
        var p_cfg: u8[>..] = []; fs::join(p_cfg, work[..], "M9.cfg");
        let spec = "---- MODULE M9 ----\nEXTENDS Integers\nVARIABLES x, y\nInit == x = 0 /\\ y = 0\nStepA == x < 3 /\\ y' = x' + 1 /\\ x' = x + 1\nStepGuard == y /= 0 /\\ (10 \\div y) >= 1 /\\ x' = x /\\ y' = y\nNext == StepA \\/ StepGuard\nInv == (x = 0 => y = 0) /\\ (x > 0 => y = x + 1)\n====\n";
        assert(write_file(p_tla[..], spec) && write_file(p_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var out: u8[>..] = []; var err: u8[>..] = [];
        let av: (const u8[:])[4] = [tlc_bin[..], "--exact", p_tla[..], p_cfg[..]];
        assert(proc::run_args(av[..], out, err, "", "", 15000) == 0);
        passed += 1;
    }

    // ---- 6. M10 (Helwer `[]ENABLED([Next]_v^+ /\ P')` vs `Next^+` separation) ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "M10.tla");
        var p_cfg_ok: u8[>..] = []; fs::join(p_cfg_ok, work[..], "M10_ok.cfg");
        var p_cfg_bad: u8[>..] = []; fs::join(p_cfg_bad, work[..], "M10_bad.cfg");
        let spec = "---- MODULE M10 ----\nEXTENDS Integers\nVARIABLES x\nInit == x = 0\nNext == x < 2 /\\ x' = x + 1\nReachRefl == []ENABLED(([Next]_x)^+ /\\ x' = 2)\nReachIrrefl == []ENABLED((Next)^+ /\\ x' = 2)\n====\n";
        assert(write_file(p_tla[..], spec));
        assert(write_file(p_cfg_ok[..], "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\nPROPERTY ReachRefl\n"));
        assert(write_file(p_cfg_bad[..], "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\nPROPERTY ReachIrrefl\n"));
        var out: u8[>..] = []; var err: u8[>..] = [];
        let av1: (const u8[:])[4] = [tlc_bin[..], "--exact", p_tla[..], p_cfg_ok[..]];
        assert(proc::run_args(av1[..], out, err, "", "", 15000) == 0);
        out.clear(); err.clear();
        let av2: (const u8[:])[4] = [tlc_bin[..], "--exact", p_tla[..], p_cfg_bad[..]];
        assert(proc::run_args(av2[..], out, err, "", "", 15000) == 12);
        passed += 1;
    }

    // ---- 7. M11 (Machine-Closed Fairness Linter: preserves stutter self-loop on disabled A, catches non-MC orphan WF) ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "M11.tla");
        var p_cfg_ok: u8[>..] = []; fs::join(p_cfg_ok, work[..], "M11_ok.cfg");
        var p_cfg_bad: u8[>..] = []; fs::join(p_cfg_bad, work[..], "M11_bad.cfg");
        let spec = "---- MODULE M11 ----\nEXTENDS Integers\nVARIABLES x\nInit == x = 0\nInc == x < 2 /\\ x' = x + 1\nOrphan == x = 2 /\\ x' = 3\nNext == Inc\nSpecOk == Init /\\ [][Next]_x /\\ WF_x(Inc)\nSpecBad == Init /\\ [][Next]_x /\\ WF_x(Orphan)\n====\n";
        assert(write_file(p_tla[..], spec));
        assert(write_file(p_cfg_ok[..], "SPECIFICATION SpecOk\nCHECK_DEADLOCK FALSE\n"));
        assert(write_file(p_cfg_bad[..], "SPECIFICATION SpecBad\nCHECK_DEADLOCK FALSE\n"));
        var out: u8[>..] = []; var err: u8[>..] = [];
        let av1: (const u8[:])[5] = [tlc_bin[..], "--exact", "--check-machine-closed", p_tla[..], p_cfg_ok[..]];
        assert(proc::run_args(av1[..], out, err, "", "", 15000) == 0);
        out.clear(); err.clear();
        let av2: (const u8[:])[5] = [tlc_bin[..], "--exact", "--check-machine-closed", p_tla[..], p_cfg_bad[..]];
        assert(proc::run_args(av2[..], out, err, "", "", 15000) == 12);
        passed += 1;
    }

    // ---- 8. Z3 `Reals` `QF_LRA` Live Prove & Refute ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "RealAvg.tla");
        var p_cfg_ok: u8[>..] = []; fs::join(p_cfg_ok, work[..], "RealAvg_ok.cfg");
        var p_cfg_bad: u8[>..] = []; fs::join(p_cfg_bad, work[..], "RealAvg_bad.cfg");
        let spec = "---- MODULE RealAvg ----\nEXTENDS Reals\n\\* @type: x : Real;\nVARIABLES x\nInit == x = 0\nNext == x' = (x + 1) / 2\nInvOk == 0 <= x /\\ x <= 1\nInvBad == x <= 0\n====\n";
        assert(write_file(p_tla[..], spec));
        assert(write_file(p_cfg_ok[..], "INIT Init\nNEXT Next\nINVARIANT InvOk\n"));
        assert(write_file(p_cfg_bad[..], "INIT Init\nNEXT Next\nINVARIANT InvBad\n"));
        var out: u8[>..] = []; var err: u8[>..] = [];
        // Pass explicit cfg for both prove (PASS) and refute (FAIL/CTI)!
        let pav1: (const u8[:])[8] = [gtla_bin[..], "prove", "--k", "2", "--tlc", tlc_bin[..], p_tla[..], p_cfg_ok[..]];
        let rc_ok = proc::run_args(pav1[..], out, err, "", "", 20000);
        assert(rc_ok == 0);
        assert(find(out[..], "PROVED") >= 0);
        out.clear(); err.clear();
        let pav2: (const u8[:])[8] = [gtla_bin[..], "prove", "--k", "2", "--tlc", tlc_bin[..], p_tla[..], p_cfg_bad[..]];
        let rc_bad = proc::run_args(pav2[..], out, err, "", "", 20000);
        assert(rc_bad != 0);
        passed += 1;
    }

    // ---- 9. 1000x Instrumentality (`repl`, `dap` O(1) `stepBack`, `studio` HTML+SSE+Next-Witness, `lsp`, 7-lang `gen-tests`) ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "InstSpec.tla");
        var p_cfg: u8[>..] = []; fs::join(p_cfg, work[..], "InstSpec.cfg");
        let spec = "---- MODULE InstSpec ----\nEXTENDS Integers\nVARIABLES x\nInit == x = 0\nInc == x < 3 /\\ x' = x + 1\nReset == x > 0 /\\ x' = 0\nNext == Inc \\/ Reset\nSafe == x >= 0 /\\ x <= 3\n====\n";
        assert(write_file(p_tla[..], spec) && write_file(p_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Safe\n"));

        // 9a. `repl`: init -> step 0 -> eval -> back (O(1) cursor=0) -> witness -> graph -> hist -> quit
        var out: u8[>..] = []; var err: u8[>..] = [];
        let repl_in = "step 0\neval x + 10\nback\nwitness x = 2\ngraph 2\nhist x\nquit\n";
        let rav: (const u8[:])[6] = [gtla_bin[..], "repl", "--tlc", tlc_bin[..], p_tla[..], p_cfg[..]];
        assert(run_with_stdin(rav[..], repl_in, out) == 0);
        assert(find(out[..], "\"value\":11") >= 0);
        assert(find(out[..], "\"cursor\":0") >= 0);
        assert(find(out[..], "\"found\":true") >= 0);
        assert(find(out[..], "\"action_counts\":") >= 0);
        assert(find(out[..], "\"bins\":") >= 0);

        // 9b. `dap`: initialize (`supportsStepBack:true`) -> launch -> next -> variables (x=1) -> stepBack -> variables (x=0) -> disconnect
        var dap_in: u8[>..] = [];
        framed("{\"seq\":1,\"type\":\"request\",\"command\":\"initialize\",\"arguments\":{}}", dap_in);
        framed("{\"seq\":2,\"type\":\"request\",\"command\":\"launch\",\"arguments\":{}}", dap_in);
        framed("{\"seq\":3,\"type\":\"request\",\"command\":\"next\",\"arguments\":{\"idx\":0}}", dap_in);
        framed("{\"seq\":4,\"type\":\"request\",\"command\":\"variables\",\"arguments\":{\"variablesReference\":1}}", dap_in);
        framed("{\"seq\":5,\"type\":\"request\",\"command\":\"stepBack\",\"arguments\":{}}", dap_in);
        framed("{\"seq\":6,\"type\":\"request\",\"command\":\"variables\",\"arguments\":{\"variablesReference\":1}}", dap_in);
        framed("{\"seq\":7,\"type\":\"request\",\"command\":\"disconnect\",\"arguments\":{}}", dap_in);
        out.clear(); err.clear();
        let dav: (const u8[:])[6] = [gtla_bin[..], "dap", "--tlc", tlc_bin[..], p_tla[..], p_cfg[..]];
        assert(run_with_stdin(dav[..], dap_in[..], out) == 0);
        assert(find(out[..], "\"supportsStepBack\":true") >= 0);
        assert(find(out[..], "\"name\":\"x\",\"value\":\"1\"") >= 0);
        assert(find(out[..], "\"command\":\"stepBack\"") >= 0);
        assert(find(out[..], "\"name\":\"x\",\"value\":\"0\"") >= 0);

        // 9c. `studio`: verify `<500`L zero-dep dm-style HTML with SSE + AnimView + Swimlanes + Ego-Graph + Next Witness + Histogram
        out.clear(); err.clear();
        let sav: (const u8[:])[8] = [gtla_bin[..], "studio", "--dump-html", "--hist-expr", "x", "--tlc", tlc_bin[..], p_tla[..]];
        assert(proc::run_args(sav[..], out, err, "", "", 15000) == 0);
        assert(find(out[..], "EventSource('/events')") >= 0);
        assert(find(out[..], "AnimView SVG") >= 0);
        assert(find(out[..], "Next Witness") >= 0);
        assert(find(out[..], "oklch(") >= 0);

        // 9d. `lsp`: initialize -> didOpen -> hover -> definition -> completion -> shutdown -> exit
        var lsp_in: u8[>..] = [];
        framed("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}", lsp_in);
        var did_open: u8[>..] = [];
        did_open.append("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":\"file:///InstSpec.tla\",\"text\":\"---- MODULE InstSpec ----\\nEXTENDS Integers\\nVARIABLES x\\nInit == x = 0\\nNext == x' = x\\n====\\n\"}}}");
        framed(did_open[..], lsp_in);
        framed("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"textDocument/hover\",\"params\":{\"textDocument\":{\"uri\":\"file:///InstSpec.tla\"},\"position\":{\"line\":3,\"character\":1}}}", lsp_in);
        framed("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"textDocument/definition\",\"params\":{\"textDocument\":{\"uri\":\"file:///InstSpec.tla\"},\"position\":{\"line\":3,\"character\":1}}}", lsp_in);
        framed("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"textDocument/completion\",\"params\":{\"textDocument\":{\"uri\":\"file:///InstSpec.tla\"},\"position\":{\"line\":3,\"character\":1}}}", lsp_in);
        framed("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"shutdown\",\"params\":null}", lsp_in);
        framed("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}", lsp_in);
        out.clear(); err.clear();
        let lav: (const u8[:])[4] = [gtla_bin[..], "lsp", "--tlc", tlc_bin[..]];
        assert(run_with_stdin(lav[..], lsp_in[..], out) == 0);
        assert(find(out[..], "publishDiagnostics") >= 0);
        assert(find(out[..], "OPERATOR Init") >= 0);
        assert(find(out[..], "\"label\":\"Init\"") >= 0);

        // 9e. `gen-tests`: all 7 languages + verify generated Goose test passes `goose check`!
        let langs: (const u8[:])[7] = ["goose", "rust", "csharp", "python", "go", "java", "ts"];
        for lg in langs {
            out.clear(); err.clear();
            let gav: (const u8[:])[8] = [gtla_bin[..], "gen-tests", "--lang", lg, "--tlc", tlc_bin[..], p_tla[..], p_cfg[..]];
            assert(proc::run_args(gav[..], out, err, "", "", 15000) == 0);
            assert(find(out[..], "Inc") >= 0 && find(out[..], "Reset") >= 0);
            if lg == "goose" {
                var gtp: u8[>..] = []; fs::join(gtp, work[..], "mbt_check.goose");
                assert(write_file(gtp[..], out[..]));
                var co: u8[>..] = []; var ce: u8[>..] = [];
                let cav: (const u8[:])[3] = [goose_bin[..], "check", gtp[..]];
                assert(proc::run_args(cav[..], co, ce, "", "", 15000) == 0);
            }
        }
        passed += 1;
    }

    // ---- 10. 46A Trace Validation (`trace --trace-coverage` + warm `tla_trace1` CAS) ----
    {
        var p_tla: u8[>..] = []; fs::join(p_tla, work[..], "TrSpec.tla");
        var p_cfg: u8[>..] = []; fs::join(p_cfg, work[..], "TrSpec.cfg");
        var p_tr: u8[>..] = [];  fs::join(p_tr, work[..], "trace.jsonl");
        let spec = "---- MODULE TrSpec ----\nEXTENDS Integers\nVARIABLES x\nInit == x = 0\nInc == x < 3 /\\ x' = x + 1\nReset == x > 0 /\\ x' = 0\nNext == Inc \\/ Reset\n====\n";
        assert(write_file(p_tla[..], spec) && write_file(p_cfg[..], "INIT Init\nNEXT Next\n"));
        assert(write_file(p_tr[..], "{\"x\":0}\n{\"x\":1}\n{\"x\":0}\n"));
        var out: u8[>..] = []; var err: u8[>..] = [];
        let tav: (const u8[:])[9] = [gtla_bin[..], "trace", "--trace", p_tr[..], "--trace-coverage", "--tlc", tlc_bin[..], p_tla[..], p_cfg[..]];
        assert(proc::run_args(tav[..], out, err, "", "", 15000) == 0);
        assert(find(out[..], "Inc") >= 0);
        // Second call hits warm `tla_trace1` CAS!
        out.clear(); err.clear();
        assert(proc::run_args(tav[..], out, err, "", "", 15000) == 0);
        passed += 1;
    }

    // ---- 11. `gfork_prism` `par simd for` bit-exact parity + Certified TLA+ IMDP (`gfork_tla imdp`) ----
    {
        // Build a 140-state IMDP chain (>= 128 threshold so `use_par == true` executes `par simd for` Bellman + OVI!)
        let ns_par: i64 = 140;
        var m = gfork_prism::MdpGraph {};
        gfork_prism::mdp_reset(m, ns_par, 1);
        var tgts: u8[>..] = []; tgts.resize(ns_par, 0); tgts[ns_par - 1] = 1;
        for s in 0..ns_par {
            gfork_prism::mdp_begin_state(m);
            if s == ns_par - 1 {
                let d: u32[1] = [(ns_par - 1) as! u32]; let p: f64[1] = [1.0];
                gfork_prism::mdp_add_choice_exact(m, 0, d[..], p[..]);
            } else if s == ns_par - 2 {
                let d: u32[1] = [(ns_par - 2) as! u32]; let p: f64[1] = [1.0]; // absorbing fail sink
                gfork_prism::mdp_add_choice_exact(m, 0, d[..], p[..]);
            } else {
                let nxt_s: u32 = if s == ns_par - 3 { (ns_par - 1) as! u32 } else { (s + 1) as! u32 };
                let d: u32[2] = [nxt_s, (ns_par - 2) as! u32];
                let lo: f64[2] = [0.995, 0.002];
                let hi: f64[2] = [0.998, 0.005];
                gfork_prism::mdp_add_choice_imdp(m, 0, d[..], lo[..], hi[..]);
            }
        }
        gfork_prism::mdp_finalize(m);
        let cfg_p = gfork_prism::PrismConfig { cmp: .CmpGe, threshold: 0.45, eps: 1e-6, max_iters: 20000, use_ovi: true };
        let r_p = gfork_prism::prism_reach(m, tgts[..], .PminPess, cfg_p);
        assert(r_p.verdict == .Pass && r_p.ovi_certified && r_p.p_lo >= 0.45 && r_p.p_hi <= 1.0);
        // Verify bounded reachability parity against exact unbounded OVI bounds!
        let r_b = gfork_prism::prism_bounded_reach(m, tgts[..], 200, .PminPess, cfg_p.cmp, cfg_p.threshold);
        assert(r_b.p_lo <= r_p.p_hi + 1e-9 && r_b.p_hi >= r_p.p_lo - 1e-9);

        // Certified TLA+ -> IMDP via `goose tla imdp` with `@prob_range` + `@prob_conformal`!
        var i_tla: u8[>..] = []; fs::join(i_tla, work[..], "ImdpSpec.tla");
        var i_cfg: u8[>..] = []; fs::join(i_cfg, work[..], "ImdpSpec.cfg");
        let ispec = "---- MODULE ImdpSpec ----\nEXTENDS Integers\nVARIABLES st\nInit == st = 0\n\\* @prob_range Advance [0.7, 0.9]\nAdvance == st = 0 /\\ st' = 1\n\\* @prob_conformal Finish 9/10 0.05\nFinish == st = 1 /\\ st' = 2\nNext == Advance \\/ Finish\n====\n";
        assert(write_file(i_tla[..], ispec) && write_file(i_cfg[..], "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n"));
        var out: u8[>..] = []; var err: u8[>..] = [];
        let iav: (const u8[:])[13] = [gtla_bin[..], "imdp", "--target", "st=2", "--mode", "pmin-pess", "--cmp", ">=", "--threshold", "0.5", "--tlc", tlc_bin[..], i_tla[..]];
        assert(proc::run_args(iav[..], out, err, "", "", 15000) == 0);
        assert(find(out[..], "\"verdict\":\"PASS\"") >= 0);
        passed += 1;
    }

    // ---- 12. CP-192a `E4` + `E5` (`query tables --table=params,claims` + DBSP `ClaimLedger` ratchet) ----
    {
        var out: u8[>..] = []; var err: u8[>..] = [];
        let qav: (const u8[:])[5] = [goose_bin[..], "query", "tables", "--table=params,claims", "test/phase50a2_verify.goose"];
        assert(proc::run_args(qav[..], out, err, "", "", 20000) == 0);
        assert(find(out[..], "\"is_distinct\":1") >= 0);
        assert(find(out[..], "\"table\":\"claims\"") >= 0);
        assert(find(out[..], "\"kept_check_cnt\":") >= 0);

        // E4: Polyglot FFI `distinct` enforcement via `goose bindgen` (C# Overlaps, Rust &mut/&[T], Zig noalias, Python/Go/Java/TS guards)!
        var ffi_src: u8[>..] = []; fs::join(ffi_src, work[..], "dist_abi.goose");
        var ffi_out: u8[>..] = []; fs::join(ffi_out, work[..], "dist_out");
        assert(make_dir(ffi_out[..]));
        assert(write_file(ffi_src[..], "export fn saxpy_dist(dst: distinct i64[:], src: distinct const i64[:]) -> i64 {\n    let n = if dst.len < src.len { dst.len } else { src.len };\n    for i in 0..n { dst[i] += src[i]; }\n    return n;\n}\n"));
        let blangs: (const u8[:])[7] = ["--lang=csharp", "--lang=rust", "--lang=zig", "--lang=python", "--lang=go", "--lang=java", "--lang=ts"];
        for bl in blangs {
            out.clear(); err.clear();
            let bgav: (const u8[:])[6] = [goose_bin[..], "bindgen", ffi_src[..], bl, "--out", ffi_out[..]];
            assert(proc::run_args(bgav[..], out, err, "", "", 30000) == 0);
        }
        var gen_cs: u8[>..] = []; var gen_rs: u8[>..] = []; var gen_zig: u8[>..] = [];
        var gen_py: u8[>..] = []; var gen_go: u8[>..] = []; var gen_jv: u8[>..] = []; var gen_ts: u8[>..] = [];
        var p_cs: u8[>..] = []; fs::join(p_cs, ffi_out[..], "DistAbi.Native.g.cs");
        var p_rs: u8[>..] = []; fs::join(p_rs, ffi_out[..], "dist_abi.rs");
        var p_zig: u8[>..] = []; fs::join(p_zig, ffi_out[..], "dist_abi.zig");
        var p_py: u8[>..] = []; fs::join(p_py, ffi_out[..], "dist_abi.py");
        var p_go: u8[>..] = []; fs::join(p_go, ffi_out[..], "dist_abi.go");
        var p_jv: u8[>..] = []; fs::join(p_jv, ffi_out[..], "DistAbiNative.java");
        var p_ts: u8[>..] = []; fs::join(p_ts, ffi_out[..], "dist_abi.bun.ts");
        assert(read_file(p_cs[..], gen_cs) && find(gen_cs[..], "Overlaps(") >= 0);
        assert(read_file(p_rs[..], gen_rs) && find(gen_rs[..], "distinct") >= 0);
        assert(read_file(p_zig[..], gen_zig) && find(gen_zig[..], "noalias") >= 0);
        assert(read_file(p_py[..], gen_py) && (find(gen_py[..], "alias") >= 0 || find(gen_py[..], "overlap") >= 0));
        assert(read_file(p_go[..], gen_go) && (find(gen_go[..], "alias") >= 0 || find(gen_go[..], "overlap") >= 0));
        assert(read_file(p_jv[..], gen_jv) && (find(gen_jv[..], "alias") >= 0 || find(gen_jv[..], "overlap") >= 0));
        assert(read_file(p_ts[..], gen_ts) && (find(gen_ts[..], "alias") >= 0 || find(gen_ts[..], "overlap") >= 0));

        // E5 DBSP `ClaimLedger` incremental delta, regression ratchet & BLAKE3 digest!
        var ledger = gfork_mem::ClaimLedger { ast_hash: 42 };
        assert(gfork_mem::claim_ledger_apply_delta(ledger, "fast_kernel", 0, 0, 1, 3, 1));
        assert(gfork_mem::claim_ledger_apply_delta(ledger, "slow_kernel", 0, 2, 1, 0, 0));
        assert(ledger.tot_kept == 2 && ledger.tot_simd == 1 && ledger.regressions == 0);
        var d1: u8[>..] = [];
        gfork_mem::claim_ledger_digest_b3(ledger, d1);
        assert(d1.len == 64);
        // Delta improvement: slow_kernel drops from 2 kept checks to 0 -> allowed!
        assert(gfork_mem::claim_ledger_apply_delta(ledger, "slow_kernel", 0, 0, 1, 1, 1));
        assert(ledger.tot_kept == 0 && ledger.tot_simd == 2 && ledger.regressions == 0);
        // Delta regression: slow_kernel jumps from 0 kept checks to 3 -> caught by ratchet!
        assert(!gfork_mem::claim_ledger_apply_delta(ledger, "slow_kernel", 0, 3, 1, 1, 1));
        assert(ledger.regressions == 1);
        var d2: u8[>..] = [];
        gfork_mem::claim_ledger_digest_b3(ledger, d2);
        assert(d2.len == 64 && d1[..] != d2[..]);
        passed += 1;
    }

    print("phase50a2_verify: PASS (", passed, "/12)");
}
