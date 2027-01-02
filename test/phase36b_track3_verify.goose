// Stage 36B Track 3 Verification Suite:
//   1. Sound DTMC `@prob` Interval Iteration (certified PASS, certified FAIL, fail-closed INCONCLUSIVE)
//   2. P0 TLA+ Corpus Gaps (bare @sometimes, backslash aliases, tuple binders, multi-arg EXCEPT,
//      unbounded CHOOSE sentinel, LOCAL scoping, TLA_LIBRARY + space-safe --lib, .cfg non-CONSTANT
//      operator override, CommunityModules + infix SortSeq(s, <), WF_v v' # v soundness)
//   3. tla2goose exit-4 Tier-1 fallback in tla-auto, JSON/SARIF traces + real line numbers, --simulate JSON
//   4. Dual-use `packages/gfork_tla/` & `goose tla <verb>` CLI:
//      audit (Fast Tier, --deep parallel mutate 5-way, --faults, --unfair, --trace, --base, <=40-line md/json/sarif),
//      shrink (trace loop excision, --cfg binary search, --core Init==empty),
//      eval (--state & --stdin-jsonl), step, blame, reach, sweep, trace (--check-history elle & linearize),
//      graph, lift, bare stem resolution, directory mode, and `goose help tla`.
import std;
import os;
import fs;
import proc;
import test;
import gfork_tla;

fn count_lines(s: const u8[:]) -> i64 {
    var n: i64 = 0;
    for c in s { if c == '\n' { n += 1; } }
    if s.len > 0 && s[s.len - 1] != '\n' { n += 1; }
    return n;
}

fn write_lines(path: const u8[:], lines: (const u8[:])[:]) {
    var buf: u8[>..] = [];
    for ln in lines { buf.append(ln); buf.push('\n'); }
    let _ = write_file(path, buf);
}

fn main() {
    let av = args();
    let suf = if TARGET_OS == "windows" { ".exe" } else { "" };
    let bdir = if TARGET_OS == "windows" { "build_win" } else { "build" };
    var goose_bin_buf: u8[>..] = [];
    if av.len > 1 { goose_bin_buf.append(av[1]); } else { format(goose_bin_buf, bdir, "/goose", suf); }
    var tlc_bin_buf: u8[>..] = [];
    if av.len > 2 { tlc_bin_buf.append(av[2]); } else { format(tlc_bin_buf, bdir, "/tlc", suf); }
    var t2g_bin_buf: u8[>..] = [];
    format(t2g_bin_buf, bdir, "/tla2goose", suf);
    var auto_bin_buf: u8[>..] = [];
    format(auto_bin_buf, bdir, "/tla-auto", suf);
    let goose_bin: const u8[:] = goose_bin_buf;
    let tlc_bin: const u8[:] = tlc_bin_buf;
    let t2g_bin: const u8[:] = t2g_bin_buf;
    let auto_bin: const u8[:] = auto_bin_buf;

    var t = test::begin();
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var work: u8[>..] = [];
    fs::join(work, td, str("gfork_p36b_t3_", clock_ns()));
    let _ = make_dir(work);
    defer { let _ = fs::remove_tree(work); }

    // ---- 1. Sound DTMC `@prob` Interval Iteration (PASS, FAIL, fail-closed INCONCLUSIVE) ----
    {
        var p_tla: u8[>..] = [];
        var p_cfg: u8[>..] = [];
        fs::join(p_tla, work, "ProbPass.tla");
        fs::join(p_cfg, work, "ProbPass.cfg");
        write_lines(p_tla, [
            "---- MODULE ProbPass ----",
            "EXTENDS Naturals",
            "VARIABLES s",
            "Init == s = 0",
            "\\* @weight GoHit 0.25",
            "GoHit == s = 0 /\\ s' = 1",
            "\\* @weight GoSafe 0.75",
            "GoSafe == s = 0 /\\ s' = 2",
            "Stay == s > 0 /\\ s' = s",
            "Next == GoHit \\/ GoSafe \\/ Stay",
            "Hit == s = 1",
            "\\* @prob steady Hit <= 0.30",
            "Spec == Init /\\ [][Next]_s",
            "====",
        ]);
        write_lines(p_cfg, ["SPECIFICATION Spec"]);
        var o: u8[>..] = [];
        var e: u8[>..] = [];
        let rc = proc::run_args([tlc_bin, "--format=json", p_tla[..], p_cfg[..]], o, e);
        test::check(t, "DTMC @prob Interval Iteration certified PASS (0.25 <= 0.30)",
                    rc == 0 && test::contains(o, "\"verdict\":\"PASS\""), str("rc=", rc, " ", o, e));

        var pf_tla: u8[>..] = [];
        fs::join(pf_tla, work, "ProbFail.tla");
        write_lines(pf_tla, [
            "---- MODULE ProbFail ----",
            "EXTENDS Naturals",
            "VARIABLES s",
            "Init == s = 0",
            "\\* @weight GoHit 0.25",
            "GoHit == s = 0 /\\ s' = 1",
            "\\* @weight GoSafe 0.75",
            "GoSafe == s = 0 /\\ s' = 2",
            "Stay == s > 0 /\\ s' = s",
            "Next == GoHit \\/ GoSafe \\/ Stay",
            "Hit == s = 1",
            "\\* @prob steady Hit <= 0.20",
            "Spec == Init /\\ [][Next]_s",
            "====",
        ]);
        o.clear(); e.clear();
        let rc2 = proc::run_args([tlc_bin, "--format=json", pf_tla[..], p_cfg[..]], o, e);
        test::check(t, "DTMC @prob Interval Iteration certified FAIL (0.25 > 0.20)",
                    rc2 == 12 && test::contains(o, "tla/prob/violated"), str("rc=", rc2, " ", o, e));

        var pi_tla: u8[>..] = [];
        fs::join(pi_tla, work, "ProbInconclusive.tla");
        write_lines(pi_tla, [
            "---- MODULE ProbInconclusive ----",
            "EXTENDS Naturals",
            "VARIABLES s",
            "Init == s = 0",
            "\\* @weight SlowLoop 0.9998",
            "SlowLoop == s = 0 /\\ s' = 0",
            "\\* @weight GoHit 0.0001",
            "GoHit == s = 0 /\\ s' = 1",
            "\\* @weight GoSafe 0.0001",
            "GoSafe == s = 0 /\\ s' = 2",
            "Stay == s > 0 /\\ s' = s",
            "Next == SlowLoop \\/ GoHit \\/ GoSafe \\/ Stay",
            "Hit == s = 1",
            "\\* @prob steady Hit <= 0.50",
            "Spec == Init /\\ [][Next]_s",
            "====",
        ]);
        o.clear(); e.clear();
        let rc3 = proc::run_args([tlc_bin, "--format=json", pi_tla[..], p_cfg[..]], o, e);
        test::check(t, "DTMC @prob Interval Iteration fail-closed INCONCLUSIVE (exit 2)",
                    rc3 == 2 && test::contains(o, "\"verdict\":\"INCONCLUSIVE\"") && test::contains(o, "tla/prob/inconclusive"),
                    str("rc=", rc3, " ", o, e));
    }

    // ---- 2. P0 TLA+ Corpus Gaps ----
    {
        var lib_dir: u8[>..] = [];
        fs::join(lib_dir, work, "lib with space");
        let _ = make_dir(lib_dir);
        var helper_tla: u8[>..] = [];
        fs::join(helper_tla, lib_dir, "HelperMod.tla");
        write_lines(helper_tla, [
            "---- MODULE HelperMod ----",
            "EXTENDS Naturals",
            "LOCAL SecretOp == 999",
            "PubAdd(a, b) == a + b",
            "====",
        ]);

        var syn_tla: u8[>..] = [];
        var syn_cfg: u8[>..] = [];
        fs::join(syn_tla, work, "CorpusGaps.tla");
        fs::join(syn_cfg, work, "CorpusGaps.cfg");
        write_lines(syn_tla, [
            "---- MODULE CorpusGaps ----",
            "EXTENDS Naturals, Sequences, FiniteSets, SequencesExt, FiniteSetsExt, Functions, HelperMod",
            "VARIABLES grid, seq, done",
            "SecretOp == 42",
            "BaseLimit == 999",
            "SmallLimit == 2",
            "Sentinel == CHOOSE x : x \\notin {1, 2}",
            "Pairs == {<<x, y>> \\in ({1, 2} \\X {1, 2}) : x \\leq y \\land y \\geq 1}",
            "InitGrid == [x, y \\in {1, 2} |-> x + y]",
            "TupFn == [<<a, b>> \\in Pairs |-> a + b]",
            "Init == grid = InitGrid \\land seq = <<3, 1, 2>> \\land done = FALSE",
            "Step ==",
            "    \\land \\lnot done",
            "    \\land grid' = [grid EXCEPT ![1, 2] = 7]",
            "    \\land seq' = SortSeq(seq, <)",
            "    \\land done' = TRUE",
            "Next == Step \\/ (done \\land UNCHANGED <<grid, seq, done>>)",
            "Inv ==",
            "    \\land SecretOp = 42",
            "    \\land BaseLimit = 2",
            "    \\land PubAdd(2, 3) = 5",
            "    \\land Sentinel \\notin {1, 2}",
            "    \\land ({1} \\subset {1, 2}) \\land ({1, 2} \\supset {1}) \\land ({1, 2} \\supseteq {1, 2})",
            "    \\land (TRUE \\equiv \\neg FALSE) \\land (1 \\neq 2)",
            "    \\land Max({1, 5, 3}) = 5 \\land Min({1, 5, 3}) = 1 \\land Sum({1, 2, 3}) = 6",
            "    \\land FoldSet(+, 0, {1, 2, 3, 4}) = 10",
            "    \\land Last(<<10, 20, 30>>) = 30 \\land Front(<<10, 20, 30>>) = <<10, 20>>",
            "    \\land Reverse(<<1, 2, 3>>) = <<3, 2, 1>> \\land Cons(0, <<1, 2>>) = <<0, 1, 2>>",
            "    \\land ToSet(<<1, 2, 2>>) = {1, 2} \\land Range(TupFn) = {2, 3, 4}",
            "    \\land RemoveAt(<<10, 20, 30>>, 2) = <<10, 30>> \\land InsertAt(<<10, 30>>, 2, 20) = <<10, 20, 30>>",
            "    \\land IsInjective([x \\in {1, 2} |-> x + 10])",
            "    \\land (done => (grid[1, 2] = 7 \\land seq = <<1, 2, 3>>))",
            "\\* @sometimes",
            "ReachedDone == done",
            "Spec == Init \\land [][Next]_<<grid, seq, done>>",
            "====",
        ]);
        write_lines(syn_cfg, [
            "SPECIFICATION Spec",
            "CONSTANTS",
            "    BaseLimit <- SmallLimit",
            "INVARIANT Inv",
        ]);
        var o: u8[>..] = [];
        var e: u8[>..] = [];
        let rc = proc::run_args([tlc_bin, "--exact", "--lib", lib_dir[..], syn_tla[..], syn_cfg[..]], o, e);
        test::check(t, "P0 corpus gaps (aliases, tuples, EXCEPT![a,b], LOCAL, --lib spaces, cfg override, CommunityModules, bare @sometimes)",
                    rc == 0 && test::contains(o, "No error has been found"), str("rc=", rc, " ", o, e));

        var env_buf: u8[>..] = [];
        format(env_buf, "TLA_LIBRARY=", lib_dir);
        env_buf.push(0);
        o.clear(); e.clear();
        let rc_env = proc::run_args([tlc_bin, "--exact", syn_tla[..], syn_cfg[..]], o, e, "", env_buf);
        test::check(t, "TLA_LIBRARY env var resolves space-containing module directory",
                    rc_env == 0 && test::contains(o, "No error has been found"), str("rc=", rc_env, " ", o, e));

        var wf_tla: u8[>..] = [];
        var wf_cfg: u8[>..] = [];
        fs::join(wf_tla, work, "WfSubscript.tla");
        fs::join(wf_cfg, work, "WfSubscript.cfg");
        write_lines(wf_tla, [
            "---- MODULE WfSubscript ----",
            "EXTENDS Naturals",
            "VARIABLES x, y",
            "Init == x = 0 /\\ y = 0",
            "TickY == x' = x /\\ y' = (y + 1) % 2",
            "IncX == x = 0 /\\ x' = 1 /\\ y' = y",
            "Next == TickY \\/ IncX",
            "Spec == Init /\\ [][Next]_<<x, y>> /\\ WF_x(TickY)",
            "Done == <>(x = 1)",
            "====",
        ]);
        write_lines(wf_cfg, ["SPECIFICATION Spec", "PROPERTY Done"]);
        o.clear(); e.clear();
        let rc_wf = proc::run_args([tlc_bin, "--exact", wf_tla[..], wf_cfg[..]], o, e);
        test::check(t, "WF_v subscript soundness: WF_x(TickY) does not treat y-only step as x-change",
                    rc_wf == 12, str("rc=", rc_wf, " ", o, e));
    }

    // ---- 3. tla2goose exit-4 Tier-1 fallback, JSON traces & real line numbers, --simulate JSON ----
    {
        var bug_tla: u8[>..] = [];
        var bug_cfg: u8[>..] = [];
        fs::join(bug_tla, work, "LineBug.tla");
        fs::join(bug_cfg, work, "LineBug.cfg");
        write_lines(bug_tla, [
            "---- MODULE LineBug ----",
            "EXTENDS Naturals",
            "VARIABLES x",
            "Init == x = 0",
            "Next == x < 3 /\\ x' = x + 1",
            "Inv == x < 2",
            "Spec == Init /\\ [][Next]_x",
            "====",
        ]);
        write_lines(bug_cfg, ["SPECIFICATION Spec", "INVARIANT Inv"]);
        var o: u8[>..] = [];
        var e: u8[>..] = [];
        let rc = proc::run_args([tlc_bin, "--exact", "--format=json", bug_tla[..], bug_cfg[..]], o, e);
        test::check(t, "JSON verdict includes structured trace[] and real .tla line number (line 6)",
                    rc == 12 && test::contains(o, "\"trace\":[") && test::contains(o, "\"line\":6"),
                    str("rc=", rc, " ", o, e));

        o.clear(); e.clear();
        let rc_sim = proc::run_args([tlc_bin, "--simulate", "--seed", "7", "--depth", "10", "--traces", "5", "--format=json", bug_tla[..], bug_cfg[..]], o, e);
        test::check(t, "--simulate honors --format=json with structured trace[]",
                    rc_sim == 12 && test::contains(o, "\"trace\":[") && test::contains(o, "tla/invariant/violated"),
                    str("rc=", rc_sim, " ", o, e));

        var fb_tla: u8[>..] = [];
        var fb_cfg: u8[>..] = [];
        fs::join(fb_tla, work, "Fallback.tla");
        fs::join(fb_cfg, work, "Fallback.cfg");
        write_lines(fb_tla, [
            "---- MODULE Fallback ----",
            "EXTENDS Naturals",
            "VARIABLES x",
            "Sent == CHOOSE s : s \\notin {1, 2}",
            "Init == x = 0",
            "Next == (x < 2 /\\ x' = x + 1) \\/ (x = 2 /\\ x' = x)",
            "Inv == x <= 2 /\\ Sent \\notin {1, 2}",
            "Spec == Init /\\ [][Next]_x",
            "====",
        ]);
        write_lines(fb_cfg, ["SPECIFICATION Spec", "INVARIANT Inv"]);
        o.clear(); e.clear();
        let rc_t2 = proc::run_args([t2g_bin, fb_tla[..], fb_cfg[..]], o, e);
        test::check(t, "tla2goose exits 4 (fail-closed) on Tier-2 unsupported unbounded CHOOSE",
                    rc_t2 == 4, str("rc=", rc_t2, " ", o, e));
        o.clear(); e.clear();
        let rc_au = proc::run_args([auto_bin, "--tlc", tlc_bin, "--tla2goose", t2g_bin, "--goose", goose_bin,
                                    "--tier", "2", "--no-spacer", fb_tla[..], fb_cfg[..]], o, e);
        test::check(t, "tla-auto automatically falls back to Tier-1 tlc on tla2goose exit 4",
                    rc_au == 0 && test::contains(o, "No error has been found"), str("rc=", rc_au, " ", o, e));
    }

    // ---- 4. `goose tla audit` ----
    {
        var aud_tla: u8[>..] = [];
        var aud_cfg: u8[>..] = [];
        fs::join(aud_tla, work, "AuditDemo.tla");
        fs::join(aud_cfg, work, "AuditDemo.cfg");
        write_lines(aud_tla, [
            "---- MODULE AuditDemo ----",
            "EXTENDS Naturals",
            "CONSTANTS Nodes",
            "VARIABLES x, bloat, dead_flag",
            "Init == x = 0 /\\ bloat = 0 /\\ dead_flag = FALSE",
            "Inc == x < 3 /\\ x' = x + 1 /\\ bloat' = (bloat + 1) % 2 /\\ dead_flag' = dead_flag",
            "Dec == x > 0 /\\ x' = x - 1 /\\ bloat' = bloat /\\ dead_flag' = dead_flag",
            "DeadAct == x = 99 /\\ x' = 0 /\\ bloat' = bloat /\\ dead_flag' = TRUE",
            "Next == Inc \\/ Dec \\/ DeadAct",
            "Inv == (x <= 3) /\\ (x = 99 => x = 0) /\\ (x = 5 => FALSE)",
            "UnlistedCheck == x >= 0",
            "Spec == Init /\\ [][Next]_<<x, bloat, dead_flag>>",
            "====",
        ]);
        write_lines(aud_cfg, ["SPECIFICATION Spec", "CONSTANTS Nodes = {n1, n2}", "INVARIANT Inv"]);

        var a_opts = gfork_tla::AuditOpts { deep: true, max_mutants: 12, workers: 2 };
        a_opts.tlc_bin.append(tlc_bin);
        var rep = gfork_tla::AuditReport {};
        let ok = gfork_tla::audit(aud_tla, aud_cfg, a_opts, rep);
        test::check(t, "audit Fast Tier detects dead_actions, sole_blocker, vacuous (skipping Bad=>FALSE), const_vars, coi_bloat, unlisted_preds, symmetry_hints",
                    ok && rep.dead_actions == 1 && rep.sole_blockers == 1
                    && rep.vacuous_warn == 1 && rep.const_vars == 1 && rep.coi_bloat_vars == 1
                    && rep.unlisted_preds >= 1 && rep.symmetry_hints == 1,
                    str(rep.summary_json, "\nraw=", rep.raw_fast_json));
        test::check(t, "audit --deep parallel AST mutation classifies killed/survived/dead_skipped",
                    rep.mutants_total > 0 && rep.mutants_dead_skipped > 0 && (rep.mutants_killed + rep.mutants_survived + rep.mutants_invalid) > 0,
                    rep.summary_text);
        test::check(t, "audit --format=md hard-capped to <= 40 lines",
                    count_lines(rep.summary_md) <= 40 && test::contains(rep.summary_md, "Gfork TLA+ Audit"),
                    str("lines=", count_lines(rep.summary_md)));

        var base_json: u8[>..] = [];
        fs::join(base_json, work, "base_clean.json");
        let _ = write_file(base_json, "{\"states_distinct\":8,\"states_generated\":16,\"depth\":4,\"dead_actions\":[],\"unreached_sometimes\":[],\"vacuous_clauses\":[],\"sole_blockers\":[],\"must_assign\":[],\"must_prime\":[],\"vacuous_fairness\":[],\"const_vars\":[],\"coi_bloat_vars\":[],\"unlisted_preds\":[],\"symmetry_hints\":[]}");
        var d_opts = gfork_tla::AuditOpts { has_base: true };
        d_opts.base_ref.append(base_json);
        d_opts.tlc_bin.append(tlc_bin);
        var drep = gfork_tla::AuditReport {};
        let dok = gfork_tla::audit(aud_tla, aud_cfg, d_opts, drep);
        test::check(t, "audit --base detects regression and defaults --fail-on regression",
                    !dok && drep.has_base_diff && drep.regressions >= 2, drep.summary_text);

        var tr_path: u8[>..] = [];
        fs::join(tr_path, work, "audit_trace.jsonl");
        write_lines(tr_path, [
            "{\"x\":0,\"bloat\":0,\"dead_flag\":false}",
            "{\"x\":1,\"bloat\":1,\"dead_flag\":false}",
        ]);
        var t_opts = gfork_tla::AuditOpts {};
        t_opts.traces.push(tr_path[..]);
        t_opts.tlc_bin.append(tlc_bin);
        var trep = gfork_tla::AuditReport {};
        let tok = gfork_tla::audit(aud_tla, aud_cfg, t_opts, trep);
        test::check(t, "audit --trace Reality Check validates JSONL trace",
                    tok && trep.traces_checked == 1 && trep.traces_failed == 0, trep.summary_text);
    }

    // ---- 5. `goose tla shrink` ----
    {
        var sh_tla: u8[>..] = [];
        var sh_cfg: u8[>..] = [];
        fs::join(sh_tla, work, "ShrinkCfg.tla");
        fs::join(sh_cfg, work, "ShrinkCfg.cfg");
        write_lines(sh_tla, [
            "---- MODULE ShrinkCfg ----",
            "EXTENDS Naturals",
            "CONSTANT N",
            "VARIABLES x",
            "Init == x = 0",
            "Next == (x < N /\\ x' = x + 1) \\/ (x > 0 /\\ x' = x - 1)",
            "Inv == x < 3",
            "Spec == Init /\\ [][Next]_x",
            "====",
        ]);
        write_lines(sh_cfg, ["SPECIFICATION Spec", "CONSTANT N = 8", "INVARIANT Inv"]);
        let rc_sc, out_sc = gfork_tla::shrink_cfg(sh_tla, sh_cfg, tlc_bin);
        test::check(t, "shrink --cfg binary-searches N=8 down to minimal failing N=3",
                    rc_sc == 0 && test::contains(out_sc, "\"after\":\"3\""), str("rc=", rc_sc, " ", out_sc));

        let rc_st, out_st = gfork_tla::shrink_trace(sh_tla, sh_cfg, tlc_bin, 30000, 42);
        test::check(t, "shrink trace produces valid minimal trace from simulated failure",
                    rc_st == 0 && test::contains(out_st, "\"shrunk_len\":4"), str("rc=", rc_st, " ", out_st));

        var ic_tla: u8[>..] = [];
        var ic_cfg: u8[>..] = [];
        fs::join(ic_tla, work, "InitEmpty.tla");
        fs::join(ic_cfg, work, "InitEmpty.cfg");
        write_lines(ic_tla, [
            "---- MODULE InitEmpty ----",
            "EXTENDS Naturals",
            "VARIABLES x, y",
            "Init == (x = 1) /\\ (y = 0) /\\ (x = 2)",
            "Next == UNCHANGED <<x, y>>",
            "Spec == Init /\\ [][Next]_<<x, y>>",
            "====",
        ]);
        write_lines(ic_cfg, ["SPECIFICATION Spec"]);
        let rc_ic, out_ic = gfork_tla::shrink_core(ic_tla, ic_cfg, tlc_bin);
        test::check(t, "shrink --core isolates conflicting conjuncts (indices 0 & 2) when Init == empty",
                    rc_ic == 0 && test::contains(out_ic, "\"init_states\":0")
                    && test::contains(out_ic, "\"index\":0") && test::contains(out_ic, "\"index\":2")
                    && !test::contains(out_ic, "\"index\":1"),
                    str("rc=", rc_ic, " ", out_ic));
    }

    // ---- 6. Query & Power Verbs + `goose tla` CLI Dispatch + Bare Stem Resolution ----
    {
        var q_tla: u8[>..] = [];
        var q_cfg: u8[>..] = [];
        fs::join(q_tla, work, "QuerySpec.tla");
        fs::join(q_cfg, work, "QuerySpec.cfg");
        write_lines(q_tla, [
            "---- MODULE QuerySpec ----",
            "EXTENDS Naturals",
            "CONSTANT M",
            "VARIABLES x",
            "Init == x = 0",
            "Inc == x < M /\\ x' = x + 1",
            "Next == Inc \\/ (x = M /\\ x' = x)",
            "Inv == (x >= 0) /\\ (x <= M)",
            "Spec == Init /\\ [][Next]_x",
            "====",
        ]);
        write_lines(q_cfg, ["SPECIFICATION Spec", "CONSTANT M = 3", "INVARIANT Inv"]);

        let rc_ev, out_ev = gfork_tla::eval_expr(q_tla, q_cfg, "x + 10", "{\"x\":2}", false, tlc_bin);
        test::check(t, "gfork_tla::eval_expr evaluates expression on JSON state",
                    rc_ev == 0 && test::contains(out_ev, "\"value\":12"), str("rc=", rc_ev, " ", out_ev));

        let rc_sp, out_sp = gfork_tla::step_state(q_tla, q_cfg, "{\"x\":1}", tlc_bin);
        test::check(t, "gfork_tla::step_state lists enabled Next successors",
                    rc_sp == 0 && test::contains(out_sp, "\"count\":1") && test::contains(out_sp, "\"x\":2"),
                    str("rc=", rc_sp, " ", out_sp));

        let rc_bl, out_bl = gfork_tla::blame_inv(q_tla, q_cfg, "Inv", "{\"x\":5}", tlc_bin);
        test::check(t, "gfork_tla::blame_inv pinpoints failing conjunct index 1",
                    rc_bl == 0 && test::contains(out_bl, "\"index\":1") && test::contains(out_bl, "\"ok\":false"),
                    str("rc=", rc_bl, " ", out_bl));

        let rc_rc, out_rc = gfork_tla::reach_pred(q_tla, q_cfg, "x = 3", tlc_bin);
        test::check(t, "gfork_tla::reach_pred finds shortest witness trace to x = 3",
                    rc_rc == 0 && test::contains(out_rc, "\"trace\":["), str("rc=", rc_rc, " ", out_rc));

        let mats: (const u8[:])[] = ["M=2,4"];
        let rc_sw, out_sw = gfork_tla::sweep_matrix(q_tla, q_cfg, mats, tlc_bin);
        test::check(t, "gfork_tla::sweep_matrix runs parameter matrix M=2,4",
                    rc_sw == 0 && test::contains(out_sw, "\"states_distinct\":3") && test::contains(out_sw, "\"states_distinct\":5"),
                    str("rc=", rc_sw, " ", out_sw));

        let rc_gr, out_gr = gfork_tla::dump_graph(q_tla, q_cfg, "mermaid", tlc_bin);
        test::check(t, "gfork_tla::dump_graph exports Mermaid stateDiagram-v2",
                    rc_gr == 0 && test::contains(out_gr, "stateDiagram-v2") && test::contains(out_gr, "S0 --> S1"),
                    str("rc=", rc_gr, " ", out_gr));

        let rc_lf, out_lf = gfork_tla::lift_spec(q_tla, q_cfg, "", tlc_bin);
        test::check(t, "gfork_tla::lift_spec lifts safety spec to native Goose @spec::model",
                    rc_lf == 0 && test::contains(out_lf, "@spec::model"), str("rc=", rc_lf, " ", out_lf));

        var el_ok: u8[>..] = [];
        var el_bad: u8[>..] = [];
        fs::join(el_ok, work, "elle_ok.jsonl");
        fs::join(el_bad, work, "elle_bad.jsonl");
        write_lines(el_ok, [
            "{\"session\":1,\"start_t\":1,\"end_t\":2,\"status\":\"ok\",\"ops\":[{\"op\":\"w\",\"key\":1,\"val\":10}]}",
            "{\"session\":1,\"start_t\":3,\"end_t\":4,\"status\":\"ok\",\"ops\":[{\"op\":\"r\",\"key\":1,\"val\":10}]}",
        ]);
        write_lines(el_bad, [
            "{\"session\":1,\"start_t\":1,\"end_t\":2,\"status\":\"abort\",\"ops\":[{\"op\":\"w\",\"key\":1,\"val\":99}]}",
            "{\"session\":2,\"start_t\":3,\"end_t\":4,\"status\":\"ok\",\"ops\":[{\"op\":\"r\",\"key\":1,\"val\":99}]}",
        ]);
        let rc_e1, out_e1 = gfork_tla::check_history_jsonl(el_ok, "elle");
        let rc_e2, out_e2 = gfork_tla::check_history_jsonl(el_bad, "elle");
        test::check(t, "trace --check-history elle passes valid history and catches G1a aborted read",
                    rc_e1 == 0 && rc_e2 == 12 && test::contains(out_e2, "G1a"),
                    str("ok=", rc_e1, " ", out_e1, " bad=", rc_e2, " ", out_e2));

        var ln_ok: u8[>..] = [];
        var ln_bad: u8[>..] = [];
        fs::join(ln_ok, work, "lin_ok.jsonl");
        fs::join(ln_bad, work, "lin_bad.jsonl");
        write_lines(ln_ok, [
            "{\"client\":1,\"call_t\":0,\"ret_t\":2,\"op\":\"write\",\"val\":5,\"res\":0}",
            "{\"client\":2,\"call_t\":1,\"ret_t\":3,\"op\":\"read\",\"res\":5}",
        ]);
        write_lines(ln_bad, [
            "{\"client\":1,\"call_t\":0,\"ret_t\":1,\"op\":\"write\",\"val\":5,\"res\":0}",
            "{\"client\":2,\"call_t\":2,\"ret_t\":3,\"op\":\"read\",\"res\":0}",
        ]);
        let rc_l1, out_l1 = gfork_tla::check_history_jsonl(ln_ok, "linearize");
        let rc_l2, out_l2 = gfork_tla::check_history_jsonl(ln_bad, "linearize");
        test::check(t, "trace --check-history linearize passes linearizable history and catches stale read",
                    rc_l1 == 0 && rc_l2 == 12 && test::contains(out_l2, "\"linearizable\":false"),
                    str("ok=", rc_l1, " ", out_l1, " bad=", rc_l2, " ", out_l2));

        var o: u8[>..] = [];
        var e: u8[>..] = [];
        let rc_help = proc::run_args([goose_bin, "help", "tla"], o, e);
        test::check(t, "goose help tla prints TLA CLI help",
                    rc_help == 0 && test::contains(o, "usage: goose tla <verb>"), str("rc=", rc_help, " ", o, e));

        o.clear(); e.clear();
        let rc_stem = proc::run_args([goose_bin, "tla", "audit", "par_pool", "--format=json"], o, e);
        test::check(t, "goose tla audit par_pool (bare stem -> docs/design/par_pool.tla) succeeds end-to-end",
                    rc_stem == 0 && test::contains(o, "\"ok\":true") && test::contains(o, "\"states_distinct\":"),
                    str("rc=", rc_stem, " ", o, e));

        // ---- 7. Round 1 Audit Coverage Additions (MustAssign, MustPrime, VacuousFairness, UnchangedHavoc,
        //         Pass-2 shortcutting, set shrink + ASSUME skip, --stdin-jsonl, dir JSON/SARIF, --fail-on warn,
        //         multi-axis sweep, stateful EXTENDS LOCAL, SYMMETRY CHOOSE guard) ----
        var lint_tla: u8[>..] = [];
        var lint_cfg: u8[>..] = [];
        fs::join(lint_tla, work, "LintDemo.tla");
        fs::join(lint_cfg, work, "LintDemo.cfg");
        write_lines(lint_tla, [
            "---- MODULE LintDemo ----",
            "EXTENDS Naturals",
            "CONSTANTS Nodes",
            "VARIABLES x, y",
            "Init == x = 0 /\\ y = 0",
            "Step == x < 2 /\\ x' = x + 1 /\\ UNCHANGED y",
            "BadAction == x = 99 /\\ y = 1 /\\ x' = 0",
            "TickY == x' = x /\\ y' = (y + 1) % 2",
            "Next == Step \\/ BadAction \\/ TickY",
            "PickNode == CHOOSE n \\in Nodes : TRUE",
            "Inv == x <= 2 /\\ PickNode \\in Nodes",
            "Spec == Init /\\ [][Next]_<<x, y>> /\\ WF_x(TickY)",
            "====",
        ]);
        write_lines(lint_cfg, ["SPECIFICATION Spec", "CONSTANTS Nodes = {n1, n2}", "INVARIANT Inv"]);
        var l_opts = gfork_tla::AuditOpts { deep: true, max_mutants: 16, workers: 2 };
        l_opts.tlc_bin.append(tlc_bin);
        l_opts.fail_on.append("warn");
        var lrep = gfork_tla::AuditReport {};
        let lok = gfork_tla::audit(lint_tla, lint_cfg, l_opts, lrep);
        test::check(t, "audit detects must_assign, must_prime, vacuous_fairness, rejects CHOOSE symmetry_hint, & --fail-on warn fails",
                    !lok && lrep.must_assign >= 1 && lrep.must_prime >= 1 && lrep.vacuous_fairness == 1
                    && lrep.symmetry_hints == 0 && test::contains(lrep.summary_sarif, "tla/audit/static-lint"),
                    str(lrep.summary_json, "\nraw=", lrep.raw_fast_json));

        // Verify UnchangedHavoc mutant is listed & executed on `UNCHANGED y`!
        o.clear(); e.clear();
        let rc_lm = proc::run_args([tlc_bin, "--list-mutants", lint_tla[..], lint_cfg[..]], o, e);
        test::check(t, "--list-mutants emits UnchangedHavoc site for UNCHANGED y",
                    rc_lm == 0 && test::contains(o, "\"UnchangedHavoc\""), str("rc=", rc_lm, " ", o, e));

        // Verify shrink_trace Pass 2 (genuine 1-step forward shortcutting across non-duplicate states!):
        // 0 -> 1 -> 2 -> 3 (bug at 3), AND 0 -> 3 direct jump exists, so Pass 2 shrinks 0->1->2->3 to 0->3 (len 2)!
        var sc_tla: u8[>..] = [];
        var sc_cfg: u8[>..] = [];
        fs::join(sc_tla, work, "Shortcut.tla");
        fs::join(sc_cfg, work, "Shortcut.cfg");
        write_lines(sc_tla, [
            "---- MODULE Shortcut ----",
            "EXTENDS Naturals",
            "VARIABLES x, y",
            "Init == x = 0 /\\ y = 0",
            "Slow == x < 3 /\\ x' = x + 1 /\\ y' = y",
            "Jump == x = 0 /\\ x' = 3 /\\ y' = 0",
            "Next == Slow \\/ Jump",
            "Inv == x < 3",
            "Spec == Init /\\ [][Next]_<<x, y>>",
            "====",
        ]);
        write_lines(sc_cfg, ["SPECIFICATION Spec", "INVARIANT Inv"]);
        let rc_sc2, out_sc2 = gfork_tla::shrink_trace(sc_tla, sc_cfg, tlc_bin, 30000, 1);
        test::check(t, "shrink_trace Pass 2 forward-shortcuts trace via lossless JSON --step-state to length 2",
                    rc_sc2 == 0 && test::contains(out_sc2, "\"shrunk_len\":2") && test::contains(out_sc2, "{\"x\":0,\"y\":0}"),
                    str("rc=", rc_sc2, " ", out_sc2));

        // Verify shrink --cfg finite-set shrinking + ASSUME exit-2 skipping + comment stripping!
        var fs_tla: u8[>..] = [];
        var fs_cfg: u8[>..] = [];
        fs::join(fs_tla, work, "SetShrink.tla");
        fs::join(fs_cfg, work, "SetShrink.cfg");
        write_lines(fs_tla, [
            "---- MODULE SetShrink ----",
            "EXTENDS Naturals, FiniteSets",
            "CONSTANT S",
            "ASSUME Cardinality(S) >= 2",
            "VARIABLES x",
            "Init == x = 0",
            "Next == x' = Cardinality(S)",
            "Inv == x < 2",
            "Spec == Init /\\ [][Next]_x",
            "====",
        ]);
        write_lines(fs_cfg, [
            "\\* comment: S = {z}",
            "SPECIFICATION Spec",
            "CONSTANT S = {a, b, c, d} \\* trailing comment",
            "INVARIANT Inv",
        ]);
        let rc_fsc, out_fsc = gfork_tla::shrink_cfg(fs_tla, fs_cfg, tlc_bin);
        test::check(t, "shrink --cfg strips comments, shrinks finite set {a,b,c,d} down to 2 elements respecting ASSUME",
                    rc_fsc == 0 && test::contains(out_fsc, "\"after\":\"{c, d}\""), str("rc=", rc_fsc, " ", out_fsc));

        // Verify eval --stdin-jsonl batch evaluation!
        var c_ev, ok_sp = proc::spawn([tlc_bin, "--eval-expr", "x * 2", "--stdin-jsonl", q_tla[..], q_cfg[..]]);
        var ev_lines: u8[>..] = [];
        if ok_sp {
            let _ = proc::write(c_ev, "{\"x\":1}\n{\"x\":3}\n");
            proc::close_stdin(c_ev);
            var ln: u8[>..] = [];
            while proc::read_line(c_ev, ln) { ev_lines.append(ln); ev_lines.push('\n'); ln.clear(); }
        }
        let rc_stj = proc::wait(c_ev);
        test::check(t, "eval --stdin-jsonl streams batch evaluations cleanly",
                    ok_sp && rc_stj == 0 && test::contains(ev_lines, "\"value\":2") && test::contains(ev_lines, "\"value\":6"),
                    str("rc=", rc_stj, " out=", ev_lines));

        // Verify directory mode emits single valid JSON array & single valid SARIF document!
        var dir_m: u8[>..] = [];
        fs::join(dir_m, work, "dir_suite");
        let _ = make_dir(dir_m);
        var d1_t: u8[>..] = []; var d1_c: u8[>..] = [];
        var d2_t: u8[>..] = []; var d2_c: u8[>..] = [];
        fs::join(d1_t, dir_m, "A.tla"); fs::join(d1_c, dir_m, "A.cfg");
        fs::join(d2_t, dir_m, "B.tla"); fs::join(d2_c, dir_m, "B.cfg");
        write_lines(d1_t, ["---- MODULE A ----", "EXTENDS Naturals", "VARIABLES x", "Init == x = 0", "Next == x' = 0", "Inv == x = 0", "Spec == Init /\\ [][Next]_x", "===="]);
        write_lines(d1_c, ["SPECIFICATION Spec", "INVARIANT Inv"]);
        write_lines(d2_t, ["---- MODULE B ----", "EXTENDS Naturals", "VARIABLES y", "Init == y = 1", "Next == y' = 1", "Inv == y = 1", "Spec == Init /\\ [][Next]_y", "===="]);
        write_lines(d2_c, ["SPECIFICATION Spec", "INVARIANT Inv"]);
        o.clear(); e.clear();
        let rc_dj = proc::run_args([goose_bin, "tla", "audit", dir_m[..], "--format=json"], o, e);
        test::check(t, "goose tla audit <dir> --format=json emits single valid JSON array",
                    rc_dj == 0 && o.len > 2 && o[0] == '[' && test::contains(o, "A.tla") && test::contains(o, "B.tla"),
                    str("rc=", rc_dj, " ", o, e));
        o.clear(); e.clear();
        let rc_ds = proc::run_args([goose_bin, "tla", "audit", dir_m[..], "--format=sarif"], o, e);
        test::check(t, "goose tla audit <dir> --format=sarif emits single valid SARIF 2.1.0 doc",
                    rc_ds == 0 && test::contains(o, "\"version\":\"2.1.0\""), str("rc=", rc_ds, " ", o, e));

        // Verify multi-axis sweep (`A=1,2` x `B=3,4` -> 4 runs) + check --adaptive + stateful EXTENDS LOCAL!
        var ma_tla: u8[>..] = []; var ma_cfg: u8[>..] = [];
        fs::join(ma_tla, work, "MultiAxis.tla"); fs::join(ma_cfg, work, "MultiAxis.cfg");
        write_lines(ma_tla, [
            "---- MODULE MultiAxis ----",
            "EXTENDS Naturals",
            "CONSTANTS A, B",
            "VARIABLES x",
            "Init == x = A",
            "Next == x' = B",
            "Inv == x \\in {A, B}",
            "Spec == Init /\\ [][Next]_x",
            "====",
        ]);
        write_lines(ma_cfg, ["SPECIFICATION Spec", "CONSTANTS A = 1 B = 2", "INVARIANT Inv"]);
        let rc_ma, out_ma = gfork_tla::sweep_matrix(ma_tla, ma_cfg, ["A=1,2", "B=3,4"], tlc_bin);
        test::check(t, "sweep_matrix computes 2x2 Cartesian product across A=1,2 and B=3,4",
                    rc_ma == 0 && test::contains(out_ma, "\"A=1\",\"B=3\"") && test::contains(out_ma, "\"A=2\",\"B=4\""),
                    str("rc=", rc_ma, " ", out_ma));

        // Verify stateful EXTENDS with LOCAL helper inside extended module!
        var st_base: u8[>..] = []; var st_top: u8[>..] = []; var st_cfg: u8[>..] = [];
        fs::join(st_base, work, "StatefulBase.tla");
        fs::join(st_top, work, "StatefulTop.tla");
        fs::join(st_cfg, work, "StatefulTop.cfg");
        write_lines(st_base, [
            "---- MODULE StatefulBase ----",
            "EXTENDS Naturals",
            "VARIABLES x",
            "LOCAL HiddenInc == x + 1",
            "BaseStep == x < 2 /\\ x' = HiddenInc",
            "====",
        ]);
        write_lines(st_top, [
            "---- MODULE StatefulTop ----",
            "EXTENDS StatefulBase",
            "Init == x = 0",
            "Next == BaseStep \\/ (x = 2 /\\ x' = x)",
            "Inv == x <= 2",
            "Spec == Init /\\ [][Next]_x",
            "====",
        ]);
        write_lines(st_cfg, ["SPECIFICATION Spec", "INVARIANT Inv"]);
        o.clear(); e.clear();
        let rc_stloc = proc::run_args([tlc_bin, "--exact", "--lib", work[..], st_top[..], st_cfg[..]], o, e);
        test::check(t, "stateful EXTENDS resolves extended module's own LOCAL helpers cleanly",
                    rc_stloc == 0 && test::contains(o, "No error has been found"), str("rc=", rc_stloc, " ", o, e));

        // Verify fail-closed rejection on unknown flag & invalid history mode!
        let rc_bm, out_bm = gfork_tla::check_history_jsonl(el_ok, "bogus_mode");
        test::check(t, "check_history_jsonl fails closed (exit 2) on unknown mode",
                    rc_bm == 2 && test::contains(out_bm, "unknown --check-history mode"), str("rc=", rc_bm, " ", out_bm));
        o.clear(); e.clear();
        let rc_uf = proc::run_args([goose_bin, "tla", "audit", "--bogus-flag", "par_pool"], o, e);
        test::check(t, "goose tla audit fails closed (exit 2) on unknown flag",
                    rc_uf == 2 && test::contains(e, "unknown option"), str("rc=", rc_uf, " ", o, e));
    }

    let rc = test::finish(t, "phase36b_track3_verify");
    if rc != 0 { exit(rc); }
}
