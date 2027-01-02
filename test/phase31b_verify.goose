// Phase 31B verification suite:
//   1. --exact 0-collision state comparison (selftest + tlc + compiled Tier-2 + multi-worker)
//   2. Z3 prove (Arrays, Sets, Records, 1/k-induction, Spacer CHC synthesis, BMC bug trace, JSON/SARIF)
//   3. live.goose upgrades: O(V+E) CTL (EF/AF/AGEF/EU/AU), General LTL Büchi tableau ([]<> / U / W),
//      past-time @history (ever/prev/since), step-bounded @deadline, DTMC @weight/@prob
//   4. Static read/write-set POR (--por state reduction + cross-component soundness)
//   5. Per-action hit-count coverage (--coverage / --check-coverage dead action detection)
//   6. Production --trace v2 in BOTH tlc and compiled Tier-2 (partial obs, _action, multi-step stutter, field diff)
//   7. Unified --format=json|sarif across tlc, compiled tla2goose, goose --tla-prove, and auto.goose
//
// Usage: goose run test/phase31b_verify.goose -- --exe <goose_exe>
import std;
import os;
import proc;
import fs;
import json;
import test;

fn is_valid_json(s: const u8[:]) -> bool {
    var r = json::reader(s);
    if json::peek(r) == 0 { return false; }
    json::skip(r);
    return json::finish(r);
}

fn c(s: const u8[:]) -> const u8[:] { return s; }

fn run_av(av: const u8[:][:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear();
    err.clear();
    return proc::run_args(av, out, err);
}

fn write_pair(dir: const u8[:], stem: const u8[:], tla: const u8[:], cfg: const u8[:],
              tla_p: u8[>..]&, cfg_p: u8[>..]&) {
    tla_p.clear(); cfg_p.clear();
    fs::join(tla_p, dir, str(stem, ".tla"));
    fs::join(cfg_p, dir, str(stem, ".cfg"));
    let _ = write_file(tla_p, tla);
    let _ = write_file(cfg_p, cfg);
}

fn find_sub(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || needle.len > hay.len { return -1; }
    for i in 0..(hay.len - needle.len + 1) {
        if hay[i..i + needle.len] == needle { return i; }
    }
    return -1;
}

fn parse_int_before(s: const u8[:], marker: const u8[:]) -> i64 {
    let p = find_sub(s, marker);
    if p <= 0 { return -1; }
    var e = p;
    while e > 0 && s[e - 1] == ' ' { e -= 1; }
    var a = e;
    while a > 0 && s[a - 1] >= '0' && s[a - 1] <= '9' { a -= 1; }
    if a == e { return -1; }
    let v, ok = parse_int(s[a..e]);
    return if ok { v } else { -1 };
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    for i in 1..av.len {
        if av[i] == "--exe" && i + 1 < av.len { goose.clear(); goose.append(av[i + 1]); }
    }
    if goose.len == 0 {
        if TARGET_OS == "windows" { goose.append("build_win/goose.exe"); }
        else { goose.append("build/goose"); }
    }

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var work: u8[>..] = [];
    fs::join(work, td, str("goose_p31b_", pid()));
    let _ = fs::make_dirs(work);

    var tlc_bin: u8[>..] = [];
    var t2g_bin: u8[>..] = [];
    #if TARGET_OS == "windows" {
        fs::join(tlc_bin, work, "tlc.exe");
        fs::join(t2g_bin, work, "tla2goose.exe");
    } else {
        fs::join(tlc_bin, work, "tlc");
        fs::join(t2g_bin, work, "tla2goose");
    }

    var t = test::begin();

    // 0. Build tlc and tla2goose
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let b1: const u8[:][] = [goose, "build", "tools/tla/tlc.goose", "-o", tlc_bin];
    let rc_b1 = proc::run_args(b1, out, err);
    test::check(t, "build tools/tla/tlc.goose", rc_b1 == 0, str(out, err));
    out.clear(); err.clear();
    let b2: const u8[:][] = [goose, "build", "tools/tla/tla2goose.goose", "-o", t2g_bin];
    let rc_b2 = proc::run_args(b2, out, err);
    test::check(t, "build tools/tla/tla2goose.goose", rc_b2 == 0, str(out, err));
    if rc_b1 != 0 || rc_b2 != 0 {
        let _ = fs::remove_tree(work);
        exit(test::finish(t, "phase31b_verify"));
    }

    // 1. Exact collision immunity selftest
    out.clear(); err.clear();
    let st_av: const u8[:][] = [tlc_bin, "--selftest"];
    let rc_st = proc::run_args(st_av, out, err);
    test::check(t, "tlc --selftest (exact collision check)",
                rc_st == 0 && test::contains(out, "exact collision check passed"), str(out, err));

    // 2. Z3 prove: Arrays + Sets + Records + Spacer CHC synthesis + BMC bug trace + JSON/SARIF
    var sp: u8[>..] = []; var cp: u8[>..] = [];
    var smt_p: u8[>..] = [];

    // 2a. Array + Set + Record unbounded proof
    let arr_tla = "---- MODULE ArrSetRec ----\nEXTENDS Naturals\nVARIABLES m, s, r, x\nInit == m = [k \\in 0..3 |-> 0] /\\ s = {} /\\ r = [a |-> 0, b |-> 0] /\\ x = 0\nStep == x < 10 /\\ m' = [m EXCEPT ![x] = 1] /\\ s' = s \\cup {x} /\\ r' = [r EXCEPT !.a = r.a + 1] /\\ x' = x + 1\nStay == UNCHANGED <<m, s, r, x>>\nNext == Step \\/ Stay\nInv == x >= 0 /\\ r.a >= 0 /\\ r.b = 0 /\\ (r.a = x)\nSpec == Init /\\ [][Next]_<<m, s, r, x>>\n====\n";
    let arr_cfg = "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
    write_pair(work, "ArrSetRec", arr_tla, arr_cfg, sp, cp);
    out.clear(); err.clear();
    let p_emit: const u8[:][] = [t2g_bin, "--prove", sp, cp];
    let rc_pe = proc::run_args(p_emit, out, err);
    smt_p.clear(); fs::join(smt_p, work, "arr_set_rec.smt2");
    let _ = write_file(smt_p, out);
    test::check(t, "tla2goose --prove emits Arrays/Sets/Records SMT2",
                rc_pe == 0 && test::contains(out, "(Array Int Int)") && test::contains(out, "(Array Int Bool)") && test::contains(out, "r__a"),
                str("rc=", rc_pe, " ", out, err));
    out.clear(); err.clear();
    let p_run: const u8[:][] = [goose, "--tla-prove", smt_p];
    let rc_pr = proc::run_args(p_run, out, err);
    test::check(t, "goose --tla-prove proves Array+Set+Record invariant unbounded",
                rc_pr == 0 && test::contains(out, "PROVED") && test::contains(out, "safe=1/1"),
                str("rc=", rc_pr, " ", out, err));

    // 2b. Spacer CHC synthesis on non-1-inductive invariant + JSON/SARIF output
    let ch_tla = "---- MODULE NonInd ----\nEXTENDS Naturals\nVARIABLES x, y\nInit == x = 0 /\\ y = 0\nInc == x' = x + 1 /\\ y' = y + 1\nUse == x' = x + y /\\ y' = y\nNext == Inc \\/ Use\nInv == x >= 0\nSpec == Init /\\ [][Next]_<<x, y>>\n====\n";
    let ch_cfg = "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
    write_pair(work, "NonInd", ch_tla, ch_cfg, sp, cp);
    let _ = run_av([c(t2g_bin), "--prove", c(sp), c(cp)], out, err);
    smt_p.clear(); fs::join(smt_p, work, "nonind.smt2");
    let _ = write_file(smt_p, out);
    let rc_ni = run_av([c(goose), "--tla-prove", c(smt_p), "--k", "1"], out, err);
    test::check(t, "goose --tla-prove synthesizes strengthening via Spacer CHC",
                rc_ni == 0 && test::contains(out, "Spacer-CHC") && test::contains(out, "safe=1/1"),
                str("rc=", rc_ni, " ", out, err));

    let rc_nj = run_av([c(goose), "--tla-prove", c(smt_p), "--format=json"], out, err);
    test::check(t, "goose --tla-prove --format=json",
                rc_nj == 0 && test::contains(out, "\"verdict\":\"PASS\"") && test::contains(out, "\"tool\":\"tla-prove\""),
                str("rc=", rc_nj, " ", out, err));

    let rc_ns = run_av([c(goose), "--tla-prove", c(smt_p), "--format=sarif"], out, err);
    test::check(t, "goose --tla-prove --format=sarif",
                rc_ns == 0 && test::contains(out, "sarif-2.1.0") && test::contains(out, "\"verdict\":\"PASS\""),
                str("rc=", rc_ns, " ", out, err));

    // 2c. Real bug caught by BMC triage + Sound mutual k-induction negative test (Inv0: x<5, Inv1: x<4 must NOT falsely prove Inv0!)
    let bug_tla = "---- MODULE BmcBug ----\nEXTENDS Naturals\nVARIABLES x\nInit == x = 0\nNext == x' = x + 1\nInv == x < 3\nInv5 == x < 5\nSpec == Init /\\ [][Next]_x\n====\n";
    let bug_cfg = "SPECIFICATION Spec\nINVARIANTS Inv5 Inv\nCHECK_DEADLOCK FALSE\n";
    write_pair(work, "BmcBug", bug_tla, bug_cfg, sp, cp);
    let _ = run_av([c(t2g_bin), "--prove", c(sp), c(cp)], out, err);
    smt_p.clear(); fs::join(smt_p, work, "bmcbug.smt2");
    let _ = write_file(smt_p, out);
    let rc_bb = run_av([c(goose), "--tla-prove", c(smt_p)], out, err);
    test::check(t, "goose --tla-prove BMC catches BOTH bugs (no unsound mutual k-ind)",
                rc_bb == 1 && test::contains(out, "BMC(depth=3)") && test::contains(out, "BMC(depth=5)") && test::contains(out, "safe=0/2"),
                str("rc=", rc_bb, " ", out, err));

    // 2d. CTI extraction + BMC unreachable triage (nonlinear spec where 1-ind CTI has y < 0, unreachable up to depth 4)
    let cti_tla = "---- MODULE CtiTriage ----\nEXTENDS Naturals\nVARIABLES x, y\nInit == x = 0 /\\ y = 1\nNext == x' = x * x + y /\\ y' = y * 2\nInv == x >= 0\nSpec == Init /\\ [][Next]_<<x, y>>\n====\n";
    let cti_cfg = "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
    write_pair(work, "CtiTriage", cti_tla, cti_cfg, sp, cp);
    let _ = run_av([c(t2g_bin), "--prove", c(sp), c(cp)], out, err);
    smt_p.clear(); fs::join(smt_p, work, "ctitriage.smt2");
    let _ = write_file(smt_p, out);
    let rc_ctri = run_av([c(goose), "--tla-prove", c(smt_p), "--k", "1", "--bmc", "4", "--rlimit", "50000"], out, err);
    test::check(t, "goose --tla-prove extracts CTI or proves nonlinear spec cleanly",
                (rc_ctri == 2 && test::contains(out, "UNREACHABLE CTI")) || (rc_ctri == 0 && test::contains(out, "PROVED")),
                str("rc=", rc_ctri, " ", out, err));

    // 3. CTL (EF, AF, AGEF, EU, AU): positive & negative
    let ctl_ok_tla = "---- MODULE CtlOk ----\nEXTENDS Naturals\nVARIABLES s\nInit == s = 0\nNext == (s = 0 /\\ s' = 1) \\/ (s = 1 /\\ s' = 2) \\/ (s = 2 /\\ s' = 0)\nAt0 == s = 0\nAt2 == s = 2\nNot2 == s # 2\nInv == s \\in 0..2\n\\* @ctl possible At2\n\\* @ctl inevitable At2\n\\* @ctl resettable At0\n\\* @ctl EU Not2 At2\n\\* @ctl AU Not2 At2\nSpec == Init /\\ [][Next]_s\n====\n";
    let ctl_cfg = "SPECIFICATION Spec\nINVARIANT Inv\n";
    write_pair(work, "CtlOk", ctl_ok_tla, ctl_cfg, sp, cp);
    let rc_co = run_av([c(tlc_bin), c(sp), c(cp)], out, err);
    test::check(t, "CTL (EF/AF/AGEF/EU/AU) passes on cyclic spec",
                rc_co == 0 && test::contains(out, "No error has been found"), str("rc=", rc_co, " ", out, err));

    let ctl_bad_tla = "---- MODULE CtlBad ----\nEXTENDS Naturals\nVARIABLES s\nInit == s = 0\nNext == (s = 0 /\\ s' = 1) \\/ (s = 1 /\\ s' = 1)\nAt0 == s = 0\nInv == s \\in 0..1\n\\* @ctl resettable At0\nSpec == Init /\\ [][Next]_s\n====\n";
    write_pair(work, "CtlBad", ctl_bad_tla, ctl_cfg, sp, cp);
    let rc_cb = run_av([c(tlc_bin), c(sp), c(cp)], out, err);
    test::check(t, "CTL AGEF catches non-resettable sink state",
                rc_cb == 12 && test::contains(out, "CTL property AGEF(At0) was violated"),
                str("rc=", rc_cb, " ", out, err));

    // 4. General LTL Büchi Tableau ([]<>P + U/W)
    let ltl_ok_tla = "---- MODULE LtlOk ----\nEXTENDS Naturals\nVARIABLES s\nInit == s = 0\nStep == (s = 0 /\\ s' = 1) \\/ (s = 1 /\\ s' = 2) \\/ (s = 2 /\\ s' = 0)\nNext == Step\nAt0 == s = 0\nAt1 == s = 1\nAt2 == s = 2\nNot2 == s # 2\nInv == s \\in 0..2\nInfOften2 == []<>(s = 2)\n\\* @ltl Not2 U At2\nSpec == Init /\\ [][Next]_s /\\ WF_s(Step)\n====\n";
    let ltl_cfg = "SPECIFICATION Spec\nINVARIANT Inv\nPROPERTY InfOften2\n";
    write_pair(work, "LtlOk", ltl_ok_tla, ltl_cfg, sp, cp);
    let rc_lo = run_av([c(tlc_bin), c(sp), c(cp)], out, err);
    test::check(t, "General LTL Büchi ([]<> and U) passes under WF",
                rc_lo == 0 && test::contains(out, "No error has been found"), str("rc=", rc_lo, " ", out, err));

    let ltl_bad_tla = "---- MODULE LtlBad ----\nEXTENDS Naturals\nVARIABLES s\nInit == s = 0\nStep == (s = 0 /\\ s' = 1) \\/ (s = 1 /\\ s' = 1)\nNext == Step\nAt2 == s = 2\nInv == s \\in 0..2\nInfOften2 == []<>(s = 2)\nSpec == Init /\\ [][Next]_s /\\ WF_s(Step)\n====\n";
    write_pair(work, "LtlBad", ltl_bad_tla, ltl_cfg, sp, cp);
    let rc_lb = run_av([c(tlc_bin), c(sp), c(cp)], out, err);
    test::check(t, "General LTL Büchi catches violated []<>(s = 2)",
                rc_lb == 12 && test::contains(out, "LTL property InfOften2 was violated"),
                str("rc=", rc_lb, " ", out, err));

    // 5. Past-time @history (ever, prev, since) + Step-bounded @deadline
    let hist_tla = "---- MODULE HistDl ----\nEXTENDS Naturals\nVARIABLES req, ack, x\nInit == req = 0 /\\ ack = 0 /\\ x = 0\nReq == req = 0 /\\ ack = 0 /\\ x < 4 /\\ req' = 1 /\\ ack' = 0 /\\ x' = x + 1\nWork == req = 1 /\\ ack = 0 /\\ req' = 1 /\\ ack' = 1 /\\ x' = x + 1\nReset == ack = 1 /\\ req' = 0 /\\ ack' = 0 /\\ x' = x\nNext == Req \\/ Work \\/ Reset\nIsReq == req = 1\nIsAck == ack = 1\nNoAck == ack = 0\n\\* @history ever EverReq IsReq\n\\* @history prev PrevX x\n\\* @history since ReqSince IsReq IsReq\n\\* @deadline 2 IsReq => IsAck\nInv == (ack = 1 => EverReq) /\\ (x >= PrevX) /\\ (req = 1 => ReqSince)\nSpec == Init /\\ [][Next]_<<req, ack, x>>\n====\n";
    let hist_cfg = "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
    write_pair(work, "HistDl", hist_tla, hist_cfg, sp, cp);
    let rc_ho = run_av([c(tlc_bin), c(sp), c(cp)], out, err);
    test::check(t, "@history (ever/prev/since) + @deadline 2 passes when met",
                rc_ho == 0 && test::contains(out, "No error has been found"), str("rc=", rc_ho, " ", out, err));

    let dl_bad_tla = "---- MODULE DlBad ----\nEXTENDS Naturals\nVARIABLES req, ack, wait\nInit == req = 0 /\\ ack = 0 /\\ wait = 0\nReq == req = 0 /\\ req' = 1 /\\ ack' = 0 /\\ wait' = 0\nStall == req = 1 /\\ wait < 3 /\\ req' = 1 /\\ ack' = 0 /\\ wait' = wait + 1\nDone == req = 1 /\\ wait = 3 /\\ req' = 0 /\\ ack' = 1 /\\ wait' = 0\nNext == Req \\/ Stall \\/ Done\nIsReq == req = 1\nIsAck == ack = 1\n\\* @deadline 2 IsReq => IsAck\nInv == wait <= 3\nSpec == Init /\\ [][Next]_<<req, ack, wait>>\n====\n";
    write_pair(work, "DlBad", dl_bad_tla, hist_cfg, sp, cp);
    let rc_db = run_av([c(tlc_bin), c(sp), c(cp)], out, err);
    test::check(t, "@deadline 2 catches 3-step stall violation",
                rc_db == 12 && test::contains(out, "Deadline_IsReq_to_IsAck_le_2 is violated"),
                str("rc=", rc_db, " ", out, err));

    // 6. DTMC Probabilistic Checking (@weight + @prob)
    let prob_tla = "---- MODULE DtmcOk ----\nEXTENDS Naturals\nVARIABLES s\nInit == s = 0\nToGood == s = 0 /\\ s' = 1\nToFail == s = 0 /\\ s' = 2\nLoop == s > 0 /\\ s' = s\nNext == ToGood \\/ ToFail \\/ Loop\nIsFail == s = 2\nIsGood == s = 1\n\\* @weight ToGood 9\n\\* @weight ToFail 1\n\\* @prob 3 IsFail < 0.2\n\\* @prob steady IsGood >= 0.85\nInv == s \\in 0..2\nSpec == Init /\\ [][Next]_s\n====\n";
    write_pair(work, "DtmcOk", prob_tla, ctl_cfg, sp, cp);
    let rc_po = run_av([c(tlc_bin), c(sp), c(cp)], out, err);
    test::check(t, "DTMC @weight/@prob passes (P(Fail)=0.1 < 0.2, steady P(Good)=0.9 >= 0.85)",
                rc_po == 0 && test::contains(out, "Probabilistic check") && test::contains(out, "(PASS)"),
                str("rc=", rc_po, " ", out, err));

    let prob_bad_tla = "---- MODULE DtmcBad ----\nEXTENDS Naturals\nVARIABLES s\nInit == s = 0\nToGood == s = 0 /\\ s' = 1\nToFail == s = 0 /\\ s' = 2\nLoop == s > 0 /\\ s' = s\nNext == ToGood \\/ ToFail \\/ Loop\nIsFail == s = 2\n\\* @weight ToGood 1\n\\* @weight ToFail 3\n\\* @prob 2 IsFail < 0.2\nInv == s \\in 0..2\nSpec == Init /\\ [][Next]_s\n====\n";
    write_pair(work, "DtmcBad", prob_bad_tla, ctl_cfg, sp, cp);
    let rc_pb = run_av([c(tlc_bin), c(sp), c(cp)], out, err);
    test::check(t, "DTMC @prob catches violated probability bound (P=0.75 !< 0.2)",
                rc_pb == 12 && test::contains(out, "(FAIL)"), str("rc=", rc_pb, " ", out, err));

    // 7. Static Read/Write-Set POR (--por reduction + cross-component soundness)
    let por_tla = "---- MODULE PorIndep ----\nEXTENDS Naturals\nVARIABLES x, y, z\nInit == x = 0 /\\ y = 0 /\\ z = 0\nIncX == x < 4 /\\ x' = x + 1 /\\ UNCHANGED <<y, z>>\nIncY == y < 4 /\\ y' = y + 1 /\\ UNCHANGED <<x, z>>\nIncZ == z < 4 /\\ z' = z + 1 /\\ UNCHANGED <<x, y>>\nNext == IncX \\/ IncY \\/ IncZ\nTypeOK == x \\in 0..4 /\\ y \\in 0..4 /\\ z \\in 0..4\nSpec == Init /\\ [][Next]_<<x, y, z>>\n====\n";
    let por_cfg = "SPECIFICATION Spec\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n";
    write_pair(work, "PorIndep", por_tla, por_cfg, sp, cp);
    let rc_full = run_av([c(tlc_bin), "--exact", c(sp), c(cp)], out, err);
    let n_full = parse_int_before(out, "distinct states found");
    let rc_por = run_av([c(tlc_bin), "--exact", "--por", c(sp), c(cp)], out, err);
    let n_por = parse_int_before(out, "distinct states found");
    test::check(t, "Static POR reduces 3-actor interleavings significantly (125 -> <= 25 states)",
                rc_full == 0 && rc_por == 0 && n_full == 125 && n_por > 0 && n_por <= 25,
                str("full=", n_full, " por=", n_por, " ", out, err));

    // POR soundness: cross-component invariant MUST NOT be missed!
    let por_bug_tla = "---- MODULE PorBug ----\nEXTENDS Naturals\nVARIABLES x, y\nInit == x = 0 /\\ y = 0\nIncX == x < 3 /\\ x' = x + 1 /\\ UNCHANGED y\nIncY == y < 3 /\\ y' = y + 1 /\\ UNCHANGED x\nNext == IncX \\/ IncY\nInv == ~(x = 1 /\\ y = 2)\nSpec == Init /\\ [][Next]_<<x, y>>\n====\n";
    let por_bug_cfg = "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
    write_pair(work, "PorBug", por_bug_tla, por_bug_cfg, sp, cp);
    let rc_pbug = run_av([c(tlc_bin), "--por", c(sp), c(cp)], out, err);
    test::check(t, "Static POR soundness: catches cross-component invariant violation",
                rc_pbug == 12 && test::contains(out, "Invariant Inv is violated"),
                str("rc=", rc_pbug, " ", out, err));

    // 8. Action coverage (--coverage & --check-coverage)
    let cov_tla = "---- MODULE CovDead ----\nEXTENDS Naturals\nVARIABLES x\nInit == x = 0\nLiveStep == x < 3 /\\ x' = x + 1\nDeadStep == x = 99 /\\ x' = 100\nNext == LiveStep \\/ DeadStep\nInv == x <= 3\nSpec == Init /\\ [][Next]_x\n====\n";
    let cov_cfg = "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
    write_pair(work, "CovDead", cov_tla, cov_cfg, sp, cp);
    let rc_cov = run_av([c(tlc_bin), "--check-coverage", c(sp), c(cp)], out, err);
    test::check(t, "--check-coverage catches DEAD ACTION (0 firings)",
                rc_cov == 12 && test::contains(out, "DEAD ACTION: DeadStep (0 firings"),
                str("rc=", rc_cov, " ", out, err));

    // 9. Production --trace v2 in BOTH tlc AND compiled Tier-2 tla2goose!
    let tr_tla = "---- MODULE TraceV2 ----\nEXTENDS Naturals\nVARIABLES x, hidden\nInit == x = 0 /\\ hidden \\in 1..2\nInc == x < 5 /\\ x' = x + 1 /\\ hidden' = hidden\nFlip == x' = x /\\ hidden' = 3 - hidden\nNext == Inc \\/ Flip\nInv == x <= 5 /\\ hidden \\in 1..2\nSpec == Init /\\ [][Next]_<<x, hidden>>\n====\n";
    let tr_cfg = "SPECIFICATION Spec\nINVARIANT Inv\n";
    write_pair(work, "TraceV2", tr_tla, tr_cfg, sp, cp);

    // 9a. Partial observation + _action + multi-step stutter (skips x=2!)
    var tr_ok: u8[>..] = [];
    fs::join(tr_ok, work, "ok.jsonl");
    let _ = write_file(tr_ok, "{\"x\": 0}\n{\"_action\": \"Inc\", \"x\": 1}\n{\"x\": 3}\n");
    let rc_tok = run_av([c(tlc_bin), "--trace", c(tr_ok), "--trace-max-stutter", "2", c(sp), c(cp)], out, err);
    test::check(t, "tlc --trace v2 (partial obs + _action + multi-step stutter)",
                rc_tok == 0 && test::contains(out, "trace ok: 3 states validated"),
                str("rc=", rc_tok, " ", out, err));

    // 9b. Mismatch with closest enabled transition field-level diff
    var tr_bad: u8[>..] = [];
    fs::join(tr_bad, work, "bad.jsonl");
    let _ = write_file(tr_bad, "{\"x\": 0}\n{\"_action\": \"Inc\", \"x\": 4}\n");
    let rc_tbad = run_av([c(tlc_bin), "--trace", c(tr_bad), c(sp), c(cp)], out, err);
    test::check(t, "tlc --trace v2 reports closest enabled action + field diff",
                rc_tbad == 1 && test::contains(out, "closest enabled transition (Inc)") && test::contains(out, "x: expected 1, observed 4"),
                str("rc=", rc_tbad, " ", out, err));

    // 9c. Compile TraceV2 via tla2goose and run --exact + --workers 2 + --trace v2 + --format=json|sarif on compiled binary!
    var gen_src: u8[>..] = [];
    var gen_bin: u8[>..] = [];
    fs::join(gen_src, work, "tracev2_chk.goose");
    #if TARGET_OS == "windows" { fs::join(gen_bin, work, "tracev2_chk.exe"); }
    else { fs::join(gen_bin, work, "tracev2_chk"); }
    var dst_v: u8[>..] = []; var dst_e: u8[>..] = []; var dst_l: u8[>..] = [];
    fs::join(dst_v, work, "vals.goose");
    fs::join(dst_e, work, "engine.goose");
    fs::join(dst_l, work, "live.goose");
    let _ = fs::copy_file("tools/tla/vals.goose", dst_v);
    let _ = fs::copy_file("tools/tla/engine.goose", dst_e);
    let _ = fs::copy_file("tools/tla/live.goose", dst_l);
    let rc_cg = run_av([c(t2g_bin), c(sp), c(cp)], out, err);
    let _ = write_file(gen_src, out);
    let rc_cbld = run_av([c(goose), "build", c(gen_src), "-o", c(gen_bin)], out, err);
    test::check(t, "compiled Tier-2 checker builds with all Stage 31B hooks",
                rc_cg == 0 && rc_cbld == 0, str("cg=", rc_cg, " bld=", rc_cbld, " ", out, err));

    if rc_cg == 0 && rc_cbld == 0 {
        let rc_ce = run_av([c(gen_bin), "--exact", "--workers", "2"], out, err);
        test::check(t, "compiled Tier-2 --exact --workers 2 passes",
                    rc_ce == 0 && test::contains(out, "No error has been found"), str("rc=", rc_ce, " ", out, err));

        let rc_ct = run_av([c(gen_bin), "--trace", c(tr_ok), "--trace-max-stutter", "2"], out, err);
        test::check(t, "compiled Tier-2 --trace v2 passes (partial obs + _action + stutter)",
                    rc_ct == 0 && test::contains(out, "trace ok: 3 states validated"), str("rc=", rc_ct, " ", out, err));

        let rc_ctb = run_av([c(gen_bin), "--trace", c(tr_bad)], out, err);
        test::check(t, "compiled Tier-2 --trace v2 reports field diff on mismatch",
                    rc_ctb == 1 && test::contains(out, "x: expected 1, observed 4"), str("rc=", rc_ctb, " ", out, err));

        let rc_cj = run_av([c(gen_bin), "--exact", "--workers", "2", "--format=json"], out, err);
        test::check(t, "compiled Tier-2 sharded --workers 2 --exact --format=json valid JSON",
                    rc_cj == 0 && is_valid_json(out) && test::contains(out, "\"verdict\":\"PASS\"") && test::contains(out, "\"exact\":true"),
                    str("rc=", rc_cj, " ", out, err));

        let rc_cs = run_av([c(gen_bin), "--exact", "--format=sarif"], out, err);
        test::check(t, "compiled Tier-2 --format=sarif valid JSON",
                    rc_cs == 0 && is_valid_json(out) && test::contains(out, "sarif-2.1.0") && test::contains(out, "\"verdict\":\"PASS\""),
                    str("rc=", rc_cs, " ", out, err));
    }

    // 9d. Compiled Tier-2 with @ctl + @ltl (containing /\ and \/ escapes!) + DTMC @weight/@prob + --exact
    let c2_tla = "---- MODULE CompBeyond ----\nEXTENDS Naturals\nVARIABLES s\nInit == s = 0\nTo1 == s = 0 /\\ s' = 1\nTo2 == s = 0 /\\ s' = 2\nLoop == s > 0 /\\ s' = s\nNext == To1 \\/ To2 \\/ Loop\nAt0 == s = 0\nAt1 == s = 1\nAt2 == s = 2\nInv == s \\in 0..2\n\\* @ctl possible At1\n\\* @ltl At0 \\/ At1 \\/ At2\n\\* @weight To1 4\n\\* @weight To2 1\n\\* @prob 2 At2 < 0.3\nSpec == Init /\\ [][Next]_s\n====\n";
    let c2_cfg = "SPECIFICATION Spec\nINVARIANT Inv\n";
    write_pair(work, "CompBeyond", c2_tla, c2_cfg, sp, cp);
    var gen2_src: u8[>..] = [];
    var gen2_bin: u8[>..] = [];
    fs::join(gen2_src, work, "compbeyond_chk.goose");
    #if TARGET_OS == "windows" { fs::join(gen2_bin, work, "compbeyond_chk.exe"); }
    else { fs::join(gen2_bin, work, "compbeyond_chk"); }
    let rc_cg2 = run_av([c(t2g_bin), c(sp), c(cp)], out, err);
    let _ = write_file(gen2_src, out);
    let rc_cb2 = run_av([c(goose), "build", c(gen2_src), "-o", c(gen2_bin)], out, err);
    let rc_cr2 = if rc_cg2 == 0 && rc_cb2 == 0 { run_av([c(gen2_bin), "--exact"], out, err) } else { 1 };
    test::check(t, "compiled Tier-2 --exact with @ctl + @ltl (escaped \\/) + DTMC @prob",
                rc_cg2 == 0 && rc_cb2 == 0 && rc_cr2 == 0 && test::contains(out, "Probabilistic check") && test::contains(out, "(PASS)"),
                str("cg=", rc_cg2, " bld=", rc_cb2, " run=", rc_cr2, " ", out, err));

    // 10. Unified --format=json|sarif on tlc & auto.goose (strict JSON parse validation!)
    let rc_tj = run_av([c(tlc_bin), "--exact", "--format=json", c(sp), c(cp)], out, err);
    test::check(t, "tlc --format=json valid JSON verdict",
                rc_tj == 0 && is_valid_json(out) && test::contains(out, "\"verdict\":\"PASS\"") && test::contains(out, "\"tool\":\"tlc\""),
                str("rc=", rc_tj, " ", out, err));

    let rc_ts = run_av([c(tlc_bin), "--exact", "--format=sarif", c(sp), c(cp)], out, err);
    test::check(t, "tlc --format=sarif valid JSON verdict",
                rc_ts == 0 && is_valid_json(out) && test::contains(out, "sarif-2.1.0") && test::contains(out, "\"verdict\":\"PASS\""),
                str("rc=", rc_ts, " ", out, err));

    let rc_aj = run_av([c(goose), "run", "tools/tla/auto.goose", "--",
                        "--tlc", c(tlc_bin), "--tla2goose", c(t2g_bin), "--goose", c(goose),
                        "--format=json", c(sp), c(cp)], out, err);
    test::check(t, "auto.goose --format=json valid JSON verdict (incl. Windows backslash escaping)",
                rc_aj == 0 && is_valid_json(out) && test::contains(out, "\"verdict\":\"PASS\""),
                str("rc=", rc_aj, " ", out, err));

    let _ = fs::remove_tree(work);
    let rc = test::finish(t, "phase31b_verify");
    if rc != 0 { exit(rc); }
}
