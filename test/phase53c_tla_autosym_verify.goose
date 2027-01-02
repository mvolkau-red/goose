// `53C-TLA-AUTO-SYM` (Absorbed into `53C-TLA-FIX-TURBO`) Verification Suite:
//   [1/4] Zero-annotation TLX `--auto-symmetry` on `TwoPhase` (N=4): 0 SYMMETRY in .cfg, ~9.45x state reduction + bug caught!
//   [2/4] 1-WL color-refinement orbit canonicalizer (`|G| = 120 > 24`, breaking `N >= 5` factorial cliff) exact orbit parity!
//   [3/4] Cyclic `Z_N` ring + M13 liveness stabilizer `G_prop` + negative symmetry-breaking guard (`CHOOSE`/literal)!
//   [4/4] Cross-pillar `packages/gfork_sm/verify.goose` `flow_harness_bfs_sym` orbit reduction + replayable CEX!
import std, os, fs, proc, spec;
import gfork_sm;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn tlc_path() -> u8[>..] {
    var b: u8[>..] = [];
    if TARGET_OS == "windows" { b.append("build_win/tlc.exe"); } else { b.append("build/tlc"); }
    return b;
}

fn write_pair(dir: const u8[:], stem: const u8[:], tla: const u8[:], cfg: const u8[:]) -> u8[>..], u8[>..] {
    let tp = fs::join(dir, str(stem, ".tla"));
    let cp = fs::join(dir, str(stem, ".cfg"));
    check(write_file(tp[..], tla), str("write ", stem, ".tla"));
    check(write_file(cp[..], cfg), str("write ", stem, ".cfg"));
    return tp, cp;
}

fn test_1_twophase_autosym(tlc: const u8[:], dir: const u8[:]) {
    let tla_tp = """
---- MODULE TwoPhaseAuto ----
CONSTANT RM
VARIABLES rmState, tmState, tmPrepared, msgs
Init ==
  /\ rmState = [r \in RM |-> "working"]
  /\ tmState = "init"
  /\ tmPrepared = {}
  /\ msgs = {}
TMRcvPrepared(r) ==
  /\ tmState = "init"
  /\ [type |-> "Prepared", rm |-> r] \in msgs
  /\ tmPrepared' = tmPrepared \cup {r}
  /\ UNCHANGED <<rmState, tmState, msgs>>
TMCommit ==
  /\ tmState = "init"
  /\ tmPrepared = RM
  /\ tmState' = "committed"
  /\ msgs' = msgs \cup {[type |-> "Commit"]}
  /\ UNCHANGED <<rmState, tmPrepared>>
TMAbort ==
  /\ tmState = "init"
  /\ tmState' = "aborted"
  /\ msgs' = msgs \cup {[type |-> "Abort"]}
  /\ UNCHANGED <<rmState, tmPrepared>>
RMPrepare(r) ==
  /\ rmState[r] = "working"
  /\ rmState' = [rmState EXCEPT ![r] = "prepared"]
  /\ msgs' = msgs \cup {[type |-> "Prepared", rm |-> r]}
  /\ UNCHANGED <<tmState, tmPrepared>>
RMChooseToAbort(r) ==
  /\ rmState[r] = "working"
  /\ rmState' = [rmState EXCEPT ![r] = "aborted"]
  /\ UNCHANGED <<tmState, tmPrepared, msgs>>
RMRcvCommitMsg(r) ==
  /\ [type |-> "Commit"] \in msgs
  /\ rmState' = [rmState EXCEPT ![r] = "committed"]
  /\ UNCHANGED <<tmState, tmPrepared, msgs>>
RMRcvAbortMsg(r) ==
  /\ [type |-> "Abort"] \in msgs
  /\ rmState' = [rmState EXCEPT ![r] = "aborted"]
  /\ UNCHANGED <<tmState, tmPrepared, msgs>>
Next ==
  \/ TMCommit \/ TMAbort
  \/ \E r \in RM : TMRcvPrepared(r) \/ RMPrepare(r) \/ RMChooseToAbort(r) \/ RMRcvCommitMsg(r) \/ RMRcvAbortMsg(r)
Consistent == \A r1, r2 \in RM : ~(rmState[r1] = "aborted" /\ rmState[r2] = "committed")
====
""";
    let cfg_tp = "INIT Init\nNEXT Next\nCONSTANT RM = {r1, r2, r3, r4}\nINVARIANT Consistent\nCHECK_DEADLOCK FALSE\n";
    let tp, cp = write_pair(dir, "TwoPhaseAuto", tla_tp, cfg_tp);
    let r_raw = proc::run([tlc, tp[..], cp[..]], ".", "", 45000);
    let r_sym = proc::run([tlc, "--auto-symmetry", tp[..], cp[..]], ".", "", 45000);
    check(r_raw.code == 0 && find_bytes(r_raw.out[..], "1568 distinct states") >= 0 &&
          r_sym.code == 0 && find_bytes(r_sym.out[..], "166 distinct states") >= 0,
          "1: TwoPhase N=4 --auto-symmetry collapses 1568 -> 166 distinct states (9.45x) with 0 SYMMETRY in .cfg");

    // Planted invariant bug MUST still be caught under `--auto-symmetry`!
    let cp_bug = fs::join(dir, "TwoPhaseBug.cfg");
    let tp_bug = fs::join(dir, "TwoPhaseBug.tla");
    let eq_pos = find_bytes(tla_tp, "====");
    check(eq_pos > 0, "find ==== in TwoPhaseAuto");
    check(write_file(tp_bug[..], str(tla_tp[..eq_pos], "BadInv == tmState # \"committed\"\n====\n")), "write bug tla");
    check(write_file(cp_bug[..], "INIT Init\nNEXT Next\nCONSTANT RM = {r1, r2, r3, r4}\nINVARIANT BadInv\nCHECK_DEADLOCK FALSE\n"), "write bug cfg");
    let r_bug = proc::run([tlc, "--auto-symmetry", tp_bug[..], cp_bug[..]], ".", "", 45000);
    check(r_bug.code == 12, "1-bug: --auto-symmetry still catches planted invariant violation (rc=12)");
}

fn test_2_one_wl_s5_factorial_cliff(tlc: const u8[:], dir: const u8[:]) {
    // 5-node symmetric protocol (`|S_5| = 120 > 24`): 3^5 = 243 raw states -> exact C(5+3-1, 2) = 21 orbits!
    let tla_s5 = """
---- MODULE Phases5 ----
EXTENDS TLC
CONSTANT Nodes
VARIABLE st
Sym == Permutations(Nodes)
Init == st = [n \in Nodes |-> 0]
Next == \E n \in Nodes :
          (st[n] = 0 /\ st' = [st EXCEPT ![n] = 1])
       \/ (st[n] = 1 /\ st' = [st EXCEPT ![n] = 2])
       \/ (st[n] = 2 /\ st' = [st EXCEPT ![n] = 2])
Inv == \A n \in Nodes : st[n] \in {0, 1, 2}
====
""";
    let tp_m, cp_m = write_pair(dir, "Phases5Man", tla_s5,
        "INIT Init\nNEXT Next\nCONSTANT Nodes = {n1, n2, n3, n4, n5}\nSYMMETRY Sym\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
    let tp_a, cp_a = write_pair(dir, "Phases5Auto", tla_s5,
        "INIT Init\nNEXT Next\nCONSTANT Nodes = {n1, n2, n3, n4, n5}\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
    let r_raw = proc::run([tlc, tp_a[..], cp_a[..]], ".", "", 30000);
    let r_man = proc::run([tlc, tp_m[..], cp_m[..]], ".", "", 30000);
    let r_aut = proc::run([tlc, "--auto-symmetry", tp_a[..], cp_a[..]], ".", "", 30000);
    check(r_raw.code == 0 && find_bytes(r_raw.out[..], "243 distinct states") >= 0 &&
          r_man.code == 0 && find_bytes(r_man.out[..], "21 distinct states") >= 0 &&
          r_aut.code == 0 && find_bytes(r_aut.out[..], "21 distinct states") >= 0,
          "2: S_5 (|G|=120 > 24) 1-WL canonicalizer matches exact 21 orbits (vs 243 raw) for both manual SYMMETRY and --auto-symmetry");
}

fn test_3_cyclic_liveness_and_neg_guard(tlc: const u8[:], dir: const u8[:]) {
    // 3a. Cyclic Z_4 ring (`0..3` with `(t + 1) % 4`) collapses 4 rotations -> 1 orbit!
    let tp_cyc, cp_cyc = write_pair(dir, "CyclicRing4", """
---- MODULE CyclicRing4 ----
EXTENDS Naturals
CONSTANT N
VARIABLE tok
Ring == 0..3
Init == tok \in Ring
Next == tok' = (tok + 1) % 4
Inv == tok \in Ring
====
""", "INIT Init\nNEXT Next\nCONSTANT N = 4\nINVARIANT Inv\n");
    let r_cr = proc::run([tlc, tp_cyc[..], cp_cyc[..]], ".", "", 30000);
    let r_cs = proc::run([tlc, "--auto-symmetry", tp_cyc[..], cp_cyc[..]], ".", "", 30000);
    check(r_cr.code == 0 && find_bytes(r_cr.out[..], "4 distinct states") >= 0 &&
          r_cs.code == 0 && find_bytes(r_cs.out[..], "1 distinct states") >= 0,
          "3a: cyclic Z_4 ring auto-symmetry collapses 4 states -> 1 orbit");

    // 3a-quant: Quantified ring `\E i \in Ring : tok = i /\ tok' = (i + 1) % 4` MUST NOT crash `--auto-symmetry` or `--audit-json`!
    let tp_qc, cp_qc = write_pair(dir, "QuantRing4", """
---- MODULE QuantRing4 ----
EXTENDS Integers
Ring == 0..3
VARIABLE tok
Init == tok \in Ring
Next == \E i \in Ring : tok = i /\ tok' = (i + 1) % 4
Inv == tok \in Ring
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_qs = proc::run([tlc, "--auto-symmetry", tp_qc[..], cp_qc[..]], ".", "", 30000);
    let r_qa = proc::run([tlc, "--audit-json", tp_qc[..], cp_qc[..]], ".", "", 30000);
    check(r_qs.code == 0 && find_bytes(r_qs.out[..], "1 distinct states") >= 0 &&
          r_qa.code == 0 && find_bytes(r_qa.out[..], "\"symmetry_hints\":[\"Ring\"]") >= 0,
          "3a-quant: quantified Z_4 ring succeeds under both --auto-symmetry (1 orbit) and --audit-json");

    // 3b. M13 liveness stabilizer `G_prop = Stab({n1})` with `--auto-symmetry` (8 -> 6 distinct states!)
    let tp_lv, cp_lv = write_pair(dir, "AutoSymLive", """
---- MODULE AutoSymLive ----
CONSTANT Nodes, n1
VARIABLE done
Init == done = {}
Step(p) == p \notin done /\ done' = done \cup {p}
Next == (\E p \in Nodes : Step(p)) \/ (done = Nodes /\ done' = done)
Spec == Init /\ [][Next]_done /\ WF_done(\E p \in Nodes : Step(p))
Prop == <>(n1 \in done)
====
""", "SPECIFICATION Spec\nCONSTANT Nodes = {n1, n2, n3}\nCONSTANT n1 = n1\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let r_lraw = proc::run([tlc, tp_lv[..], cp_lv[..]], ".", "", 30000);
    let r_lsym = proc::run([tlc, "--auto-symmetry", tp_lv[..], cp_lv[..]], ".", "", 30000);
    check(r_lraw.code == 0 && find_bytes(r_lraw.out[..], "8 distinct states") >= 0 &&
          r_lsym.code == 0 && find_bytes(r_lsym.out[..], "6 distinct states") >= 0,
          "3b: --auto-symmetry intersects M13 G_prop stabilizer (8 -> 6 states under liveness)");

    // 3c. Negative guards: symmetry-breaking `CHOOSE`, `(x+y)%4`, `Cardinality`, `<<1,2>>`, and compound liveness `{n1,n2}`!
    let tp_neg, cp_neg = write_pair(dir, "NoAutoSymChoose", """
---- MODULE NoAutoSymChoose ----
CONSTANT Nodes
VARIABLE s
Init == s = {}
Next == (s # Nodes /\ s' = s \cup {CHOOSE x \in Nodes \ s : TRUE}) \/ (s = Nodes /\ s' = s)
Inv == TRUE
====
""", "INIT Init\nNEXT Next\nCONSTANT Nodes = {n1, n2, n3}\nINVARIANT Inv\n");
    let r_nr = proc::run([tlc, tp_neg[..], cp_neg[..]], ".", "", 30000);
    let r_ns = proc::run([tlc, "--auto-symmetry", tp_neg[..], cp_neg[..]], ".", "", 30000);
    check(r_nr.code == 0 && r_ns.code == 0 &&
          find_bytes(r_nr.out[..], "4 distinct states") >= 0 &&
          find_bytes(r_ns.out[..], "4 distinct states") >= 0,
          "3c-choose: symmetry-breaking CHOOSE is NOT auto-symmetrized");

    let tp_modbad, cp_modbad = write_pair(dir, "NoAutoSymModAdd", """
---- MODULE NoAutoSymModAdd ----
EXTENDS Integers
Ring == 0..3
VARIABLES x, y
Init == x \in Ring /\ y \in Ring
Next == x' = (x + y) % 4 /\ y' = y
Inv == TRUE
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_mb = proc::run([tlc, "--auto-symmetry", tp_modbad[..], cp_modbad[..]], ".", "", 30000);
    check(r_mb.code == 0 && find_bytes(r_mb.out[..], "16 distinct states") >= 0,
          "3c-modadd: non-equivariant (x + y) % 4 is NOT Z_4 auto-symmetrized (keeps all 16 states)");

    let tp_card, cp_card = write_pair(dir, "NoAutoSymCard", """
---- MODULE NoAutoSymCard ----
EXTENDS Integers, FiniteSets
Ids == 0..3
VARIABLE s
Init == s = {}
Next == (\E i \in Ids : i \notin s /\ s' = s \cup {i}) \/ (Cardinality(s) = 4 /\ s' = s)
Inv == Cardinality(s) \in Ids \/ Cardinality(s) = 4
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_cd = proc::run([tlc, "--auto-symmetry", tp_card[..], cp_card[..]], ".", "", 30000);
    check(r_cd.code == 0 && find_bytes(r_cd.out[..], "16 distinct states") >= 0,
          "3c-card: Cardinality(s) overlapping int Ids is NOT auto-symmetrized (keeps all 16 states)");

    let tp_tup, cp_tup = write_pair(dir, "NoAutoSymTuple", """
---- MODULE NoAutoSymTuple ----
EXTENDS Integers, Sequences
Ids == 1..3
VARIABLE q
Init == q = <<1, 2>>
Next == q' = q
Inv == q[1] \in Ids
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_tp = proc::run([tlc, "--auto-symmetry", tp_tup[..], cp_tup[..]], ".", "", 30000);
    check(r_tp.code == 0 && find_bytes(r_tp.out[..], "1 distinct states") >= 0,
          "3c-tuple: sequence/tuple spec runs safely without unsound int auto-sym");

    // 3d. Compound `V_SET` pinned constant `{n1, n2}` in liveness under `S_5` (`|G| = 120`, 1-WL path!)
    let tp_l5, cp_l5 = write_pair(dir, "AutoSymLive5", """
---- MODULE AutoSymLive5 ----
CONSTANT Nodes, n1, n2
VARIABLE x
Init == x \in Nodes
Next == x' \in Nodes
Spec == Init /\ [][Next]_x /\ WF_x(Next)
Prop == <>(x \in {n1, n2})
====
""", "SPECIFICATION Spec\nCONSTANT Nodes = {n1, n2, n3, n4, n5}\nCONSTANT n1 = n1\nCONSTANT n2 = n2\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let r_l5 = proc::run([tlc, "--auto-symmetry", tp_l5[..], cp_l5[..]], ".", "", 30000);
    check(r_l5.code == 12 && find_bytes(r_l5.out[..], "3 distinct states") >= 0,
          "3d: S_5 compound V_SET {n1,n2} liveness pins both n1,n2 (3 orbits + catches real liveness violation rc=12)");

    // 3e. Complete recursive McKay/nauty 1-WL soundness: non-isomorphic `S_6` (2-fixed+4-cycle vs 2-fixed+2x2-cycle)
    // and `S_5` (self-msgs vs 3-cycle + 2-node twin cell) MUST NOT collide!
    let tp_s6, cp_s6 = write_pair(dir, "OneWlS6Cycles", """
---- MODULE OneWlS6Cycles ----
EXTENDS TLC
CONSTANT Nodes, n1, n2, n3, n4, n5, n6
Sym == Permutations(Nodes)
VARIABLE f
F4 == (n1 :> n1) @@ (n2 :> n2) @@ (n3 :> n4) @@ (n4 :> n5) @@ (n5 :> n6) @@ (n6 :> n3)
F4iso == (n5 :> n5) @@ (n6 :> n6) @@ (n1 :> n2) @@ (n2 :> n3) @@ (n3 :> n4) @@ (n4 :> n1)
F22 == (n1 :> n1) @@ (n2 :> n2) @@ (n3 :> n4) @@ (n4 :> n3) @@ (n5 :> n6) @@ (n6 :> n5)
Init == f = F4 \/ f = F4iso \/ f = F22
Next == f' = f
Inv == TRUE
====
""", "INIT Init\nNEXT Next\nCONSTANT Nodes = {n1, n2, n3, n4, n5, n6}\nCONSTANT n1 = n1\nCONSTANT n2 = n2\nCONSTANT n3 = n3\nCONSTANT n4 = n4\nCONSTANT n5 = n5\nCONSTANT n6 = n6\nSYMMETRY Sym\nINVARIANT Inv\n");
    let r_s6 = proc::run([tlc, tp_s6[..], cp_s6[..]], ".", "", 30000);
    check(r_s6.code == 0 && find_bytes(r_s6.out[..], "2 distinct states") >= 0,
          "3e-s6: recursive McKay/nauty 1-WL distinguishes S_6 (2-fixed+4-cycle vs 2-fixed+2x2-cycle = 2 orbits)");

    let tp_s5, cp_s5 = write_pair(dir, "OneWlS5Msgs", """
---- MODULE OneWlS5Msgs ----
EXTENDS TLC
CONSTANT Nodes, n1, n2, n3, n4, n5
Sym == Permutations(Nodes)
VARIABLES acked, msgs
M1 == {[src |-> n1, dst |-> n1], [src |-> n2, dst |-> n2], [src |-> n3, dst |-> n3]}
M2 == {[src |-> n1, dst |-> n2], [src |-> n2, dst |-> n3], [src |-> n3, dst |-> n1]}
Init == acked = {n4, n5} /\ (msgs = M1 \/ msgs = M2)
Next == acked' = acked /\ msgs' = msgs
Inv == TRUE
====
""", "INIT Init\nNEXT Next\nCONSTANT Nodes = {n1, n2, n3, n4, n5}\nCONSTANT n1 = n1\nCONSTANT n2 = n2\nCONSTANT n3 = n3\nCONSTANT n4 = n4\nCONSTANT n5 = n5\nSYMMETRY Sym\nINVARIANT Inv\n");
    let r_s5 = proc::run([tlc, tp_s5[..], cp_s5[..]], ".", "", 30000);
    check(r_s5.code == 0 && find_bytes(r_s5.out[..], "2 distinct states") >= 0,
          "3e-s5: recursive McKay/nauty 1-WL distinguishes S_5 (self-msgs vs 3-cycle + 2-twin cell = 2 orbits)");
}

struct Rep3State {
    r: i64[3] = [0, 0, 0],
}

pure fn canon_rep3(s: const Rep3State&) -> Rep3State {
    var a = s.r[0];
    var b = s.r[1];
    var c = s.r[2];
    if a > b { a, b = b, a; }
    if b > c { b, c = c, b; }
    if a > b { a, b = b, a; }
    return Rep3State { r: [a, b, c] };
}

fn step_rep3_ok(s: const Rep3State&, ci: i64, acc: bool) -> sm::HarnessStep<Rep3State> {
    let _ = acc;
    if ci < 0 { return sm::HarnessStep<Rep3State> { status: sm::HARNESS_OK, next: s }; }
    if ci >= 0 && ci < 3 && s.r[ci] < 2 {
        var ns = s;
        ns.r[ci] += 1;
        return sm::HarnessStep<Rep3State> { status: sm::HARNESS_OK, next: ns };
    }
    return sm::HarnessStep<Rep3State> { status: sm::HARNESS_NOOP, next: s };
}

fn step_rep3_bug(s: const Rep3State&, ci: i64, acc: bool) -> sm::HarnessStep<Rep3State> {
    let _ = acc;
    if ci < 0 { return sm::HarnessStep<Rep3State> { status: sm::HARNESS_OK, next: s }; }
    if ci >= 0 && ci < 3 && s.r[ci] < 2 {
        var ns = s;
        ns.r[ci] += 1;
        if ns.r[0] + ns.r[1] + ns.r[2] == 5 {
            return sm::HarnessStep<Rep3State> { status: sm::HARNESS_VIOLATION, next: ns };
        }
        return sm::HarnessStep<Rep3State> { status: sm::HARNESS_OK, next: ns };
    }
    return sm::HarnessStep<Rep3State> { status: sm::HARNESS_NOOP, next: s };
}

fn test_4_flow_harness_bfs_sym() {
    let init = Rep3State { r: [0, 0, 0] };
    let r_raw = sm::flow_harness_bfs(init, 3, 0, 1024, step_rep3_ok);
    let r_sym = sm::flow_harness_bfs_sym(init, 3, 0, 1024, step_rep3_ok, canon_rep3);
    check(r_raw.ok && r_raw.states == 27 && r_sym.ok && r_sym.states == 10,
          "4a: flow_harness_bfs_sym collapses 3^3=27 raw states -> 10 canonical orbits");

    let r_bug = sm::flow_harness_bfs_sym(init, 3, 0, 1024, step_rep3_bug, canon_rep3);
    check(!r_bug.ok && r_bug.violations == 1 && r_bug.cex_len == 5,
          "4b: flow_harness_bfs_sym catches planted violation with exact 5-step CEX");
}

fn main() {
    var tmp_dir: u8[>..] = [];
    check(fs::make_temp_dir("gfork_tla_autosym", tmp_dir), "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp_dir[..]); }
    let tlc_b = tlc_path();

    test_1_twophase_autosym(tlc_b[..], tmp_dir[..]);
    test_2_one_wl_s5_factorial_cliff(tlc_b[..], tmp_dir[..]);
    test_3_cyclic_liveness_and_neg_guard(tlc_b[..], tmp_dir[..]);
    test_4_flow_harness_bfs_sym();
    write_stdout("PHASE53C_TLA_AUTOSYM_VERIFY: 4/4 PASS\n");
}
