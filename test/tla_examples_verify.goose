// Phase 20 conformance suite: classic tlaplus/Examples specs + EveryState/TLC parity features.
// Tests: DieHard (+ CHECK_DEADLOCK FALSE + ALIAS), TwoPhase (+ SYMMETRY reduction + bug detection),
// MissionariesAndCannibals (parameterized LET + \div + CHECK_DEADLOCK FALSE), EWD840,
// Bags + TLC/FiniteSets/Sequences builtins (incl. floor \div, Euclidean %, ^, SortSeq, SelectSeq, Assert),
// --simulate mode, tla2goose Tier-2 alignment, and (8) constructs of external specs, each run by the
// interpreter and the compiled checker: THEOREM, constants of instanced modules, refinement
// properties, ENABLED in a predicate Init, model value = string, state-dependent SUBSET, and the
// size of the program an inductive Init compiles to.
// Arguments: tlc, tla2goose, goose (defaults: build_win/*.exe); run from the repository root.
import std;
import os;
import proc;
import fs;
import test;

fn write_pair(dir: const u8[:], name: const u8[:], tla: const u8[:], cfg: const u8[:],
              tla_p: u8[>..]&, cfg_p: u8[>..]&) {
    tla_p.clear();
    cfg_p.clear();
    fs::join(tla_p, dir, str(name, ".tla"));
    fs::join(cfg_p, dir, str(name, ".cfg"));
    let _ = write_file(tla_p, tla);
    let _ = write_file(cfg_p, cfg);
}

// A relation over two sets of model values, grown one pair at a time (module name `m`).
fn pairs_tla(m: const u8[:]) -> u8[>..] {
    return str("---- MODULE ", m, " ----\nEXTENDS TLC\nCONSTANTS A, B\nVARIABLES r\nTypeOK == r \\subseteq A \\X B\n",
               "Init == r = {}\nNext == \\E a \\in A, b \\in B : r' = r \\cup {<<a, b>>}\n",
               "Sym == Permutations(A) \\cup Permutations(B)\nSpec == Init /\\ [][Next]_r\n====\n");
}

// tla2goose, then goose build -O0, then the checker: its output, or "" with the failure in `why`.
fn compiled_run(t2g: const u8[:], goose_exe: const u8[:], tla: const u8[:], cfg: const u8[:], gen_goose: const u8[:],
                exe: const u8[:], why: u8[>..]&) -> u8[>..] {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let argv_gen: const u8[:][] = [t2g, tla, cfg];
    let cg = proc::run_args(argv_gen, out, err);
    if cg != 0 { why.append(str("tla2goose code=", cg, " ", out, err)); return []; }
    let _ = write_file(gen_goose, out);
    out.clear(); err.clear();
    let argv_build: const u8[:][] = [goose_exe, "build", "-O0", gen_goose, "-o", exe];
    let cb = proc::run_args(argv_build, out, err);
    let _ = fs::remove_tree(gen_goose);
    if cb != 0 { why.append(str("goose build code=", cb, " ", out, err)); return []; }
    out.clear(); err.clear();
    let argv_run: const u8[:][] = [exe];
    let cr = proc::run_args(argv_run, out, err);
    if cr != 0 { why.append(str("checker code=", cr, " ", out, err)); return []; }
    return out;
}

// The interpreter and the compiled checker on one spec (module `name` in `dir`, with `cfg`): both
// outputs must contain `want` (TLC's result line); the compiled program is also asked to stay under
// `max_lines` generated lines when max_lines > 0.
fn check_both(t: test::Suite&, label: const u8[:], tlc: const u8[:], t2g: const u8[:], goose_exe: const u8[:],
              dir: const u8[:], name: const u8[:], tla: const u8[:], cfg: const u8[:], want: const u8[:],
              max_lines: i64) {
    var tla_p: u8[>..] = [];
    var cfg_p: u8[>..] = [];
    write_pair(dir, name, tla, cfg, tla_p, cfg_p);
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let ci = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, str(label, " (interpreter)"), test::contains(out, want), str("code=", ci, " out=", out, err));
    if max_lines > 0 {
        out.clear(); err.clear();
        let argv: const u8[:][] = [t2g, tla_p, cfg_p];
        let cg = proc::run_args(argv, out, err);
        var lines: i64 = 0;
        for c in out { if c == '\n' { lines += 1; } }
        test::check(t, str(label, " (tla2goose writes at most ", max_lines, " lines)"), cg == 0 && lines <= max_lines,
                    str("code=", cg, " lines=", lines, " ", err));
    }
    var why: u8[>..] = [];
    var exe: u8[>..] = [];
    fs::join(exe, dir, str(name, ".exe"));
    let gen = str("tools/tla/_p20_t2g_", name, ".goose");
    let outc = compiled_run(t2g, goose_exe, tla_p, cfg_p, gen, exe, why);
    // a violation exits 12: compiled_run then leaves the checker's output in `why`
    test::check(t, str(label, " (compiled)"), test::contains(outc, want) || test::contains(why, want), str(why, outc));
}

fn main() {
    let av = args();
    var tlc: u8[>..] = [];
    if av.len > 1 { tlc.append(av[1]); } else { tlc.append("build_win/tlc.exe"); }
    let bin_dir = fs::dir(tlc);
    let exe_ext = fs::ext(tlc);
    var t2g: u8[>..] = [];
    if av.len > 2 { t2g.append(av[2]); } else { fs::join(t2g, bin_dir, str("tla2goose", exe_ext)); }
    var goose_exe: u8[>..] = [];
    if av.len > 3 { goose_exe.append(av[3]); } else { fs::join(goose_exe, bin_dir, str("goose", exe_ext)); }

    var tmp_dir: u8[>..] = [];
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    fs::join(tmp_dir, td, "goose_tla_examples_p20");
    let _ = fs::remove_tree(tmp_dir);
    let _ = make_dir(tmp_dir);

    var t = test::begin();
    var tla_p: u8[>..] = [];
    var cfg_p: u8[>..] = [];

    // ---------------------------------------------------------------- 1. DieHard
    let diehard_tla = """
---- MODULE DieHard ----
EXTENDS Integers
VARIABLES small, big
TypeOK == small \in 0..3 /\ big \in 0..5
Init == small = 0 /\ big = 0
FillSmall == small' = 3 /\ big' = big
FillBig == big' = 5 /\ small' = small
EmptySmall == small' = 0 /\ big' = big
EmptyBig == big' = 0 /\ small' = small
SmallToBig ==
  IF small + big <= 5
  THEN big' = small + big /\ small' = 0
  ELSE big' = 5 /\ small' = small - (5 - big)
BigToSmall ==
  IF small + big <= 3
  THEN small' = small + big /\ big' = 0
  ELSE small' = 3 /\ big' = big - (3 - small)
Next == FillSmall \/ FillBig \/ EmptySmall \/ EmptyBig \/ SmallToBig \/ BigToSmall
NotSolved == big /= 4
MyAlias == [jugs |-> <<small, big>>, total |-> small + big]
Spec == Init /\ [][Next]_<<small, big>>
====
""";

    // 1a. Full state space: exact TLC count = 16 distinct states
    write_pair(tmp_dir, "DieHard", diehard_tla,
               "SPECIFICATION Spec\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let c1a = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "DieHard full state space = 16 distinct states",
                c1a == 0 && test::contains(out, "16 distinct states found"),
                str("code=", c1a, " out=", out, err));

    // 1b. DieHard solution trace with ALIAS
    write_pair(tmp_dir, "DieHardSolve", diehard_tla,
               "SPECIFICATION Spec\nINVARIANT NotSolved\nALIAS MyAlias\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c1b = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "DieHard finds 4-gal solution with ALIAS trace",
                c1b == 12 && test::contains(out, "NotSolved is violated") &&
                test::contains(out, "(7 states)") && test::contains(out, "/\\ jugs =") &&
                test::contains(out, "/\\ total = 7"),
                str("code=", c1b, " out=", out, err));

    // ---------------------------------------------------------------- 2. TwoPhase + SYMMETRY
    let twophase_tla = """
---- MODULE TwoPhase ----
EXTENDS TLC
CONSTANT RM
VARIABLES rmState, tmState, tmPrepared, msgs
Messages == [type : {"Prepared"}, rm : RM] \cup [type : {"Commit", "Abort"}]
TPTypeOK ==
  /\ rmState \in [RM -> {"working", "prepared", "committed", "aborted"}]
  /\ tmState \in {"init", "committed", "aborted"}
  /\ tmPrepared \subseteq RM
  /\ msgs \subseteq Messages
TPInit ==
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
TPNext ==
  \/ TMCommit \/ TMAbort
  \/ \E r \in RM : TMRcvPrepared(r) \/ RMPrepare(r) \/ RMChooseToAbort(r) \/ RMRcvCommitMsg(r) \/ RMRcvAbortMsg(r)
TCConsistent ==
  \A r1, r2 \in RM : ~(rmState[r1] = "aborted" /\ rmState[r2] = "committed")
Sym == Permutations(RM)
TPSpec == TPInit /\ [][TPNext]_<<rmState, tmState, tmPrepared, msgs>>
====
""";

    // 2a. Without SYMMETRY: 3 RMs = exact TLC 288 distinct states
    write_pair(tmp_dir, "TwoPhase", twophase_tla,
               "SPECIFICATION TPSpec\nCONSTANT RM = {r1, r2, r3}\nINVARIANTS TPTypeOK TCConsistent\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c2a = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "TwoPhase (3 RMs, no symmetry) = 288 distinct states",
                c2a == 0 && test::contains(out, "288 distinct states found"),
                str("code=", c2a, " out=", out, err));

    // 2b. With SYMMETRY Sym: 3 RMs = exact Burnside orbit count = 80 distinct states (3.6x reduction!)
    write_pair(tmp_dir, "TwoPhaseSym", twophase_tla,
               "SPECIFICATION TPSpec\nCONSTANT RM = {r1, r2, r3}\nSYMMETRY Sym\nINVARIANTS TPTypeOK TCConsistent\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c2b = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "TwoPhase (3 RMs, SYMMETRY Permutations(RM)) = 80 distinct states (Burnside exact)",
                c2b == 0 && test::contains(out, "80 distinct states found"),
                str("code=", c2b, " out=", out, err));

    // 2c. Seeded bug under SYMMETRY still catches TCConsistent violation
    let twophase_bug_tla = """
---- MODULE TwoPhaseBug ----
EXTENDS TLC
CONSTANT RM
VARIABLES rmState
Init == rmState = [r \in RM |-> "working"]
Next == \E r \in RM : rmState' = [rmState EXCEPT ![r] = IF @ = "working" THEN "aborted" ELSE "committed"]
Consistent == \A r1, r2 \in RM : ~(rmState[r1] = "aborted" /\ rmState[r2] = "committed")
Sym == Permutations(RM)
Spec == Init /\ [][Next]_rmState
====
""";
    write_pair(tmp_dir, "TwoPhaseBug", twophase_bug_tla,
               "SPECIFICATION Spec\nCONSTANT RM = {r1, r2, r3}\nSYMMETRY Sym\nINVARIANT Consistent\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c2c = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "SYMMETRY preserves safety bug detection",
                c2c == 12 && test::contains(out, "Consistent is violated"),
                str("code=", c2c, " out=", out, err));

    // 2d. SYMMETRY over two sets: TLC reduces by the group that Permutations(A) \cup Permutations(B)
    // generates, which also swaps both at once. r grows a relation over A \X B: TLC finds 16 states,
    // 7 under symmetry; reducing by the listed permutations alone found 8.
    write_pair(tmp_dir, "Pairs", pairs_tla("Pairs"),
               "SPECIFICATION Spec\nCONSTANTS A = {a1, a2}\n    B = {b1, b2}\nSYMMETRY Sym\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c2d = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "SYMMETRY Permutations(A) \\cup Permutations(B) = TLC's 7 distinct states",
                c2d == 0 && test::contains(out, " 7 distinct states found"),
                str("code=", c2d, " out=", out, err));

    // ---------------------------------------------------------------- 3. MissionariesAndCannibals (parameterized LET + \div)
    let mc_tla = """
---- MODULE Missionaries ----
EXTENDS Integers
VARIABLES m, c, boat
Init == m = 3 /\ c = 3 /\ boat = 0
SafeBank(mm, cc) == mm = 0 \/ mm >= cc
Next ==
  LET Safe(mm, cc) == SafeBank(mm, cc) /\ SafeBank(3 - mm, 3 - cc)
      Dir == IF boat = 0 THEN -1 ELSE 1
  IN \E dm \in 0..2, dc \in 0..2 :
       /\ dm + dc >= 1 /\ dm + dc <= 2
       /\ LET nm == m + Dir * dm
              nc == c + Dir * dc
          IN /\ nm \in 0..3 /\ nc \in 0..3
             /\ Safe(nm, nc)
             /\ m' = nm /\ c' = nc /\ boat' = (boat + 1) % 2
NotAllAcross == ~(m = 0 /\ c = 0 /\ boat = 1)
Spec == Init /\ [][Next]_<<m, c, boat>>
====
""";
    write_pair(tmp_dir, "Missionaries", mc_tla,
               "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c3a = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "MissionariesAndCannibals (parameterized LET) = 16 reachable states",
                c3a == 0 && test::contains(out, "16 distinct states found"),
                str("code=", c3a, " out=", out, err));

    write_pair(tmp_dir, "MissionariesSolve", mc_tla,
               "SPECIFICATION Spec\nINVARIANT NotAllAcross\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c3b = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "MissionariesAndCannibals finds optimal 11-move (12-state) solution",
                c3b == 12 && test::contains(out, "NotAllAcross is violated") && test::contains(out, "(12 states)"),
                str("code=", c3b, " out=", out, err));

    // ---------------------------------------------------------------- 4. EWD840 (Dijkstra termination detection, N=3)
    let ewd_tla = """
---- MODULE EWD840 ----
EXTENDS Naturals
CONSTANT N
VARIABLES active, color, tpos, tcolor
Nodes == 0 .. N-1
Color == {"white", "black"}
TypeOK ==
  /\ active \in [Nodes -> BOOLEAN]
  /\ color \in [Nodes -> Color]
  /\ tpos \in Nodes
  /\ tcolor \in Color
Init ==
  /\ active \in [Nodes -> BOOLEAN]
  /\ color \in [Nodes -> Color]
  /\ tpos = 0
  /\ tcolor = "black"
InitiateProbe ==
  /\ tpos = 0
  /\ tcolor = "black" \/ color[0] = "black"
  /\ tpos' = N - 1
  /\ tcolor' = "white"
  /\ active' = active
  /\ color' = [color EXCEPT ![0] = "white"]
PassToken(i) ==
  /\ tpos = i /\ i > 0
  /\ ~active[i]
  /\ tpos' = i - 1
  /\ tcolor' = IF color[i] = "black" THEN "black" ELSE tcolor
  /\ color' = [color EXCEPT ![i] = "white"]
  /\ active' = active
SendMsg(i) ==
  /\ active[i]
  /\ \E j \in Nodes \ {i} :
       /\ active' = [active EXCEPT ![j] = TRUE]
       /\ color' = [color EXCEPT ![i] = IF j > i THEN "black" ELSE @]
  /\ UNCHANGED <<tpos, tcolor>>
Deactivate(i) ==
  /\ active[i]
  /\ active' = [active EXCEPT ![i] = FALSE]
  /\ UNCHANGED <<color, tpos, tcolor>>
Next == InitiateProbe \/ \E i \in Nodes : PassToken(i) \/ SendMsg(i) \/ Deactivate(i)
TerminationDetected == tpos = 0 /\ tcolor = "white" /\ color[0] = "white" /\ ~active[0]
Terminated == \A i \in Nodes : ~active[i]
Inv ==
  LET P0 == \A i \in Nodes : tpos < i => ~active[i]
      P1 == \E j \in 0..tpos : color[j] = "black"
      P2 == tcolor = "black"
  IN P0 \/ P1 \/ P2
Safety == TerminationDetected => Terminated
Spec == Init /\ [][Next]_<<active, color, tpos, tcolor>>
====
""";
    write_pair(tmp_dir, "EWD840", ewd_tla,
               "SPECIFICATION Spec\nCONSTANT N = 3\nINVARIANTS TypeOK Inv Safety\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c4 = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "EWD840 (N=3) verified Inv & Safety (202 distinct states)",
                c4 == 0 && test::contains(out, "No error has been found") && test::contains(out, "202 distinct states found"),
                str("code=", c4, " out=", out, err));

    // ---------------------------------------------------------------- 5. Bags + TLC + FiniteSets + Sequences + Math
    let builtins_tla = """
---- MODULE BuiltinsP20 ----
EXTENDS Integers, FiniteSets, Sequences, Bags, TLC
VARIABLES x
Less(a, b) == a < b
IsEven(n) == (n % 2) = 0
ASSUME
  /\ ((-7) \div 3) = -3
  /\ ((-7) % 3) = 2
  /\ (7 \div 3) = 2
  /\ (2 ^ 10) = 1024
  /\ (3 ^ 0) = 1
  /\ (-5) \in Int
  /\ IsFiniteSet({1, 2, 3}) = TRUE
  /\ IsFiniteSet(Nat) = FALSE
  /\ IsFiniteSet(Int) = FALSE
  /\ IsFiniteSet(STRING) = FALSE
  /\ SortSeq(<<3, 1, 4, 1, 5>>, LAMBDA a, b : a < b) = <<1, 1, 3, 4, 5>>
  /\ SortSeq(<<3, 1, 2>>, Less) = <<1, 2, 3>>
  /\ SelectSeq(<<1, 2, 3, 4>>, IsEven) = <<2, 4>>
  /\ Cardinality(Permutations({1, 2, 3})) = 6
  /\ IsABag(EmptyBag)
  /\ LET b1 == SetToBag({"a", "b"})
         b2 == SetToBag({"b", "c"})
         bs == b1 (+) b2
         bd == bs (-) b1
     IN /\ IsABag(bs)
        /\ BagToSet(bs) = {"a", "b", "c"}
        /\ BagIn("b", bs)
        /\ ~BagIn("z", bs)
        /\ CopiesIn("b", bs) = 2
        /\ CopiesIn("z", bs) = 0
        /\ BagCardinality(bs) = 4
        /\ bd = b2
        /\ b1 \sqsubseteq bs
        /\ ~(bs \sqsubseteq b1)
        /\ BagUnion({b1, b2}) = bs
        /\ Cardinality(SubBag(bs)) = 12
  /\ LET F(a, b) == a * 10 + b IN F(4, 2) = 42
  /\ Assert(TRUE, "should pass")
  /\ RandomElement({10, 20, 30}) \in {10, 20, 30}
Init == x = 0
Next == x < 1 /\ x' = x + 1
Spec == Init /\ [][Next]_x
====
""";
    write_pair(tmp_dir, "BuiltinsP20", builtins_tla,
               "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c5a = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "Bags + TLC + FiniteSets + floor \\div + Euclidean % + ^ + SortSeq + SelectSeq",
                c5a == 0 && test::contains(out, "No error has been found"),
                str("code=", c5a, " out=", out, err));

    // 5b. Assert(FALSE, ...) fails cleanly
    let assert_tla = """
---- MODULE AssertFail ----
EXTENDS TLC
VARIABLES x
Init == x = 0 /\ Assert(FALSE, "expected boom")
Next == x' = x
Spec == Init /\ [][Next]_x
====
""";
    write_pair(tmp_dir, "AssertFail", assert_tla, "SPECIFICATION Spec\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let c5b = proc::run3(tlc, tla_p, cfg_p, out, err);
    test::check(t, "TLC!Assert(FALSE, msg) reports Assertion failed",
                c5b == 2 && test::contains(out, "Assertion failed"),
                str("code=", c5b, " out=", out, err));

    // ---------------------------------------------------------------- 6. --simulate mode
    // 6a. Simulation finds DieHard 4-gal violation
    write_pair(tmp_dir, "DieHardSim", diehard_tla,
               "SPECIFICATION Spec\nINVARIANT NotSolved\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let argv6a: const u8[:][] = [tlc, "--simulate", "--seed", "7", "--depth", "40", "--traces", "500", tla_p, cfg_p];
    let c6a = proc::run_args(argv6a, out, err);
    test::check(t, "--simulate finds DieHard counterexample trace",
                c6a == 12 && test::contains(out, "NotSolved is violated"),
                str("code=", c6a, " out=", out, err));

    // 6b. Simulation passes safe spec + @sometimes reachability
    let sim_ok_tla = """
---- MODULE SimSafe ----
EXTENDS Naturals
VARIABLES x
Init == x = 0
Next == x' = (x + 1) % 5
Inv == x < 5
\* @sometimes HitFour
HitFour == x = 4
Spec == Init /\ [][Next]_x
====
""";
    write_pair(tmp_dir, "SimSafe", sim_ok_tla,
               "SPECIFICATION Spec\nINVARIANT Inv\n", tla_p, cfg_p);
    out.clear(); err.clear();
    let argv6b: const u8[:][] = [tlc, "--simulate", "--seed", "123", "--depth", "20", "--traces", "50", tla_p, cfg_p];
    let c6b = proc::run_args(argv6b, out, err);
    test::check(t, "--simulate passes safe spec + @sometimes reachability",
                c6b == 0 && test::contains(out, "Simulation completed. No error has been found"),
                str("code=", c6b, " out=", out, err));

    // ---------------------------------------------------------------- 7. tla2goose Tier-2 alignment (\div + CHECK_DEADLOCK FALSE + parameterized LET)
    let t2g_tla = """
---- MODULE T2GDiv ----
EXTENDS Integers
VARIABLES x
Init == x = 0
Next == LET Half(v) == v \div 2 IN x < 5 /\ x' = x + 1 /\ Half(x') >= 0
Inv == x <= 5
Spec == Init /\ [][Next]_x
====
""";
    write_pair(tmp_dir, "T2GDiv", t2g_tla,
               "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    let gen_goose = "tools/tla/_p20_t2g_div.goose";
    defer { let _ = fs::remove_tree(gen_goose); }
    out.clear(); err.clear();
    let argv7a: const u8[:][] = [t2g, tla_p, cfg_p];
    let c7a = proc::run_args(argv7a, out, err);
    let _ = write_file(gen_goose, out);
    var gen_exe: u8[>..] = [];
    fs::join(gen_exe, tmp_dir, str("t2g_div", exe_ext));
    var bout: u8[>..] = [];
    var berr: u8[>..] = [];
    let argv7b: const u8[:][] = [goose_exe, "build", "-O0", gen_goose, "-o", gen_exe];
    let c7b = if c7a == 0 { proc::run_args(argv7b, bout, berr) } else { 1 };
    var rout: u8[>..] = [];
    var rerr: u8[>..] = [];
    let argv7c: const u8[:][] = [gen_exe];
    let c7c = if c7b == 0 { proc::run_args(argv7c, rout, rerr) } else { 1 };
    test::check(t, "tla2goose compiles & runs \\div + CHECK_DEADLOCK FALSE + param LET",
                c7a == 0 && c7b == 0 && c7c == 0 && test::contains(rout, "6 distinct states found"),
                str("c7a=", c7a, " c7b=", c7b, " c7c=", c7c, " err=", err, berr, rerr, " rout=", rout));

    // 7b. Tier 2 keeps a set over a constant universe as a bit mask; that code calls rt2's shape_escape.
    write_pair(tmp_dir, "PairsT2", pairs_tla("PairsT2"),
               "SPECIFICATION Spec\nCONSTANTS A = {a1, a2}\n    B = {b1, b2}\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    var why7b: u8[>..] = [];
    var exe7b: u8[>..] = [];
    fs::join(exe7b, tmp_dir, "t2g_pairs.exe");
    let out7b = compiled_run(t2g, goose_exe, tla_p, cfg_p, "tools/tla/_p20_t2g_pairs.goose", exe7b, why7b);
    test::check(t, "tla2goose tier 2 compiles a set-valued variable (16 distinct states)",
                test::contains(out7b, " 16 distinct states found"), str(why7b, out7b));

    // 7c. SYMMETRY in a generated checker (tier 1): TLC's 7 distinct states, as in 2d.
    write_pair(tmp_dir, "PairsSym", pairs_tla("PairsSym"),
               "SPECIFICATION Spec\nCONSTANTS A = {a1, a2}\n    B = {b1, b2}\nSYMMETRY Sym\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n", tla_p, cfg_p);
    var why7c: u8[>..] = [];
    var exe7c: u8[>..] = [];
    fs::join(exe7c, tmp_dir, "t2g_pairs_sym.exe");
    let out7c = compiled_run(t2g, goose_exe, tla_p, cfg_p, "tools/tla/_p20_t2g_pairs_sym.goose", exe7c, why7c);
    test::check(t, "tla2goose SYMMETRY = TLC's 7 distinct states",
                test::contains(out7c, " 7 distinct states found"), str(why7c, out7c));

    // ---------------------------------------------------------------- 8. Constructs of external specs (2026-12-09)
    // Found by running a set of 94 external cfgs against TLC; each expected line is TLC's.
    // 8a. THEOREM and LEMMA (with their proofs) are for the prover: skipped.
    check_both(t, "THEOREM and LEMMA skipped", tlc, t2g, goose_exe, tmp_dir, "Thm", """
---- MODULE Thm ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = (x + 1) % 3
Spec == Init /\ [][Next]_x
THEOREM Spec => [](x \in 0..2)
LEMMA x = x
====
""", "SPECIFICATION Spec\n", " 3 distinct states found", 0);

    // 8b. A constant of an instanced module that the cfg gives no value (Limit <- Max), and a
    // refinement property Abs!CSpec: its Init is asked of the initial states, its [][CNext]_n of
    // every step, both worded as TLC words them.
    let _ = write_file(str(tmp_dir, "/Counter.tla"), """
---- MODULE Counter ----
EXTENDS Naturals
CONSTANT Limit
VARIABLE n
CInit == n = 0
CNext == n < Limit /\ n' = n + 1
CSpec == CInit /\ [][CNext]_n
====
""");
    let wrap = """
EXTENDS Naturals
CONSTANTS Max, Start, Stride
VARIABLES k, done
Abs == INSTANCE Counter WITH Limit <- Max, n <- k
Init == k = Start /\ done = FALSE
Step == k < Max /\ k' = k + Stride /\ UNCHANGED done
Finish == k >= Max /\ ~done /\ done' = TRUE /\ UNCHANGED k
Next == Step \/ Finish
Spec == Init /\ [][Next]_<<k, done>>
Refines == Abs!CSpec
====
""";
    let wrap_cfg = "SPECIFICATION Spec\nPROPERTY Refines\nCHECK_DEADLOCK FALSE\nCONSTANTS Max = 3\n    ";
    check_both(t, "refinement of an instance with a constant: holds", tlc, t2g, goose_exe, tmp_dir, "Wrap",
               str("---- MODULE Wrap ----", wrap), str(wrap_cfg, "Start = 0\n    Stride = 1\n"), " 5 distinct states found", 0);
    check_both(t, "refinement: its Init fails", tlc, t2g, goose_exe, tmp_dir, "WrapInit",
               str("---- MODULE WrapInit ----", wrap), str(wrap_cfg, "Start = 1\n    Stride = 1\n"),
               "Property CInit is violated by the initial state", 0);
    check_both(t, "refinement: a step breaks it", tlc, t2g, goose_exe, tmp_dir, "WrapStep",
               str("---- MODULE WrapStep ----", wrap), str(wrap_cfg, "Start = 0\n    Stride = 2\n"),
               "of module Counter is violated", 0);

    // 8b2. A constant module that is only instanced, its constant given by the WITH.
    let _ = write_file(str(tmp_dir, "/Lim.tla"), """
---- MODULE Lim ----
EXTENDS Naturals
CONSTANT L
Cap == L * 2
====
""");
    check_both(t, "constant module instanced WITH its constant", tlc, t2g, goose_exe, tmp_dir, "UseLim", """
---- MODULE UseLim ----
EXTENDS Naturals
VARIABLE x
I == INSTANCE Lim WITH L <- 2
Init == x = 0
Next == x < I!Cap /\ x' = x + 1
Spec == Init /\ [][Next]_x
====
""", "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n", " 5 distinct states found", 0);

    // 8c. ENABLED in an Init that is a predicate (an induction check: every state of Inv).
    check_both(t, "ENABLED in a predicate Init", tlc, t2g, goose_exe, tmp_dir, "IndEn", """
---- MODULE IndEn ----
EXTENDS Naturals
VARIABLE x
Next == x < 3 /\ x' = x + 1
Inv == x \in 0..3 /\ (x = 3 => ~ENABLED Next)
IndInit == x \in 0..5 /\ Inv
Spec == IndInit /\ [][Next]_x
====
""", "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n", " 4 distinct states found", 0);

    // 8d. A model value compared with a string (TLC allows it; the compiled code refused it).
    check_both(t, "model value = string", tlc, t2g, goose_exe, tmp_dir, "MvCmp", """
---- MODULE MvCmp ----
CONSTANT S
NoS == "none"
VARIABLE cur
Init == cur = NoS
Next == \/ cur = NoS /\ \E s \in S : cur' = s
        \/ cur \in S /\ cur' = NoS
TypeOK == cur \in S \cup {NoS}
Spec == Init /\ [][Next]_cur
====
""", "CONSTANT S = {s1, s2}\nSPECIFICATION Spec\nINVARIANT TypeOK\n", " 3 distinct states found", 0);

    // 8e. SUBSET of a set that depends on the state.
    check_both(t, "SUBSET of a state-dependent set", tlc, t2g, goose_exe, tmp_dir, "SubsetDyn", """
---- MODULE SubsetDyn ----
EXTENDS Naturals
VARIABLES have, shown
Init == have \in SUBSET {1, 2} /\ shown \in SUBSET have
Next == \E x \in have : x \notin shown /\ shown' = shown \cup {x} /\ UNCHANGED have
Spec == Init /\ [][Next]_<<have, shown>>
====
""", "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n", " 9 distinct states found", 0);

    // 8f. An inductive Init over a function set, with ENABLED in its Inv: the generated program wrote
    // every constant value as statements and copied Inv (and Next, for ENABLED) into Init, 3,200 lines
    // here and 293k (a 6-minute gcc build) on a real model; now a value table and shared functions.
    check_both(t, "inductive Init stays small", tlc, t2g, goose_exe, tmp_dir, "IndBig", """
---- MODULE IndBig ----
EXTENDS Naturals
VARIABLE f
D == 1..4
Next == \E i \in D : f[i] < 4 /\ f' = [f EXCEPT ![i] = f[i] + 1]
Inv == f \in [D -> 1..4] /\ ((\A i \in D : f[i] = 4) => ~ENABLED Next)
IndInit == f \in [D -> 1..4] /\ Inv
Spec == IndInit /\ [][Next]_f
====
""", "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n", " 256 distinct states found", 1000);

    let _ = fs::remove_tree(tmp_dir);
    let rc = test::finish(t, "tla_examples_verify");
    if rc != 0 { exit(rc); }
}
