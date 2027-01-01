// `53C-TLA-FIX-TURBO` Comprehensive Verification Suite:
//   [1/6] 4 warpspec parity bugs (CONSTRAINT non-deadlock + raw states_generated; LET f[x \in S] recursive fn
//         + lazy unused INSTANCE; TLAPS stubs + P0:: labels + FoldFunctionOnSet/FoldFunction; tla-auto --few-states/--fast)
//   [2/6] Perf & Un-Deadening (slot_radices CPU 1-bit bitmap, tla2goose inv_nxt_direct + SH_ARR > 32 + --symmetry-mode)
//   [3/6] P0 Soundness (live_forbid <>[]~B prefix drop false-PASS in fast + General LTL; M12 seq/bag/view/V_INT refusal)
//   [4/6] Hillel Promises (inline \EE h : Spec + nested \EE; --check-machine-closed arbitrary Spec LTL;
//         ([][E]_v) -+-> ([][S]_v) & <><<A>>_v inside LTL; run_dump_graph DOT action labels)
//   [5/6] CLI Honesty (--help exit 0 across tlc/tla2goose/tla-auto/gfork_tla verbs, unknown flags exit 2,
//         --coverage vs --check-coverage, flag forwarding, Reals '/' & RealTime fail-closed)
//   [6/6] 3VL INCONCLUSIVE JSON & SARIF verdicts on budget/qd-hunt/trace inconclusive exits
import std, os, fs, proc;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn bin_path(name: const u8[:]) -> u8[>..] {
    var b: u8[>..] = [];
    if TARGET_OS == "windows" {
        format(b, "build_win/", name, ".exe");
    } else {
        if name == "goose" {
            if env("GOOSE_BIN", b) && b.len > 0 { return b; }
            b.append("/home/dadhi/goose_wsl_mod/goose");
        } else {
            format(b, "build/", name);
        }
    }
    return b;
}

fn write_pair(dir: const u8[:], stem: const u8[:], tla: const u8[:], cfg: const u8[:]) -> u8[>..], u8[>..] {
    let tp = fs::join(dir, str(stem, ".tla"));
    let cp = fs::join(dir, str(stem, ".cfg"));
    check(write_file(tp[..], tla), str("write ", stem, ".tla"));
    check(write_file(cp[..], cfg), str("write ", stem, ".cfg"));
    return tp, cp;
}

fn test_1_warpspec_parity(tlc: const u8[:], t2g: const u8[:], tauto: const u8[:], dir: const u8[:]) {
    // 1a. Post-CONSTRAINT non-deadlock + exact pre-CONSTRAINT states_generated
    let tp_c, cp_c = write_pair(dir, "ConNoDead", """
---- MODULE ConNoDead ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = x + 1
Con == x <= 1
Inv == x <= 1
====
""", "INIT Init\nNEXT Next\nCONSTRAINT Con\nINVARIANT Inv\n");
    let rc_c = proc::run([tlc, tp_c[..], cp_c[..]], ".", "", 30000);
    check(rc_c.code == 0 && find_bytes(rc_c.out[..], "2 distinct states") >= 0 &&
          find_bytes(rc_c.out[..], "3 states generated") >= 0,
          "1a: post-CONSTRAINT pruned state is NOT deadlock and counts raw pre-CONSTRAINT states_generated");

    // 1b. Recursive `LET Max[T \in SUBSET S] == ...` + lazy unused `INSTANCE MissingMod`
    let tp_p, cp_p = write_pair(dir, "PaxosLetRec", """
---- MODULE PaxosLetRec ----
EXTENDS Naturals, FiniteSets
Unused == INSTANCE NonExistentExternalMod
VARIABLE m
MaxOf(S) ==
  LET Max[T \in SUBSET S] ==
        IF T = {} THEN 0
        ELSE LET x == CHOOSE y \in T : \A z \in T : y >= z
             IN IF x > Max[T \ {x}] THEN x ELSE Max[T \ {x}]
  IN Max[S]
Init == m = MaxOf({2, 7, 4})
Next == m' = m
Inv == m = 7
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let rc_p = proc::run([tlc, tp_p[..], cp_p[..]], ".", "", 30000);
    check(rc_p.code == 0 && find_bytes(rc_p.out[..], "1 distinct states") >= 0,
          "1b: recursive LET Max[T \\in SUBSET S] + lazy unused INSTANCE passes");

    // Referenced missing INSTANCE MUST still fail closed!
    let tp_pm, cp_pm = write_pair(dir, "MissingRef", """
---- MODULE MissingRef ----
Bad == INSTANCE NonExistentExternalMod
VARIABLE x
Init == x = Bad!Foo
Next == x' = x
====
""", "INIT Init\nNEXT Next\n");
    let rc_pm = proc::run([tlc, tp_pm[..], cp_pm[..]], ".", "", 30000);
    check(rc_pm.code != 0, "1b-neg: referenced missing INSTANCE fails closed");

    // 1c. EWD998: TLAPS stubs + `P0::` & `P1(x)::` labels + `FoldFunctionOnSet` & `FoldFunction`
    let tp_e, cp_e = write_pair(dir, "EwdFeatures", """
---- MODULE EwdFeatures ----
EXTENDS Naturals, Functions, TLAPS, NaturalsInduction, FiniteSetTheorems
Unused2 == INSTANCE AsyncTerminationDetectionMissing
VARIABLE x
Add(a, b) == a + b
Init == P0:: (x = FoldFunctionOnSet(Add, 0, [i \in 1..3 |-> i * 10], {1, 3}))
Next == P1(x):: (x < 70 /\ x' = x + FoldFunction(Add, 0, [i \in 1..2 |-> i * 5])) \/ (x = 70 /\ x' = x)
Inv == x \in {40, 55, 70}
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let rc_e = proc::run([tlc, tp_e[..], cp_e[..]], ".", "", 30000);
    check(rc_e.code == 0 && find_bytes(rc_e.out[..], "3 distinct states") >= 0,
          "1c: TLAPS stubs + P0::/P1(x):: labels + FoldFunctionOnSet/FoldFunction pass in tlc");
    let rc_e2 = proc::run([t2g, tp_e[..], cp_e[..]], ".", "", 30000);
    check(rc_e2.code == 0, "1c: FoldFunctionOnSet/FoldFunction codegen in tla2goose passes");

    // 1d. `tla-auto` `--help` & `--few-states`
    let rc_ah = proc::run([tauto, "--help"], ".", "", 15000);
    check(rc_ah.code == 0 && find_bytes(rc_ah.out[..], "--few-states") >= 0 &&
          find_bytes(rc_ah.out[..], "--fast") >= 0,
          "1d: tla-auto --help exits 0 and documents --few-states & --fast");
}

fn test_2_perf_and_undeadening(tlc: const u8[:], t2g: const u8[:], goose: const u8[:], dir: const u8[:]) {
    // 2a. `slot_radices` + `inv_nxt_direct = true;` + 64-slot `SH_ARR` (>32) in `tla2goose`
    let tp_s, cp_s = write_pair(dir, "WideArr64", """
---- MODULE WideArr64 ----
EXTENDS Naturals
VARIABLE a, p
TypeOK == a \in [1..48 -> 0..1] /\ p \in 1..48
Init == a = [i \in 1..48 |-> 0] /\ p = 1
Next == (p < 48 /\ a' = [a EXCEPT ![p] = 1] /\ p' = p + 1) \/ (p = 48 /\ UNCHANGED <<a, p>>)
Inv == p >= 1 /\ p <= 48
====
""", "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\n");
    let r_gen = proc::run([t2g, tp_s[..], cp_s[..]], ".", "", 30000);
    check(r_gen.code == 0 && find_bytes(r_gen.out[..], "inv_nxt_direct = true;") >= 0,
          "2a: tla2goose emits inv_nxt_direct = true and handles 48-slot SH_ARR (>32)");

    // Small 2-var M12-sound spec verifies `slot_radices.push(` emitted by `tla2goose` AND runs compiled checker w/ `--symmetry-mode=monotonic`
    let tp_m, cp_m = write_pair(dir, "SmallRad", """
---- MODULE SmallRad ----
EXTENDS Naturals
VARIABLE x, y
Init == x \in 1..4 /\ y \in 1..4
Next == (x < y /\ x' = y /\ y' = x) \/ (x >= y /\ x' = x /\ y' = y)
Inv == x <= y \/ y <= x
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_gm = proc::run([t2g, tp_m[..], cp_m[..]], ".", "", 30000);
    check(r_gm.code == 0 && find_bytes(r_gm.out[..], "slot_radices.push(") >= 0 &&
          find_bytes(r_gm.out[..], "--symmetry-mode") >= 0,
          "2b: tla2goose emits slot_radices and --symmetry-mode CLI support");
    let gen_p = fs::join(dir, "SmallRad_chk.goose");
    for fnm in ["vals.goose", "engine.goose", "live.goose"] {
        var rt_buf: u8[>..] = [];
        check(read_file(str("tools/tla/", fnm)[..], rt_buf), str("read ", fnm));
        check(write_file(fs::join(dir, fnm)[..], rt_buf[..]), str("copy ", fnm));
    }
    check(write_file(gen_p[..], r_gm.out[..]), "write SmallRad_chk.goose");
    let r_run = proc::run([goose, "run", gen_p[..], "--", "--symmetry-mode=monotonic"], ".", "", 60000);
    check(r_run.code == 0 && find_bytes(r_run.out[..], "7 distinct states") >= 0,
          "2b: compiled tla2goose checker runs --symmetry-mode=monotonic with 7 distinct states");

    // 2c. `tlc` with `slot_radices` CPU 1-bit bitmap + `plan_and_conjs_fast` memo produces exact states on 3-var grid
    let tp_g, cp_g = write_pair(dir, "GridBm", """
---- MODULE GridBm ----
EXTENDS Naturals
VARIABLE x, y, z
TypeOK == x \in 0..5 /\ y \in 0..5 /\ z \in 0..5
Init == x = 0 /\ y = 0 /\ z = 0
Next == (x < 5 /\ x' = x + 1 /\ UNCHANGED <<y, z>>)
     \/ (y < 5 /\ y' = y + 1 /\ UNCHANGED <<x, z>>)
     \/ (z < 5 /\ z' = z + 1 /\ UNCHANGED <<x, y>>)
     \/ (x = 5 /\ y = 5 /\ z = 5 /\ UNCHANGED <<x, y, z>>)
Inv == x + y + z <= 15
====
""", "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\n");
    let r_g = proc::run([tlc, tp_g[..], cp_g[..]], ".", "", 30000);
    check(r_g.code == 0 && find_bytes(r_g.out[..], "216 distinct states") >= 0,
          "2c: tlc slot_radices CPU 1-bit bitmap + memoized N_AND planner exact (216 states)");
}

fn test_3_p0_soundness(tlc: const u8[:], dir: const u8[:]) {
    // 3a. P0 `live_forbid` (`<>[]~B`) prefix drop false-PASS (fast liveness AND General LTL!)
    let tp_fb, cp_fb = write_pair(dir, "ForbidPrefix", """
---- MODULE ForbidPrefix ----
VARIABLE x
Init == x = 0
ActB == x = 0 /\ x' = 1
Stay == x = 1 /\ x' = 1
Next == ActB \/ Stay
Spec == Init /\ [][Next]_x /\ WF_x(ActB) /\ <>[][~ActB]_x
Goal == x = 2
Prop == []<>Goal
====
""", "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let r_fb = proc::run([tlc, tp_fb[..], cp_fb[..]], ".", "", 30000);
    check(r_fb.code == 12, "3a: live_forbid prefix drop fixed (UNSAT []<>(x=2) MUST fail rc=12, not false-PASS!)");

    // 3a-fast: Fast-path `live_check` (`<>Goal`, kind==2) MUST also NOT drop `live_forbid` edges in prefix BFS!
    let tp_fbf, cp_fbf = write_pair(dir, "ForbidPrefixFast", """
---- MODULE ForbidPrefixFast ----
VARIABLE x
Init == x = 0
ActB == x = 0 /\ x' = 1
Stay == x = 1 /\ x' = 1
Next == ActB \/ Stay
Spec == Init /\ [][Next]_x /\ WF_x(ActB) /\ <>[][~ActB]_x
Prop == <>(x = 2)
====
""", "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let r_fbf = proc::run([tlc, tp_fbf[..], cp_fbf[..]], ".", "", 30000);
    check(r_fbf.code == 12, "3a-fast: fast-path live_check (<>Goal) live_forbid prefix drop fixed (MUST fail rc=12!)");

    let tp_fbl, cp_fbl = write_pair(dir, "ForbidPrefixLtl", """
---- MODULE ForbidPrefixLtl ----
VARIABLE x
Init == x = 0
ActB == x = 0 /\ x' = 1
Stay == x = 1 /\ x' = 1
Next == ActB \/ Stay
Spec == Init /\ [][Next]_x /\ WF_x(ActB) /\ <>[][~ActB]_x
Goal == x = 2
\* @ltl []<>Goal
====
""", "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n");
    let r_fbl = proc::run([tlc, tp_fbl[..], cp_fbl[..]], ".", "", 30000);
    check(r_fbl.code == 12, "3a-ltl: General LTL live_forbid prefix drop fixed (MUST fail rc=12!)");

    // 3b. P0 M12 soundness: reject sequences, bags, `view_def` literals, and `Permutations(V_INT)`!
    let tp_sq, cp_sq = write_pair(dir, "M12SeqBad", """
---- MODULE M12SeqBad ----
EXTENDS Sequences
VARIABLE s
Init == s = <<1, 2>>
Next == s' = Append(s, Head(s))
Inv == TRUE
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_sq = proc::run([tlc, "--symmetry-mode=monotonic", "--format=json", tp_sq[..], cp_sq[..]], ".", "", 30000);
    check(r_sq.code == 2 && find_bytes(r_sq.out[..], "tla/symmetry/unsound_mode") >= 0,
          "3b-seq: M12 refuses sequence/tuple operators");

    let tp_bg, cp_bg = write_pair(dir, "M12BagBad", """
---- MODULE M12BagBad ----
EXTENDS Bags
VARIABLE b
Init == b = SetToBag({1, 2})
Next == b' = b (+) SetToBag({1})
Inv == TRUE
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_bg = proc::run([tlc, "--symmetry-mode=ordinal", "--format=json", tp_bg[..], cp_bg[..]], ".", "", 30000);
    check(r_bg.code == 2 && find_bytes(r_bg.out[..], "tla/symmetry/unsound_mode") >= 0,
          "3b-bag: M12 refuses bag operators");

    let tp_vw, cp_vw = write_pair(dir, "M12ViewBad", """
---- MODULE M12ViewBad ----
EXTENDS Naturals
VARIABLE x
Init == x \in 1..3
Next == x' = x
V == x + 5
====
""", "INIT Init\nNEXT Next\nVIEW V\n");
    let r_vw = proc::run([tlc, "--symmetry-mode=ordinal", "--format=json", tp_vw[..], cp_vw[..]], ".", "", 30000);
    check(r_vw.code == 2 && find_bytes(r_vw.out[..], "tla/symmetry/unsound_mode") >= 0,
          "3b-view: M12 scans view_def and rejects arithmetic/literals");

    let tp_pi, cp_pi = write_pair(dir, "M12PermIntBad", """
---- MODULE M12PermIntBad ----
EXTENDS Naturals, TLC
VARIABLE x
Sym == Permutations(1..3)
Init == x \in 1..3
Next == x' = x
====
""", "INIT Init\nNEXT Next\nSYMMETRY Sym\n");
    let r_pi = proc::run([tlc, "--symmetry-mode=ordinal", "--format=json", tp_pi[..], cp_pi[..]], ".", "", 30000);
    check(r_pi.code == 2 && find_bytes(r_pi.out[..], "tla/symmetry/unsound_mode") >= 0,
          "3b-perm-int: M12 refuses combining Permutations(V_INT) with ordinal/monotonic");
}

fn test_4_hillel_promises(tlc: const u8[:], dir: const u8[:]) {
    // 4a. Inline `\EE h : AbsSpec` (named `N_DEF` + parameterized `N_APPLY` helper!) + nested `\EE`
    let tp_ee, cp_ee = write_pair(dir, "EeInlineSpec", """
---- MODULE EeInlineSpec ----
VARIABLE x, h
Init == x = 0 /\ h = 0
Next == (h = 0 /\ x' = 0 /\ h' = 1) \/ (h = 1 /\ x' = 1 /\ h' = 1)
Spec == Init /\ [][Next]_<<x, h>>
AbsInit == x = 0 /\ h = 0
AbsStep(v) == (h = 0 /\ x' = 0 /\ h' = v) \/ (h = v /\ x' = v /\ h' = v)
AbsSpec == AbsInit /\ [][AbsStep(1)]_<<x, h>>
Prop == \EE h : AbsSpec
====
""", "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let r_ee = proc::run([tlc, tp_ee[..], cp_ee[..]], ".", "", 30000);
    check(r_ee.code == 0, "4a: inline \\EE h : AbsSpec (named N_DEF + parameterized N_APPLY rebinding) passes");

    let tp_eeb, cp_eeb = write_pair(dir, "EeInlineBad", """
---- MODULE EeInlineBad ----
VARIABLE x, h
Init == x = 0 /\ h = 0
Next == x' = 2 /\ h' = 1
Spec == Init /\ [][Next]_<<x, h>>
AbsSpec == (x = 0 /\ h = 0) /\ [][x' = 1 /\ h' = 1]_<<x, h>>
Prop == \EE h : AbsSpec
====
""", "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let r_eeb = proc::run([tlc, tp_eeb[..], cp_eeb[..]], ".", "", 30000);
    check(r_eeb.code == 12, "4a-neg: broken inline \\EE h : AbsSpec fails rc=12");

    // 4b. `--check-machine-closed` accepts arbitrary temporal Spec conjunct `Spec /\ <>[](x = 1)`!
    let tp_mc, cp_mc = write_pair(dir, "McArbLtl", """
---- MODULE McArbLtl ----
VARIABLE x
Init == x = 0
Next == (x = 0 /\ (x' = 1 \/ x' = 2)) \/ (x = 1 /\ x' = 1) \/ (x = 2 /\ x' = 2)
Spec == Init /\ [][Next]_x /\ <>[](x = 1)
====
""", "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n");
    let r_mc = proc::run([tlc, "--check-machine-closed", "--format=json", tp_mc[..], cp_mc[..]], ".", "", 30000);
    check(r_mc.code == 12 && find_bytes(r_mc.out[..], "tla/fairness/not_machine_closed") >= 0,
          "4b: --check-machine-closed catches non-machine-closed Spec /\\ <>[](x=1) with rc=12 (no parse crash!)");

    // 4c. Action-level `([][E]_v) -+-> ([][S]_v)` (both PASS when E breaks first and FAIL when S breaks simultaneously!)
    let tp_wp_ok, cp_wp_ok = write_pair(dir, "WpActOk", """
---- MODULE WpActOk ----
VARIABLE x
Init == x = 0
EnvOk == x = 0 /\ x' = 1
SysOk == x = 0 /\ x' = 1
Next == (x = 0 /\ x' = 2) \/ (x = 2 /\ x' = 3) \/ (x = 3 /\ x' = 3)
Spec == Init /\ [][Next]_x
Prop == ([][x' # 2]_x) -+-> ([][x' # 3]_x)
====
""", "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let r_wpok = proc::run([tlc, tp_wp_ok[..], cp_wp_ok[..]], ".", "", 30000);
    check(r_wpok.code == 0, "4c-ok: ([][E]_v) -+-> ([][S]_v) passes when E breaks strictly before S");

    let tp_wp_bad, cp_wp_bad = write_pair(dir, "WpActBad", """
---- MODULE WpActBad ----
VARIABLE x
Init == x = 0
Next == (x = 0 /\ x' = 2) \/ (x = 2 /\ x' = 2)
Spec == Init /\ [][Next]_x
Prop == ([][x' # 2]_x) -+-> ([][x' # 2]_x)
====
""", "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let r_wpbad = proc::run([tlc, tp_wp_bad[..], cp_wp_bad[..]], ".", "", 30000);
    check(r_wpbad.code == 12 && find_bytes(r_wpbad.out[..], "Clause B") >= 0,
          "4c-bad: ([][E]_v) -+-> ([][S]_v) fails rc=12 via Clause B when S breaks on same step as E");

    // 4d. `run_dump_graph` emits DOT edge `label="..."` for `imdp.goose`!
    let tp_dot, cp_dot = write_pair(dir, "DotLabels", """
---- MODULE DotLabels ----
VARIABLE x
Init == x = 0
StepUp == x = 0 /\ x' = 1
StepDown == x = 1 /\ x' = 0
Next == StepUp \/ StepDown
====
""", "INIT Init\nNEXT Next\n");
    let r_dot = proc::run([tlc, "--dump-graph", "dot", tp_dot[..], cp_dot[..]], ".", "", 30000);
    check(r_dot.code == 0 && find_bytes(r_dot.out[..], "[label=\"StepUp\"]") >= 0 &&
          find_bytes(r_dot.out[..], "[label=\"StepDown\"]") >= 0,
          "4d: --dump-graph dot emits action edge labels for imdp.goose");
}

fn test_5_cli_and_reals_honesty(tlc: const u8[:], t2g: const u8[:], gtla: const u8[:], dir: const u8[:]) {
    // 5a. `--help` exits 0 across tlc, tla2goose, and gfork_tla sub-verbs
    check(proc::run([tlc, "--help"], ".", "", 15000).code == 0, "5a: tlc --help exits 0");
    check(proc::run([t2g, "--help"], ".", "", 15000).code == 0, "5a: tla2goose --help exits 0");
    check(proc::run([gtla, "check", "--help"], ".", "", 15000).code == 0, "5a: gfork_tla check --help exits 0");
    check(proc::run([gtla, "prove", "--help"], ".", "", 15000).code == 0, "5a: gfork_tla prove --help exits 0");
    check(proc::run([gtla, "audit", "--help"], ".", "", 15000).code == 0, "5a: gfork_tla audit --help exits 0");

    // 5b. Unknown flags fail closed (exit 2)
    check(proc::run([tlc, "--nonexistent-flag"], ".", "", 15000).code == 2, "5b: tlc unknown flag exits 2");
    check(proc::run([t2g, "--nonexistent-flag"], ".", "", 15000).code == 2, "5b: tla2goose unknown flag exits 2");

    // 5c. `--coverage` (exit 0) vs `--check-coverage` (exit 12 on dead action) through `gfork_tla check`
    let tp_cov, cp_cov = write_pair(dir, "CovSplit", """
---- MODULE CovSplit ----
VARIABLE x
Init == x = 0
Alive == x = 0 /\ x' = 1
Dead == x = 99 /\ x' = 100
Stay == x = 1 /\ x' = 1
Next == Alive \/ Dead \/ Stay
====
""", "INIT Init\nNEXT Next\n");
    let r_cov = proc::run([gtla, "check", "--no-adaptive", "--coverage", "--tlc", tlc, tp_cov[..], cp_cov[..]], ".", "", 30000);
    let r_chk = proc::run([gtla, "check", "--no-adaptive", "--check-coverage", "--tlc", tlc, tp_cov[..], cp_cov[..]], ".", "", 30000);
    check(r_cov.code == 0 && r_chk.code == 12,
          "5c: gfork_tla check splits --coverage (exit 0) vs --check-coverage (exit 12 on dead action)");

    // 5d. `EXTENDS Reals` `/` without `Real` sort fails closed in BOTH `tlc` and `tla2goose --prove`, and `EXTENDS RealTime` fails closed!
    let tp_r, cp_r = write_pair(dir, "RealsDiv", """
---- MODULE RealsDiv ----
EXTENDS Reals
VARIABLE x
Init == x = 1
Next == x' = x / 2
Inv == x >= 0
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_rtlc = proc::run([tlc, tp_r[..], cp_r[..]], ".", "", 30000);
    let r_rt2g = proc::run([t2g, "--prove", tp_r[..], cp_r[..]], ".", "", 30000);
    let r_rbfs = proc::run([t2g, tp_r[..], cp_r[..]], ".", "", 30000);
    check(r_rtlc.code != 0 && r_rt2g.code != 0 && r_rbfs.code != 0,
          "5d: Reals '/' fails closed in tlc, tla2goose --prove, AND tla2goose BFS codegen");

    let tp_rt, cp_rt = write_pair(dir, "RealTimeFail", """
---- MODULE RealTimeFail ----
EXTENDS RealTime
VARIABLE x
Init == x = 0
Next == x' = x
====
""", "INIT Init\nNEXT Next\n");
    check(proc::run([tlc, tp_rt[..], cp_rt[..]], ".", "", 30000).code != 0,
          "5d: EXTENDS RealTime fails closed");
}

fn test_6_three_valued_inconclusive(tlc: const u8[:], t2g: const u8[:], tauto: const u8[:], goose: const u8[:], dir: const u8[:]) {
    let tp_b, cp_b = write_pair(dir, "BigSpace", """
---- MODULE BigSpace ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x < 100 /\ x' = x + 1
Inv == x <= 100
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_j = proc::run([tlc, "--max-states", "3", "--format=json", tp_b[..], cp_b[..]], ".", "", 30000);
    let r_s = proc::run([tlc, "--max-states", "3", "--format=sarif", tp_b[..], cp_b[..]], ".", "", 30000);
    let r_q = proc::run([tlc, "--mode=qd-hunt", "--max-states", "4", "--format=json", tp_b[..], cp_b[..]], ".", "", 30000);
    check(r_j.code == 13 && find_bytes(r_j.out[..], "\"verdict\":\"INCONCLUSIVE\"") >= 0 &&
          r_s.code == 13 && find_bytes(r_s.out[..], "\"verdict\":\"INCONCLUSIVE\"") >= 0 &&
          r_q.code == 13 && find_bytes(r_q.out[..], "\"verdict\":\"INCONCLUSIVE\"") >= 0,
          "6a: budget & qd-hunt inconclusive exits emit 3VL INCONCLUSIVE in JSON & SARIF (never FAIL!)");

    // 6b. `tla-auto --few-states 5` escalates to Tier-2 compiled checker and passes (`rc=0`, 16 distinct states)!
    let tp_fs, cp_fs = write_pair(dir, "FewSet", """
---- MODULE FewSet ----
VARIABLE s
Init == s = {}
Next == \E e \in {1, 2, 3, 4} : s' = s \cup {e}
====
""", "INIT Init\nNEXT Next\n");
    let r_few = proc::run([tauto, "--few-states", "5", "--no-deadlock", "--no-cache", tp_fs[..], cp_fs[..]], ".", "", 90000);
    check(r_few.code == 0 && find_bytes(r_few.out[..], "16 distinct states") >= 0,
          "6b: tla-auto --few-states 5 escalates cleanly to Tier-2 compiled checker");

    // 6c. `tlc --mutant-batch` across 2+ mutants invalidates `and_pc`/`ex_pc`/`def_once_*` cleanly!
    let tp_mb, cp_mb = write_pair(dir, "MutBatchCache", """
---- MODULE MutBatchCache ----
EXTENDS Naturals
VARIABLE x
Lim == 2
Init == x = 0
Step == x < Lim /\ x' = x + 1
Stay == x = Lim /\ x' = x
Next == Step \/ Stay
Inv == x <= 2
====
""", "INIT Init\nNEXT Next\nINVARIANT Inv\n");
    let r_mb = proc::run([tlc, "--mutant-batch", "0,1,2", tp_mb[..], cp_mb[..]], ".", "", 30000);
    check(r_mb.code == 0 && find_bytes(r_mb.out[..], "\"id\":0") >= 0 && find_bytes(r_mb.out[..], "\"id\":2") >= 0,
          "6c: --mutant-batch invalidates plan/def_once caches cleanly across mutants");

    // 6d. Compiled `tla2goose` checks: `ENABLED` inside `Inv` (`g_cur=4`), `([][E]_v) -+-> ([][S]_v)` (`kind=4`),
    // and compile-time M12 refusal of `--symmetry-mode=ordinal` on arithmetic spec!
    let tp_en, cp_en = write_pair(dir, "T2gEnabWp", """
---- MODULE T2gEnabWp ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Step == x < 3 /\ x' = x + 1
Stay == x = 3 /\ x' = 3
Next == Step \/ Stay
Spec == Init /\ [][Next]_x
InvEn == ENABLED Next
WpOk == ([][x' # 1]_x) -+-> ([][x' # 2]_x)
====
""", "SPECIFICATION Spec\nINVARIANT InvEn\nPROPERTIES WpOk\nCHECK_DEADLOCK FALSE\n");
    let gen_p = str(dir, "/T2gEnabWp_chk.goose");
    let r_g = proc::run([t2g, tp_en[..], cp_en[..]], ".", "", 30000);
    check(r_g.code == 0, "6d-gen: tla2goose compiles ENABLED-in-Inv + while-plus spec");
    check(write_file(gen_p[..], r_g.out[..]), "6d-write");
    for helper in ["vals.goose", "engine.goose", "live.goose"] {
        var hbuf: u8[>..] = [];
        check(read_file(str("tools/tla/", helper)[..], hbuf), "6d-copy-read");
        check(write_file(str(dir, "/", helper)[..], hbuf[..]), "6d-copy-write");
    }
    let r_ok = proc::run([goose, "run", gen_p[..]], ".", "", 60000);
    check(r_ok.code == 0 && find_bytes(r_ok.out[..], "4 distinct states") >= 0,
          "6d-run: compiled ENABLED-in-Inv (g_cur=4) + ([][E]_v)-+->([][S]_v) passes (4 states)");
    let r_m12 = proc::run([goose, "run", gen_p[..], "--", "--symmetry-mode=ordinal", "--format=json"], ".", "", 60000);
    check(r_m12.code == 2 && (find_bytes(r_m12.out[..], "tla/symmetry/unsound_mode") >= 0 || find_bytes(r_m12.out[..], "tla/symmetry/unsound_liveness") >= 0),
          "6d-m12: compiled checker refuses --symmetry-mode=ordinal fail-closed");

    // 6e. Compiled `([][E]_v) -+-> ([][S]_v)` violation catches rc=12 (proving `kind==4` polarity is NOT inverted!)
    let tp_wpb, cp_wpb = write_pair(dir, "T2gWpBad", """
---- MODULE T2gWpBad ----
VARIABLE x
Init == x = 0
Next == (x = 0 /\ x' = 2) \/ (x = 2 /\ x' = 2)
Spec == Init /\ [][Next]_x
Prop == ([][x' # 2]_x) -+-> ([][x' # 2]_x)
====
""", "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n");
    let gen_b = str(dir, "/T2gWpBad_chk.goose");
    let r_gb = proc::run([t2g, tp_wpb[..], cp_wpb[..]], ".", "", 30000);
    check(r_gb.code == 0 && write_file(gen_b[..], r_gb.out[..]), "6e-gen");
    let r_wb = proc::run([goose, "run", gen_b[..]], ".", "", 60000);
    check(r_wb.code == 12, "6e-bad: compiled ([][E]_v) -+-> ([][S]_v) catches simultaneous violation rc=12");
}

fn main() {
    var tmp_dir: u8[>..] = [];
    check(fs::make_temp_dir("gfork_tla_turbo", tmp_dir), "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp_dir[..]); }
    let tlc_b = bin_path("tlc");
    let t2g_b = bin_path("tla2goose");
    let tauto_b = bin_path("tla-auto");
    let gtla_b = bin_path("gfork_tla");
    let goose_b = bin_path("goose");

    test_1_warpspec_parity(tlc_b[..], t2g_b[..], tauto_b[..], tmp_dir[..]);
    test_2_perf_and_undeadening(tlc_b[..], t2g_b[..], goose_b[..], tmp_dir[..]);
    test_3_p0_soundness(tlc_b[..], tmp_dir[..]);
    test_4_hillel_promises(tlc_b[..], tmp_dir[..]);
    test_5_cli_and_reals_honesty(tlc_b[..], t2g_b[..], gtla_b[..], tmp_dir[..]);
    test_6_three_valued_inconclusive(tlc_b[..], t2g_b[..], tauto_b[..], goose_b[..], tmp_dir[..]);
    write_stdout("PHASE53C_TLA_TURBO_VERIFY: 6/6 PASS\n");
}
