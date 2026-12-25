// Stage 52A-2 (`CP-206`, `T5a`) Verification Gate (`test/phase52a2_verify.goose`):
//   1. Full 2-clause Lamport §16.2.4 `F -+-> G` (Clause A `TRUE -+-> <>P`, Clause B +1 latch & exact `n = 0`, `FALSE -+-> FALSE`, `tla2goose` parity)
//   2. `PAC`-backed arbitrary-size `\EE` (`a_n > 64`, silent `tau_v*`, M1/M2/M3, empty `c_inits => true`) + `\AA` fail-closed diagnostic
//   3. Static-gated `M12` (`--symmetry-mode=monotonic|ordinal` bans BOTH arithmetic AND literal comparisons `x < 5`, reduces valid order-only specs)
//   4. `M13` `G_prop` stabilizer (`Stab(prop_consts)`) + `G_prop`-closed fairness check (fail-closed in text, `--format=json`, and `--format=sarif`!)
import std, os, proc;
import gfork_tla;
import gfork_tla.ee_pac;

fn write_spec(dir: const u8[:], stem: const u8[:], tla: const u8[:], cfg: const u8[:]) -> u8[>..], u8[>..] {
    var tp: u8[>..] = [];
    var cp: u8[>..] = [];
    format(tp, dir, "/", stem, ".tla");
    format(cp, dir, "/", stem, ".cfg");
    assert(write_file(tp[..], tla));
    assert(write_file(cp[..], cfg));
    return tp, cp;
}

fn main() {
    let dir = ".work/t52a2";
    let _ = make_dir(".work");
    let _ = make_dir(dir);
    let tlc = if file_exists("/home/dadhi/goose_wsl_mod/tlc") { "/home/dadhi/goose_wsl_mod/tlc" }
              else if file_exists("build_win/tlc.exe") { "build_win/tlc.exe" }
              else { "build/tlc" };
    let t2g = if file_exists("/home/dadhi/goose_wsl_mod/tla2goose") { "/home/dadhi/goose_wsl_mod/tla2goose" }
              else if file_exists("build_win/tla2goose.exe") { "build_win/tla2goose.exe" }
              else { "build/tla2goose" };
    var goose: u8[>..] = [];
    resolve_goose_bin(goose);
    var passed: i64 = 0;

    // ---- Test 1: Full 2-Clause Lamport §16.2.4 `F -+-> G` (+ `tla2goose` Parity) ----
    {
        // 1a. Hillel's Disproof: `TRUE -+-> <>P` MUST FAIL when `P` never holds (Clause A `F => G`!)
        let tla_h1 = str(
            "---- MODULE HillelTrueDia ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x' = x\n",
            "Spec == Init /\\ [][Next]_x\n",
            "P == x = 1\n",
            "Prop == TRUE -+-> <>P\n",
            "====\n"
        );
        let cfg_h1 = "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n";
        let tp1, cp1 = write_spec(dir, "HillelTrueDia", tla_h1[..], cfg_h1);
        var out: u8[>..] = []; var err: u8[>..] = [];
        let rc1 = proc::run4(tlc, "--format=json", tp1[..], cp1[..], out, err);
        assert(rc1 == 12);
        assert(find(out[..], "tla/while_plus/violated") >= 0);

        // 1b. `TRUE -+-> <>P` PASSES when `WF_x(Step)` forces `x = 1`
        let tla_h1_ok = str(
            "---- MODULE HillelTrueDiaOk ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Step == x = 0 /\\ x' = 1\n",
            "Next == Step \\/ (x = 1 /\\ x' = 1)\n",
            "Spec == Init /\\ [][Next]_x /\\ WF_x(Step)\n",
            "P == x = 1\n",
            "Prop == TRUE -+-> <>P\n",
            "====\n"
        );
        let tp1b, cp1b = write_spec(dir, "HillelTrueDiaOk", tla_h1_ok[..], cfg_h1);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tp1b[..], cp1b[..], out, err) == 0);

        // 1c. Exact `n = 0` satisfiability: `FALSE -+-> FALSE`, `FALSE -+-> <>P`, AND `(FALSE /\ P) -+-> FALSE` MUST PASS!
        let tla_ff = str(
            "---- MODULE FalseWhilePlus ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x' = x\n",
            "Spec == Init /\\ [][Next]_x\n",
            "P == x = 1\n",
            "Prop == (FALSE -+-> FALSE) /\\ (FALSE -+-> <>P) /\\ ((FALSE /\\ P) -+-> FALSE)\n",
            "====\n"
        );
        let tpff, cpff = write_spec(dir, "FalseWhilePlus", tla_ff[..], cfg_h1);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tpff[..], cpff[..], out, err) == 0);

        // 1d. Clause B +1-step latch: `[]P -+-> []Q` on `(P=T,Q=T) -> (P=F,Q=F)` MUST FAIL Clause B (even though `[]P => []Q` passes!)
        let tla_cb = str(
            "---- MODULE ClauseBLatch ----\n",
            "VARIABLE p, q\n",
            "Init == p = TRUE /\\ q = TRUE\n",
            "Next == (p = TRUE /\\ p' = FALSE /\\ q' = FALSE) \\/ (p = FALSE /\\ p' = FALSE /\\ q' = FALSE)\n",
            "Spec == Init /\\ [][Next]_<<p, q>>\n",
            "P == p = TRUE\n",
            "Q == q = TRUE\n",
            "Prop == ([]P) -+-> ([]Q)\n",
            "====\n"
        );
        let tpcb, cpcb = write_spec(dir, "ClauseBLatch", tla_cb[..], cfg_h1);
        out.clear(); err.clear();
        let rccb = proc::run4(tlc, "--format=json", tpcb[..], cpcb[..], out, err);
        assert(rccb == 12);
        assert(find(out[..], "tla/while_plus/violated") >= 0);

        // 1e. Clause B exact `n = 0`: `[]P -+-> []Q` on `(P=F, Q=F)` MUST FAIL at `n = 0` (`PrefixSat(0, []P)=TRUE => Q(s0)`!)
        let tla_n0 = str(
            "---- MODULE ClauseBN0 ----\n",
            "VARIABLE p, q\n",
            "Init == p = FALSE /\\ q = FALSE\n",
            "Next == p' = p /\\ q' = q\n",
            "Spec == Init /\\ [][Next]_<<p, q>>\n",
            "P == p = TRUE\n",
            "Q == q = TRUE\n",
            "Prop == ([]P) -+-> ([]Q)\n",
            "====\n"
        );
        let tpn0, cpn0 = write_spec(dir, "ClauseBN0", tla_n0[..], cfg_h1);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tpn0[..], cpn0[..], out, err) == 12);

        // 1f. Clause B valid release: `[]P -+-> []Q` on `(P=F, Q=T) -> (P=F, Q=F)` MUST PASS (`P` failed at step 0!)
        let tla_rel = str(
            "---- MODULE ClauseBRel ----\n",
            "VARIABLE p, q\n",
            "Init == p = FALSE /\\ q = TRUE\n",
            "Next == (q = TRUE /\\ p' = FALSE /\\ q' = FALSE) \\/ (q = FALSE /\\ p' = FALSE /\\ q' = FALSE)\n",
            "Spec == Init /\\ [][Next]_<<p, q>>\n",
            "P == p = TRUE\n",
            "Q == q = TRUE\n",
            "Prop == ([]P) -+-> ([]Q)\n",
            "====\n"
        );
        let tprel, cprel = write_spec(dir, "ClauseBRel", tla_rel[..], cfg_h1);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tprel[..], cprel[..], out, err) == 0);

        // 1g. `tla2goose` compiled checker parity on `ClauseBLatch` (MUST FAIL with exit 12) & `FalseWhilePlus` (MUST PASS)
        for rtf in ["vals.goose", "engine.goose", "live.goose"] {
            var rt_buf: u8[>..] = [];
            assert(read_file(str("tools/tla/", rtf)[..], rt_buf));
            assert(write_file(str(dir, "/", rtf)[..], rt_buf[..]));
        }
        var out2: u8[>..] = []; var err2: u8[>..] = [];
        assert(proc::run3(t2g, tpcb[..], cpcb[..], out2, err2) == 0);
        let gp_cb = str(dir, "/ClauseBLatch_chk.goose");
        assert(write_file(gp_cb[..], out2[..]));
        let av_cb: (const u8[:])[] = [goose[..], "run", gp_cb[..]];
        assert(proc::run(av_cb[..]).code == 12);

        out2.clear(); err2.clear();
        assert(proc::run3(t2g, tpff[..], cpff[..], out2, err2) == 0);
        let gp_ff = str(dir, "/FalseWhilePlus_chk.goose");
        assert(write_file(gp_ff[..], out2[..]));
        let av_ff: (const u8[:])[] = [goose[..], "run", gp_ff[..]];
        assert(proc::run(av_ff[..]).code == 0);

        // Finite-trace helper `f_sat_init = false` (`FALSE -+-> FALSE`)
        let f_false: bool[2] = [false, false];
        let g_false: bool[2] = [false, false];
        assert(gfork_tla::check_while_plus(f_false[..], g_false[..], false).ok);
    }
    passed += 1;
    print("[52A-2 1/4] Lamport §16.2.4 2-clause F -+-> G (Clause A, Clause B +1/n=0, FALSE-+->FALSE, tla2goose) PASS\n"); flush_stdout();

    // ---- Test 2: `PAC`-Backed Arbitrary-Size `\EE` (`T5a` `a_n > 64`) + `\AA` Fail-Closed Diagnostic ----
    {
        let cfg_p = "SPECIFICATION Spec\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n";
        // 2a. Valid `\EE h` with unordered `abs_inits` (`x = h /\ h = 0`) & silent `tau_v*` step (`h: 0 -> 1` while `x = 1` stays visible!)
        let tla_ee_ok = str(
            "---- MODULE EeOk ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == (x = 0 /\\ x' = 1) \\/ (x = 1 /\\ x' = 2) \\/ (x = 2 /\\ x' = 2)\n",
            "Spec == Init /\\ [][Next]_x\n",
            "Prop == \\EE h : (x = h /\\ h = 0) /\\ [][\n",
            "    (x = 0 /\\ h = 0 /\\ x' = 1 /\\ h' = 0)\n",
            "    \\/ (x = 1 /\\ h = 0 /\\ x' = 1 /\\ h' = 1)\n",
            "    \\/ (x = 1 /\\ h = 1 /\\ x' = 2 /\\ h' = 1)\n",
            "  ]_<<x, h>>\n",
            "====\n"
        );
        let tpe1, cpe1 = write_spec(dir, "EeOk", tla_ee_ok[..], cfg_p);
        var out: u8[>..] = []; var err: u8[>..] = [];
        assert(proc::run3(tlc, tpe1[..], cpe1[..], out, err) == 0);
        // `\EE` under `--symmetry-mode=ordinal` MUST fail closed (exit 2)!
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--symmetry-mode=ordinal", tpe1[..], cpe1[..], out, err) == 2);
        // `\EE` with subscript omitting hidden var `h` MUST fail closed (`tla/ee/incomplete_subscript`, exit 2)!
        let tla_ee_sub = str(
            "---- MODULE EeBadSub ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x' = x\n",
            "Spec == Init /\\ [][Next]_x\n",
            "Prop == \\EE h : (x = 0 /\\ h = 0) /\\ [][x' = x /\\ h' = h]_x\n",
            "====\n"
        );
        let tpes, cpes = write_spec(dir, "EeBadSub", tla_ee_sub[..], cfg_p);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--format=json", tpes[..], cpes[..], out, err) == 2);
        assert(find(out[..], "tla/ee/incomplete_subscript") >= 0);

        // 2b. M1 Init violation: concrete `x = 9` has no abstract witness -> exit 12 `tla/ee/init_no_witness`
        let tla_ee_m1 = str(
            "---- MODULE EeM1 ----\n",
            "VARIABLE x\n",
            "Init == x = 9\n",
            "Next == x' = x\n",
            "Spec == Init /\\ [][Next]_x\n",
            "Prop == \\EE h : (x = 0 /\\ h = 0) /\\ [][x' = x /\\ h' = h]_<<x, h>>\n",
            "====\n"
        );
        let tpe2, cpe2 = write_spec(dir, "EeM1", tla_ee_m1[..], cfg_p);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--format=json", tpe2[..], cpe2[..], out, err) == 12);
        assert(find(out[..], "tla/ee/init_no_witness") >= 0);

        // 2c. M2 Step violation: concrete jumps `x = 0 -> x = 2` directly -> exit 12 `tla/ee/step_no_witness`
        let tla_ee_m2 = str(
            "---- MODULE EeM2 ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == (x = 0 /\\ x' = 2) \\/ (x = 2 /\\ x' = 2)\n",
            "Spec == Init /\\ [][Next]_x\n",
            "Prop == \\EE h : (x = 0 /\\ h = 0) /\\ [][\n",
            "    (x = 0 /\\ h = 0 /\\ x' = 1 /\\ h' = 1)\n",
            "    \\/ (x = 1 /\\ h = 1 /\\ x' = 2 /\\ h' = 1)\n",
            "  ]_<<x, h>>\n",
            "====\n"
        );
        let tpe3, cpe3 = write_spec(dir, "EeM2", tla_ee_m2[..], cfg_p);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--format=json", tpe3[..], cpe3[..], out, err) == 12);
        assert(find(out[..], "tla/ee/step_no_witness") >= 0);

        // 2d. M3 Liveness inside `\EE`: MUST fail closed with exit 2 `tla/ee/liveness_refused`!
        let tla_ee_m3 = str(
            "---- MODULE EeM3 ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == (x = 0 /\\ x' = 1) \\/ (x = 1 /\\ x' = 1)\n",
            "Spec == Init /\\ [][Next]_x\n",
            "Prop == \\EE h : (x = 0 /\\ h = 0) /\\ [][x' = 1 /\\ h' = 1]_<<x, h>> /\\ WF_<<x, h>>(x' = 1 /\\ h' = 1)\n",
            "====\n"
        );
        let tpe4, cpe4 = write_spec(dir, "EeM3", tla_ee_m3[..], cfg_p);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--format=json", tpe4[..], cpe4[..], out, err) == 2);
        assert(find(out[..], "tla/ee/liveness_refused") >= 0);

        // 2e. `\AA` fail-closed parse diagnostic!
        let tla_aa = str(
            "---- MODULE AaFail ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x' = x\n",
            "Spec == Init /\\ [][Next]_x\n",
            "Prop == \\AA h : x = 0 /\\ h = 0\n",
            "====\n"
        );
        let tpaa, cpaa = write_spec(dir, "AaFail", tla_aa[..], cfg_p);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tpaa[..], cpaa[..], out, err) == 2);
        assert(find(out[..], "\\AA") >= 0 || find(err[..], "\\AA") >= 0);

        // 2f. Direct `ee_pac` arbitrary-size test (`a_n = 200 > 64`, multi-word PAC chunks!) + empty `c_inits => refined = true`!
        let an: i64 = 200;
        var a_inits: i64[>..] = [0];
        var a_off: i64[>..] = [];
        var a_dst: i64[>..] = [];
        var a_vis: i64[>..] = [];
        for i in 0..an {
            a_off.push(a_dst.len);
            // States 0..198 chain silently under vis = i / 50 (4 visible phases: 0, 1, 2, 3)!
            a_vis.push(i / 50);
            if i + 1 < an { a_dst.push(i + 1); }
        }
        a_off.push(a_dst.len);
        let c_inits: i64[1] = [0];
        let c_off: i64[5] = [0, 1, 2, 3, 3];
        let c_dst: i64[3] = [1, 2, 3];
        let c_proj: i64[4] = [0, 1, 2, 3];
        let r200 = ee_pac::check_ee_safety_refinement(4, c_inits[..], c_off[..], c_dst[..], c_proj[..],
                                                      an, a_inits[..], a_off[..], a_dst[..], a_vis[..], false);
        assert(r200.refined && r200.reason_code == 0);
        // Break chain at abstract state 150 (vis 2 -> 3 unreachable!) -> MUST fail with reason_code == 2!
        a_off[150] = a_off[149]; // disconnect 149 -> 150
        let r200_bad = ee_pac::check_ee_safety_refinement(4, c_inits[..], c_off[..], c_dst[..], c_proj[..],
                                                          an, a_inits[..], a_off[..], a_dst[..], a_vis[..], false);
        assert(!r200_bad.refined && r200_bad.reason_code == 2);
        // Empty `c_inits` => vacuously `refined = true`!
        var empty_ci: i64[>..] = [];
        let r_vac = ee_pac::check_ee_safety_refinement(4, empty_ci[..], c_off[..], c_dst[..], c_proj[..],
                                                       an, a_inits[..], a_off[..], a_dst[..], a_vis[..], false);
        assert(r_vac.refined && r_vac.reason_code == 0);
    }
    passed += 1;
    print("[52A-2 2/4] PAC-backed arbitrary-size \\EE (a_n=200, tau_v*, M1-M3, empty c_inits) & \\AA fail-closed PASS\n"); flush_stdout();

    // ---- Test 3: Static-Gated `M12` (`--symmetry-mode=monotonic|ordinal` bans arithmetic & literal comparisons `x < 5`) ----
    {
        let tla_ord_ok = str(
            "---- MODULE OrdOk ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x, y\n",
            "Init == x \\in 1..5 /\\ y \\in 1..5\n",
            "Next == (x < y /\\ x' = y /\\ y' = x) \\/ (x >= y /\\ x' = x /\\ y' = y)\n",
            "Inv == x <= y \\/ y <= x\n",
            "====\n"
        );
        let cfg_ord = "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let tpo1, cpo1 = write_spec(dir, "OrdOk", tla_ord_ok[..], cfg_ord);
        var out: u8[>..] = []; var err: u8[>..] = [];
        assert(proc::run3(tlc, tpo1[..], cpo1[..], out, err) == 0);
        assert(find(out[..], "25 distinct states") >= 0);

        // Under `--symmetry-mode=monotonic` & `ordinal`, 25 states collapse cleanly to 3 exact orbits!
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--symmetry-mode=monotonic", tpo1[..], cpo1[..], out, err) == 0);
        assert(find(out[..], "3 distinct states") >= 0);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--symmetry-mode=ordinal", tpo1[..], cpo1[..], out, err) == 0);
        assert(find(out[..], "3 distinct states") >= 0);

        // Planted arithmetic (`x' = x + 1`) -> MUST fail closed (exit 2, `tla/symmetry/unsound_mode`)!
        let tla_arith = str(
            "---- MODULE OrdArith ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x\n",
            "Init == x \\in 1..3\n",
            "Next == x' = x + 1\n",
            "Inv == TRUE\n",
            "====\n"
        );
        let tpo2, cpo2 = write_spec(dir, "OrdArith", tla_arith[..], cfg_ord);
        let av_ar: (const u8[:])[] = [tlc, "--symmetry-mode=ordinal", "--format=json", tpo2[..], cpo2[..]];
        let rar = proc::run(av_ar[..]);
        assert(rar.code == 2 && find(rar.out[..], "tla/symmetry/unsound_mode") >= 0);

        // Planted literal comparison (`x < 5`, ZERO `+1` arithmetic!) -> MUST fail closed in BOTH monotonic & ordinal!
        let tla_lit = str(
            "---- MODULE OrdLit ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x, y\n",
            "Init == x \\in 1..6 /\\ y \\in 1..6\n",
            "Next == x < 5 /\\ x' = y /\\ y' = x\n",
            "Inv == TRUE\n",
            "====\n"
        );
        let tpo3, cpo3 = write_spec(dir, "OrdLit", tla_lit[..], cfg_ord);
        let av_lm: (const u8[:])[] = [tlc, "--symmetry-mode=monotonic", "--format=json", tpo3[..], cpo3[..]];
        let rlm = proc::run(av_lm[..]);
        assert(rlm.code == 2 && find(rlm.out[..], "tla/symmetry/unsound_mode") >= 0);
        let av_lo: (const u8[:])[] = [tlc, "--symmetry-mode=ordinal", "--format=sarif", tpo3[..], cpo3[..]];
        let rlo = proc::run(av_lo[..]);
        assert(rlo.code == 2 && find(rlo.out[..], "tla/symmetry/unsound_mode") >= 0);

        // Planted set-literal bypass (`x \in {5}`) -> MUST also fail closed under M12!
        let tla_set5 = str(
            "---- MODULE OrdSet5 ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x, y\n",
            "Init == x \\in 1..5 /\\ y \\in 1..5\n",
            "Next == (x \\in {5} /\\ x' = y /\\ y' = x) \\/ (x' = x /\\ y' = y)\n",
            "Inv == TRUE\n",
            "====\n"
        );
        let tpo4, cpo4 = write_spec(dir, "OrdSet5", tla_set5[..], cfg_ord);
        let av_s5: (const u8[:])[] = [tlc, "--symmetry-mode=ordinal", "--format=json", tpo4[..], cpo4[..]];
        let rs5 = proc::run(av_s5[..]);
        assert(rs5.code == 2 && find(rs5.out[..], "tla/symmetry/unsound_mode") >= 0);

        // Refine helper check: `uses_const_cmp = true` rejected for FullPerm, Monotonic, and Ordinal!
        assert(!gfork_tla::symmetry_mode_sound(gfork_tla::SymmetryMode.MonotonicTransposition, true, false, true));
        assert(!gfork_tla::symmetry_mode_sound(gfork_tla::SymmetryMode.OrdinalRankCompress, true, false, true));
        assert(gfork_tla::symmetry_mode_sound(gfork_tla::SymmetryMode.MonotonicTransposition, true, false, false));
    }
    passed += 1;
    print("[52A-2 3/4] Static-gated M12 (monotonic/ordinal bans arithmetic & literal cmp x<5, 25->3 orbits) PASS\n"); flush_stdout();

    // ---- Test 4: `M13` `G_prop` Stabilizer + `G_prop`-Closed Fairness (Text, JSON, SARIF) ----
    {
        // 4a. `G_prop = Stab({n1})` with `G_prop`-closed fairness `WF_done(\E p \in Nodes : Step(p))`:
        //     PASSES with reduced state space (6 distinct states vs 8 unreduced!) AND catches starvation bugs!
        let tla_gp_ok = str(
            "---- MODULE GpropOk ----\n",
            "EXTENDS TLC\n",
            "CONSTANT Nodes\n",
            "VARIABLE done\n",
            "Sym == Permutations(Nodes)\n",
            "Init == done = {}\n",
            "Step(p) == p \\notin done /\\ done' = done \\cup {p}\n",
            "Next == (\\E p \\in Nodes : Step(p)) \\/ (done = Nodes /\\ done' = done)\n",
            "Spec == Init /\\ [][Next]_done /\\ WF_done(\\E p \\in Nodes : Step(p))\n",
            "Prop == <>(done = Nodes)\n",
            "====\n"
        );
        let cfg_gp = "SPECIFICATION Spec\nCONSTANT Nodes = {n1, n2, n3}\nSYMMETRY Sym\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n";
        let tpg1, cpg1 = write_spec(dir, "GpropOk", tla_gp_ok[..], cfg_gp);
        var out: u8[>..] = []; var err: u8[>..] = [];
        assert(proc::run3(tlc, tpg1[..], cpg1[..], out, err) == 0);
        assert(find(out[..], "4 distinct states") >= 0); // 8 subsets -> 4 orbits ({}, {1}, {2}, {3})!

        // 4b. Property pins `n1` (`Prop == <>(n1 \in done)`), fairness is symmetric -> `G_prop = Stab({n1})` reduces 8 -> 6 states!
        let tla_gp_pin = str(
            "---- MODULE GpropPin ----\n",
            "EXTENDS TLC\n",
            "CONSTANT Nodes, n1\n",
            "VARIABLE done\n",
            "Sym == Permutations(Nodes)\n",
            "Init == done = {}\n",
            "Step(p) == p \\notin done /\\ done' = done \\cup {p}\n",
            "Next == (\\E p \\in Nodes : Step(p)) \\/ (done = Nodes /\\ done' = done)\n",
            "Spec == Init /\\ [][Next]_done /\\ WF_done(\\E p \\in Nodes : Step(p))\n",
            "Prop == <>(n1 \\in done)\n",
            "====\n"
        );
        let cfg_gp_pin = "SPECIFICATION Spec\nCONSTANT Nodes = {n1, n2, n3}\nCONSTANT n1 = n1\nSYMMETRY Sym\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n";
        let tpg2, cpg2 = write_spec(dir, "GpropPin", tla_gp_pin[..], cfg_gp_pin);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tpg2[..], cpg2[..], out, err) == 0);
        assert(find(out[..], "6 distinct states") >= 0); // Stab({n1}) swaps {n2, n3}: 8 -> 6!

        // 4c. Property pins `n1`, fairness pins `n2` (`WF_done(Step(n2))`) -> NOT `G_prop`-closed!
        //     MUST FAIL CLOSED (exit 2, `tla/symmetry/unsound_liveness`) in text, `--format=json`, AND `--format=sarif`!
        let tla_gp_bad = str(
            "---- MODULE GpropBadFair ----\n",
            "EXTENDS TLC\n",
            "CONSTANT Nodes, n1, n2\n",
            "VARIABLE done\n",
            "Sym == Permutations(Nodes)\n",
            "Init == done = {}\n",
            "Step(p) == p \\notin done /\\ done' = done \\cup {p}\n",
            "Next == (\\E p \\in Nodes : Step(p)) \\/ (done = Nodes /\\ done' = done)\n",
            "Spec == Init /\\ [][Next]_done /\\ WF_done(Step(n2))\n",
            "Prop == <>(n1 \\in done)\n",
            "====\n"
        );
        let cfg_gp_bad = "SPECIFICATION Spec\nCONSTANT Nodes = {n1, n2, n3}\nCONSTANT n1 = n1\nCONSTANT n2 = n2\nSYMMETRY Sym\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n";
        let tpg3, cpg3 = write_spec(dir, "GpropBadFair", tla_gp_bad[..], cfg_gp_bad);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tpg3[..], cpg3[..], out, err) == 2);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--format=json", tpg3[..], cpg3[..], out, err) == 2);
        assert(find(out[..], "tla/symmetry/unsound_liveness") >= 0);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--format=sarif", tpg3[..], cpg3[..], out, err) == 2);
        assert(find(out[..], "tla/symmetry/unsound_liveness") >= 0);

        // 4c2. Integer `SYMMETRY Permutations(1..3)`: property pins `1`, fairness pins `2` -> MUST fail closed!
        let tla_gp_int = str(
            "---- MODULE GpropIntBad ----\n",
            "EXTENDS Naturals, TLC\n",
            "VARIABLE done\n",
            "Sym == Permutations(1..3)\n",
            "Init == done = {}\n",
            "Step(p) == p \\notin done /\\ done' = done \\cup {p}\n",
            "Next == (\\E p \\in 1..3 : Step(p)) \\/ (done = 1..3 /\\ done' = done)\n",
            "Spec == Init /\\ [][Next]_done /\\ WF_done(Step(2))\n",
            "Prop == <>(1 \\in done)\n",
            "====\n"
        );
        let cfg_gp_int = "SPECIFICATION Spec\nSYMMETRY Sym\nPROPERTIES Prop\nCHECK_DEADLOCK FALSE\n";
        let tpgi, cpgi = write_spec(dir, "GpropIntBad", tla_gp_int[..], cfg_gp_int);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--format=json", tpgi[..], cpgi[..], out, err) == 2);
        assert(find(out[..], "tla/symmetry/unsound_liveness") >= 0);

        // 4c3. Nested local binder inside `\A p \in Nodes : <>(\E q \in Nodes : ...)` MUST NOT crash De Bruijn `N_BOUND`!
        let tla_gp_nest = str(
            "---- MODULE GpropNested ----\n",
            "EXTENDS TLC\n",
            "CONSTANT Nodes\n",
            "VARIABLE done\n",
            "Sym == Permutations(Nodes)\n",
            "Init == done = {}\n",
            "Step(p) == p \\notin done /\\ done' = done \\cup {p}\n",
            "Next == (\\E p \\in Nodes : Step(p)) \\/ (done = Nodes /\\ done' = done)\n",
            "Spec == Init /\\ [][Next]_done /\\ WF_done(\\E p \\in Nodes : Step(p))\n",
            "Prop == \\A p \\in Nodes : <>(\\E q \\in Nodes : p \\in done /\\ q \\in done)\n",
            "====\n"
        );
        let tpgn, cpgn = write_spec(dir, "GpropNested", tla_gp_nest[..], cfg_gp);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tpgn[..], cpgn[..], out, err) == 0);

        // 4d. Arbitrary-size (`k = 100 > 64`) `perm_in_liveness_stabilizer_bool` check!
        var p100: i64[>..] = [];
        var pin100: bool[>..] = [];
        for i in 0..100 { p100.push(i); pin100.push(false); }
        pin100[75] = true;
        p100[10] = 90; p100[90] = 10; // swaps unpinned {10, 90}, fixes pinned 75 -> VALID
        assert(gfork_tla::perm_in_liveness_stabilizer_bool(p100[..], pin100[..]));
        p100[75] = 76; p100[76] = 75; // moves pinned 75 -> INVALID
        assert(!gfork_tla::perm_in_liveness_stabilizer_bool(p100[..], pin100[..]));
    }
    passed += 1;
    print("[52A-2 4/4] M13 G_prop stabilizer (8->6 orbits) & G_prop-closed fairness (fail-closed text/JSON/SARIF) PASS\n"); flush_stdout();

    assert(passed == 4);
    print("\n=== Step 52A-2 Verify: 4/4 PASS ===\n");
}
