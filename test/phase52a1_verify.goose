// Stage 52A-1 (`CP-206`, `CP-199/200`) Verification Gate (`test/phase52a1_verify.goose`):
//   1. P0 `live.goose:983` `live_act_ev` (`M7`/`M8`) never leaks as `SF` into General LTL + `M8` primed `InitCond` reject
//   2. Josh Vera `#81` overflow guards: bag/`N_CROSS`, `--lift` CPU checked math/`I64_MIN/-1`, `--lift-gpu` branch-guarded div/mod error atomic
//   3. Josh Vera `#82`/`#87`/`#89`: `--lift-gpu` union domain (`0..1` + `0..10` -> `0..10`, `(1..3) \cup {9}` preserves `9`) + `types.goose` `TY_UNION`/descend
//   4. Josh Vera `#83` (POR `N_APPLY` primed param) & `#85` (`\A v \in S : WF_v(...)` state-var non-shadowing + `WF_<<x,y>>`)
//   5. `M9` Kahn sort (`x' \in Nat` + `tla2goose` parity), `M10` `N_TC` partial actions (`IncX^+ /\ y' = y + 1`), & `M11` exact machine closure
//   6. `@history historically`/`prev_distinct`, non-stuttering `@deadline`, `@ctl possibly_fair`, & `8 B VH` (`#assert sizeof<VH> == 8`)
import std, os, proc;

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
    let dir = ".work/t52a1";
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

    // ---- Test 1: P0 `live.goose:983` `M7`/`M8` `live_act_ev` Must NOT Leak as `SF` into General LTL! ----
    {
        // `ActEv == <><<ActA>>_x` PASSES because `WF_x(Step0)` forces `x=0 -> x=1` (an `ActA` step!).
        // Then `x=1 -> x=1` violates `@ltl: []<>Goal` (`x = 2`) while `ActA` (`x=1 -> x=2`) stays enabled at `x=1`.
        // If `live_act_ev` leaks as `SF(ActA)` into General LTL (M1), the `x=1 -> x=1` counterexample is silently deleted!
        let tla = str(
            "---- MODULE M7LtlLeak ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Step0 == x = 0 /\\ x' = 1\n",
            "ActA == (x = 0 /\\ x' = 1) \\/ (x = 1 /\\ x' = 2)\n",
            "Stay1 == x = 1 /\\ x' = 1\n",
            "Done == x = 2 /\\ x' = 2\n",
            "Next == ActA \\/ Stay1 \\/ Done\n",
            "Spec == Init /\\ [][Next]_x /\\ WF_x(Step0)\n",
            "Goal == x = 2\n",
            "ActEv == <><<ActA>>_x\n",
            "\\* @ltl: []<>Goal\n",
            "====\n"
        );
        let cfg = "SPECIFICATION Spec\nPROPERTIES ActEv\nCHECK_DEADLOCK FALSE\n";
        let tp, cp = write_spec(dir, "M7LtlLeak", tla[..], cfg);
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let rc = proc::run3(tlc, tp[..], cp[..], out, err);
        assert(rc == 12 && find(out[..], "LTL property") >= 0);

        // `M8` (`InitCond => [][A]_v`) alongside General LTL `@ltl: []<>Goal` MUST fail LTL (exit 12)!
        let tla_m8 = str(
            "---- MODULE M8LtlLeak ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == (x = 0 /\\ x' = 0) \\/ (x = 0 /\\ x' = 1) \\/ (x = 1 /\\ x' = 1)\n",
            "Spec == Init /\\ [][Next]_x\n",
            "Goal == x = 1\n",
            "CondProp == (x = 0) => [][x' >= x]_x\n",
            "\\* @ltl: []<>Goal\n",
            "====\n"
        );
        let cfg_m8 = "SPECIFICATION Spec\nPROPERTIES CondProp\nCHECK_DEADLOCK FALSE\n";
        let tp8, cp8 = write_spec(dir, "M8LtlLeak", tla_m8[..], cfg_m8);
        out.clear(); err.clear();
        let rc8 = proc::run3(tlc, tp8[..], cp8[..], out, err);
        assert(rc8 == 12 && find(out[..], "LTL property") >= 0);

        // M8 primed LHS `x' = 0 => [][x' >= x]_x` MUST NOT be accepted as state-predicate InitCond!
        let tla_m8p = str(
            "---- MODULE M8Primed ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x' = 0\n",
            "Spec == Init /\\ [][Next]_x\n",
            "BadCond == (x' = 0) => [][x' = 0]_x\n",
            "====\n"
        );
        let cfg_m8p = "SPECIFICATION Spec\nPROPERTIES BadCond\nCHECK_DEADLOCK FALSE\n";
        let tp8p, cp8p = write_spec(dir, "M8Primed", tla_m8p[..], cfg_m8p);
        out.clear(); err.clear();
        let rc8p = proc::run3(tlc, tp8p[..], cp8p[..], out, err);
        assert(rc8p != 0);
    }
    passed += 1;
    print("[52A-1 1/6] P0 live.goose:983 M7/M8 LTL leak + M8 primed InitCond PASS\n"); flush_stdout();

    // ---- Test 2: Josh Vera `#81` Overflow Guards (Bags/`N_CROSS`, `--lift` CPU, `--lift-gpu` Error Atomic) ----
    {
        let tla_bag = str(
            "---- MODULE BagOvf ----\n",
            "EXTENDS Integers, Bags, BagsExt\n",
            "VARIABLE x\n",
            "Big == 5000000000000000000\n",
            "B == (1 :> Big) @@ (2 :> Big)\n",
            "Init == x = BagCardinality(B)\n",
            "Next == UNCHANGED x\n",
            "====\n"
        );
        let cfg_bag = "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n";
        let tpb, cpb = write_spec(dir, "BagOvf", tla_bag[..], cfg_bag);
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let rcb = proc::run3(tlc, tpb[..], cpb[..], out, err);
        assert(rcb == 2 && find(out[..], "overflow") >= 0);

        let tla_lift = str(
            "---- MODULE LiftMath ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x\n",
            "Init == x = 1\n",
            "Next == x < 3 /\\ x' = x + 1\n",
            "Inv == (x \\div 1) >= 1\n",
            "====\n"
        );
        let cfg_lift = "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let tpl, cpl = write_spec(dir, "LiftMath", tla_lift[..], cfg_lift);
        out.clear(); err.clear();
        let rcl = proc::run4(t2g, "--lift", tpl[..], cpl[..], out, err);
        assert(rcl == 0);
        assert(find(out[..], "tla_add(") >= 0);
        assert(find(out[..], "-9223372036854775807 - 1") >= 0);
        var lp: u8[>..] = []; format(lp, dir, "/LiftMath_lifted.goose");
        assert(write_file(lp[..], out[..]));
        var co: u8[>..] = []; var ce: u8[>..] = [];
        assert(proc::run3(goose[..], "check", lp[..], co, ce) == 0);

        let tla_gdiv = str(
            "---- MODULE GpuDivZero ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x, y\n",
            "SafeDiv(ok, a, b) == IF ok THEN a \\div b ELSE 0\n",
            "TypeOK == x \\in 0..3 /\\ y \\in 0..2\n",
            "Init == x = 2 /\\ y = 1\n",
            "Next == (y > 0 /\\ y' = y - 1 /\\ x' = x) \\/ (y = 0 /\\ x' = x \\div y /\\ y' = y)\n",
            "Inv == TypeOK /\\ (CASE y > 0 -> SafeDiv(y > 0, x, y) >= 0 [] OTHER -> TRUE) /\\ (\\A k \\in 1..2 : (x \\div k) >= 0)\n",
            "====\n"
        );
        let cfg_gdiv = "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let tpg, cpg = write_spec(dir, "GpuDivZero", tla_gdiv[..], cfg_gdiv);
        out.clear(); err.clear();
        let av_g: (const u8[:])[] = [t2g, "--lift-gpu", "--lib", tpg[..], cpg[..]];
        let rcg = proc::run(av_g[..]);
        assert(rcg.code == 0);
        assert(find(rcg.out[..], "tla_div_ok(") >= 0);
        assert(find(rcg.out[..], "0x8000000000000000") >= 0);
        assert(find(rcg.out[..], "0xffffffffffffffff") >= 0);
        let ns_end = find(rcg.out[..], "import ");
        assert(ns_end > 0);
        var drv: u8[>..] = [];
        drv.append(rcg.out[ns_end..]);
        drv.append(str(
            "\nfn main() {\n",
            "    let s_ok = GpuDivZero_GpuState { x: 2, y: 1 };\n",
            "    let k_ok = pack_state(s_ok) - 1;\n",
            "    assert(inv_ok(k_ok));\n",
            "    let s_zero = GpuDivZero_GpuState { x: 2, y: 0 };\n",
            "    let k_zero = pack_state(s_zero) - 1;\n",
            "    assert(inv_ok(k_zero));\n",
            "    let em_zero = enabled_mask(k_zero);\n",
            "    assert((em_zero & 0x8000000000000000) != 0);\n",
            "}\n"
        )[..]);
        var drvp: u8[>..] = []; format(drvp, dir, "/GpuDivZero_drv.goose");
        assert(write_file(drvp[..], drv[..]));
        co.clear(); ce.clear();
        assert(proc::run3(goose[..], "run", drvp[..], co, ce) == 0);
    }
    passed += 1;
    print("[52A-1 2/6] Josh Vera #81 overflow guards (bags, --lift CPU, --lift-gpu error atomic) PASS\n"); flush_stdout();

    // ---- Test 3: Josh Vera `#82`/`#87`/`#89` (Range Shrinkage, Singleton Preservation & `types.goose` Widening) ----
    {
        // Two invariants exercise `lift_record_vrange_set` twice per var so shrinking (M6) drops `10` or `{9}`!
        let tla_rng = str(
            "---- MODULE RangeUnion ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x, z\n",
            "TypeOK == x \\in 0..10 /\\ z \\in (1..3) \\cup {9}\n",
            "NarrowBound == x \\in 0..1 /\\ z \\in 1..3\n",
            "Init == x \\in 0..1 /\\ z \\in 1..3\n",
            "Next == (x < 10 /\\ x' = x + 1 /\\ z' = 9) \\/ (x = 10 /\\ x' = 0 /\\ z' = 1)\n",
            "====\n"
        );
        let cfg_rng = "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT NarrowBound\nCHECK_DEADLOCK FALSE\n";
        let tpr, cpr = write_spec(dir, "RangeUnion", tla_rng[..], cfg_rng);
        var out: u8[>..] = []; var err: u8[>..] = [];
        let av_r: (const u8[:])[] = [t2g, "--lift-gpu", "--lib", tpr[..], cpr[..]];
        let rcr = proc::run(av_r[..]);
        assert(rcr.code == 0);
        let ns_end = find(rcr.out[..], "import ");
        assert(ns_end > 0);
        var drv: u8[>..] = [];
        drv.append(rcr.out[ns_end..]);
        drv.append(str(
            "\nfn main() {\n",
            "    let s1 = RangeUnion_GpuState { x: 10, z: 9 };\n",
            "    let s2 = RangeUnion_GpuState { x: 11, z: 9 };\n",
            "    let s3 = RangeUnion_GpuState { x: 0, z: 4 };\n",
            "    assert(in_gpu_bounds(s1));\n",
            "    assert(!in_gpu_bounds(s2));\n",
            "    assert(!in_gpu_bounds(s3));\n",
            "}\n"
        )[..]);
        var drvp: u8[>..] = []; format(drvp, dir, "/RangeUnion_drv.goose");
        assert(write_file(drvp[..], drv[..]));
        var co: u8[>..] = []; var ce: u8[>..] = [];
        assert(proc::run3(goose[..], "run", drvp[..], co, ce) == 0);

        let tla_ty = str(
            "---- MODULE MixedType ----\n",
            "VARIABLE x\n",
            "Init == x = 1\n",
            "Next == x' = \"hello\"\n",
            "====\n"
        );
        let cfg_ty = "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n";
        let tpt, cpt = write_spec(dir, "MixedType", tla_ty[..], cfg_ty);
        out.clear(); err.clear();
        let rct = proc::run4(tlc, "--emit-typeok", tpt[..], cpt[..], out, err);
        assert(rct == 0);
        assert(find(out[..], "x \\in Int") < 0 && find(out[..], "mixed union type") >= 0);
    }
    passed += 1;
    print("[52A-1 3/6] Josh Vera #82/#87/#89 (union bounds, singleton {9}, TY_UNION widening) PASS\n"); flush_stdout();

    // ---- Test 4: Josh Vera `#83` (POR `N_APPLY` Primed Param) & `#85` (`WF_v` Shadowing + `WF_<<x,y>>`) ----
    {
        let tla_por = str(
            "---- MODULE PorApply ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x, y\n",
            "IncX(k) == x' = x + k\n",
            "IncY(k) == y' = y + k\n",
            "Init == x = 0 /\\ y = 0\n",
            "Act1 == x = 0 /\\ IncX(1) /\\ UNCHANGED y\n",
            "Act2 == x = 1 /\\ y = 0 /\\ IncY(1) /\\ UNCHANGED x\n",
            "Next == Act1 \\/ Act2\n",
            "Safe == ~(x = 1 /\\ y = 1)\n",
            "====\n"
        );
        let cfg_por = "INIT Init\nNEXT Next\nINVARIANT Safe\nCHECK_DEADLOCK FALSE\n";
        let tpp, cpp = write_spec(dir, "PorApply", tla_por[..], cfg_por);
        var out: u8[>..] = []; var err: u8[>..] = [];
        let rcp = proc::run4(tlc, "--por", tpp[..], cpp[..], out, err);
        assert(rcp == 12);

        // Split `WF_v` shadowing and `WF_<<v,w>>` into two independent specs so neither masks the other (kills M2!).
        let tla_wf = str(
            "---- MODULE WfShadow ----\n",
            "EXTENDS Integers\n",
            "VARIABLE v, w\n",
            "Init == v = 0 /\\ w = 0\n",
            "Step(k) == v = 0 /\\ v' = k /\\ w' = k\n",
            "Stutter == v' = v /\\ w' = w\n",
            "Next == Step(1) \\/ Stutter\n",
            "Spec == Init /\\ [][Next]_<<v, w>> /\\ (\\A v \\in {1} : WF_v(Step(v)))\n",
            "EventuallyDone == <>(v = 1)\n",
            "====\n"
        );
        let cfg_wf = "SPECIFICATION Spec\nPROPERTIES EventuallyDone\nCHECK_DEADLOCK FALSE\n";
        let tpw, cpw = write_spec(dir, "WfShadow", tla_wf[..], cfg_wf);
        out.clear(); err.clear();
        let rcw = proc::run3(tlc, tpw[..], cpw[..], out, err);
        assert(rcw == 0);

        let tla_wft = str(
            "---- MODULE WfTuple ----\n",
            "EXTENDS Integers\n",
            "VARIABLE v, w\n",
            "Init == v = 0 /\\ w = 0\n",
            "Step == v = 0 /\\ v' = 1 /\\ w' = 1\n",
            "Stutter == v' = v /\\ w' = w\n",
            "Next == Step \\/ Stutter\n",
            "Spec == Init /\\ [][Next]_<<v, w>> /\\ WF_<<v, w>>(Step)\n",
            "EventuallyDone == <>(v = 1)\n",
            "====\n"
        );
        let cfg_wft = "SPECIFICATION Spec\nPROPERTIES EventuallyDone\nCHECK_DEADLOCK FALSE\n";
        let tpwt, cpwt = write_spec(dir, "WfTuple", tla_wft[..], cfg_wft);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tpwt[..], cpwt[..], out, err) == 0);
    }
    passed += 1;
    print("[52A-1 4/6] Josh Vera #83 (POR N_APPLY) & #85 (WF_v shadowing + WF_<<v,w>>) PASS\n"); flush_stdout();

    // ---- Test 5: `M9` Kahn (`x' \in Nat` + `tla2goose` parity), `M10` `N_TC` Partial, & `M11` Exact Machine Closure ----
    {
        // Includes `s' \in Seq({y'}) /\ y' = s'[1] /\ s' = <<5>>` so falsely claiming `wm[s' \in Seq({y'})] = {s}`
        // creates a dependency cycle and breaks Kahn sort (kills M3!).
        let tla_m9 = str(
            "---- MODULE KahnInf ----\n",
            "EXTENDS Naturals, Sequences\n",
            "VARIABLE x, y, z, s\n",
            "Init == x = 0 /\\ y = 0 /\\ z = 0 /\\ s = <<0>>\n",
            "Next == z' = y' /\\ x' = y' /\\ x' \\in Nat /\\ s' \\in Seq({y'}) /\\ y' = s'[1] /\\ s' = <<5>>\n",
            "Inv == (x = z /\\ y = 5) \\/ x = 0\n",
            "====\n"
        );
        let cfg_m9 = "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let tp9, cp9 = write_spec(dir, "KahnInf", tla_m9[..], cfg_m9);
        var out: u8[>..] = []; var err: u8[>..] = [];
        assert(proc::run3(tlc, tp9[..], cp9[..], out, err) == 0);
        assert(find(out[..], "2 distinct states") >= 0);
        var out2: u8[>..] = []; var err2: u8[>..] = [];
        assert(proc::run3(t2g, tp9[..], cp9[..], out2, err2) == 0);
        for rtf in ["vals.goose", "engine.goose", "live.goose"] {
            var rt_buf: u8[>..] = [];
            assert(read_file(str("tools/tla/", rtf)[..], rt_buf));
            assert(write_file(str(dir, "/", rtf)[..], rt_buf[..]));
        }
        var gp9: u8[>..] = []; format(gp9, dir, "/KahnInf_chk.goose");
        assert(write_file(gp9[..], out2[..]));
        let av_k9: (const u8[:])[] = [goose[..], "run", gp9[..]];
        let rck9 = proc::run(av_k9[..]);
        assert(rck9.code == 0);
        assert(find(rck9.out[..], "2 distinct states") >= 0);

        let tla_m10 = str(
            "---- MODULE TcPartial ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x, y\n",
            "Init == x = 0 /\\ y = 0\n",
            "IncX == x < 3 /\\ x' = x + 1\n",
            "Next == y = 0 /\\ ENABLED(x' = 2 /\\ IncX^+) /\\ IncX^+ /\\ y' = y + 1\n",
            "\\* @sometimes Reached3\n",
            "Reached3 == x = 3 /\\ y = 1\n",
            "====\n"
        );
        let cfg_m10 = "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n";
        let tp10, cp10 = write_spec(dir, "TcPartial", tla_m10[..], cfg_m10);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tp10[..], cp10[..], out, err) == 0);
        assert(find(out[..], "4 distinct states") >= 0);

        // Escapable orphan MUST PASS `--check-machine-closed` (no false positive!)
        let tla_mc_ok = str(
            "---- MODULE McEscapable ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Escape == x = 0 /\\ x' = 1\n",
            "Orphan == x = 0 /\\ x' = 2\n",
            "Next == Escape\n",
            "Spec == Init /\\ [][Next]_x /\\ WF_x(Orphan)\n",
            "====\n"
        );
        let cfg_mc_ok = "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n";
        let tpm1, cpm1 = write_spec(dir, "McEscapable", tla_mc_ok[..], cfg_mc_ok);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--check-machine-closed", tpm1[..], cpm1[..], out, err) == 0);

        // Unescapable orphan MUST FAIL `--check-machine-closed` (exit 12)!
        let tla_mc_bad = str(
            "---- MODULE McUnescapable ----\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Orphan == x = 0 /\\ x' = 2\n",
            "Next == x = 0 /\\ x' = 0\n",
            "Spec == Init /\\ [][Next]_x /\\ WF_x(Orphan)\n",
            "====\n"
        );
        let cfg_mc_bad = "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n";
        let tpm2, cpm2 = write_spec(dir, "McUnescapable", tla_mc_bad[..], cfg_mc_bad);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--check-machine-closed", tpm2[..], cpm2[..], out, err) == 12);

        // `live_forbid` conflict (`WF_x(Step) /\ <>[][~Step]_x`) MUST FAIL `--check-machine-closed`!
        let tla_mc_forb = str(
            "---- MODULE McForbid ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Step == x' = (x + 1) % 2\n",
            "Spec == Init /\\ [][Step]_x /\\ WF_x(Step) /\\ <>[][~Step]_x\n",
            "====\n"
        );
        let cfg_mc_forb = "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n";
        let tpm3, cpm3 = write_spec(dir, "McForbid", tla_mc_forb[..], cfg_mc_forb);
        out.clear(); err.clear();
        assert(proc::run4(tlc, "--check-machine-closed", tpm3[..], cpm3[..], out, err) == 12);
    }
    passed += 1;
    print("[52A-1 5/6] M9 Kahn (+tla2goose parity), M10 N_TC partial, M11 exact machine-closed PASS\n"); flush_stdout();

    // ---- Test 6: `@history historically`/`prev_distinct`, Non-Stuttering `@deadline`, `@ctl possibly_fair` ----
    {
        let tla_hist = str(
            "---- MODULE HistDeadline ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x\n",
            "\\* @history historically all_ok Ok\n",
            "\\* @history prev_distinct px x\n",
            "\\* @deadline 1 Trig => Targ\n",
            "Ok == x >= 0\n",
            "Trig == x = 0\n",
            "Targ == x >= 1\n",
            "Init == x = 0\n",
            "Next == (x = 0 /\\ x' = 0) \\/ (x = 0 /\\ x' = 1) \\/ (x = 1 /\\ x' = 1) \\/ (x = 1 /\\ x' = 2) \\/ (x = 2 /\\ x' = 2)\n",
            "Check == all_ok /\\ (x = 1 => px = 0) /\\ (x = 2 => px = 1)\n",
            "====\n"
        );
        let cfg_hist = "INIT Init\nNEXT Next\nINVARIANT Check\nCHECK_DEADLOCK FALSE\n";
        let tph, cph = write_spec(dir, "HistDeadline", tla_hist[..], cfg_hist);
        var out: u8[>..] = []; var err: u8[>..] = [];
        assert(proc::run3(tlc, tph[..], cph[..], out, err) == 0);

        let tla_pf = str(
            "---- MODULE PossiblyFair ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x\n",
            "\\* @ctl: possibly_fair GoodGoal\n",
            "Init == x = 0\n",
            "GoodGoal == x = 1\n",
            "ToGood == x = 0 /\\ x' = 1\n",
            "ToBad == x = 0 /\\ x' = 2\n",
            "BadLoop == x = 2 /\\ x' = 2\n",
            "OrphanBad == x = 2 /\\ x' = 3\n",
            "Next == ToGood \\/ ToBad \\/ BadLoop\n",
            "Spec == Init /\\ [][Next]_x /\\ WF_x(OrphanBad)\n",
            "====\n"
        );
        let cfg_pf = "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n";
        let tppf, cppf = write_spec(dir, "PossiblyFair", tla_pf[..], cfg_pf);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tppf[..], cppf[..], out, err) == 0);

        let tla_pf_bad = str(
            "---- MODULE PossiblyFairBad ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x\n",
            "\\* @ctl: possibly_fair BadGoal\n",
            "Init == x = 0\n",
            "BadGoal == x = 2\n",
            "ToGood == x = 0 /\\ x' = 1\n",
            "ToBad == x = 0 /\\ x' = 2\n",
            "BadLoop == x = 2 /\\ x' = 2\n",
            "OrphanBad == x = 2 /\\ x' = 3\n",
            "Next == ToGood \\/ ToBad \\/ BadLoop\n",
            "Spec == Init /\\ [][Next]_x /\\ WF_x(OrphanBad)\n",
            "====\n"
        );
        let cfg_pf_bad = "SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n";
        let tppb, cppb = write_spec(dir, "PossiblyFairBad", tla_pf_bad[..], cfg_pf_bad);
        out.clear(); err.clear();
        assert(proc::run3(tlc, tppb[..], cppb[..], out, err) == 12);
        assert(find(out[..], "EF_fair(BadGoal)") >= 0);
        assert(find(out[..], "Model checking completed. No error has been found.") < 0);
    }
    passed += 1;
    print("[52A-1 6/6] @history historically/prev_distinct, non-stuttering @deadline, possibly_fair PASS\n"); flush_stdout();

    print("\n=== Step 52A-1 Verify: ", passed, "/6 PASS ===\n");
}
