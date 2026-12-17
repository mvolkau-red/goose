// Phase 25 verification suite: TLA+ Tier-2 SYMMETRY/VIEW/CONSTRAINT/ALIAS,
// 128+ variables (256-bit VMask), N_POW/Bags/SortSeq/SelectSeq/:>/@@/seq \o,
// parameterized & unnamed INSTANCE, higher-order operator params (named & LAMBDA),
// pure-Goose PlusCal (P-syntax & C-syntax, multi-process, macro, parallel ||),
// tools/tla/auto.goose (compile + cache hit), and extended fourneau_conn.tla.
//
// Usage: goose run test/phase25_verify.goose -- <goose_exe> <tlc_exe> <tla2goose_exe>
import std;
import os;
import fs;
import proc;
import test;

fn run_cmd(argv: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    return exec_raw(argv, "", "", 0, out, err);
}

fn push_z(buf: u8[>..]&, s: const u8[:]) {
    buf.append(s);
    buf.push(0);
}

fn parse_distinct_states(out: const u8[:]) -> i64 {
    // Parse "<N> distinct states found"
    let key = " distinct states found";
    var i: i64 = 0;
    while i + key.len <= out.len {
        if out[i..i + key.len] == key {
            var a = i;
            while a > 0 && ascii::is_digit(out[a - 1]) { a -= 1; }
            let v, ok = parse_int(out[a..i]);
            if ok { return v; }
        }
        i += 1;
    }
    return -1;
}

fn compile_and_run_t2g(goose: const u8[:], t2g: const u8[:], dir: const u8[:], name: const u8[:],
                       spec: const u8[:], cfg: const u8[:], gen_out: u8[>..]&, run_out: u8[>..]&, run_err: u8[>..]&) -> i64 {
    var gcmd: u8[>..] = [];
    push_z(gcmd, t2g);
    push_z(gcmd, spec);
    if cfg.len > 0 { push_z(gcmd, cfg); }
    var gerr: u8[>..] = [];
    let gc = run_cmd(gcmd, gen_out, gerr);
    if gc != 0 {
        run_err.append(gerr);
        return -100 - gc;
    }
    var gpath: u8[>..] = [];
    fs::join(gpath, dir, str(name, ".goose"));
    let _ = write_file(gpath, gen_out);
    var bpath: u8[>..] = [];
    #if TARGET_OS == "windows" {
        fs::join(bpath, dir, str(name, ".exe"));
    } else {
        fs::join(bpath, dir, name);
    }
    var bcmd: u8[>..] = [];
    push_z(bcmd, goose);
    push_z(bcmd, "build");
    push_z(bcmd, gpath);
    push_z(bcmd, "-o");
    push_z(bcmd, bpath);
    var bout: u8[>..] = [];
    var berr: u8[>..] = [];
    let bc = run_cmd(bcmd, bout, berr);
    if bc != 0 {
        run_err.append(bout);
        run_err.append(berr);
        return -200 - bc;
    }
    var rcmd: u8[>..] = [];
    push_z(rcmd, bpath);
    return run_cmd(rcmd, run_out, run_err);
}

fn main() {
    let av = args();
    var goose_bin: u8[>..] = [];
    var tlc_bin: u8[>..] = [];
    var t2g_bin: u8[>..] = [];
    #if TARGET_OS == "windows" {
        if av.len > 1 { goose_bin.append(av[1]); } else { goose_bin.append("build_win/goose.exe"); }
        if av.len > 2 { tlc_bin.append(av[2]); } else { tlc_bin.append("build_win/tlc.exe"); }
        if av.len > 3 { t2g_bin.append(av[3]); } else { t2g_bin.append("build_win/tla2goose.exe"); }
    } else {
        if av.len > 1 { goose_bin.append(av[1]); } else { goose_bin.append("build/goose"); }
        if av.len > 2 { tlc_bin.append(av[2]); } else { tlc_bin.append("build/tlc"); }
        if av.len > 3 { t2g_bin.append(av[3]); } else { t2g_bin.append("build/tla2goose"); }
    }

    var dir: u8[>..] = [];
    dir.append(".work/p25_test");
    let _ = fs::make_dirs(dir);
    var dv: u8[>..] = []; fs::join(dv, dir, "vals.goose");
    var de: u8[>..] = []; fs::join(de, dir, "engine.goose");
    var dl: u8[>..] = []; fs::join(dl, dir, "live.goose");
    let _ = fs::copy_file("tools/tla/vals.goose", dv);
    let _ = fs::copy_file("tools/tla/engine.goose", de);
    let _ = fs::copy_file("tools/tla/live.goose", dl);

    var t = test::begin();

    // ---------------------------------------------------------------- 1. Tier-2 SYMMETRY (with SH_MASK + SH_ARR)
    {
        var sp: u8[>..] = []; fs::join(sp, dir, "SymTier2.tla");
        var cp: u8[>..] = []; fs::join(cp, dir, "SymTier2.cfg");
        let _ = write_file(sp, "---- MODULE SymTier2 ----\nEXTENDS Naturals, FiniteSets, TLC\nCONSTANTS Nodes\nVARIABLES active, owner\nTypeOK == active \\in SUBSET Nodes /\\ owner \\in [Nodes -> Nodes]\nInit == active = {} /\\ \\E n \\in Nodes : owner = [x \\in Nodes |-> n]\nNext == \\E n \\in Nodes : (active' = active \\cup {n} /\\ owner' = [owner EXCEPT ![n] = n])\nPerms == Permutations(Nodes)\nSpec == Init /\\ [][Next]_<<active, owner>>\n====\n");
        let _ = write_file(cp, "SPECIFICATION Spec\nCONSTANTS Nodes = {n1, n2, n3}\nSYMMETRY Perms\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n");
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let c1 = proc::run3(tlc_bin, sp, cp, o1, e1);
        var gen: u8[>..] = []; var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "sym_t2", sp, cp, gen, o2, e2);
        let d1 = parse_distinct_states(o1);
        let d2 = parse_distinct_states(o2);
        test::check(t, "Tier-2 SYMMETRY (SH_MASK+SH_ARR) matches tlc state count",
                    c1 == 0 && c2 == 0 && d1 > 0 && d1 == d2 && test::contains(gen, "hook_sym_fp") && test::contains(gen, "perm_val_hash"),
                    str("c1=", c1, " d1=", d1, " c2=", c2, " d2=", d2, " e2=", e2));
    }

    // ---------------------------------------------------------------- 2. Compiled VIEW, CONSTRAINT, and ALIAS (all 3 independently verified!)
    {
        // 2a: VIEW collapses (x + 1) % 4 + unbounded tick to exactly 4 distinct states
        var spv: u8[>..] = []; fs::join(spv, dir, "ViewOnly.tla");
        var cpv: u8[>..] = []; fs::join(cpv, dir, "ViewOnly.cfg");
        let _ = write_file(spv, "---- MODULE ViewOnly ----\nEXTENDS Naturals\nVARIABLES x, tick\nInit == x = 0 /\\ tick = 0\nNext == x' = (x + 1) % 4 /\\ tick' = tick + 1\nMyView == x\nSpec == Init /\\ [][Next]_<<x, tick>>\n====\n");
        let _ = write_file(cpv, "SPECIFICATION Spec\nVIEW MyView\nCHECK_DEADLOCK FALSE\n");
        var ov1: u8[>..] = []; var ev1: u8[>..] = [];
        let cv1 = proc::run3(tlc_bin, spv, cpv, ov1, ev1);
        var genv: u8[>..] = []; var ov2: u8[>..] = []; var ev2: u8[>..] = [];
        let cv2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "view_t2", spv, cpv, genv, ov2, ev2);

        // 2b: CONSTRAINT bounds an unbounded counter tick <= 5 to exactly 6 distinct states
        var spc: u8[>..] = []; fs::join(spc, dir, "ConOnly.tla");
        var cpc: u8[>..] = []; fs::join(cpc, dir, "ConOnly.cfg");
        let _ = write_file(spc, "---- MODULE ConOnly ----\nEXTENDS Naturals\nVARIABLES tick\nInit == tick = 0\nNext == tick' = tick + 1\nBound == tick <= 5\nSpec == Init /\\ [][Next]_tick\n====\n");
        let _ = write_file(cpc, "SPECIFICATION Spec\nCONSTRAINT Bound\nCHECK_DEADLOCK FALSE\n");
        var oc1: u8[>..] = []; var ec1: u8[>..] = [];
        let cc1 = proc::run3(tlc_bin, spc, cpc, oc1, ec1);
        var genc: u8[>..] = []; var oc2: u8[>..] = []; var ec2: u8[>..] = [];
        let cc2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "con_t2", spc, cpc, genc, oc2, ec2);

        // 2c: ALIAS formats counterexample trace identically in tlc & tla2goose
        var sp: u8[>..] = []; fs::join(sp, dir, "ViewConAlias.tla");
        var cp: u8[>..] = []; fs::join(cp, dir, "ViewConAlias.cfg");
        let _ = write_file(sp, "---- MODULE ViewConAlias ----\nEXTENDS Naturals\nVARIABLES x, tick\nInit == x = 0 /\\ tick = 0\nNext == x' = (x + 1) % 4 /\\ tick' = tick + 1\nInv == x < 3\nMyAlias == [x_val |-> x, t |-> tick]\nSpec == Init /\\ [][Next]_<<x, tick>>\n====\n");
        let _ = write_file(cp, "SPECIFICATION Spec\nINVARIANT Inv\nALIAS MyAlias\nCHECK_DEADLOCK FALSE\n");
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let c1 = proc::run3(tlc_bin, sp, cp, o1, e1);
        var gen: u8[>..] = []; var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "vca_t2", sp, cp, gen, o2, e2);

        test::check(t, "Compiled VIEW (4 states) + CONSTRAINT (6 states) + ALIAS trace match tlc",
                    cv1 == 0 && cv2 == 0 && parse_distinct_states(ov1) == 4 && parse_distinct_states(ov2) == 4
                    && cc1 == 0 && cc2 == 0 && parse_distinct_states(oc1) == 6 && parse_distinct_states(oc2) == 6
                    && c1 == 12 && c2 == 12 && test::contains(o1, "x_val") && test::contains(o2, "x_val") && test::contains(o2, "t = 3"),
                    str("v:", cv1, "/", parse_distinct_states(ov1), " vs ", cv2, "/", parse_distinct_states(ov2),
                        " c:", cc1, "/", parse_distinct_states(oc1), " vs ", cc2, "/", parse_distinct_states(oc2),
                        " a:", c1, "/", c2, " e2=", e2));
    }

    // ---------------------------------------------------------------- 3. Compiled N_POW, Bags, SortSeq, SelectSeq, :>, @@, seq \o
    {
        var sp: u8[>..] = []; fs::join(sp, dir, "OpsComplete.tla");
        var cp: u8[>..] = []; fs::join(cp, dir, "OpsComplete.cfg");
        let _ = write_file(sp, "---- MODULE OpsComplete ----\nEXTENDS Naturals, Sequences, FiniteSets, Bags, TLC\nVARIABLES done\nInit == done = FALSE\nB1 == SetToBag({\"a\", \"b\"})\nB2 == (\"a\" :> 2) @@ (\"c\" :> 1)\nBSum == B1 (+) B2\nBDiff == BSum (-) B1\nS1 == <<3, 1, 2>> \\o <<4>>\nSSorted == SortSeq(S1, LAMBDA x, y : x < y)\nSEven == SelectSeq(SSorted, LAMBDA x : x % 2 = 0)\nIsOdd(x) == x % 2 = 1\nSOdd == SelectSeq(SSorted, IsOdd)\nCheckAll ==\n    /\\ Assert(TRUE, Head(<<>>))\n    /\\ 2 ^ 10 = 1024\n    /\\ IsABag(BSum)\n    /\\ CopiesIn(\"a\", BSum) = 3\n    /\\ CopiesIn(\"a\", BDiff) = 2\n    /\\ BagCardinality(BSum) = 5\n    /\\ BagToSet(BSum) = {\"a\", \"b\", \"c\"}\n    /\\ BagIn(\"c\", BSum)\n    /\\ B1 \\sqsubseteq BSum\n    /\\ BSum = BagUnion({B1, B2})\n    /\\ Cardinality(SubBag(B1)) = 4\n    /\\ SSorted = <<1, 2, 3, 4>>\n    /\\ SEven = <<2, 4>>\n    /\\ SOdd = <<1, 3>>\nNext == ~done /\\ CheckAll /\\ done' = TRUE\nInv == CheckAll\nSpec == Init /\\ [][Next]_done\n====\n");
        let _ = write_file(cp, "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let c1 = proc::run3(tlc_bin, sp, cp, o1, e1);
        var gen: u8[>..] = []; var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "ops_t2", sp, cp, gen, o2, e2);
        test::check(t, "Compiled N_POW + Bags + SortSeq + SelectSeq + :> + @@ + seq \\o",
                    c1 == 0 && c2 == 0 && parse_distinct_states(o1) == 2 && parse_distinct_states(o2) == 2,
                    str("c1=", c1, " o1=", o1, " c2=", c2, " o2=", o2, " e2=", e2));
    }

    // ---------------------------------------------------------------- 4. 70-variable (>63!) spec using 256-bit VMask
    {
        var sp: u8[>..] = []; fs::join(sp, dir, "ManyVars70.tla");
        var cp: u8[>..] = []; fs::join(cp, dir, "ManyVars70.cfg");
        var body: u8[>..] = [];
        body.append("---- MODULE ManyVars70 ----\nEXTENDS Naturals\nVARIABLES ");
        for i in 0..70 { if i > 0 { body.append(", "); } format(body, "v", i); }
        body.append("\nvars == <<");
        for i in 0..70 { if i > 0 { body.append(", "); } format(body, "v", i); }
        body.append(">>\nInit ==\n");
        for i in 0..70 { format(body, "    /\\ v", i, " = 0\n"); }
        body.append("Next ==\n    /\\ v69 < 2\n    /\\ v69' = v69 + 1\n    /\\ v0' = v0 + 1\n    /\\ UNCHANGED <<");
        for i in 1..69 { if i > 1 { body.append(", "); } format(body, "v", i); }
        body.append(">>\nInv == v0 = v69 /\\ v69 <= 2\nSpec == Init /\\ [][Next]_vars\n====\n");
        let _ = write_file(sp, body);
        let _ = write_file(cp, "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let c1 = proc::run3(tlc_bin, sp, cp, o1, e1);
        var gen: u8[>..] = []; var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "vars70_t2", sp, cp, gen, o2, e2);
        test::check(t, "70-variable spec (>63 vars, 256-bit VMask) in tlc & tla2goose",
                    c1 == 0 && c2 == 0 && parse_distinct_states(o1) == 3 && parse_distinct_states(o2) == 3,
                    str("c1=", c1, " d1=", parse_distinct_states(o1), " c2=", c2, " d2=", parse_distinct_states(o2), " e2=", e2));
    }

    // ---------------------------------------------------------------- 5. Parameterized INSTANCE + unnamed INSTANCE + Higher-Order Ops
    {
        var chan_p: u8[>..] = []; fs::join(chan_p, dir, "P25Chan.tla");
        var help_p: u8[>..] = []; fs::join(help_p, dir, "P25Help.tla");
        var main_p: u8[>..] = []; fs::join(main_p, dir, "P25InstHO.tla");
        var cfg_p: u8[>..] = []; fs::join(cfg_p, dir, "P25InstHO.cfg");
        let _ = write_file(chan_p, "---- MODULE P25Chan ----\nEXTENDS Naturals\nVARIABLE ch\nIncBy(d) == ch' = ch + d\n====\n");
        let _ = write_file(help_p, "---- MODULE P25Help ----\nEXTENDS Naturals\nCONSTANT K\nAddK(x) == x + K\n====\n");
        let _ = write_file(main_p, "---- MODULE P25InstHO ----\nEXTENDS Naturals\nVARIABLES a, b\nCONSTANT Base\nINSTANCE P25Help WITH K <- Base\nCh(which) == INSTANCE P25Chan WITH ch <- which\nApply1(F(_), x) == F(x)\nApply2(G(_, _), x, y) == G(x, y)\nDouble(n) == n * 2\nInit == a = 0 /\\ b = 0\nNext ==\n    \\/ (a < 4 /\\ Ch(a)!IncBy(Apply1(Double, 1)) /\\ UNCHANGED b)\n    \\/ (b < 4 /\\ Ch(b)!IncBy(Apply2(LAMBDA x, y : x + y, 1, AddK(0))) /\\ UNCHANGED a)\nInv == a <= 4 /\\ b <= 4 /\\ Apply1(LAMBDA z : z >= 0, a + b)\nSpec == Init /\\ [][Next]_<<a, b>>\n====\n");
        let _ = write_file(cfg_p, "SPECIFICATION Spec\nCONSTANT Base = 1\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let c1 = proc::run3(tlc_bin, main_p, cfg_p, o1, e1);
        var gen: u8[>..] = []; var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "inst_ho_t2", main_p, cfg_p, gen, o2, e2);
        test::check(t, "Parameterized INSTANCE + unnamed INSTANCE + Higher-Order ops (named & LAMBDA)",
                    c1 == 0 && c2 == 0 && parse_distinct_states(o1) == 9 && parse_distinct_states(o2) == 9,
                    str("c1=", c1, " d1=", parse_distinct_states(o1), " c2=", c2, " d2=", parse_distinct_states(o2), " e1=", e1, " e2=", e2));
    }

    // ---------------------------------------------------------------- 6a. PlusCal C-syntax multi-process Peterson mutex
    {
        var sp: u8[>..] = []; fs::join(sp, dir, "P25Peterson.tla");
        var cp: u8[>..] = []; fs::join(cp, dir, "P25Peterson.cfg");
        let _ = write_file(sp, "---- MODULE P25Peterson ----\nEXTENDS Naturals\n(* --fair algorithm Peterson\nvariables flag = [i \\in {0, 1} |-> FALSE], turn = 0;\n\ndefine\n    InCS(p) == pc[p] = \"cs\"\n    MutualExclusion == ~(InCS(0) /\\ InCS(1))\nend define;\n\nfair process proc \\in {0, 1}\nvariables other = 1 - self;\nbegin\n    l0: flag[self] := TRUE;\n    l1: turn := other;\n    l2: await ~flag[other] \\/ turn = self;\n    cs: skip;\n    l3: flag[self] := FALSE;\nend process;\n\nend algorithm; *)\n====\n");
        let _ = write_file(cp, "SPECIFICATION Spec\nINVARIANT MutualExclusion\nCHECK_DEADLOCK FALSE\n");
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let c1 = proc::run3(tlc_bin, sp, cp, o1, e1);
        var gen: u8[>..] = []; var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "pcal_peterson", sp, cp, gen, o2, e2);
        let d1 = parse_distinct_states(o1);
        let d2 = parse_distinct_states(o2);
        test::check(t, "PlusCal C-syntax multi-process Peterson mutex in tlc & tla2goose",
                    c1 == 0 && c2 == 0 && d1 > 10 && d1 == d2,
                    str("c1=", c1, " d1=", d1, " c2=", c2, " d2=", d2, " e1=", e1, " e2=", e2));
    }

    // ---------------------------------------------------------------- 6b. PlusCal P-syntax with macro, parallel ||, either/or, with
    {
        var sp: u8[>..] = []; fs::join(sp, dir, "P25PSyntax.tla");
        var cp: u8[>..] = []; fs::join(cp, dir, "P25PSyntax.cfg");
        let _ = write_file(sp, "---- MODULE P25PSyntax ----\nEXTENDS Naturals\n(* --algorithm SwapPick {\n  variables x = 1, y = 2;\n  macro Swap(a, b) {\n    a := b || b := a;\n  }\n  {\n    s0: Swap(x, y);\n    s1: either { x := x + 10; } or { with (d \\in {1, 2}) { y := y + d; } };\n  }\n} *)\nInv == x + y <= 14\n====\n");
        let _ = write_file(cp, "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let c1 = proc::run3(tlc_bin, sp, cp, o1, e1);
        var gen: u8[>..] = []; var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "pcal_psyn", sp, cp, gen, o2, e2);
        test::check(t, "PlusCal P-syntax (macro + parallel || + either + with) in tlc & tla2goose",
                    c1 == 0 && c2 == 0 && parse_distinct_states(o1) == 5 && parse_distinct_states(o2) == 5,
                    str("c1=", c1, " d1=", parse_distinct_states(o1), " c2=", c2, " d2=", parse_distinct_states(o2), " e1=", e1, " e2=", e2));
    }

    // ---------------------------------------------------------------- 7. tools/tla/auto.goose (isolated cache miss -> hit)
    {
        var sp: u8[>..] = []; fs::join(sp, dir, "OpsComplete.tla");
        var cp: u8[>..] = []; fs::join(cp, dir, "OpsComplete.cfg");
        var auto_home: u8[>..] = [];
        fs::join(auto_home, dir, str("auto_home_", pid()));
        var env_buf: u8[>..] = [];
        push_z(env_buf, str("GOOSE_HOME=", auto_home));
        var cmd: u8[>..] = [];
        push_z(cmd, goose_bin);
        push_z(cmd, "run");
        push_z(cmd, "tools/tla/auto.goose");
        push_z(cmd, "--");
        push_z(cmd, "--compile");
        push_z(cmd, "--tlc"); push_z(cmd, tlc_bin);
        push_z(cmd, "--tla2goose"); push_z(cmd, t2g_bin);
        push_z(cmd, "--goose"); push_z(cmd, goose_bin);
        push_z(cmd, sp);
        push_z(cmd, cp);
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let c1 = exec_raw(cmd, "", env_buf, 0, o1, e1);
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = exec_raw(cmd, "", env_buf, 0, o2, e2);
        test::check(t, "tools/tla/auto.goose compiles on miss & hits cache on second run",
                    c1 == 0 && c2 == 0 && test::contains(o1, "No error has been found")
                    && !test::contains(e1, "cache hit") && test::contains(e2, "cache hit"),
                    str("c1=", c1, " c2=", c2, " e1=", e1, " e2=", e2));
    }

    // ---------------------------------------------------------------- 8. Extended fourneau_conn.tla compiled via tla2goose
    {
        var gen: u8[>..] = []; var o2: u8[>..] = []; var e2: u8[>..] = [];
        let c2 = compile_and_run_t2g(goose_bin, t2g_bin, dir, "fourneau_t2",
                                     "docs/design/fourneau_conn.tla", "docs/design/fourneau_conn.cfg",
                                     gen, o2, e2);
        let d2 = parse_distinct_states(o2);
        test::check(t, "Extended fourneau_conn.tla (TxBuf+eventfd+H2+POLLOUT ABA) verified compiled",
                    c2 == 0 && d2 > 0 && test::contains(o2, "No error has been found"),
                    str("c2=", c2, " d2=", d2, " o2=", o2, " e2=", e2));
    }

    // ---------------------------------------------------------------- 9. Parallel action-group C sharding check (sub-splits >128 KiB single-file shards)
    {
        var empty_home: u8[>..] = [];
        fs::join(empty_home, dir, str("empty_home_", pid()));
        var env_buf: u8[>..] = [];
        push_z(env_buf, str("GOOSE_HOME=", empty_home));
        var dcmd: u8[>..] = [];
        push_z(dcmd, goose_bin);
        push_z(dcmd, "build");
        push_z(dcmd, "-v");
        push_z(dcmd, "tools/tla/tla2goose.goose");
        push_z(dcmd, "-o");
        var out_bin: u8[>..] = [];
        #if TARGET_OS == "windows" { fs::join(out_bin, dir, "t2g_shard_chk.exe"); }
        else { fs::join(out_bin, dir, "t2g_shard_chk"); }
        push_z(dcmd, out_bin);
        var do_: u8[>..] = []; var de_: u8[>..] = [];
        let dc = exec_raw(dcmd, "", env_buf, 0, do_, de_);
        let dlog = str(do_, de_);
        test::check(t, "Parallel action-group C sharding emits _0/_1 sub-shards for large files",
                    dc == 0 && test::contains(dlog, "shards:") && test::contains(dlog, "_0.c") && test::contains(dlog, "_1.c"),
                    str("dc=", dc, " log=", dlog));
    }

    test::finish(t, "phase25_verify");
}
