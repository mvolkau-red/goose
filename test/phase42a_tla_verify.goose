// Stage 42A Verification Suite:
//   1. Checked 64-bit `i64` arithmetic + `--int32` parity + `TLA_I64_MIN` + literal overflow (`tlc` & `tla2goose`)
//   2. `LET RECURSIVE` lambda-lifting (single, mutual, free-var capture) (`tlc` & `tla2goose`)
//   3. Compact `u32` sharded multi-worker trace reconstruction (text, JSON, `--emit-test` parity vs `-w 1`)
//   4. Tier-2 `tla2goose` closures (`--workers auto`, `\subset`/`\supset`/`\supseteq`, 13 CommunityModules, 3 HO folds, tuple binders, multi-binder fn, unbounded CHOOSE)
//   5. `--lift --lib`, `LV_REC`/`LV_TUP`/tail-zeroed `LV_SEQ` exact state-count parity, & `--prove` closures
//   6. Strict `<= 63`-bit `--lift-gpu` (PTX/check + live GPU BFS if present, fail-closed `exit 4` on `> 63`b / unbounded / temporal)
//   7. `front.goose` `PtrHash` Unicode/ASCII/builtin parity & `auto.goose` split `tla_graph1`/`tla_inv1` comment-immune CAS + negative soundness check
//   8. Reflection / TLA-AST-only `tla::emit_skeleton` (`Phase`/`Action`/guard/monitor + `@spec::refines` pass & compile-fail) + `GOOSE_TLA_DIR`
import std, os, fs, proc, test;

fn find_exe(c1: const u8[:], c2: const u8[:], fallback: const u8[:], out: u8[>..]&) {
    out.clear();
    if file_exists(c1) { out.append(c1); return; }
    if file_exists(c2) { out.append(c2); return; }
    out.append(fallback);
}

fn ensure_tool_built(goose: const u8[:], src: const u8[:], dst: const u8[:]) -> bool {
    if file_exists(dst) {
        let ss, ok1 = stat(src);
        let ds, ok2 = stat(dst);
        if ok1 && ok2 && ds.mtime_ns >= ss.mtime_ns { return true; }
    }
    let av: (const u8[:])[5] = [goose, "build", src, "-o", dst];
    let res = proc::run(av[..]);
    if res.code != 0 { eprint("failed building ", dst, ": ", res.err[..]); return false; }
    return true;
}

fn compile_and_run_t2g(goose: const u8[:], t2g: const u8[:], work: const u8[:],
                       name: const u8[:], spec: const u8[:], cfg: const u8[:],
                       run_args: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    var gsrc: u8[>..] = [];
    var gerr: u8[>..] = [];
    let grc = proc::run3(t2g, spec, cfg, gsrc, gerr);
    if grc != 0 {
        out.clear(); out.append(gsrc[..]);
        err.clear(); err.append(gerr[..]);
        return grc;
    }
    var gpath: u8[>..] = [];
    fs::join(gpath, work, str(name, ".goose")[..]);
    if !write_file(gpath[..], gsrc[..]) { return -1; }
    var bpath: u8[>..] = [];
    #if TARGET_OS == "windows" {
        fs::join(bpath, work, str(name, ".exe")[..]);
    } else {
        fs::join(bpath, work, name);
    }
    let bav: (const u8[:])[5] = [goose, "build", gpath[..], "-o", bpath[..]];
    let bres = proc::run(bav[..]);
    if bres.code != 0 {
        out.clear(); out.append(bres.out[..]);
        err.clear(); err.append(bres.err[..]);
        return -3;
    }
    var av: (const u8[:])[>..] = [];
    av.push(bpath[..]);
    for a in run_args { av.push(a); }
    let res = proc::run(av[..]);
    out.clear(); out.append(res.out[..]);
    err.clear(); err.append(res.err[..]);
    return res.code;
}

fn main() {
    var suite = test::Suite {};

    var goose: u8[>..] = [];
    var tlc: u8[>..] = [];
    var t2g: u8[>..] = [];
    var tauto: u8[>..] = [];
    #if TARGET_OS == "windows" {
        find_exe("build_win/goose.exe", "build/goose.exe", "goose.exe", goose);
        tlc.append("build_win/tlc.exe");
        t2g.append("build_win/tla2goose.exe");
        tauto.append("build_win/tla_auto.exe");
    } else {
        find_exe("/home/dadhi/goose_wsl_mod/goose", "build/goose", "goose", goose);
        tlc.append("build/tlc");
        t2g.append("build/tla2goose");
        tauto.append("build/tla_auto");
    }
    let _ = fs::make_dirs("build");
    test::check(suite, "build tlc binary", ensure_tool_built(goose[..], "tools/tla/tlc.goose", tlc[..]), tlc[..]);
    test::check(suite, "build tla2goose binary", ensure_tool_built(goose[..], "tools/tla/tla2goose.goose", t2g[..]), t2g[..]);
    test::check(suite, "build auto binary", ensure_tool_built(goose[..], "tools/tla/auto.goose", tauto[..]), tauto[..]);

    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    var work: u8[>..] = [];
    fs::join(work, td[..], str("goose_p42a_", pid())[..]);
    let _ = fs::remove_tree(work[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    // Stage TLA runtime files into work dir so compiled Tier-2 checkers import them cleanly.
    var rv: u8[>..] = []; fs::join(rv, work[..], "vals.goose");
    var re: u8[>..] = []; fs::join(re, work[..], "engine.goose");
    var rl: u8[>..] = []; fs::join(rl, work[..], "live.goose");
    assert(fs::copy_file("tools/tla/vals.goose", rv[..]));
    assert(fs::copy_file("tools/tla/engine.goose", re[..]));
    assert(fs::copy_file("tools/tla/live.goose", rl[..]));

    // ---- 1. Checked 64-bit `i64` arithmetic + `--int32` parity + `TLA_I64_MIN` + literal overflow ----
    {
        var sp: u8[>..] = []; fs::join(sp, work[..], "I64Ok.tla");
        var cf: u8[>..] = []; fs::join(cf, work[..], "I64Ok.cfg");
        assert(write_file(sp[..], """
---- MODULE I64Ok ----
EXTENDS Integers
VARIABLE x
Init == x = 10000000000
Next == x' = IF x < 30000000000 THEN x + 10000000000 ELSE x
MinLit == -9223372036854775808
Inv == x >= 10000000000 /\ x <= 30000000000 /\ (MinLit < 0) /\ (2^40 = 1099511627776)
====
"""));
        assert(write_file(cf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));

        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let rc1 = proc::run3(tlc[..], sp[..], cf[..], o1, e1);
        test::check(suite, "1a: tlc 64-bit i64 arithmetic + TLA_I64_MIN PASS",
                    rc1 == 0 && test::contains(o1[..], "3 distinct states"), str(o1[..], e1[..]));

        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let rc2 = proc::run4(tlc[..], "--int32", sp[..], cf[..], o2, e2);
        test::check(suite, "1b: tlc --int32 rejects >32-bit overflow",
                    rc2 == 2 && test::contains(str(o2[..], e2[..])[..], "overflow"), str(o2[..], e2[..]));

        let empty_args: (const u8[:])[0] = [];
        var o3: u8[>..] = []; var e3: u8[>..] = [];
        let rc3 = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_i64", sp[..], cf[..], empty_args[..], o3, e3);
        test::check(suite, "1c: tla2goose 64-bit i64 arithmetic + TLA_I64_MIN PASS",
                    rc3 == 0 && test::contains(o3[..], "3 distinct states"), str(o3[..], e3[..]));

        let int32_args: (const u8[:])[1] = ["--int32"];
        var o4: u8[>..] = []; var e4: u8[>..] = [];
        let rc4 = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_i64_32", sp[..], cf[..], int32_args[..], o4, e4);
        test::check(suite, "1d: tla2goose --int32 rejects >32-bit overflow",
                    rc4 == 2 && test::contains(str(o4[..], e4[..])[..], "overflow"), str(o4[..], e4[..]));

        // Checked i64 overflow: INT64_MAX + 1 & INT64_MIN \div -1 & out-of-range literal
        var sp_ovf: u8[>..] = []; fs::join(sp_ovf, work[..], "I64Ovf.tla");
        var cf_ovf: u8[>..] = []; fs::join(cf_ovf, work[..], "I64Ovf.cfg");
        assert(write_file(sp_ovf[..], "---- MODULE I64Ovf ----\nEXTENDS Integers\nVARIABLE x\nInit == x = 9223372036854775807\nNext == x' = x + 1\n====\n"));
        assert(write_file(cf_ovf[..], "INIT Init\nNEXT Next\n"));
        var o5: u8[>..] = []; var e5: u8[>..] = [];
        let rc5 = proc::run3(tlc[..], sp_ovf[..], cf_ovf[..], o5, e5);
        test::check(suite, "1e: tlc rejects INT64_MAX + 1 overflow",
                    rc5 == 2 && test::contains(str(o5[..], e5[..])[..], "overflow"), str(o5[..], e5[..]));

        var sp_div: u8[>..] = []; fs::join(sp_div, work[..], "I64Div.tla");
        var cf_div: u8[>..] = []; fs::join(cf_div, work[..], "I64Div.cfg");
        assert(write_file(sp_div[..], "---- MODULE I64Div ----\nEXTENDS Integers\nVARIABLE x\nInit == x = -9223372036854775808\nNext == x' = x \\div (-1)\n====\n"));
        assert(write_file(cf_div[..], "INIT Init\nNEXT Next\n"));
        var o6: u8[>..] = []; var e6: u8[>..] = [];
        let rc6 = proc::run3(tlc[..], sp_div[..], cf_div[..], o6, e6);
        test::check(suite, "1f: tlc rejects INT64_MIN \\div -1 overflow",
                    rc6 == 2 && test::contains(str(o6[..], e6[..])[..], "overflow"), str(o6[..], e6[..]));

        var sp_lit: u8[>..] = []; fs::join(sp_lit, work[..], "I64Lit.tla");
        var cf_lit: u8[>..] = []; fs::join(cf_lit, work[..], "I64Lit.cfg");
        assert(write_file(sp_lit[..], "---- MODULE I64Lit ----\nEXTENDS Integers\nVARIABLE x\nInit == x = 99999999999999999999\nNext == x' = x\n====\n"));
        assert(write_file(cf_lit[..], "INIT Init\nNEXT Next\n"));
        var o7: u8[>..] = []; var e7: u8[>..] = [];
        let rc7 = proc::run3(tlc[..], sp_lit[..], cf_lit[..], o7, e7);
        test::check(suite, "1g: lexer rejects >64-bit integer literal",
                    rc7 == 2 && test::contains(str(o7[..], e7[..])[..], "out of 64-bit"), str(o7[..], e7[..]));
    }

    // ---- 2. `LET RECURSIVE` lambda-lifting (single, mutual, free-var capture) on BOTH tlc & tla2goose ----
    {
        var sp: u8[>..] = []; fs::join(sp, work[..], "LetRec.tla");
        var cf: u8[>..] = []; fs::join(cf, work[..], "LetRec.cfg");
        assert(write_file(sp[..], """
---- MODULE LetRec ----
EXTENDS Naturals
VARIABLE n
Init == n = 0
Next == n' = IF n < 5 THEN n + 1 ELSE n
Fact(k) ==
    LET RECURSIVE F(_)
        F(m) == IF m = 0 THEN 1 ELSE m * F(m - 1)
    IN F(k)
IsEven(k) ==
    LET RECURSIVE Ev(_), Od(_)
        Ev(m) == IF m = 0 THEN TRUE ELSE Od(m - 1)
        Od(m) == IF m = 0 THEN FALSE ELSE Ev(m - 1)
    IN Ev(k)
MulByAdd(base, times) ==
    LET RECURSIVE Acc(_)
        Acc(t) == IF t = 0 THEN 0 ELSE base + Acc(t - 1)
    IN Acc(times)
Inv == Fact(n) >= 1 /\ (n = 5 => Fact(n) = 120) /\ (IsEven(n) <=> (n % 2 = 0)) /\ MulByAdd(n + 1, 4) = 4 * (n + 1)
====
"""));
        assert(write_file(cf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));

        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let rc1 = proc::run3(tlc[..], sp[..], cf[..], o1, e1);
        test::check(suite, "2a: tlc LET RECURSIVE (single + mutual + capture) PASS",
                    rc1 == 0 && test::contains(o1[..], "6 distinct states"), str(o1[..], e1[..]));

        let empty_args: (const u8[:])[0] = [];
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let rc2 = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_letrec", sp[..], cf[..], empty_args[..], o2, e2);
        test::check(suite, "2b: tla2goose LET RECURSIVE (single + mutual + capture) PASS",
                    rc2 == 0 && test::contains(o2[..], "6 distinct states"), str(o2[..], e2[..]));
        // Shadowing-immune `LET RECURSIVE` capture + `Init` vs `Inv` `oa_key` isolation!
        var sp_sh: u8[>..] = []; fs::join(sp_sh, work[..], "LetRecShad.tla");
        var cf_sh: u8[>..] = []; fs::join(cf_sh, work[..], "LetRecShad.cfg");
        assert(write_file(sp_sh[..], """
---- MODULE LetRecShad ----
EXTENDS Naturals
VARIABLE x, y
Foo(m) ==
    LET RECURSIVE F(_), G(_)
        F(m) == IF m = 0 THEN 0 ELSE G(m - 1)
        G(k) == m + F(k)
    IN F(2)
ReadX(k) ==
    LET RECURSIVE R(_)
        R(j) == IF j = 0 THEN x ELSE R(j - 1)
    IN R(k)
Outer(a) ==
    LET RECURSIVE F(_)
        F(z) == IF z = 0 THEN a ELSE z
    IN LET RECURSIVE G(_)
        G(a) == IF a = 0 THEN F(0) ELSE G(a - 1)
    IN G(1)
Init == x = 5 /\ y = ReadX(1)
Next == x' = 6 /\ y' = y
Inv == Foo(10) = 20 /\ Outer(10) = 10 /\ ReadX(1) = x /\ y = 5
====
"""));
        assert(write_file(cf_sh[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var o3: u8[>..] = []; var e3: u8[>..] = [];
        let rc3 = proc::run3(tlc[..], sp_sh[..], cf_sh[..], o3, e3);
        var o4: u8[>..] = []; var e4: u8[>..] = [];
        let rc4 = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_letrec_shad", sp_sh[..], cf_sh[..], empty_args[..], o4, e4);
        test::check(suite, "2c: LET RECURSIVE capture shadowing & Init/Inv oa_key isolation (tlc + tla2goose)",
                    rc3 == 0 && rc4 == 0, str("tlc=", rc3, " ", o3[..], e3[..], " t2g=", rc4, " ", o4[..], e4[..]));
    }

    // ---- 3. Compact `u32` sharded multi-worker trace reconstruction (text + JSON + --emit-test parity) ----
    {
        var sp: u8[>..] = []; fs::join(sp, work[..], "ShTrace.tla");
        var cf: u8[>..] = []; fs::join(cf, work[..], "ShTrace.cfg");
        assert(write_file(sp[..], """
---- MODULE ShTrace ----
EXTENDS Naturals, FiniteSets
VARIABLE s
Init == s = {}
TypeOK == s \subseteq 1..6
Next == \E i \in 1..6 : i \notin s /\ s' = s \cup {i}
Safe == Cardinality(s) < 4
====
"""));
        assert(write_file(cf[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Safe\n"));

        // Compiled Tier-2 `all_raw == true` binary exercises real `search_sharded` + `kind == 3` RPC!
        let args_w1: (const u8[:])[2] = ["-w", "1"];
        let args_w2: (const u8[:])[2] = ["-w", "2"];
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let rc1 = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_shtrace1", sp[..], cf[..], args_w1[..], o1, e1);
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let rc2 = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_shtrace2", sp[..], cf[..], args_w2[..], o2, e2);
        test::check(suite, "3a: Tier-2 search_sharded -w 2 text trace parity vs -w 1 (5 states)",
                    rc1 == 12 && rc2 == 12
                    && test::contains(o1[..], "(5 states)")
                    && test::contains(o2[..], "(5 states)")
                    && test::contains(o2[..], "State 1:")
                    && test::contains(o2[..], "State 5:"), str("w1=", o1[..], e1[..], "\nw2=", o2[..], e2[..]));

        let args_json: (const u8[:])[3] = ["-w", "2", "--format=json"];
        var oj: u8[>..] = []; var ej: u8[>..] = [];
        let rcj = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_shtrace_j", sp[..], cf[..], args_json[..], oj, ej);
        test::check(suite, "3b: Tier-2 search_sharded -w 2 JSON verdict includes full trace",
                    rcj == 12 && test::contains(oj[..], "\"trace\":[") && test::contains(oj[..], "\"state\":5"),
                    str(oj[..], ej[..]));

        var rep_p: u8[>..] = []; fs::join(rep_p, work[..], "sharded_repro.goose");
        let args_emit: (const u8[:])[4] = ["-w", "2", "--emit-test", rep_p[..]];
        var oe: u8[>..] = []; var ee: u8[>..] = [];
        let rce = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_shtrace_e", sp[..], cf[..], args_emit[..], oe, ee);
        var rep_txt: u8[>..] = [];
        let read_ok = read_file(rep_p[..], rep_txt);
        test::check(suite, "3c: Tier-2 search_sharded -w 2 --emit-test writes replay file",
                    rce == 12 && read_ok && rep_txt.len > 40, str(oe[..], ee[..]));
    }

    // ---- 4. Tier-2 `tla2goose` closures (--workers auto, \subset, 13 CommunityModules, 3 HO folds, tuple binders) ----
    {
        var sp: u8[>..] = []; fs::join(sp, work[..], "T2Close.tla");
        var cf: u8[>..] = []; fs::join(cf, work[..], "T2Close.cfg");
        assert(write_file(sp[..], """
---- MODULE T2Close ----
EXTENDS Naturals, Integers, Sequences, FiniteSets, FiniteSetsExt, SequencesExt, Functions
VARIABLE s, k
Init == s = {1, 2} /\ k = 1
Next == (k < 3 /\ k' = k + 1 /\ s' = s \cup {k + 2}) \/ (k = 3 /\ UNCHANGED <<s, k>>)
AddOp(a, b) == a + b
SubOp(a, b) == a - b
Pairs == {<<1, 10>>, <<2, 20>>, <<3, 30>>}
InvSubset == ({1} \subset s) /\ (s \supset {1}) /\ (s \supseteq {1, 2}) /\ ~({1, 2} \subset {1, 2})
InvCM ==
    /\ Max(s) >= 2
    /\ Min(s) = 1
    /\ Sum({1, 2, 3}) = 6
    /\ Front(<<1, 2, 3>>) = <<1, 2>>
    /\ Last(<<1, 2, 3>>) = 3
    /\ Cons(0, <<1, 2>>) = <<0, 1, 2>>
    /\ Reverse(<<1, 2, 3>>) = <<3, 2, 1>>
    /\ Range(<<10, 20, 10>>) = {10, 20}
    /\ ToSet(<<10, 20>>) = {10, 20}
    /\ RemoveAt(<<10, 20, 30>>, 2) = <<10, 30>>
    /\ InsertAt(<<10, 30>>, 2, 20) = <<10, 20, 30>>
    /\ DOMAIN Restrict([i \in {1, 2, 3} |-> i * 10], {1, 3}) = {1, 3}
    /\ IsInjective([i \in {1, 2} |-> i + 5])
    /\ ~IsInjective([i \in {1, 2} |-> 5])
InvFolds ==
    /\ FoldSet(AddOp, 0, s) = Sum(s)
    /\ FoldSet(LAMBDA e, acc : acc + e, 10, {1, 2, 3}) = 16
    /\ FoldLeft(SubOp, 10, <<1, 2, 3>>) = 4
    /\ FoldRight(SubOp, <<1, 2, 3>>, 0) = 2
InvTup ==
    /\ (\A <<a, b>> \in Pairs : b = a * 10)
    /\ (\E <<a, b>> \in Pairs : a = k /\ b = k * 10)
    /\ ({a + b : <<a, b>> \in Pairs} = {11, 22, 33})
    /\ (Cardinality({<<a, b>> \in Pairs : a >= k}) = 4 - k)
    /\ (([<<a, b>> \in Pairs |-> a + b][<<2, 20>>]) = 22)
    /\ (([x \in {1, 2}, y \in {10, 20} |-> x + y][<<2, 10>>]) = 12)
    /\ ((CHOOSE <<a, b>> \in Pairs : a = 2) = <<2, 20>>)
    /\ ((CHOOSE x : x \notin s) \notin s)
====
"""));
        assert(write_file(cf[..], "INIT Init\nNEXT Next\nINVARIANT InvSubset\nINVARIANT InvCM\nINVARIANT InvFolds\nINVARIANT InvTup\n"));

        let wauto_args: (const u8[:])[2] = ["--workers", "auto"];
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let rc1 = compile_and_run_t2g(goose[..], t2g[..], work[..], "chk_t2close", sp[..], cf[..], wauto_args[..], o1, e1);
        test::check(suite, "4: tla2goose compiles & runs --workers auto + \\subset + 13 CM + 3 Folds + tuple binders",
                    rc1 == 0 && test::contains(o1[..], "3 distinct states"), str(o1[..], e1[..]));
    }

    // ---- 5. `--lift --lib`, `LV_REC`/`LV_TUP`/tail-zeroed `LV_SEQ` exact parity, & `--prove` closures ----
    {
        var sp: u8[>..] = []; fs::join(sp, work[..], "LiftComp.tla");
        var cf: u8[>..] = []; fs::join(cf, work[..], "LiftComp.cfg");
        assert(write_file(sp[..], """
---- MODULE LiftComp ----
EXTENDS Naturals, Sequences
VARIABLE rec, tup, q
Init ==
    /\ rec = [a |-> 0, ok |-> TRUE]
    /\ tup = <<0, FALSE>>
    /\ q = <<>>
TypeOK ==
    /\ rec \in [a : 0..2, ok : BOOLEAN]
    /\ tup \in (0..2) \X BOOLEAN
    /\ q \in Seq(1..2)
    /\ Len(q) <= 2
Push ==
    /\ Len(q) < 2
    /\ \E v \in 1..2 :
        /\ q' = Append(q, v)
        /\ rec' = [rec EXCEPT !.a = IF @ < 2 THEN @ + 1 ELSE 0]
        /\ tup' = [tup EXCEPT ![1] = IF @ < 2 THEN @ + 1 ELSE 0, ![2] = TRUE]
Pop ==
    /\ Len(q) > 0
    /\ q' = Tail(q)
    /\ rec' = [rec EXCEPT !.ok = TRUE]
    /\ tup' = <<tup[1], FALSE>>
Next == Push \/ Pop
Inv == TypeOK /\ rec.ok /\ (Len(q) > 0 => Head(q) \in 1..2)
====
"""));
        assert(write_file(cf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));

        // Reference exact distinct state count from tlc --exact
        var otlc: u8[>..] = []; var etlc: u8[>..] = [];
        let rctlc = proc::run4(tlc[..], "--exact", sp[..], cf[..], otlc, etlc);
        test::check(suite, "5a: tlc --exact baseline on LV_REC/LV_TUP/LV_SEQ spec PASS",
                    rctlc == 0, str(otlc[..], etlc[..]));

        // Extract distinct states count from tlc output
        var tlc_states: i64 = -1;
        {
            let pos = find_bytes(otlc[..], " distinct states found");
            if pos > 0 {
                var p = pos - 1;
                while p >= 0 && otlc[p] >= '0' && otlc[p] <= '9' { p -= 1; }
                let v, ok = parse_int(otlc[p + 1..pos]);
                if ok { tlc_states = v; }
            }
        }

        // Lift standalone binary and verify exact state count parity (proving tail-zero canonicalization!)
        var lsrc: u8[>..] = []; var lerr: u8[>..] = [];
        let lrc = proc::run4(t2g[..], "--lift", sp[..], cf[..], lsrc, lerr);
        var lpath: u8[>..] = []; fs::join(lpath, work[..], "lift_comp.goose");
        assert(write_file(lpath[..], lsrc[..]));
        let lav: (const u8[:])[5] = [goose[..], "run", lpath[..], "--", "--format=json"];
        let lres = proc::run(lav[..]);
        let want_states = str("\"states\":", tlc_states);
        test::check(suite, "5b: --lift LV_REC/LV_TUP/tail-zeroed LV_SEQ exact state-count parity vs tlc",
                    lrc == 0 && lres.code == 0 && tlc_states > 0 && test::contains(lres.out[..], want_states[..]),
                    str("want=", want_states[..], " lrc=", lrc, " lrun=", lres.code, " out=", lres.out[..], " err=", lres.err[..], lerr[..]));

        // `--lift --lib`: omits `fn main()` and emits `namespace LiftComp;`
        let av_lib: (const u8[:])[5] = [t2g[..], "--lift", "--lib", sp[..], cf[..]];
        let rlib = proc::run(av_lib[..]);
        let librc = rlib.code;
        var libpath: u8[>..] = []; fs::join(libpath, work[..], "LiftComp.goose");
        assert(write_file(libpath[..], rlib.out[..]));
        var hostpath: u8[>..] = []; fs::join(hostpath, work[..], "host_lib_use.goose");
        assert(write_file(hostpath[..], "import std, LiftComp;\nfn main() { var inits: LiftComp::LiftComp_Model[>..] = []; LiftComp::init_states(inits); assert(inits.len == 1); }\n"));
        var ho: u8[>..] = []; var he: u8[>..] = [];
        let hrc = proc::run3(goose[..], "run", hostpath[..], ho, he);
        test::check(suite, "5c: --lift --lib omits fn main() and imports cleanly via namespace",
                    librc == 0 && !test::contains(rlib.out[..], "fn main()") && test::contains(rlib.out[..], "namespace LiftComp;") && hrc == 0,
                    str(rlib.err[..], ho[..], he[..]));

        // `--prove` closures: \subset/\supset/\supseteq, multi-key EXCEPT, duplicate-field record EXCEPT, tuple binder unrolling
        var psp: u8[>..] = []; fs::join(psp, work[..], "ProveClose.tla");
        var pcf: u8[>..] = []; fs::join(pcf, work[..], "ProveClose.cfg");
        assert(write_file(psp[..], """
---- MODULE ProveClose ----
EXTENDS Integers
VARIABLE r, s, t
Init == r = [x |-> 0, y |-> 1] /\ s = {1} /\ t = <<1, 2>>
Next ==
    /\ r' = [r EXCEPT !.x = @ + 1, !.x = @ + 1]
    /\ s' = s \cup {1}
    /\ t' = <<1, 2>>
Inv ==
    /\ r.x >= 0
    /\ (s \supseteq {1})
    /\ ~({1} \subset {1})
    /\ (\A <<a, b>> \in {<<1, 2>>, <<2, 3>>} : b = a + 1)
    /\ (<<10, 20>>[2] = 20)
====
"""));
        assert(write_file(pcf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var smt: u8[>..] = []; var smte: u8[>..] = [];
        let prc = proc::run4(t2g[..], "--prove", psp[..], pcf[..], smt, smte);
        var smtpath: u8[>..] = []; fs::join(smtpath, work[..], "prove_close.smt2");
        assert(write_file(smtpath[..], smt[..]));
        var zo: u8[>..] = []; var ze: u8[>..] = [];
        let zrc = proc::run3(goose[..], "--tla-prove", smtpath[..], zo, ze);
        test::check(suite, "5d: --prove closes \\subset/dup-rec-EXCEPT/tuple-unroll & Z3 proves safe",
                    prc == 0 && zrc == 0, str("prc=", prc, " zrc=", zrc, " smte=", smte[..], " zo=", zo[..], " ze=", ze[..]));

        // Multi-key EXCEPT SMT emission check
        var msp: u8[>..] = []; fs::join(msp, work[..], "ProveMultiEx.tla");
        var mcf: u8[>..] = []; fs::join(mcf, work[..], "ProveMultiEx.cfg");
        assert(write_file(msp[..], """
---- MODULE ProveMultiEx ----
EXTENDS Integers
VARIABLE g
Init == g = [i \in 1..2 |-> [j \in 1..2 |-> 0]]
Next == g' = [g EXCEPT ![1][2] = @ + 1]
Inv == g[1][2] >= 0
====
"""));
        assert(write_file(mcf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var msmt: u8[>..] = []; var msmte: u8[>..] = [];
        let mprc = proc::run4(t2g[..], "--prove", msp[..], mcf[..], msmt, msmte);
        test::check(suite, "5e: --prove emits nested (store ...) for multi-key EXCEPT ![1][2]",
                    mprc == 0 && test::contains(msmt[..], "(store "), str(msmt[..], msmte[..]));
    }

    // ---- 6. Strict `<= 63`-bit `--lift-gpu` (pass + fail-closed `exit 4` on >63b / unbounded / temporal) ----
    {
        var gsp: u8[>..] = []; fs::join(gsp, work[..], "GpuSmall.tla");
        var gcf: u8[>..] = []; fs::join(gcf, work[..], "GpuSmall.cfg");
        assert(write_file(gsp[..], """
---- MODULE GpuSmall ----
EXTENDS Naturals
VARIABLE x, y, flag
Init == x = 0 /\ y = 0 /\ flag = FALSE
TypeOK == x \in 0..7 /\ y \in 0..7 /\ flag \in BOOLEAN
IncX == x < 7 /\ x' = x + 1 /\ UNCHANGED <<y, flag>>
IncY == y < 7 /\ y' = y + 1 /\ UNCHANGED <<x, flag>>
Flip == flag' = ~flag /\ UNCHANGED <<x, y>>
Next == IncX \/ IncY \/ Flip
Inv == TypeOK /\ x + y <= 14
====
"""));
        assert(write_file(gcf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var gsrc: u8[>..] = []; var gerr: u8[>..] = [];
        let grc = proc::run4(t2g[..], "--lift-gpu", gsp[..], gcf[..], gsrc, gerr);
        var gp: u8[>..] = []; fs::join(gp, work[..], "gpu_small.goose");
        assert(write_file(gp[..], gsrc[..]));
        var gco: u8[>..] = []; var gce: u8[>..] = [];
        let gcrc = proc::run3(goose[..], "check", gp[..], gco, gce);
        test::check(suite, "6a: --lift-gpu emits <=63b #gpu::kernel(256) + gpu_bfs and passes goose check",
                    grc == 0 && gcrc == 0
                    && test::contains(gsrc[..], "#gpu::kernel(256)")
                    && test::contains(gsrc[..], "gpu_bfs::run_exact_bfs")
                    && test::contains(gsrc[..], "const GPU_PACKED_BITS: i64 = 7;"),
                    str("grc=", grc, " gcrc=", gcrc, " err=", gerr[..], gce[..]));

        // Fail-closed `> 63` bits -> exit 4!
        var bigsp: u8[>..] = []; fs::join(bigsp, work[..], "GpuBig64.tla");
        var bigcf: u8[>..] = []; fs::join(bigcf, work[..], "GpuBig64.cfg");
        assert(write_file(bigsp[..], """
---- MODULE GpuBig64 ----
EXTENDS Naturals
VARIABLE a, b, c, d
Init == a = 0 /\ b = 0 /\ c = 0 /\ d = 0
TypeOK == a \in 0..65535 /\ b \in 0..65535 /\ c \in 0..65535 /\ d \in 0..65535
Next == a' = a /\ b' = b /\ c' = c /\ d' = d
====
"""));
        assert(write_file(bigcf[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\n"));
        var bo: u8[>..] = []; var be: u8[>..] = [];
        let brc = proc::run4(t2g[..], "--lift-gpu", bigsp[..], bigcf[..], bo, be);
        test::check(suite, "6b: --lift-gpu fails closed (exit 4) when packed state > 63 bits",
                    brc == 4 && test::contains(str(bo[..], be[..])[..], "63"), str("brc=", brc, " ", bo[..], be[..]));

        // Fail-closed unbounded variable -> exit 4!
        var unbsp: u8[>..] = []; fs::join(unbsp, work[..], "GpuUnb.tla");
        var unbcf: u8[>..] = []; fs::join(unbcf, work[..], "GpuUnb.cfg");
        assert(write_file(unbsp[..], "---- MODULE GpuUnb ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == x' = x + 1\nInv == x >= 0\n====\n"));
        assert(write_file(unbcf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var uo: u8[>..] = []; var ue: u8[>..] = [];
        let urc = proc::run4(t2g[..], "--lift-gpu", unbsp[..], unbcf[..], uo, ue);
        test::check(suite, "6c: --lift-gpu fails closed (exit 4) on unbounded variable",
                    urc == 4, str("urc=", urc, " ", uo[..], ue[..]));

        // Fail-closed temporal property -> exit 4!
        var tmpsp: u8[>..] = []; fs::join(tmpsp, work[..], "GpuTemp.tla");
        var tmpcf: u8[>..] = []; fs::join(tmpcf, work[..], "GpuTemp.cfg");
        assert(write_file(tmpsp[..], "---- MODULE GpuTemp ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nTypeOK == x \\in 0..3\nNext == x' = IF x < 3 THEN x + 1 ELSE 0\nLive == <>(x = 3)\nSpec == Init /\\ [][Next]_x /\\ WF_x(Next)\n====\n"));
        assert(write_file(tmpcf[..], "SPECIFICATION Spec\nINVARIANT TypeOK\nPROPERTY Live\n"));
        var to: u8[>..] = []; var te: u8[>..] = [];
        let trc = proc::run4(t2g[..], "--lift-gpu", tmpsp[..], tmpcf[..], to, te);
        test::check(suite, "6d: --lift-gpu fails closed (exit 4) on temporal PROPERTY",
                    trc == 4, str("trc=", trc, " ", to[..], te[..]));

        // Fail-closed @sometimes -> exit 4!
        var smsp: u8[>..] = []; fs::join(smsp, work[..], "GpuSome.tla");
        var smcf: u8[>..] = []; fs::join(smcf, work[..], "GpuSome.cfg");
        assert(write_file(smsp[..], "---- MODULE GpuSome ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nTypeOK == x \\in 0..3\nNext == x' = x\n\\* @sometimes Reach3\nReach3 == x = 3\n====\n"));
        assert(write_file(smcf[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\n"));
        var smo: u8[>..] = []; var sme: u8[>..] = [];
        let smrc = proc::run4(t2g[..], "--lift-gpu", smsp[..], smcf[..], smo, sme);
        test::check(suite, "6e: --lift-gpu fails closed (exit 4) on @sometimes",
                    smrc == 4, str("smrc=", smrc, " ", smo[..], sme[..]));

        // Init-only range without TypeOK bound MUST still fail closed (exit 4)!
        var iosp: u8[>..] = []; fs::join(iosp, work[..], "GpuInitOnly.tla");
        var iocf: u8[>..] = []; fs::join(iocf, work[..], "GpuInitOnly.cfg");
        assert(write_file(iosp[..], "---- MODULE GpuInitOnly ----\nEXTENDS Naturals\nVARIABLE x\nInit == x \\in 0..1\nNext == x' = x + 1\nInv == x >= 0\n====\n"));
        assert(write_file(iocf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var ioo: u8[>..] = []; var ioe: u8[>..] = [];
        let iorc = proc::run4(t2g[..], "--lift-gpu", iosp[..], iocf[..], ioo, ioe);
        test::check(suite, "6f: --lift-gpu fails closed (exit 4) when only Init has finite set (no TypeOK)",
                    iorc == 4, str("iorc=", iorc, " ", ioo[..], ioe[..]));

        // `--lift-gpu` with `LV_MASK` + `LV_ARR_INT` compiles cleanly through `goose check`!
        var mfsp: u8[>..] = []; fs::join(mfsp, work[..], "GpuMaskArr.tla");
        var mfcf: u8[>..] = []; fs::join(mfcf, work[..], "GpuMaskArr.cfg");
        assert(write_file(mfsp[..], """
---- MODULE GpuMaskArr ----
EXTENDS Naturals
VARIABLE s, f
Init == s = {} /\ f = [i \in 1..2 |-> 0]
TypeOK == s \in SUBSET (1..3) /\ f \in [1..2 -> 0..3]
Next == s' = s \cup {1} /\ f' = [f EXCEPT ![1] = IF @ < 3 THEN @ + 1 ELSE 0]
Inv == TypeOK /\ (1 \in s \/ 1 \notin s) /\ (\A e \in s : e >= 1)
====
"""));
        assert(write_file(mfcf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var mfsrc: u8[>..] = []; var mferr: u8[>..] = [];
        let mfrc = proc::run4(t2g[..], "--lift-gpu", mfsp[..], mfcf[..], mfsrc, mferr);
        var mfp: u8[>..] = []; fs::join(mfp, work[..], "gpu_mask_arr.goose");
        assert(write_file(mfp[..], mfsrc[..]));
        var mfco: u8[>..] = []; var mfce: u8[>..] = [];
        let mfcrc = proc::run3(goose[..], "check", mfp[..], mfco, mfce);
        test::check(suite, "6g: --lift-gpu LV_MASK + LV_ARR_INT passes goose check cleanly",
                    mfrc == 0 && mfcrc == 0, str("mfrc=", mfrc, " mfcrc=", mfcrc, " ", mferr[..], mfce[..]));
    }

    // ---- 7. `front.goose` `PtrHash` Unicode parity & `auto.goose` split `tla_graph1`/`tla_inv1` CAS ----
    {
        var usp: u8[>..] = []; fs::join(usp, work[..], "UniOps.tla");
        var ucf: u8[>..] = []; fs::join(ucf, work[..], "UniOps.cfg");
        assert(write_file(usp[..], """
---- MODULE UniOps ----
EXTENDS Integers
VARIABLE x
Init ≜ x = 2
Next ≜ x' = IF x < 6 THEN x + 2 ELSE x
Inv ≜ (x ≥ 2 ∧ x ≤ 6) ∧ (x ∈ {2, 4, 6}) ∧ ({2} ⊆ {2, 4, 6}) ∧ (x ≠ 3) ∧ ((x ÷ 2) ≥ 1) ∧ (⟨1, 2⟩[1] = 1)
====
"""));
        assert(write_file(ucf[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));
        var uo: u8[>..] = []; var ue: u8[>..] = [];
        let urc = proc::run3(tlc[..], usp[..], ucf[..], uo, ue);
        test::check(suite, "7a: front.goose PtrHash Unicode/ASCII/builtin parity PASS",
                    urc == 0 && test::contains(uo[..], "3 distinct states"), str(uo[..], ue[..]));

        // Isolated CAS directory for deterministic split `tla_graph1`/`tla_inv1` testing
        var cas_dir: u8[>..] = []; fs::join(cas_dir, work[..], "cas_test");
        assert(fs::make_dirs(cas_dir[..]));
        var cas_env: u8[>..] = [];
        format(cas_env, "GOOSE_CAS_DIR=", cas_dir[..]);
        cas_env.push(0);

        var csp: u8[>..] = []; fs::join(csp, work[..], "CasSplit.tla");
        var ccf: u8[>..] = []; fs::join(ccf, work[..], "CasSplit.cfg");
        assert(write_file(csp[..], """
---- MODULE CasSplit ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = IF x < 4 THEN x + 1 ELSE 0
Inv1 == x >= 0
====
"""));
        assert(write_file(ccf[..], "INIT Init\nNEXT Next\nINVARIANT Inv1\n"));

        let av_a1: (const u8[:])[11] = [tauto[..], "--no-spacer", "--compile", "--tlc", tlc[..], "--tla2goose", t2g[..], "--goose", goose[..], csp[..], ccf[..]];
        let r_a1 = proc::run(av_a1[..], "", cas_env[..]);
        test::check(suite, "7b: auto.goose cold compile & PASS populates tla_graph1/tla_inv1",
                    r_a1.code == 0, str(r_a1.out[..], r_a1.err[..]));

        // Edit ordinary comments in .tla and .cfg -> MUST hit tla_inv1 PASS immediately (no compile/run!)
        assert(write_file(csp[..], """
\* Top-level comment added!
---- MODULE CasSplit ----
(* Block comment
   spanning lines *)
EXTENDS Naturals
VARIABLE x
Init == x = 0   \* inline comment
Next == x' = IF x < 4 THEN x + 1 ELSE 0
Inv1 == x >= 0
====
"""));
        assert(write_file(ccf[..], "\\* cfg comment\nINIT Init\nNEXT Next\nINVARIANT Inv1\n"));
        let r_a2 = proc::run(av_a1[..], "", cas_env[..]);
        test::check(suite, "7c: comment-only edit hits tla_inv1 PASS (zero cache-hit rebuild/run)",
                    r_a2.code == 0 && !test::contains(r_a2.err[..], "cache hit:"), str(r_a2.out[..], r_a2.err[..]));

        // Add leaf Inv2 to .tla + INVARIANT Inv2 to .cfg -> Inv1 reused, Inv2 checked -> PASS
        assert(write_file(csp[..], """
---- MODULE CasSplit ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = IF x < 4 THEN x + 1 ELSE 0
Inv1 == x >= 0
Inv2 == x <= 4
====
"""));
        assert(write_file(ccf[..], "INIT Init\nNEXT Next\nINVARIANT Inv1\nINVARIANT Inv2\n"));
        let r_a3 = proc::run(av_a1[..], "", cas_env[..]);
        test::check(suite, "7d: adding leaf Inv2 reuses tla_graph1 + checks Inv2 -> PASS",
                    r_a3.code == 0, str(r_a3.out[..], r_a3.err[..]));

        // Reorder INVARIANT Inv2 / Inv1 -> 100% tla_inv1 HIT!
        assert(write_file(ccf[..], "INIT Init\nNEXT Next\nINVARIANT Inv2\nINVARIANT Inv1\n"));
        let r_a4 = proc::run(av_a1[..], "", cas_env[..]);
        test::check(suite, "7e: reordering invariants hits tla_inv1 PASS",
                    r_a4.code == 0 && !test::contains(r_a4.err[..], "cache hit:"), str(r_a4.out[..], r_a4.err[..]));

        // Negative soundness check: mutate Inv2 to fail (`x < 2`) -> MUST miss CAS and FAIL (rc=12)!
        assert(write_file(csp[..], """
---- MODULE CasSplit ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = IF x < 4 THEN x + 1 ELSE 0
Inv1 == x >= 0
Inv2 == x < 2
====
"""));
        let r_a5 = proc::run(av_a1[..], "", cas_env[..]);
        test::check(suite, "7f: mutating Inv2 to fail invalidates tla_inv1 and catches violation (rc=12)",
                    r_a5.code == 12, str("rc=", r_a5.code, " ", r_a5.out[..], r_a5.err[..]));

        // PlusCal `(* --algorithm ... *)` edit MUST NOT be stripped as an ordinary comment (P0 soundness check)!
        var psp2: u8[>..] = []; fs::join(psp2, work[..], "PcalCas.tla");
        var pcf2: u8[>..] = []; fs::join(pcf2, work[..], "PcalCas.cfg");
        assert(write_file(psp2[..], "---- MODULE PcalCas ----\nEXTENDS Naturals\n(* --algorithm PcalCas\nvariable x = 0;\nbegin\n  A: x := 1;\nend algorithm; *)\nInv == x <= 1\n====\n"));
        assert(write_file(pcf2[..], "SPECIFICATION Spec\nINVARIANT Inv\n"));
        let av_pc: (const u8[:])[11] = [tauto[..], "--no-spacer", "--compile", "--tlc", tlc[..], "--tla2goose", t2g[..], "--goose", goose[..], psp2[..], pcf2[..]];
        let r_pc1 = proc::run(av_pc[..], "", cas_env[..]);
        assert(write_file(psp2[..], "---- MODULE PcalCas ----\nEXTENDS Naturals\n(* --algorithm PcalCas\nvariable x = 0;\nbegin\n  A: x := 99;\nend algorithm; *)\nInv == x <= 1\n====\n"));
        let r_pc2 = proc::run(av_pc[..], "", cas_env[..]);
        test::check(suite, "7g: PlusCal (* --algorithm ... *) edit invalidates tla_graph1 CAS and catches violation",
                    r_pc1.code == 0 && r_pc2.code == 12, str("pc1=", r_pc1.code, " pc2=", r_pc2.code, " ", r_pc2.out[..], r_pc2.err[..]));
    }

    // ---- 8. Reflection / TLA-AST-only `tla::emit_skeleton` (`@spec::refines` pass + fail) & `GOOSE_TLA_DIR` ----
    {
        let sk_spec = "---- MODULE Proto ----\nVARIABLE phase\nPhases == {\"Idle\", \"Running\", \"Done\"}\nInit == phase = \"Idle\"\nStart == phase = \"Idle\" /\\ phase' = \"Running\"\nFinish == phase = \"Running\" /\\ phase' = \"Done\"\nCancel == ~(phase = \"Done\") /\\ phase \\in {\"Idle\", \"Running\"} /\\ phase' = \"Done\"\nNoGuard == phase' = \"Idle\" \\* phase = \"Done\"\nNext == Start \\/ Finish \\/ Cancel \\/ NoGuard\n====\n";
        let tq = "\"\"\"";
        var sk_ok: u8[>..] = []; fs::join(sk_ok, work[..], "skel_ok.goose");
        assert(write_file(sk_ok[..], str(
            "import std, spec;\n#import std, spec, tla;\n\n#insert #run tla::emit_skeleton(", tq, "\n", sk_spec, tq, ", \"Proto\");\n\n",
            "@spec::refines(\"Proto::Start\")\nfn do_start(m: Proto_TraceMonitor&) -> bool {\n    return Proto_monitor_step(m, Proto_Action.Start, Proto_Phase.Running);\n}\n\n",
            "@spec::refines(\"Proto::Finish\")\nfn do_finish(m: Proto_TraceMonitor&) -> bool {\n    return Proto_monitor_step(m, Proto_Action.Finish, Proto_Phase.Done);\n}\n\n",
            "@spec::refines(\"Proto::Cancel\")\nfn do_cancel() -> bool { return Proto_guard(Proto_Phase.Idle, Proto_Action.Cancel); }\n\n",
            "@spec::refines(\"Proto::NoGuard\")\nfn do_noguard() -> bool { return Proto_guard(Proto_Phase.Idle, Proto_Action.NoGuard); }\n\n",
            "fn main() {\n    assert(Proto_guard(Proto_Phase.Idle, Proto_Action.Start));\n    assert(!Proto_guard(Proto_Phase.Idle, Proto_Action.Finish));\n    assert(Proto_guard(Proto_Phase.Running, Proto_Action.Finish));\n    assert(!Proto_guard(Proto_Phase.Done, Proto_Action.Start));\n    assert(Proto_guard(Proto_Phase.Idle, Proto_Action.Cancel));\n    assert(Proto_guard(Proto_Phase.Running, Proto_Action.Cancel));\n    assert(!Proto_guard(Proto_Phase.Done, Proto_Action.Cancel));\n    assert(!Proto_guard(Proto_Phase.Done, Proto_Action.NoGuard));\n    assert(!Proto_guard(Proto_Phase.Idle, Proto_Action.NoGuard));\n    var mon = Proto_TraceMonitor {};\n    assert(do_start(mon));\n    assert(do_finish(mon));\n    assert(!Proto_monitor_step(mon, Proto_Action.Start, Proto_Phase.Running));\n    assert(!mon.ok && mon.steps == 2);\n}\n")[..]));
        var so1: u8[>..] = []; var se1: u8[>..] = [];
        let src1 = proc::run3(goose[..], "run", sk_ok[..], so1, se1);
        test::check(suite, "8a: tla::emit_skeleton fail-closed guard table, monitor, & @spec::refines PASS",
                    src1 == 0, str(so1[..], se1[..]));

        var sk_bad: u8[>..] = []; fs::join(sk_bad, work[..], "skel_bad.goose");
        assert(write_file(sk_bad[..], str(
            "import std, spec;\n#import std, spec, tla;\n\n#insert #run tla::emit_skeleton(", tq, "\n", sk_spec, tq, ", \"Proto\");\n\n",
            "@spec::refines(\"Proto::Start\")\nfn do_start() {}\n\n",
            "fn main() { do_start(); }\n")[..]));
        var so2: u8[>..] = []; var se2: u8[>..] = [];
        let src2 = proc::run3(goose[..], "check", sk_bad[..], so2, se2);
        test::check(suite, "8b: tla::emit_skeleton compile-fails when @spec::refines(\"Proto::Finish\") missing",
                    src2 != 0 && test::contains(str(so2[..], se2[..])[..], "Proto::Finish"), str(so2[..], se2[..]));

        // Verify GOOSE_TLA_DIR is honored by `tla::check_inline` from outside the repo dir (where relative tools/tla does not exist!)
        var td_file: u8[>..] = []; fs::join(td_file, work[..], "tla_dir_check.goose");
        assert(write_file(td_file[..], str(
            "import std;\n#import std, tla;\n#check #run tla::check_inline(\"DirOk\", ",
            "\"---- MODULE DirOk ----\\nVARIABLE x\\nInit == x = 0\\nNext == x' = x\\nInv == x = 0\\n====\\n\", ",
            "\"INIT Init\\nNEXT Next\\nINVARIANT Inv\\n\");\nfn main() {}\n")[..]));
        var abs_goose: u8[>..] = []; assert(fs::abs(abs_goose, goose[..]));
        var abs_tla: u8[>..] = []; assert(fs::abs(abs_tla, "tools/tla"));
        var td_env: u8[>..] = [];
        format(td_env, "GOOSE_BIN=", abs_goose[..]); td_env.push(0);
        format(td_env, "GOOSE_TLA_DIR=", abs_tla[..]); td_env.push(0);
        let av_td: (const u8[:])[3] = [abs_goose[..], "check", td_file[..]];
        let r_td = proc::run(av_td[..], work[..], td_env[..]);
        test::check(suite, "8c: tla::check_inline honors absolute GOOSE_TLA_DIR from outside repo",
                    r_td.code == 0, str(r_td.out[..], r_td.err[..]));
    }

    test::finish(suite, "phase42a_tla_verify");
}
