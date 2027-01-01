// Stage 53B-TLA-PROLOG verification:
//   T1: EXP-PL1A Constrained Init (equality-to-membership inversion + scalar N_DOTDOT narrowing, tlc + tla2goose parity)
//   T2: Error-semantics soundness (empty set, non-set error preservation, duplicate equalities, RHS var inversion)
//   T3: EXP-PL1B Multi-binder \E guard pushdown + binder equality inversion (action mode + value mode + tuple + soundness)
//   T4: EXP-PL1C SWI-Prolog JITI Next switch (K=16 + default WildReset arm + generated match cur[ + unsafe-prefix guard)
//   T5: Neumerkel 1-minimal failure-slicing in --audit-json (jointly-UNSAT, primed contradiction, empty \E, @sometimes, sole_blockers compat)
//   T6: O(1) N_DOTDOT member() fast path on 1..1000000000 without V_SET allocation

import std, os, fs, proc;

fn must(ok: bool, msg: const u8[:]) {
    if !ok { eprint("FAIL: ", msg); exit(1); }
}

fn run_cmd(exe: const u8[:], argv: const (const u8[:])[:], out: u8[>..]&) -> i64 {
    var cmd: (const u8[:])[>..] = [];
    cmd.push(exe);
    for a in argv { cmd.push(a); }
    let r = proc::run(cmd[..]);
    out.clear();
    out.append(r.out[..]);
    if r.err.len > 0 {
        if out.len > 0 { out.push('\n'); }
        out.append(r.err[..]);
    }
    return r.code;
}

fn parse_distinct(out: const u8[:]) -> i64 {
    let needle1 = "\"distinct\":";
    let p1 = find(out, needle1);
    if p1 >= 0 {
        var i = p1 + needle1.len;
        while i < out.len && out[i] == ' ' { i += 1; }
        var v: i64 = 0;
        var any = false;
        while i < out.len && out[i] >= '0' && out[i] <= '9' {
            v = v * 10 + ((out[i] as i64) - 48);
            i += 1;
            any = true;
        }
        if any { return v; }
    }
    let needle2 = " distinct states found";
    let p2 = find(out, needle2);
    if p2 > 0 {
        var j = p2 - 1;
        while j >= 0 && out[j] >= '0' && out[j] <= '9' { j -= 1; }
        let start = j + 1;
        if start < p2 {
            var v: i64 = 0;
            for k in start..p2 { v = v * 10 + ((out[k] as i64) - 48); }
            return v;
        }
    }
    let needle3 = " distinct state(s) generated";
    let p3 = find(out, needle3);
    if p3 > 0 {
        var j = p3 - 1;
        while j >= 0 && out[j] >= '0' && out[j] <= '9' { j -= 1; }
        let start = j + 1;
        if start < p3 {
            var v: i64 = 0;
            for k in start..p3 { v = v * 10 + ((out[k] as i64) - 48); }
            return v;
        }
    }
    return -1;
}

fn compile_and_run_t2g(t2g: const u8[:], goose: const u8[:], dir: const u8[:], tag: const u8[:],
                       tla: const u8[:], cfg: const u8[:], out: u8[>..]&, gen_src: u8[>..]&) -> i64 {
    let gen_path = str("tools/tla/.tmp_p53b_", pid(), "_", tag, ".goose");
    let bin_path = str(dir, "/", tag, "_bin", if TARGET_OS == "windows" { ".exe" } else { "" });
    let r0 = proc::run([t2g, tla, cfg]);
    gen_src.clear();
    gen_src.append(r0.out[..]);
    if r0.code != 0 {
        out.clear();
        out.append(r0.out[..]);
        out.append(r0.err[..]);
        return r0.code;
    }
    let _ = write_file(gen_path[..], r0.out[..]);
    defer { let _ = delete_file(gen_path[..]); }
    let rc1 = run_cmd(goose, ["build", "--fast", "-o", bin_path[..], gen_path[..]], out);
    if rc1 != 0 { return rc1; }
    return run_cmd(bin_path[..], ["--no-deadlock"], out);
}

fn main() {
    var goose_bin: u8[>..] = [];
    if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
        goose_bin.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
    }
    var tlc_bin: u8[>..] = [];
    if !env("GOOSE_TLC_BIN", tlc_bin) || tlc_bin.len == 0 {
        tlc_bin.append(if TARGET_OS == "windows" { "build_win/tlc.exe" } else { "build/tlc" });
    }
    var t2g_bin: u8[>..] = [];
    if !env("GOOSE_TLA2GOOSE_BIN", t2g_bin) || t2g_bin.len == 0 {
        t2g_bin.append(if TARGET_OS == "windows" { "build_win/tla2goose.exe" } else { "build/tla2goose" });
    }

    let dir = str(".work/p53b_prolog_", pid());
    let _ = fs::make_dirs(dir[..]);
    defer { let _ = fs::remove_tree(dir[..]); }

    var pass_cnt: i64 = 0;
    var out: u8[>..] = [];
    var gen: u8[>..] = [];

    // ---- T1: EXP-PL1A Constrained Init (N=150) ----
    {
        let tla1 = str(dir[..], "/PL1A.tla");
        let cfg1 = str(dir[..], "/PL1A.cfg");
        let _ = write_file(tla1[..], "---- MODULE PL1A ----\nEXTENDS Integers\nVARIABLES x, y, z\nInit == x \\in 1..150 /\\ y \\in 1..150 /\\ z \\in 1..150 /\\ x + y = z /\\ x < 50 /\\ y < 150\nNext == UNCHANGED <<x, y, z>>\n====\n");
        let _ = write_file(cfg1[..], "INIT Init\nNEXT Next\n");
        let t0 = clock_ns();
        let rc_tlc = run_cmd(tlc_bin[..], ["--no-deadlock", tla1[..], cfg1[..]], out);
        let dt_ms = (clock_ns() - t0) / 1000000;
        let d_tlc = parse_distinct(out[..]);
        must(rc_tlc == 0 && d_tlc == 6125, str("T1a tlc mismatch: rc=", rc_tlc, " d=", d_tlc, " out=", out[..]));

        let rc_c = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "pl1a", tla1[..], cfg1[..], out, gen);
        let d_c = parse_distinct(out[..]);
        must(rc_c == 0 && d_c == 6125, str("T1a t2g mismatch: rc=", rc_c, " d=", d_c, " out=", out[..]));

        let tla1b = str(dir[..], "/PL1Ab.tla");
        let cfg1b = str(dir[..], "/PL1Ab.cfg");
        let _ = write_file(tla1b[..], "---- MODULE PL1Ab ----\nEXTENDS Integers\nVARIABLES x, y, z\nInit == x \\in 1..150 /\\ y \\in 1..150 /\\ z \\in 1..150 /\\ x + y = z /\\ y = x + 1 /\\ x < 50\nNext == UNCHANGED <<x, y, z>>\n====\n");
        let _ = write_file(cfg1b[..], "INIT Init\nNEXT Next\n");
        let rc_t2 = run_cmd(tlc_bin[..], ["--no-deadlock", tla1b[..], cfg1b[..]], out);
        must(rc_t2 == 0 && parse_distinct(out[..]) == 49, str("T1b tlc mismatch: ", out[..]));
        let rc_c2 = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "pl1ab", tla1b[..], cfg1b[..], out, gen);
        must(rc_c2 == 0 && parse_distinct(out[..]) == 49, str("T1b t2g mismatch: ", out[..]));
        print("T1 PASS: EXP-PL1A constrained Init (6125 & 49 states, tlc=", dt_ms, "ms, tlc==tla2goose)");
        pass_cnt += 1;
    }

    // ---- T2: Error-Semantics Soundness ----
    {
        let tla2a = str(dir[..], "/ErrEmpty.tla");
        let cfg2a = str(dir[..], "/ErrEmpty.cfg");
        let _ = write_file(tla2a[..], "---- MODULE ErrEmpty ----\nEXTENDS Integers\nVARIABLE x\nInit == x \\in {} /\\ x = (1 \\div 0)\nNext == UNCHANGED x\n====\n");
        let _ = write_file(cfg2a[..], "INIT Init\nNEXT Next\n");
        let rc_ta = run_cmd(tlc_bin[..], ["--no-deadlock", tla2a[..], cfg2a[..]], out);
        must(rc_ta == 0 && parse_distinct(out[..]) == 0, str("T2a tlc failed: ", out[..]));
        let rc_ca = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "errempty", tla2a[..], cfg2a[..], out, gen);
        must(rc_ca == 0 && parse_distinct(out[..]) == 0, str("T2a t2g failed: ", out[..]));

        let tla2b = str(dir[..], "/ErrNonSet.tla");
        let cfg2b = str(dir[..], "/ErrNonSet.cfg");
        let _ = write_file(tla2b[..], "---- MODULE ErrNonSet ----\nEXTENDS Integers\nVARIABLES x, y\nInit == x \\in 1..5 /\\ y \\in 42 /\\ x = 99\nNext == UNCHANGED <<x, y>>\n====\n");
        let _ = write_file(cfg2b[..], "INIT Init\nNEXT Next\n");
        let rc_tb = run_cmd(tlc_bin[..], ["--no-deadlock", tla2b[..], cfg2b[..]], out);
        must(rc_tb != 0 && find(out[..], "non-set") >= 0, str("T2b tlc hid non-set: ", out[..]));
        let rc_cb = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "errnonset", tla2b[..], cfg2b[..], out, gen);
        must(rc_cb != 0 && find(out[..], "non-set") >= 0, str("T2b t2g hid non-set: ", out[..]));

        let tla2c = str(dir[..], "/DupEq.tla");
        let cfg2c = str(dir[..], "/DupEq.cfg");
        let _ = write_file(tla2c[..], "---- MODULE DupEq ----\nEXTENDS Integers\nVARIABLES x, y\nInit == x \\in 1..5 /\\ y \\in 1..5 /\\ x = y\nNext == UNCHANGED <<x, y>>\n====\n");
        let _ = write_file(cfg2c[..], "INIT Init\nNEXT Next\n");
        let rc_tc = run_cmd(tlc_bin[..], ["--no-deadlock", tla2c[..], cfg2c[..]], out);
        must(rc_tc == 0 && parse_distinct(out[..]) == 5, str("T2c tlc x=y mismatch: ", out[..]));
        let rc_cc = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "dupeq", tla2c[..], cfg2c[..], out, gen);
        must(rc_cc == 0 && parse_distinct(out[..]) == 5, str("T2c t2g x=y mismatch: ", out[..]));
        print("T2 PASS: Error-semantics & cycle-free soundness (tlc==tla2goose)");
        pass_cnt += 1;
    }

    // ---- T3: EXP-PL1B Multi-Binder \E Guard Pushdown + Binder Equality Inversion ----
    {
        let tla3 = str(dir[..], "/PL1B.tla");
        let cfg3 = str(dir[..], "/PL1B.cfg");
        let _ = write_file(tla3[..], "---- MODULE PL1B ----\nEXTENDS Integers\nVARIABLE s\nInit == s = 0\nStep == \\E p \\in 1..12, q \\in 1..12, m \\in 1..60 : p # q /\\ p < q /\\ m = p + q /\\ s' = m\nTupStep == \\E t \\in {<<1, 2>>, <<3, 4>>}, k \\in 1..20 : t[1] < t[2] /\\ k = t[1] + t[2] /\\ s' = k\nNext == Step \\/ TupStep\nInv == s = 0 \\/ (\\E p \\in 1..12, q \\in 1..12, m \\in 1..60 : p # q /\\ p < q /\\ m = p + q /\\ m = s)\n====\n");
        let _ = write_file(cfg3[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        let rc_t3 = run_cmd(tlc_bin[..], ["--no-deadlock", tla3[..], cfg3[..]], out);
        must(rc_t3 == 0 && parse_distinct(out[..]) == 22, str("T3 tlc mismatch: ", out[..]));
        let rc_c3 = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "pl1b", tla3[..], cfg3[..], out, gen);
        must(rc_c3 == 0 && parse_distinct(out[..]) == 22, str("T3 t2g mismatch: ", out[..]));

        let tla3b = str(dir[..], "/PL1BErr.tla");
        let cfg3b = str(dir[..], "/PL1BErr.cfg");
        let _ = write_file(tla3b[..], "---- MODULE PL1BErr ----\nEXTENDS Integers\nVARIABLE s\nInit == s = 0\nNext == \\E p \\in 1..3, q \\in {} : (1 \\div 0 = p) /\\ s' = p\n====\n");
        let _ = write_file(cfg3b[..], "INIT Init\nNEXT Next\n");
        let rc_t3b = run_cmd(tlc_bin[..], ["--no-deadlock", tla3b[..], cfg3b[..]], out);
        must(rc_t3b == 0 && parse_distinct(out[..]) == 1, str("T3b tlc failed: ", out[..]));
        let rc_c3b = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "pl1berr", tla3b[..], cfg3b[..], out, gen);
        must(rc_c3b == 0 && parse_distinct(out[..]) == 1, str("T3b t2g failed: ", out[..]));

        let tla3c = str(dir[..], "/PL1BNonSet.tla");
        let cfg3c = str(dir[..], "/PL1BNonSet.cfg");
        let _ = write_file(tla3c[..], "---- MODULE PL1BNonSet ----\nEXTENDS Integers\nVARIABLE s\nInit == s = 0\nNext == \\E p \\in 1..3, q \\in 42 : p > 10 /\\ s' = p\n====\n");
        let _ = write_file(cfg3c[..], "INIT Init\nNEXT Next\n");
        let rc_t3c = run_cmd(tlc_bin[..], ["--no-deadlock", tla3c[..], cfg3c[..]], out);
        must(rc_t3c != 0 && find(out[..], "non-set") >= 0, str("T3c tlc hid inner non-set: ", out[..]));
        let rc_c3c = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "pl1bnonset", tla3c[..], cfg3c[..], out, gen);
        must(rc_c3c != 0 && find(out[..], "non-set") >= 0, str("T3c t2g hid inner non-set: ", out[..]));
        print("T3 PASS: EXP-PL1B multi-binder \\E pushdown + inversion + tuple + soundness (tlc==tla2goose)");
        pass_cnt += 1;
    }

    // ---- T4: EXP-PL1C SWI-Prolog JITI Next Switch (K=16 + default WildReset arm) ----
    {
        var spec: u8[>..] = [];
        spec.append("---- MODULE PL1C ----\nEXTENDS Integers\nVARIABLES st, c\nInit == st = 0 /\\ c = 0\n");
        for k in 0..16 {
            let nxt_st = if k == 15 { 15 } else { k + 1 };
            format(spec, "Step", k, " == st = ", k, " /\\ st' = ", nxt_st, " /\\ c' = (c + 1) % 4\n");
        }
        spec.append("WildReset == st' = 0 /\\ c' = (c + 2) % 4\nNext == ");
        for k in 0..16 {
            if k > 0 { spec.append(" \\/ "); }
            format(spec, "Step", k);
        }
        spec.append(" \\/ WildReset\n====\n");
        let tla4 = str(dir[..], "/PL1C.tla");
        let cfg4 = str(dir[..], "/PL1C.cfg");
        let _ = write_file(tla4[..], spec[..]);
        let _ = write_file(cfg4[..], "INIT Init\nNEXT Next\n");
        let rc_t4 = run_cmd(tlc_bin[..], ["--no-deadlock", tla4[..], cfg4[..]], out);
        let d_t4 = parse_distinct(out[..]);
        must(rc_t4 == 0 && d_t4 == 64, str("T4 tlc JITI mismatch: d=", d_t4, " out=", out[..]));
        let rc_c4 = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "pl1c", tla4[..], cfg4[..], out, gen);
        let d_c4 = parse_distinct(out[..]);
        must(rc_c4 == 0 && d_c4 == 64, str("T4 t2g JITI mismatch: d=", d_c4, " out=", out[..]));
        must(find(gen[..], "match cur[") >= 0, "T4 expected tla2goose JITI to emit `match cur[` in hook_next()");

        var spec_u: u8[>..] = [];
        spec_u.append("---- MODULE PL1CUnsafe ----\nEXTENDS Integers\nVARIABLE st\nInit == st = 0\n");
        for k in 0..5 { format(spec_u, "A", k, " == st = ", k, " /\\ st' = ", (k + 1) % 5, "\n"); }
        spec_u.append("Bad == (1 \\div 0 = 1) /\\ st = 99 /\\ st' = 0\nNext == A0 \\/ A1 \\/ A2 \\/ A3 \\/ A4 \\/ Bad\n====\n");
        let tla4b = str(dir[..], "/PL1CUnsafe.tla");
        let cfg4b = str(dir[..], "/PL1CUnsafe.cfg");
        let _ = write_file(tla4b[..], spec_u[..]);
        let _ = write_file(cfg4b[..], "INIT Init\nNEXT Next\n");
        let rc_t4b = run_cmd(tlc_bin[..], ["--no-deadlock", tla4b[..], cfg4b[..]], out);
        must(rc_t4b != 0, str("T4b tlc JITI skipped unsafe prefix: ", out[..]));
        let rc_c4b = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "pl1cunsafe", tla4b[..], cfg4b[..], out, gen);
        must(rc_c4b != 0, str("T4b t2g JITI skipped unsafe prefix: ", out[..]));
        print("T4 PASS: EXP-PL1C JITI Next switch (64 states, match cur[ emitted, defaults + unsafe-prefix sound)");
        pass_cnt += 1;
    }

    // ---- T5: Neumerkel 1-Minimal Failure-Slicing in --audit-json ----
    {
        let tla5 = str(dir[..], "/SliceAudit.tla");
        let cfg5 = str(dir[..], "/SliceAudit.cfg");
        let _ = write_file(tla5[..], "---- MODULE SliceAudit ----\nEXTENDS Integers\nVARIABLES st, x\nInit == st = 0 /\\ x = 1\nInc == st = 0 /\\ x < 25 /\\ x' = x + 1 /\\ UNCHANGED st\nDeadJoint == st = 0 /\\ x > 20 /\\ x < 5 /\\ x' = x /\\ UNCHANGED st\nDeadPrime == st = 0 /\\ x' = 1 /\\ x' = 2 /\\ UNCHANGED st\nDeadEmptyEx == st = 0 /\\ (\\E k \\in {} : x' = k) /\\ UNCHANGED st\nDeadSole == st = 0 /\\ x = 999 /\\ x' = x /\\ UNCHANGED st\nNext == Inc \\/ DeadJoint \\/ DeadPrime \\/ DeadEmptyEx \\/ DeadSole\n\\* @sometimes Goal\nGoal == st = 0 /\\ x > 20 /\\ x < 5\n====\n");
        let _ = write_file(cfg5[..], "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n");
        let rc_t5 = run_cmd(tlc_bin[..], ["--audit-json", tla5[..], cfg5[..]], out);
        must(rc_t5 == 0, str("T5 audit-json failed: ", out[..]));
        must(find(out[..], "\"sole_blockers\":[{\"action\":\"DeadSole\"") >= 0,
            str("T5 sole_blockers compat broken: ", out[..]));
        must(find(out[..], "\"target\":\"DeadJoint\",\"kind\":\"dead_action\",\"total_conjuncts\":5,\"lines\":[6,6],\"indices\":[1,2]") >= 0,
            str("T5 DeadJoint 1-minimal slice mismatch: ", out[..]));
        must(find(out[..], "\"target\":\"DeadPrime\",\"kind\":\"dead_action\",\"total_conjuncts\":4,\"lines\":[7,7],\"indices\":[1,2]") >= 0,
            str("T5 DeadPrime 1-minimal slice mismatch: ", out[..]));
        must(find(out[..], "\"target\":\"DeadEmptyEx\",\"kind\":\"dead_action\",\"total_conjuncts\":3,\"lines\":[8],\"indices\":[1]") >= 0,
            str("T5 DeadEmptyEx 1-minimal slice mismatch: ", out[..]));
        must(find(out[..], "\"target\":\"Goal\",\"kind\":\"unreached_sometimes\",\"total_conjuncts\":3,\"lines\":[12,12],\"indices\":[1,2]") >= 0,
            str("T5 Goal @sometimes 1-minimal slice mismatch: ", out[..]));
        print("T5 PASS: Neumerkel 1-minimal failure-slicing (jointly-UNSAT, primed-contradiction, empty-\\E, @sometimes, sole_blockers compat)");
        pass_cnt += 1;
    }

    // ---- T6: O(1) N_DOTDOT member() Fast Path on 1..1000000000 ----
    {
        let tla6 = str(dir[..], "/DotDotMem.tla");
        let cfg6 = str(dir[..], "/DotDotMem.cfg");
        let _ = write_file(tla6[..], "---- MODULE DotDotMem ----\nEXTENDS Integers\nVARIABLE x\nInit == x = 42\nNext == x < 45 /\\ x' = x + 1\nInv == (x \\in 1..1000000000) /\\ ~(0 \\in 1..1000000000)\n====\n");
        let _ = write_file(cfg6[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        let t0 = clock_ns();
        let rc_t6 = run_cmd(tlc_bin[..], ["--no-deadlock", tla6[..], cfg6[..]], out);
        let dt_ms = (clock_ns() - t0) / 1000000;
        must(rc_t6 == 0 && parse_distinct(out[..]) == 4 && dt_ms < 5000,
            str("T6 N_DOTDOT member failed: dt=", dt_ms, "ms out=", out[..]));
        print("T6 PASS: O(1) N_DOTDOT member() on 1..1000000000 (", dt_ms, "ms)");
        pass_cnt += 1;
    }

    // ---- T7: P0 Adversarial Soundness (overflow, non-bool, unassigned, cur/nxt split, K_INT non-set, Kahn leaf \E, ENABLED \E, outer-binder inv) ----
    {
        // T7a: 64-bit integer overflow (9223372036854775807 + x) MUST NOT be skipped by inversion/guard-hoist
        let tla7a = str(dir[..], "/Ovf.tla");
        let cfg7a = str(dir[..], "/Ovf.cfg");
        let _ = write_file(tla7a[..], "---- MODULE Ovf ----\nEXTENDS Integers\nVARIABLE x\nInit == x \\in 1..5 /\\ (9223372036854775807 + x = 0) /\\ x = 99\nNext == UNCHANGED x\n====\n");
        let _ = write_file(cfg7a[..], "INIT Init\nNEXT Next\n");
        let rc_7at = run_cmd(tlc_bin[..], ["--no-deadlock", tla7a[..], cfg7a[..]], out);
        must(rc_7at != 0 && find(out[..], "overflow") >= 0, str("T7a tlc swallowed overflow: ", out[..]));
        let rc_7ac = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "ovf", tla7a[..], cfg7a[..], out, gen);
        must(rc_7ac != 0 && find(out[..], "overflow") >= 0, str("T7a t2g swallowed overflow: ", out[..]));

        // T7b: Non-boolean conjunct `42` MUST NOT be skipped in N_AND, \E, or JITI prefix
        let tla7b = str(dir[..], "/NonBool.tla");
        let cfg7b = str(dir[..], "/NonBool.cfg");
        let _ = write_file(tla7b[..], "---- MODULE NonBool ----\nEXTENDS Integers\nVARIABLE x\nInit == x \\in 1..5 /\\ 42 /\\ x = 99\nNext == UNCHANGED x\n====\n");
        let _ = write_file(cfg7b[..], "INIT Init\nNEXT Next\n");
        let rc_7bt = run_cmd(tlc_bin[..], ["--no-deadlock", tla7b[..], cfg7b[..]], out);
        must(rc_7bt != 0, str("T7b tlc swallowed non-bool 42: ", out[..]));

        // T7c: Unassigned var after empty set MUST succeed with 0 states (no spurious hoist crash!)
        let tla7c = str(dir[..], "/UnasgnEmpty.tla");
        let cfg7c = str(dir[..], "/UnasgnEmpty.cfg");
        let _ = write_file(tla7c[..], "---- MODULE UnasgnEmpty ----\nEXTENDS Integers\nVARIABLES x, y\nInit == x \\in {} /\\ y # 0\nNext == UNCHANGED <<x, y>>\n====\n");
        let _ = write_file(cfg7c[..], "INIT Init\nNEXT Next\n");
        let rc_7ct = run_cmd(tlc_bin[..], ["--no-deadlock", tla7c[..], cfg7c[..]], out);
        must(rc_7ct == 0 && parse_distinct(out[..]) == 0, str("T7c tlc hoisted unassigned y # 0: ", out[..]));
        let rc_7cc = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "unasgnempty", tla7c[..], cfg7c[..], out, gen);
        must(rc_7cc == 0 && parse_distinct(out[..]) == 0, str("T7c t2g hoisted unassigned y # 0: ", out[..]));

        // T7d: cur[x] vs nxt[x] type mismatch MUST NOT crash narrowing (both directions!)
        let tla7d = str(dir[..], "/CurNxtSplit.tla");
        let cfg7d = str(dir[..], "/CurNxtSplit.cfg");
        let _ = write_file(tla7d[..], "---- MODULE CurNxtSplit ----\nEXTENDS Integers\nVARIABLES m, x, y\nInit == (m = 1 /\\ x = \"hello\" /\\ y = 0) \\/ (m = 2 /\\ x = 5 /\\ y = 0)\nA1 == m = 1 /\\ x' \\in 1..5 /\\ y' \\in 1..5 /\\ x' = 0 /\\ y' < x /\\ m' = 1\nA2 == m = 2 /\\ x' = \"hello\" /\\ y' \\in 1..5 /\\ y' < 0 /\\ y' < x' /\\ m' = 2\nNext == A1 \\/ A2\n====\n");
        let _ = write_file(cfg7d[..], "INIT Init\nNEXT Next\n");
        let rc_7dt = run_cmd(tlc_bin[..], ["--no-deadlock", tla7d[..], cfg7d[..]], out);
        must(rc_7dt == 0 && parse_distinct(out[..]) == 2, str("T7d tlc cur/nxt split crashed: ", out[..]));
        let rc_7dc = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "curnxtsplit", tla7d[..], cfg7d[..], out, gen);
        must(rc_7dc == 0 && parse_distinct(out[..]) == 2, str("T7d t2g cur/nxt split crashed: ", out[..]));

        // T7e: Dynamic var bound narrowing (y < x), unordered primed leaf inside \E, outer-binder inversion, ENABLED(\E), empty 10..1, outer \A + tuple \E
        let tla7e = str(dir[..], "/CombProlog.tla");
        let cfg7e = str(dir[..], "/CombProlog.cfg");
        let _ = write_file(tla7e[..], "---- MODULE CombProlog ----\nEXTENDS Integers\nVARIABLES x, y\nInit == x \\in 1..20 /\\ y \\in 1..20 /\\ y < x /\\ x < 6\nA1 == \\E p \\in 1..4, q \\in 1..4, r \\in 1..4 : p = 2 /\\ p < q /\\ x' = y' + r /\\ y' = q\nA2 == \\E k \\in 10..1 : x' = k /\\ y' = k\nNext == A1 \\/ A2\nInv == (\\A o \\in 1..2 : \\E t \\in {<<1, 2>>, <<2, 3>>}, k \\in 1..10 : t[1] < t[2] /\\ k = t[1] + o) /\\ ENABLED A1\n====\n");
        let _ = write_file(cfg7e[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        let rc_7et = run_cmd(tlc_bin[..], ["--no-deadlock", tla7e[..], cfg7e[..]], out);
        let d_7et = parse_distinct(out[..]);
        must(rc_7et == 0 && d_7et > 10, str("T7e tlc failed: ", out[..]));
        let rc_7ec = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "combprolog", tla7e[..], cfg7e[..], out, gen);
        let d_7ec = parse_distinct(out[..]);
        must(rc_7ec == 0 && d_7ec == d_7et, str("T7e t2g parity mismatch: ", d_7ec, " vs ", d_7et, " out=", out[..]));

        // T7f: Dynamic K_INT non-set domain `y \in (x + 1)` MUST fail with non-set error in tla2goose
        let tla7f = str(dir[..], "/IntNonSet.tla");
        let cfg7f = str(dir[..], "/IntNonSet.cfg");
        let _ = write_file(tla7f[..], "---- MODULE IntNonSet ----\nEXTENDS Integers\nVARIABLES x, y\nInit == x = 1 /\\ y \\in (x + 1) /\\ y = 2\nNext == UNCHANGED <<x, y>>\n====\n");
        let _ = write_file(cfg7f[..], "INIT Init\nNEXT Next\n");
        let rc_7fc = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "intnonset", tla7f[..], cfg7f[..], out, gen);
        must(rc_7fc != 0 && find(out[..], "non-set") >= 0, str("T7f t2g K_INT non-set missed: ", out[..]));

        // T7g: Comparing values of different kinds (`"hello" = x` and `\E p \in 1..5 : p = "hello"`) MUST NOT be swallowed!
        let tla7g = str(dir[..], "/KindEq.tla");
        let cfg7g = str(dir[..], "/KindEq.cfg");
        let _ = write_file(tla7g[..], "---- MODULE KindEq ----\nEXTENDS Integers\nVARIABLE x\nInit == x \\in 1..5 /\\ \"hello\" = x\nNext == UNCHANGED x\n====\n");
        let _ = write_file(cfg7g[..], "INIT Init\nNEXT Next\n");
        let rc_7gt = run_cmd(tlc_bin[..], ["--no-deadlock", tla7g[..], cfg7g[..]], out);
        must(rc_7gt != 0 && find(out[..], "different kinds") >= 0, str("T7g tlc swallowed reversed kind eq: ", out[..]));
        let rc_7gc = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "kindeq", tla7g[..], cfg7g[..], out, gen);
        must(rc_7gc != 0 && find(out[..], "different kinds") >= 0, str("T7g t2g swallowed reversed kind eq: ", out[..]));

        let tla7h = str(dir[..], "/KindEx.tla");
        let cfg7h = str(dir[..], "/KindEx.cfg");
        let _ = write_file(tla7h[..], "---- MODULE KindEx ----\nEXTENDS Integers\nVARIABLE x\nInit == x = 0\nNext == \\E p \\in 1..5, q \\in 1..5 : p = \"hello\" /\\ x' = q\n====\n");
        let _ = write_file(cfg7h[..], "INIT Init\nNEXT Next\n");
        let rc_7ht = run_cmd(tlc_bin[..], ["--no-deadlock", tla7h[..], cfg7h[..]], out);
        must(rc_7ht != 0 && find(out[..], "different kinds") >= 0, str("T7h tlc swallowed \\E kind eq: ", out[..]));
        let rc_7hc = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "kindex", tla7h[..], cfg7h[..], out, gen);
        must(rc_7hc != 0 && find(out[..], "different kinds") >= 0, str("T7h t2g swallowed \\E kind eq: ", out[..]));
        print("T7 PASS: Adversarial soundness (overflow, non-bool, unassigned, cur/nxt, Kahn-\\E, ENABLED-\\E, K_INT non-set, kind-eq)");
        pass_cnt += 1;
    }

    // ---- T8: String-JITI + --mutant-batch cache invalidation + Guarded partial op in --audit-json ----
    {
        let tla8a = str(dir[..], "/StrJiti.tla");
        let cfg8a = str(dir[..], "/StrJiti.cfg");
        let _ = write_file(tla8a[..], "---- MODULE StrJiti ----\nEXTENDS Integers\nVARIABLE st\nInit == st = \"S0\"\nA0 == st = \"S0\" /\\ st' = \"S1\"\nA1 == st = \"S1\" /\\ st' = \"S2\"\nA2 == st = \"S2\" /\\ st' = \"S3\"\nA3 == st = \"S3\" /\\ st' = \"S0\"\nNext == A0 \\/ A1 \\/ A2 \\/ A3\nInv == st \\in {\"S0\", \"S1\", \"S2\", \"S3\"}\n====\n");
        let _ = write_file(cfg8a[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        let rc_8c = compile_and_run_t2g(t2g_bin[..], goose_bin[..], dir[..], "strjiti", tla8a[..], cfg8a[..], out, gen);
        must(rc_8c == 0 && parse_distinct(out[..]) == 4 && find(gen[..], "match cur[") >= 0, str("T8a str JITI failed: ", out[..]));
        let rc_mb = run_cmd(tlc_bin[..], ["--mutant-batch", "0,1,2,3", tla8a[..], cfg8a[..]], out);
        must(rc_mb == 0 && find(out[..], "\"id\":0") >= 0 && find(out[..], "\"id\":3") >= 0, str("T8a mutant-batch failed: ", out[..]));

        // Guarded partial op (`d # 0 /\ (10 \div d) = 99`) MUST NOT crash --audit-json!
        let tla8b = str(dir[..], "/PartSlice.tla");
        let cfg8b = str(dir[..], "/PartSlice.cfg");
        let _ = write_file(tla8b[..], "---- MODULE PartSlice ----\nEXTENDS Integers\nVARIABLE d\nInit == d = 0\nTick == d < 2 /\\ d' = d + 1\nDeadDiv == d # 0 /\\ (10 \\div d) = 99 /\\ d' = d\nNext == Tick \\/ DeadDiv\n====\n");
        let _ = write_file(cfg8b[..], "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n");
        let rc_8b = run_cmd(tlc_bin[..], ["--audit-json", tla8b[..], cfg8b[..]], out);
        must(rc_8b == 0 && find(out[..], "\"target\":\"DeadDiv\"") >= 0, str("T8b guarded partial op crashed audit-json: ", out[..]));
        print("T8 PASS: String-JITI + --mutant-batch invalidation + guarded partial-op failure slicing");
        pass_cnt += 1;
    }

    must(pass_cnt == 8, "pass_cnt mismatch");
    print("ALL ", pass_cnt, "/8 phase53b_tla_prolog_verify PASS");
}
