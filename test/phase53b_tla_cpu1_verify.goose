// Stage 53B-TLA-CPU1 Verification Suite:
//   1. `rt_mul` 31-bit fast path & signed/unsigned 64-bit / 32-bit overflow boundaries
//   2. `<=26b` L3-resident 1-bit CPU bitmap + Tier-2 `tla2goose` + single-thread FP zero-double-copy
//      + `--exact --workers 2` per-worker local exact dedup + 16-ahead `PREFETCHW` (`engine` & `live`)
//      + zero-copy interp `failing_invariant()` (plain + `ENABLED`)
//   3. True gap-preserving `-min` monotonic transposition (`tlaplus#854`, Hillel #8) vs ordinal rank compression
//   4. Endive auto-injection of surviving `mined_cands` into Z3 Sound Houdini (Hillel #9)

import std, os, fs, proc;
import gfork_tla;
import gfork_tla.endive;

fn write_spec(dir: const u8[:], name: const u8[:], tla: const u8[:], cfg: const u8[:]) -> u8[>..], u8[>..] {
    var tp: u8[>..] = [];
    var cp: u8[>..] = [];
    format(tp, dir, "/", name, ".tla");
    format(cp, dir, "/", name, ".cfg");
    assert(write_file(tp[..], tla));
    assert(write_file(cp[..], cfg));
    return tp, cp;
}

fn main() {
    let av = args();
    var goose_bin: u8[>..] = [];
    if av.len > 1 && av[1].len > 0 {
        goose_bin.append(av[1]);
    } else {
        resolve_goose_bin(goose_bin);
    }
    var td: u8[>..] = [];
    assert(temp_dir(td));
    var dir: u8[>..] = [];
    fs::join(dir, td[..], str("gfork_53b_tla_cpu1_", pid(), "_", clock_ns()));
    assert(make_dir(dir[..]));
    defer { let _ = fs::remove_tree(dir[..]); }

    // Copy TLA runtime siblings into `dir` for direct `vals.goose` unit tests & Tier-2 generated checkers.
    for rtf in ["vals.goose", "engine.goose", "live.goose"] {
        var rt_buf: u8[>..] = [];
        assert(read_file(str("tools/tla/", rtf)[..], rt_buf));
        assert(write_file(str(dir, "/", rtf)[..], rt_buf[..]));
    }

    let tlc_arg: const u8[:] = if av.len > 2 { av[2] } else { "" };
    let tools = gfork_tla::discover_tools(tlc_arg);
    assert(tools.tlc.len > 0 && tools.tla2goose.len > 0);
    var tlc_p: u8[>..] = [];
    var t2g_p: u8[>..] = [];
    tlc_p.append(tools.tlc[..]);
    if av.len > 3 && av[3].len > 0 { t2g_p.append(av[3]); } else { t2g_p.append(tools.tla2goose[..]); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // ---- Test 1: `rt_mul` 31-bit fast path & overflow boundaries ----
    {
        let rtmul_src = str(
            "import std;\nimport vals;\nfn main() {\n",
            "    let r0, ok0 = rt_mul(0, 0, false); assert(ok0 && r0 == 0);\n",
            "    let r1, ok1 = rt_mul(12345, -6789, false); assert(ok1 && r1 == -83810205);\n",
            "    let r2, ok2 = rt_mul(-2147483648, -2147483648, false); assert(ok2 && r2 == 4611686018427387904);\n",
            "    let _, ok3 = rt_mul(-2147483648, -2147483648, true); assert(!ok3);\n",
            "    let r4, ok4 = rt_mul(2147483647, 2147483647, false); assert(ok4 && r4 == 4611686014132420609);\n",
            "    let r5, ok5 = rt_mul(-2147483648, 2147483647, false); assert(ok5 && r5 == -4611686016279904256);\n",
            "    let r6, ok6 = rt_mul(2147483648, 2147483648, false); assert(ok6 && r6 == 4611686018427387904);\n",
            "    let _, ok7 = rt_mul(3037000500, 3037000500, false); assert(!ok7);\n",
            "    let _, ok8 = rt_mul(TLA_I64_MIN, -1, false); assert(!ok8);\n",
            "    let _, ok9 = rt_mul(TLA_I64_MAX, 2, false); assert(!ok9);\n",
            "    let r10, ok10 = rt_mul(TLA_I64_MIN, 0, false); assert(ok10 && r10 == 0);\n",
            "    let r11, ok11 = rt_mul(2147483647, 1, true); assert(ok11 && r11 == 2147483647);\n",
            "    let _, ok12 = rt_mul(2147483647, 2, true); assert(!ok12);\n",
            "}\n"
        );
        let rtmul_p = str(dir, "/rtmul_test.goose");
        assert(write_file(rtmul_p[..], rtmul_src[..]));
        out.clear(); err.clear();
        let av_rm: (const u8[:])[3] = [goose_bin[..], "run", rtmul_p[..]];
        assert(proc::run_args(av_rm[..], out, err, "", "", 60000) == 0);
    }
    print("[53B-TLA-CPU1 1/4] rt_mul 31-bit fast path & 32/64-bit overflow boundaries PASS\n"); flush_stdout();

    // ---- Test 2: <=26b 1-bit CPU bitmap, zero-double-copy FP, --exact --workers 2 local dedup, PREFETCHW & zero-copy interp inv ----
    {
        // 2a. 64*70 = 4,480 states (> 4096 batch threshold -> exercises 16-ahead PREFETCHW, zero-double-copy FP,
        //     --exact --workers 2 per-worker local dedup, AND Tier-2 <=26b 1-bit CPU bitmap!).
        let tla_grid = str(
            "---- MODULE Grid4480 ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x, y\n",
            "Init == x = 0 /\\ y = 0\n",
            "Next == (x < 63 /\\ x' = x + 1 /\\ y' = y)\n",
            "     \\/ (y < 69 /\\ x' = x /\\ y' = y + 1)\n",
            "     \\/ (x > 0 /\\ x' = x - 1 /\\ y' = y)\n",
            "Inv == x >= 0 /\\ x <= 63 /\\ y >= 0 /\\ y <= 69\n",
            "LiveProp == <>(y = 69)\n",
            "Spec == Init /\\ [][Next]_<<x, y>> /\\ WF_<<x, y>>(x < 63 /\\ x' = x + 1 /\\ y' = y) /\\ WF_<<x, y>>(y < 69 /\\ x' = x /\\ y' = y + 1)\n",
            "====\n"
        );
        let cfg_grid = "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let tg, cg = write_spec(dir[..], "Grid4480", tla_grid[..], cfg_grid);

        // Interp single-thread FP (zero-double-copy + 16-ahead PREFETCHW + zero-copy failing_invariant):
        out.clear(); err.clear();
        assert(proc::run3(tlc_p[..], tg[..], cg[..], out, err) == 0);
        assert(find(out[..], "4480 distinct states") >= 0);

        // Interp `--exact --workers 2` (per-worker local exact dedup + drain PREFETCHW):
        out.clear(); err.clear();
        let av_ew: (const u8[:])[6] = [tlc_p[..], "--exact", "--workers", "2", tg[..], cg[..]];
        assert(proc::run_args(av_ew[..], out, err, "", "", 60000) == 0);
        assert(find(out[..], "4480 distinct states") >= 0);

        // Interp liveness (`live.goose` 16-ahead PREFETCHW write loop on tk/tv):
        let cfg_live = "SPECIFICATION Spec\nINVARIANT Inv\nPROPERTY LiveProp\nCHECK_DEADLOCK FALSE\n";
        var cgl: u8[>..] = [];
        format(cgl, dir, "/Grid4480_live.cfg");
        assert(write_file(cgl[..], cfg_live));
        out.clear(); err.clear();
        assert(proc::run3(tlc_p[..], tg[..], cgl[..], out, err) == 0);
        assert(find(out[..], "4480 distinct states") >= 0);

        // Tier-2 `tla2goose` generated checker (slot_bits <= 26 -> exercises <=26b 1-bit CPU bitmap!):
        var gen_src: u8[>..] = [];
        var gen_err: u8[>..] = [];
        let av_t2g: (const u8[:])[3] = [t2g_p[..], tg[..], cg[..]];
        assert(proc::run_args(av_t2g[..], gen_src, gen_err, "", "", 60000) == 0);
        var gen_g: u8[>..] = [];
        fs::join(gen_g, dir[..], "grid4480_chk.goose");
        assert(write_file(gen_g[..], gen_src[..]));
        // Single-threaded Tier-2 (hits <=26b 1-bit CPU bitmap!) + `--exact` + `--exact --workers 2`:
        out.clear(); err.clear();
        let av_r1: (const u8[:])[3] = [goose_bin[..], "run", gen_g[..]];
        assert(proc::run_args(av_r1[..], out, err, "", "", 60000) == 0);
        assert(find(out[..], "4480 distinct states") >= 0);
        out.clear(); err.clear();
        let av_r2: (const u8[:])[5] = [goose_bin[..], "run", gen_g[..], "--", "--exact"];
        assert(proc::run_args(av_r2[..], out, err, "", "", 60000) == 0);
        assert(find(out[..], "4480 distinct states") >= 0);
        out.clear(); err.clear();
        let av_r3: (const u8[:])[7] = [goose_bin[..], "run", gen_g[..], "--", "--exact", "--workers", "2"];
        assert(proc::run_args(av_r3[..], out, err, "", "", 60000) == 0);
        assert(find(out[..], "4480 distinct states") >= 0);

        // 2b. Zero-copy interp `failing_invariant()` with `ENABLED(...)` inside invariant (PASS + non-initial FAIL)!
        let tla_en = str(
            "---- MODULE EnInv ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Step == x < 3 /\\ x' = x + 1\n",
            "Next == Step \\/ (x = 3 /\\ x' = 0)\n",
            "Inv == ENABLED(Next)\n",
            "====\n"
        );
        let cfg_en = "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let ten, cen = write_spec(dir[..], "EnInv", tla_en[..], cfg_en);
        out.clear(); err.clear();
        assert(proc::run3(tlc_p[..], ten[..], cen[..], out, err) == 0);
        assert(find(out[..], "4 distinct states") >= 0);

        // Non-initial state (`x = 2`) where `ENABLED(Next)` becomes FALSE -> proves `nxt` (not `cur`) is evaluated!
        let tla_en_fail = str(
            "---- MODULE EnInvFail ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x < 2 /\\ x' = x + 1\n",
            "Inv == ENABLED(Next)\n",
            "====\n"
        );
        let tef, cef = write_spec(dir[..], "EnInvFail", tla_en_fail[..], cfg_en);
        out.clear(); err.clear();
        assert(proc::run3(tlc_p[..], tef[..], cef[..], out, err) == 12);

        // 2c. Direct unit harness exercising `mixed_radix_plan`, `cpu_bm_use_radix`, `cpu_bm` spill/backfill
        //     under `--por` (P0 #2 + P0 #3 regression guard), and planted invariant violation on `cpu_bm` path!
        let bm_harness = str(
            "import std;\nimport vals;\nimport engine;\n",
            "var mode: i64 = 0;\n",
            "fn hook_init() { nxt[0] = 0; nxt[1] = 0; emit(); }\n",
            "fn hook_next() {\n",
            "    if mode == 0 {\n",
            "        if cur[0] < 3 { nxt[0] = cur[0] + 1; nxt[1] = cur[1]; emit(); }\n",
            "        if cur[1] < 3 { nxt[0] = cur[0]; nxt[1] = cur[1] + 1; emit(); }\n",
            "        if cur[0] == 3 && cur[1] == 3 { nxt[0] = 4; nxt[1] = 0; emit(); }\n",
            "        if cur[0] == 4 { nxt[0] = 0; nxt[1] = 0; emit(); }\n",
            "    } else {\n",
            "        if cur[0] < 5 { nxt[0] = cur[0] + 1; nxt[1] = cur[1]; emit(); }\n",
            "    }\n",
            "}\n",
            "fn hook_next_action(a: i64) {\n",
            "    if a == 0 { if cur[0] < 3 { nxt[0] = cur[0] + 1; nxt[1] = cur[1]; emit(); } else if cur[0] == 3 && cur[1] == 3 { nxt[0] = 4; nxt[1] = 0; emit(); } else if cur[0] == 4 && cur[1] == 0 { nxt[0] = 0; nxt[1] = 0; emit(); } }\n",
            "    else { if cur[0] == 4 && cur[1] == 0 { nxt[0] = 4; nxt[1] = 1; emit(); } else if cur[1] < 3 && cur[0] < 4 { nxt[0] = cur[0]; nxt[1] = cur[1] + 1; emit(); } }\n",
            "}\n",
            "fn hook_inv() -> i64 { if mode == 1 && chk[0] == 3 { return 0; } return -1; }\n",
            "fn hook_prop() -> i64 { return -1; }\n",
            "fn hook_constraint() -> bool { return true; }\n",
            "fn hook_action_constraint() -> bool { return true; }\n",
            "fn hook_view() -> u64 { return 0; }\n",
            "fn hook_sym_fp(st: i64[:]) -> u64 { let _ = st; return 0; }\n",
            "fn hook_alias(row: i64[:]) -> bool { let _ = row; return false; }\n",
            "fn hook_sbits() -> u64 { return 0; }\n",
            "fn hook_sbits_word(w: i64) -> u64 { let _ = w; return 0; }\n",
            "fn hook_apbits_word(w: i64) -> u64 { let _ = w; return 0; }\n",
            "fn hook_ebits() -> u64 { return 0; }\n",
            "fn hook_sometimes() -> u64 { return 0; }\n",
            "fn hook_postcondition() -> bool { return true; }\n",
            "fn hook_nvars() -> i64 { return 2; }\n",
            "fn hook_user_nvars() -> i64 { return 2; }\n",
            "fn hook_var_name(v: i64) -> const u8[:] { return if v == 0 { \"x\" } else { \"y\" }; }\n",
            "fn hook_var_value(v: i64, st: i64[:]) -> i64 { return mk_int(st[v]); }\n",
            "fn hook_rule_name(k: i64, i: i64) -> const u8[:] { let _ = k; let _ = i; return \"Inv\"; }\n",
            "fn hook_has_view_or_sym() -> bool { return false; }\n",
            "fn hook_nactions() -> i64 { return 2; }\n",
            "fn hook_action_name(a: i64) -> const u8[:] { return if a == 0 { \"A0\" } else { \"A1\" }; }\n",
            "fn hook_action_weight(a: i64) -> f64 { let _ = a; return 1.0; }\n",
            "fn hook_action_comp(a: i64) -> i64 { return a; }\n",
            "fn hook_comp_ample(c: i64) -> bool { return c == 0; }\n",
            "fn hook_ncomps() -> i64 { return 2; }\n",
            "fn main() {\n",
            "    v_false = intern(V_BOOL, 0, 0); v_true = intern(V_BOOL, 1, 0); v_empty = mk_set(tmp.len);\n",
            "    var st_out: i64[>..] = [];\n",
            "    let r_ok: i64[3] = [3, 5, 7];\n",
            "    assert(mixed_radix_plan(r_ok[..], 1024, st_out) == 105 && st_out.len == 3 && st_out[0] == 1 && st_out[1] == 3 && st_out[2] == 15);\n",
            "    let r_ovf: i64[2] = [10000, 10000];\n",
            "    assert(mixed_radix_plan(r_ovf[..], 1024, st_out) == 0);\n",
            "    let r_zero: i64[2] = [3, 0];\n",
            "    assert(mixed_radix_plan(r_zero[..], 1024, st_out) == 0);\n",
            "    nv = 2; cur.resize(2, 0); nxt.resize(2, -1); chk.resize(2, -1); inv_direct = true; trust_assigned = true; check_deadlock = false; output_format = 1; suppress_pass_verdict = true;\n",
            "    // Radix mode (`[4, 4]`, spills at `x == 4`) with `por_mode = true`: back-edge `(4,0)->(0,0)` MUST trigger C3\n",
            "    // proviso (requires `wseen` backfill!) so `(4,1)` is reached (`nstates == 9`, not `8`)!\n",
            "    mode = 0; por_mode = true; slot_bits.clear(); slot_bits.push(2); slot_bits.push(2);\n",
            "    slot_radices.clear(); slot_radices.push(4); slot_radices.push(4);\n",
            "    search(0);\n",
            "    assert(!cpu_bm_active && nstates == 9);\n",
            "    // Planted violation on active `cpu_bm` path (`mode = 1`, `chk[0] == 3` -> exit 12 captured via `batch_capture_exit`)!\n",
            "    reset_search_state(); batch_capture_exit = true; mode = 1; por_mode = false; slot_radices.clear();\n",
            "    slot_bits.clear(); slot_bits.push(4); slot_bits.push(4);\n",
            "    search(0);\n",
            "    assert(cpu_bm_active && batch_exit_code == 12);\n",
            "}\n"
        );
        let bm_p = str(dir, "/bm_harness.goose");
        assert(write_file(bm_p[..], bm_harness[..]));
        out.clear(); err.clear();
        let av_bmh: (const u8[:])[3] = [goose_bin[..], "run", bm_p[..]];
        let rc_bmh = proc::run_args(av_bmh[..], out, err, "", "", 60000);
        if rc_bmh != 0 { eprint("bm_harness rc=", rc_bmh, "\nout=", out, "\nerr=", err, "\n"); }
        assert(rc_bmh == 0);
    }
    print("[53B-TLA-CPU1 2/4] <=26b 1-bit CPU bitmap, zero-copy FP/inv, --exact --workers 2 & PREFETCHW PASS\n"); flush_stdout();

    // ---- Test 3: True gap-preserving `-min` monotonic transposition (`tlaplus#854`, Hillel #8) ----
    {
        // 3a. Infinite Lamport clock with bounded gap (`x - y < 2`, `x' = x + 1`):
        //     collapses to EXACTLY 5 finite orbits under `--symmetry-mode=monotonic` (`-min`)!
        let tla_mono = str(
            "---- MODULE LamportGap ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x, y\n",
            "Init == x = 0 /\\ y = 0\n",
            "Next == (x - y < 2 /\\ x' = x + 1 /\\ y' = y)\n",
            "     \\/ (y - x < 2 /\\ y' = y + 1 /\\ x' = x)\n",
            "Inv == x - y <= 2 /\\ y - x <= 2\n",
            "====\n"
        );
        let cfg_mono = "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let tm, cm = write_spec(dir[..], "LamportGap", tla_mono[..], cfg_mono);
        out.clear(); err.clear();
        assert(proc::run4(tlc_p[..], "--symmetry-mode=monotonic", tm[..], cm[..], out, err) == 0);
        assert(find(out[..], "5 distinct states") >= 0);

        // Under `--symmetry-mode=ordinal`, `+1` arithmetic MUST still be refused!
        let av_mo: (const u8[:])[5] = [tlc_p[..], "--symmetry-mode=ordinal", "--format=json", tm[..], cm[..]];
        let rmo = proc::run(av_mo[..]);
        assert(rmo.code == 2 && find(rmo.out[..], "tla/symmetry/unsound_mode") >= 0);

        // Planted violation (`x - y < 2` violated when `x - y = 2`) MUST be caught under `--symmetry-mode=monotonic`!
        let tla_mbug = str(
            "---- MODULE LamportBug ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x, y\n",
            "Init == x = 0 /\\ y = 0\n",
            "Next == (x - y < 2 /\\ x' = x + 1 /\\ y' = y)\n",
            "     \\/ (y - x < 2 /\\ y' = y + 1 /\\ x' = x)\n",
            "Inv == x - y < 2\n",
            "====\n"
        );
        let tmb, cmb = write_spec(dir[..], "LamportBug", tla_mbug[..], cfg_mono);
        out.clear(); err.clear();
        assert(proc::run4(tlc_p[..], "--symmetry-mode=monotonic", tmb[..], cmb[..], out, err) == 12);

        // Positive gap equality `(x - y) = 1` & diff-vs-diff `(x - y) < (z - w)` under `--symmetry-mode=monotonic`:
        let tla_mpos = str(
            "---- MODULE MonoDiffEq ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x, y, z\n",
            "Init == x = 0 /\\ y = 0 /\\ z = 1\n",
            "Next == (z - y = 1 /\\ x - y < z - y /\\ x' = x + 1 /\\ y' = y /\\ z' = z)\n",
            "     \\/ (x' = x + 1 /\\ y' = y + 1 /\\ z' = z + 1)\n",
            "Inv == z - y = 1\n",
            "====\n"
        );
        let tmp, cmp = write_spec(dir[..], "MonoDiffEq", tla_mpos[..], cfg_mono);
        out.clear(); err.clear();
        assert(proc::run4(tlc_p[..], "--symmetry-mode=monotonic", tmp[..], cmp[..], out, err) == 0);
        assert(find(out[..], "2 distinct states") >= 0);

        // Unsound ops under `--symmetry-mode=monotonic` (`x+y`, `z'=x-y`, `x*2`, `x<5`, plus P0 #1 size/aggregate bypasses) MUST ALL fail closed!
        let bad_specs: (const u8[:])[9] = [
            "---- MODULE BadAdd ----\nEXTENDS Integers\nVARIABLE x, y\nInit == x = 0 /\\ y = 1\nNext == x' = x + y /\\ y' = y\nInv == TRUE\n====\n",
            "---- MODULE BadDiffVar ----\nEXTENDS Integers\nVARIABLE x, y, z\nInit == x = 0 /\\ y = 1 /\\ z = 0\nNext == x' = x + 1 /\\ y' = y /\\ z' = x - y\nInv == TRUE\n====\n",
            "---- MODULE BadMul ----\nEXTENDS Integers\nVARIABLE x\nInit == x = 1\nNext == x' = x * 2\nInv == TRUE\n====\n",
            "---- MODULE BadLit ----\nEXTENDS Integers\nVARIABLE x\nInit == x = 0\nNext == x < 5 /\\ x' = x + 1\nInv == TRUE\n====\n",
            "---- MODULE BadCardDiff ----\nEXTENDS Integers, FiniteSets\nVARIABLE x, s\nInit == x = 0 /\\ s = {1}\nNext == x - Cardinality(s) < 5 /\\ x' = x + 1 /\\ s' = s\nInv == TRUE\n====\n",
            "---- MODULE BadCardPlus ----\nEXTENDS Integers, FiniteSets\nVARIABLE x, s\nInit == x = 0 /\\ s = {1}\nNext == x < Cardinality(s) + 5 /\\ x' = x + 1 /\\ s' = s\nInv == TRUE\n====\n",
            "---- MODULE BadCardAssign ----\nEXTENDS Integers, FiniteSets\nVARIABLE x, s\nInit == x = 0 /\\ s = {1}\nNext == x' = Cardinality(s) + 1 /\\ s' = s\nInv == TRUE\n====\n",
            "---- MODULE BadCardDef ----\nEXTENDS Integers, FiniteSets\nVARIABLE x, s\nSz == Cardinality(s)\nInit == x = 0 /\\ s = {1}\nNext == x' = x + 1 /\\ s' = s\nInv == x < Sz\n====\n",
            "---- MODULE BadSumAgg ----\nEXTENDS Integers, FiniteSetsExt\nVARIABLE x, y\nInit == x = 0 /\\ y = 1\nNext == Sum({x, y}) - x < 5 /\\ x' = x + 1 /\\ y' = y + 1\nInv == TRUE\n====\n"
        ];
        for bi in 0..9 {
            let tb, cb = write_spec(dir[..], str("BadMono", bi), bad_specs[bi], cfg_mono);
            let av_bm: (const u8[:])[5] = [tlc_p[..], "--symmetry-mode=monotonic", "--format=json", tb[..], cb[..]];
            let rbm = proc::run(av_bm[..]);
            assert(rbm.code == 2 && find(rbm.out[..], "tla/symmetry/unsound_mode") >= 0);
        }
    }
    print("[53B-TLA-CPU1 3/4] True gap-preserving -min monotonic transposition (tlaplus#854, Hillel #8) PASS\n"); flush_stdout();

    // ---- Test 4: Endive auto-injection of surviving `mined_cands` into Z3 Sound Houdini (Hillel #9) ----
    {
        // `Safety` (mutual exclusion across unbounded parametric `Node`) is NOT 1-inductive alone
        // (CTI: `lock = TRUE /\ held[a] = TRUE` -> `Acquire(b)` violates `Safety`!) and cannot be closed
        // by Spacer-CHC over uninterpreted `Node`. `HelperInv` (NOT listed in `.cfg`!) holds on all
        // finite reachable states and makes `Safety /\ HelperInv` mutually 1-inductive for ALL N >= 1,
        // while `BogusCand` (`lock = TRUE`) is killed by BV mining!
        let tla_end = str(
            "---- MODULE EndiveMine ----\n",
            "CONSTANT Node\n",
            "VARIABLE lock, held\n",
            "Init == lock = TRUE /\\ held = [n \\in Node |-> FALSE]\n",
            "Next == (\\E n \\in Node : (lock = TRUE /\\ lock' = FALSE /\\ held' = [held EXCEPT ![n] = TRUE])\n",
            "                      \\/ (held[n] = TRUE /\\ lock' = TRUE /\\ held' = [held EXCEPT ![n] = FALSE]))\n",
            "     \\/ (lock' = lock /\\ held' = held)\n",
            "Safety == \\A a \\in Node : \\A b \\in Node : (held[a] /\\ held[b]) => a = b\n",
            "HelperInv == \\A n \\in Node : held[n] => ~lock\n",
            "BogusCand == lock = TRUE\n",
            "====\n"
        );
        let cfg_end = "INIT Init\nNEXT Next\nCONSTANT Node = {n1, n2}\nINVARIANT Safety\nCHECK_DEADLOCK FALSE\n";
        let te, ce = write_spec(dir[..], "EndiveMine", tla_end[..], cfg_end);

        // Baseline: raw `tla2goose --prove-param` + `goose --tla-prove --k 1 --bmc 0` WITHOUT Endive injection MUST fail!
        var smt_raw: u8[>..] = [];
        var smt_err: u8[>..] = [];
        let av_pp: (const u8[:])[4] = [t2g_p[..], "--prove-param", te[..], ce[..]];
        assert(proc::run_args(av_pp[..], smt_raw, smt_err, "", "", 30000) == 0 && smt_raw.len > 0);
        var j_raw: u8[>..] = [];
        let rc_raw, mask_raw, _ = gfork_tla::run_z3_houdini(goose_bin[..], smt_raw[..], 2000000, 15000, j_raw);
        assert(rc_raw != 0 && (mask_raw & 1) == 0);

        // With Endive mining + Houdini lemma auto-injection: MUST PROVE `Safety` unboundedly!
        let rc_e, out_e = gfork_tla::prove_param_spec(te[..], ce[..], 2000000, "json", tlc_p[..], 30000);
        assert(rc_e == 0);
        assert(find(out_e, "\"proved\":true") >= 0);
        assert(find(out_e, "\"injected_cands\":1") >= 0);
        assert(find(out_e, "\"proved_lemmas\":1") >= 0);

        // 4b. Finite-only surviving non-inductive candidate (`NonIndCand`: holds on all reachable states
        //     but NOT 1-inductive with `Safety /\ HelperInv` -> dropped by Houdini with `unknown == 1`)
        //     MUST NOT prevent `Safety` from proving (`proved: true`, `injected_cands: 2`, `proved_lemmas: 1`)!
        let tla_end2 = str(
            "---- MODULE EndiveMixed ----\n",
            "CONSTANT Node\n",
            "VARIABLE lock, held, seen_acq, seen_rel\n",
            "Init == lock = TRUE /\\ held = [n \\in Node |-> FALSE] /\\ seen_acq = FALSE /\\ seen_rel = FALSE\n",
            "Next == (\\E n \\in Node : (lock = TRUE /\\ lock' = FALSE /\\ held' = [held EXCEPT ![n] = TRUE] /\\ seen_acq' = TRUE /\\ seen_rel' = seen_rel)\n",
            "                      \\/ (held[n] = TRUE /\\ lock' = TRUE /\\ held' = [held EXCEPT ![n] = FALSE] /\\ seen_acq' = seen_acq /\\ seen_rel' = TRUE))\n",
            "     \\/ (lock' = lock /\\ held' = held /\\ seen_acq' = seen_acq /\\ seen_rel' = seen_rel)\n",
            "Safety == \\A a \\in Node : \\A b \\in Node : (held[a] /\\ held[b]) => a = b\n",
            "HelperInv == \\A n \\in Node : held[n] => ~lock\n",
            "NonIndCand == seen_rel => seen_acq\n",
            "====\n"
        );
        let te2, ce2 = write_spec(dir[..], "EndiveMixed", tla_end2[..], cfg_end);
        let rc_e2, out_e2 = gfork_tla::prove_param_spec(te2[..], ce2[..], 2000000, "json", tlc_p[..], 30000);
        assert(rc_e2 == 0);
        assert(find(out_e2, "\"proved\":true") >= 0);
        assert(find(out_e2, "\"injected_cands\":2") >= 0);
        assert(find(out_e2, "\"proved_lemmas\":1") >= 0);
        assert(find(out_e2, "\"unknown\":1") >= 0);
    }
    print("[53B-TLA-CPU1 4/4] Endive mined_cands -> Z3 Houdini auto-injection (Hillel #9) PASS\n"); flush_stdout();
    print("ALL 53B-TLA-CPU1 VERIFICATIONS PASSED (4/4)\n");
}
