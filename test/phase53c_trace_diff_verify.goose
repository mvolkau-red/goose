// Stage 54A (`54A-UPSTREAM-INTERNER-DEQUE-DIET`): Verification suite for:
//   1. `stdlib/trace_ir.goose` SIMD SwissTable `intern_log_span` (offset 0 dedup, `clear()`, flight-ring cap)
//      + `string_interner` `diff_flamegraph` & `causal_coz_sensitivity`
//   2. `packages/gfork_pack/riblt.goose` bounded `deque<i64>` + `in_queue` peeling queue & fail-closed caps
//   3. `tools/tla/front.goose` SIMD SwissTable `name_id`/`name_of`/`name_id_str`/`name_text`/`names_reset`
//      (dense 0..N-1 multi-spec reset, zero `src` mutation, and fail-closed OOB abort)
import std, os, fs, proc, deque, trace_ir, csr;
import gfork_pack.riblt;

fn test_trace_ir_simd_interner() -> bool {
    // 1. Offset-0 dedup (`existing == 0` must be truthy!) + repeated interning + `clear()` reset.
    var log = trace_ir::TraceLog {};
    let o0, l0 = trace_ir::intern_log_span(log, "actor0");
    let o1, l1 = trace_ir::intern_log_span(log, "actor0");
    let o2, l2 = trace_ir::intern_log_span(log, "peer1");
    let o3, l3 = trace_ir::intern_log_span(log, "peer1");
    let oe, le = trace_ir::intern_log_span(log, "");
    if o0 != 0 || l0 != 6 || o1 != 0 || l1 != 6 || o2 != 6 || l2 != 5 || o3 != 6 || l3 != 5 ||
       oe != 0 || le != 0 || log.pool.len != 11 || log.str_off.len != 2 {
        print("FAIL T1.1 offset-0 dedup pool=", log.pool.len, " str_off=", log.str_off.len, "\n");
        return false;
    }
    // `clear()` must wipe `span_idx`, `pool`, and `str_off` so re-interning BOTH pre-clear and fresh spans
    // starts cleanly at offset 0 (kills stale `span_idx` OOB regressions!).
    trace_ir::clear(log);
    if log.pool.len != 0 || log.str_off.len != 0 {
        print("FAIL T1.2 clear left residual pool/str_off\n");
        return false;
    }
    let p_re, pl_re = trace_ir::intern_log_span(log, "peer1");
    let a_re, al_re = trace_ir::intern_log_span(log, "actor0");
    let f0, fl0 = trace_ir::intern_log_span(log, "fresh");
    let f1, fl1 = trace_ir::intern_log_span(log, "fresh");
    if p_re != 0 || pl_re != 5 || a_re != 5 || al_re != 6 ||
       f0 != 11 || fl0 != 5 || f1 != 11 || fl1 != 5 || log.pool.len != 16 || log.str_off.len != 3 {
        print("FAIL T1.2 post-clear re-intern\n");
        return false;
    }

    // 2. Bounded flight-ring `ring_pool_cap` & `ring_str_cap` enforcement (min str_cap is 16).
    var ring = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(ring, 32, 4096, 16);
    for i in 0..25 {
        let lbl = str("k", i);
        trace_ir::record(ring, (i + 1) as! u64, (i + 1) as! u64, 1, (i + 1) as! u64,
                         trace_ir::EventKind.Call, "a", "b", lbl[..]);
    }
    if ring.str_off.len != 16 || ring.pool_truncated == 0 {
        print("FAIL T1.3 ring_str_cap len=", ring.str_off.len, " trunc=", ring.pool_truncated, "\n");
        return false;
    }
    // Also verify `ring_pool_cap` byte-cap triggers independently while `str_off.len < ring_str_cap`!
    var ring_b = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(ring_b, 32, 256, 64);
    for i in 0..20 {
        let lbl = str("long_span_payload_exceeding_byte_cap_", i);
        trace_ir::record(ring_b, (i + 1) as! u64, (i + 1) as! u64, 1, (i + 1) as! u64,
                         trace_ir::EventKind.Call, "act", "pr", lbl[..]);
    }
    if ring_b.pool.len > 256 || ring_b.str_off.len >= 64 || ring_b.pool_truncated == 0 {
        print("FAIL T1.3b ring_pool_cap pool=", ring_b.pool.len, " str_off=", ring_b.str_off.len, "\n");
        return false;
    }

    // 3. `diff_flamegraph` & `causal_coz_sensitivity` backed by `string_interner` (empty, identical, & changed).
    var empty_log = trace_ir::TraceLog {};
    var diff_out: u8[>..] = [];
    var dig_out: u8[>..] = [];
    var labels = csr::CsrBytes {};
    var coz_res: trace_ir::CozEntry[>..] = [];
    let cp_e, ok_e = trace_ir::causal_coz_sensitivity(empty_log, -1, labels, coz_res);
    if trace_ir::diff_flamegraph(empty_log, empty_log, diff_out, dig_out, 3, 0) != 0 || ok_e || cp_e != 0 {
        print("FAIL T1.3c empty diff/coz\n");
        return false;
    }
    var base = trace_ir::TraceLog {};
    var curr = trace_ir::TraceLog {};
    trace_ir::record(base, 1000, 1, 1, 1, trace_ir::EventKind.Call, "srv", "db", "query", 0, 0, 0, 50000);
    trace_ir::record(base, 2000, 2, 1, 2, trace_ir::EventKind.Call, "srv", "db", "query", 1, 1, 0, 50000);
    trace_ir::record(base, 3000, 3, 1, 3, trace_ir::EventKind.Call, "srv", "cache", "get", 2, 2, 0, 10000);
    if trace_ir::diff_flamegraph(base, base, diff_out, dig_out, 3, 0) != 0 {
        print("FAIL T1.3d identical diff_flamegraph != 0\n");
        return false;
    }

    trace_ir::record(curr, 1000, 1, 1, 1, trace_ir::EventKind.Call, "srv", "db", "query", 0, 0, 0, 120000);
    trace_ir::record(curr, 2000, 2, 1, 2, trace_ir::EventKind.Call, "srv", "db", "query", 1, 1, 0, 120000);
    trace_ir::record(curr, 3000, 3, 1, 3, trace_ir::EventKind.Call, "srv", "cache", "get", 2, 2, 0, 10000);

    let n_chg = trace_ir::diff_flamegraph(base, curr, diff_out, dig_out, 3, 0);
    if n_chg != 1 || find(diff_out[..], "100000 240000 +140000") < 0 || find(dig_out[..], "+140us") < 0 {
        print("FAIL T1.4 diff_flamegraph n=", n_chg, " diff=", diff_out[..], " dig=", dig_out[..], "\n");
        return false;
    }

    let base_cp, ok_coz = trace_ir::causal_coz_sensitivity(curr, -1, labels, coz_res);
    if !ok_coz || base_cp != 250000 || csr::csr_len(labels) != 2 || coz_res.len != 2 ||
       csr::csr_get(labels, coz_res[0].label_id) != "query" || coz_res[0].save50_ns != 120000 {
        print("FAIL T1.5 causal_coz cp=", base_cp, " nl=", csr::csr_len(labels), "\n");
        return false;
    }
    return true;
}

fn test_riblt_bounded_deque_and_caps() -> bool {
    // 1. Exact symmetric-diff reconciliation via bounded `deque<i64>` peeling queue.
    var local_k: u64[>..] = [];
    var remote_k: u64[>..] = [];
    for i in 0..80 {
        let k: u64 = 1000 + (i as! u64);
        local_k.push(k);
        remote_k.push(k);
    }
    for i in 0..12 { local_k.push(50000 + (i as! u64)); }
    for i in 0..9  { remote_k.push(90000 + (i as! u64)); }

    var only_l: u64[>..] = [];
    var only_r: u64[>..] = [];
    let syms_used, ok_rec = riblt::reconcile_adaptive(local_k[..], remote_k[..], only_l, only_r, 64);
    if !ok_rec || syms_used <= 0 || syms_used > 64 || only_l.len != 12 || only_r.len != 9 {
        print("FAIL T2.1 reconcile ok=", ok_rec, " syms=", syms_used, " l=", only_l.len, " r=", only_r.len, "\n");
        return false;
    }

    // 2. Empty & identical sets + fail-closed non-peelable cell.
    let empty_s: riblt::CodedSymbol[>..] = [];
    if !riblt::decode_diff(empty_s[..], empty_s[..], only_l, only_r) || only_l.len != 0 || only_r.len != 0 {
        print("FAIL T2.2a empty decode_diff\n");
        return false;
    }
    var bad_l: riblt::CodedSymbol[>..] = [];
    var bad_r: riblt::CodedSymbol[>..] = [];
    bad_l.push(riblt::CodedSymbol { count: 2, key_sum: 0xAA, hash_sum: 0xBB });
    if riblt::decode_diff(bad_l[..], empty_s[..], only_l, only_r) {
        print("FAIL T2.2b mismatched empty/non-empty accepted\n");
        return false;
    }
    var id_s: riblt::CodedSymbol[>..] = [];
    riblt::encode_prefix(local_k[..], 32, id_s);
    if !riblt::decode_diff(id_s[..], id_s[..], only_l, only_r) || only_l.len != 0 || only_r.len != 0 {
        print("FAIL T2.2c identical set decode_diff\n");
        return false;
    }
    bad_r.push(riblt::CodedSymbol { count: 0, key_sum: 0, hash_sum: 0 });
    only_l.push(999);
    if riblt::decode_diff(bad_l[..], bad_r[..], only_l, only_r) || only_l.len != 0 || only_r.len != 0 {
        print("FAIL T2.2d non-peelable cell not rejected cleanly\n");
        return false;
    }

    // 3. Deterministic peel-cap + re-enqueue oscillation anti-vacuity test:
    //    Pick `k1` whose 2nd mapped index is `>= 2` (peeling cell 0 leaves cell 1 pure) and `k2 != k1`
    //    whose 2nd mapped index is `== 1` (peeling `k2` from cell 1 zeroes cell 1 AND subtracts `k2` from cell 0,
    //    making cell 0 pure `-k2`, which then peels cell 0 -> re-populates cell 1 as pure `+k2` in a genuine
    //    infinite 2-cycle oscillation that ONLY terminates via the `only_local.len + only_remote.len >= n` cap!).
    var k1: u64 = 1;
    loop {
        var m1 = riblt::mapper_init(k1);
        let _ = riblt::mapper_next_index(m1); // 0
        let i1 = riblt::mapper_next_index(m1);
        if i1 >= 2 { break; }
        k1 += 1;
    }
    var k2: u64 = k1 + 1;
    loop {
        var m2 = riblt::mapper_init(k2);
        let _ = riblt::mapper_next_index(m2); // 0
        let i2 = riblt::mapper_next_index(m2);
        if i2 == 1 { break; }
        k2 += 1;
    }
    var cap_l: riblt::CodedSymbol[>..] = [];
    var cap_r: riblt::CodedSymbol[>..] = [];
    let h1 = riblt::riblt_hash64(k1 ^ 0x5249424C54323431);
    let h2 = riblt::riblt_hash64(k2 ^ 0x5249424C54323431);
    cap_l.push(riblt::CodedSymbol { count: 1, key_sum: k1, hash_sum: h1 });
    cap_l.push(riblt::CodedSymbol { count: 1, key_sum: k2, hash_sum: h2 });
    cap_r.push(riblt::CodedSymbol {});
    cap_r.push(riblt::CodedSymbol {});
    if riblt::decode_diff(cap_l[..], cap_r[..], only_l, only_r) || only_l.len != 0 || only_r.len != 0 {
        print("FAIL T2.3 deterministic peel-cap/re-enqueue not rejected\n");
        return false;
    }

    // 4. Direct `deque<i64>` re-enqueue oscillation stress: 10,000 push/pop cycles keeping `<= 16` live items
    //    MUST keep `q.slots.len <= 32` (never grows unboundedly like append-only `i64[>..]` + `qh`!).
    var q = deque<i64> {};
    for i in 0..16 { q.push_back(i); }
    for step in 0..10000 {
        let v = q.pop_front();
        q.push_back(v + step);
    }
    if q.count != 16 || q.slots.len > 32 {
        print("FAIL T2.4 deque oscillation slots=", q.slots.len, " count=", q.count, "\n");
        return false;
    }
    return true;
}

fn test_tla_front_interner_reset_and_oob() -> bool {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    if gbin.len == 0 {
        print("FAIL T3.0 could not resolve goose binary\n");
        return false;
    }
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var pdir: u8[>..] = [];
    fs::join(pdir, td[..], str("gfork_front_diet_", pid(), "_", clock_ns())[..]);
    let _ = fs::make_dirs(pdir[..]);
    defer { let _ = fs::remove_tree(pdir[..]); }

    var cwd_buf: u8[>..] = [];
    let _ = cwd(cwd_buf);
    var tla_dir: u8[>..] = [];
    for b in cwd_buf { tla_dir.push(if b == '\\' { '/' } else { b }); }
    tla_dir.append("/tools/tla");

    var probe_src: u8[>..] = [];
    format(probe_src,
        "import std, os;\n",
        "import front from \"", tla_dir[..], "\";\n",
        "fn enabled_hook(a: i64, env: i64) -> bool { let _ = a; let _ = env; return false; }\n",
        "fn main() {\n",
        "    let av = args();\n",
        "    let mode = if av.len > 1 { av[1] } else { \"ok\" };\n",
        "    // 1. Dense 0..N-1 IDs + zero `src` mutation on `name_id_str` + empty string + `name_id(a, b)`!\n",
        "    let src_len0 = src.len;\n",
        "    let e0 = name_id_str(\"\");\n",
        "    let a = name_id_str(\"Alpha\");\n",
        "    let b = name_id_str(\"Beta\");\n",
        "    let a2 = name_id_str(\"Alpha\");\n",
        "    assert(e0 == 0 && a == 1 && b == 2 && a2 == 1);\n",
        "    assert(src.len == src_len0);\n",
        "    assert(name_of(\"\") == 0 && name_of(\"Alpha\") == 1 && name_of(\"Beta\") == 2 && name_of(\"Gamma\") == -1);\n",
        "    assert(name_text(0) == \"\" && name_text(1) == \"Alpha\" && name_text(2) == \"Beta\");\n",
        "    // `name_id(a, b)` slicing `src` + empty string at `id > 0`.\n",
        "    src.append(\"SliceSym\");\n",
        "    let ss = name_id(src_len0, src.len);\n",
        "    assert(ss == 3 && name_text(ss) == \"SliceSym\" && name_of(\"SliceSym\") == 3);\n",
        "    // 2. Multi-spec sequential `names_reset()` clears stale entries & restarts dense 0..N-1!\n",
        "    names_reset();\n",
        "    assert(name_of(\"Alpha\") == -1 && name_of(\"Beta\") == -1 && name_of(\"\") == -1);\n",
        "    let c = name_id_str(\"Spec2First\");\n",
        "    let e1 = name_id_str(\"\");\n",
        "    assert(c == 0 && e1 == 1 && name_text(0) == \"Spec2First\" && name_text(1) == \"\");\n",
        "    // 2b. `load_model` itself MUST call `names_reset()` so stale spec-1 names never leak into spec-2!\n",
        "    let sp_dir = if av.len > 2 { av[2] } else { \"\" };\n",
        "    if sp_dir.len > 0 && mode == \"ok\" {\n",
        "        let s1 = str(sp_dir, \"/M1.tla\");\n",
        "        let c1 = str(sp_dir, \"/M1.cfg\");\n",
        "        let s2 = str(sp_dir, \"/M2.tla\");\n",
        "        let c2 = str(sp_dir, \"/M2.cfg\");\n",
        "        assert(write_file(s1[..], \"---- MODULE M1 ----\\nVARIABLE x1\\nInit == x1 = 0\\nNext == x1' = x1\\n====\\n\"));\n",
        "        assert(write_file(c1[..], \"INIT Init\\nNEXT Next\\n\"));\n",
        "        assert(write_file(s2[..], \"---- MODULE M2 ----\\nVARIABLE y2\\nInit == y2 = 1\\nNext == y2' = y2\\n====\\n\"));\n",
        "        assert(write_file(c2[..], \"INIT Init\\nNEXT Next\\n\"));\n",
        "        load_model(s1[..], c1[..]);\n",
        "        assert(name_of(\"x1\") >= 0 && name_of(\"Spec2First\") == -1);\n",
        "        // Reset parser tables before second sequential `load_model` call.\n",
        "        src.clear(); toks.clear(); file_names.clear(); file_ends.clear();\n",
        "        mods.clear(); modvars.clear(); defs.clear(); nodes.clear(); kids.clear();\n",
        "        var_names.clear(); init_n = -1; next_n = -1; spec_def = -1; init_preds.clear();\n",
        "        load_model(s2[..], c2[..]);\n",
        "        assert(name_of(\"y2\") >= 0 && name_of(\"x1\") == -1);\n",
        "    }\n",
        "    // 3. Fail-closed OOB `name_text` abort tests.\n",
        "    if mode == \"oob_neg\" { let _ = name_text(-1); }\n",
        "    if mode == \"oob_hi\" { let _ = name_text(2); }\n",
        "    print(\"FRONT_DIET_OK\\n\");\n",
        "}\n"
    );
    var probe_p: u8[>..] = [];
    fs::join(probe_p, pdir[..], "probe_front.goose");
    var probe_exe: u8[>..] = [];
    fs::join(probe_exe, pdir[..], if TARGET_OS == "windows" { "probe_front.exe" } else { "probe_front" });
    if !write_file(probe_p[..], probe_src[..]) {
        print("FAIL T3.0 write probe\n");
        return false;
    }

    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let b_av: (const u8[:])[7] = [gbin[..], "build", "-O0", "--no-z3", "--no-bce", probe_p[..], "-o"];
    var build_av: (const u8[:])[>..] = [];
    for x in b_av { build_av.push(x); }
    build_av.push(probe_exe[..]);
    let brc = proc::run_args(build_av[..], out, err, "", "", 60000);
    if brc != 0 {
        print("FAIL T3.1 build probe rc=", brc, " ", out[..], err[..], "\n");
        return false;
    }

    // Run 1: happy path (dense IDs, zero `src` mutation, multi-spec `names_reset()` & `load_model` reset).
    out.clear(); err.clear();
    let av1: (const u8[:])[3] = [probe_exe[..], "ok", pdir[..]];
    let r1 = proc::run_args(av1[..], out, err, "", "", 15000);
    if r1 != 0 || find(out[..], "FRONT_DIET_OK") < 0 {
        print("FAIL T3.2 ok run rc=", r1, " out=", out[..], " err=", err[..], "\n");
        return false;
    }
    // Run 2: OOB negative ID MUST abort fail-closed!
    out.clear(); err.clear();
    let av2: (const u8[:])[2] = [probe_exe[..], "oob_neg"];
    let r2 = proc::run_args(av2[..], out, err, "", "", 15000);
    if r2 == 0 || (find(out[..], "invalid name ID") < 0 && find(err[..], "invalid name ID") < 0) {
        print("FAIL T3.3 oob_neg did not abort rc=", r2, " out=", out[..], " err=", err[..], "\n");
        return false;
    }
    // Run 3: OOB past-end ID MUST abort fail-closed!
    out.clear(); err.clear();
    let av3: (const u8[:])[2] = [probe_exe[..], "oob_hi"];
    let r3 = proc::run_args(av3[..], out, err, "", "", 15000);
    if r3 == 0 || (find(out[..], "invalid name ID") < 0 && find(err[..], "invalid name ID") < 0) {
        print("FAIL T3.4 oob_hi did not abort rc=", r3, " out=", out[..], " err=", err[..], "\n");
        return false;
    }
    return true;
}

fn main() {
    var ok = true;
    let r1 = test_trace_ir_simd_interner();
    print("1. trace_ir SIMD SwissTable + string_interner: ", if r1 { "PASS" } else { "FAIL" }, "\n");
    if !r1 { ok = false; }

    let r2 = test_riblt_bounded_deque_and_caps();
    print("2. riblt bounded deque<i64> + caps: ", if r2 { "PASS" } else { "FAIL" }, "\n");
    if !r2 { ok = false; }

    let r3 = test_tla_front_interner_reset_and_oob();
    print("3. tla/front SIMD interner + reset + OOB abort: ", if r3 { "PASS" } else { "FAIL" }, "\n");
    if !r3 { ok = false; }

    if !ok { exit(1); }
    print("ALL 54A-UPSTREAM-INTERNER-DEQUE-DIET TESTS PASSED (3/3)\n");
}
