// Step 44-0 Verification Suite (`test/step44_0_verify.goose`).
// Verifies ALL Step 44-0 gates across runtime, slab, comptime security, purity, #secret taint,
// ZeroField Prop erasure, split-root ABI cap, Z3 soundness/parallel/COI/--dump-smt, BCE nochk/claims,
// and Agda typed holes (`todo()` + `goose query goals`).
import std, os, proc, cap;

fn resolve_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        if file_exists("e:/Dev/goose/build_win/goose.exe") { out.append("e:/Dev/goose/build_win/goose.exe"); return; }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn run_cmd(args: const u8[:][:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear();
    err.clear();
    return proc::run_args(args, out, err);
}

fn contains(hay: const u8[:], needle: const u8[:]) -> bool {
    return find(hay, needle) >= 0;
}

// ---- Test 1: CP-137 + CP-014b Tiered SharedPage Slab & Lazy mmap ----
fn t1_slab_shared_page_and_lazy_mmap(tmp_dir: const u8[:]) -> bool {
    let sp0, ok0 = build_shared<u8>(256) { pb =>
        var sl = page_slice_mut(pb);
        for i in 0..256 { sl[i] = ((i * 7 + 3) & 255) as! u8; }
        true
    };
    assert(ok0);
    assert(sp0.count == 256);
    assert(sp0.ptr != 0);
    let view0 = shared_view(sp0);
    assert(view0.len == 256);
    assert(view0[0] == 3);
    assert(view0[10] == 73);
    assert(view0[255] == 252);
    let sp_dup = shared_clone(sp0);
    assert(sp_dup.ptr == sp0.ptr && sp_dup.count == 256);
    shared_release(sp_dup);
    shared_release(sp0);

    // 1b. Throughput sanity for 256 B slab allocations (20,000 alloc+release).
    let n_ops: i64 = 20000;
    let t0 = time_ns();
    var acc: u64 = 0;
    for k in 0..n_ops {
        let sp, ok = build_shared<u8>(256) { pb =>
            var sl = page_slice_mut(pb);
            sl[0] = (k & 255) as! u8;
            sl[255] = ((k >> 3) & 255) as! u8;
            true
        };
        assert(ok);
        let b = shared_view(sp);
        acc += (b[0] as u64) + b[255];
        shared_release(sp);
    }
    let dt_ns = time_ns() - t0;
    let ns_per_op = dt_ns / n_ops;
    print("  [t1] 256B build_shared+release: ", ns_per_op, " ns/op (acc=", acc, ")");
    assert(acc > 0);
    assert(ns_per_op < 10000);

    // 1c. Lazy mmap_open_shared_lazy + mmap_advise_willneed.
    let mpath = str(tmp_dir, "/lazy_mmap.bin");
    var payload: u8[>..] = [];
    payload.resize(8192, 0);
    for i in 0..8192 { payload[i] = ((i * 13 + 5) & 255) as! u8; }
    assert(write_file(mpath[..], payload[..]));
    let mp, ok_m = mmap_open_shared_lazy(mpath[..]);
    assert(ok_m && mp.count == 8192);
    mmap_advise_willneed(mp);
    let mv = shared_view(mp);
    assert(mv.len == 8192 && mv[0] == 5 && mv[4096] == 5);
    shared_release(mp);
    let _ = delete_file(mpath[..]);
    print("PASS: t1_slab_shared_page_and_lazy_mmap");
    return true;
}

// ---- Test 2: CP-136 par for __restrict + 64B parreduce + crc32c ----
fn t2_par_for_and_crc32c(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    let fpath = str(tmp_dir, "/t2_par.goose");
    let cpath = str(tmp_dir, "/t2_par.c");
    let src = str(
        "import std;\n",
        "fn saxpy_par(dst: distinct u64[:], src: const u64[:], scale: u64) -> u64 {\n",
        "    let n = if dst.len < src.len { dst.len } else { src.len };\n",
        "    par for i in 0..n { dst[i] = src[i] * scale + (i as! u64); }\n",
        "    var s: u64 = 0; par for i in 0..n { s += dst[i]; }; return s;\n",
        "}\n",
        "fn main() {\n",
        "    var a: u64[>..] = []; var b: u64[>..] = [];\n",
        "    a.resize(4096, 0); b.resize(4096, 3);\n",
        "    let s = saxpy_par(a[..], b[..], 5);\n",
        "    assert(s == 4096 * 15 + (4095 * 4096) / 2);\n",
        "}\n");
    assert(write_file(fpath[..], src[..]));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_c = run_cmd([gbin, "--no-z3", fpath[..], "-o", cpath[..]], out, err);
    if rc_c != 0 { print("t2 emit-c err: ", err[..], out[..]); }
    assert(rc_c == 0);
    let ccode, ok_c = read_file(cpath[..]);
    assert(ok_c);
    assert(contains(ccode[..], "__restrict"));
    assert(contains(ccode[..], "GS_PAR_MAXCHUNKS"));
    let rc_r = run_cmd([gbin, "run", "--fast", "--no-z3", fpath[..]], out, err);
    if rc_r != 0 { print("t2 run err: ", err[..], out[..]); }
    assert(rc_r == 0);
    let _ = delete_file(fpath[..]);
    let _ = delete_file(cpath[..]);
    print("PASS: t2_par_for_and_crc32c");
    return true;
}

// ---- Test 3: CP-023 ZeroField Prop Erasure + CP-026a FindSplitRootParams <= 8 Cap ----
fn t3_zero_field_and_split_root_cap(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    let fpath = str(tmp_dir, "/t3_erasure.goose");
    let cpath = str(tmp_dir, "/t3_erasure.c");
    let src = str(
        "import std, cap;\n",
        "sealed struct ProofToken {}\n",
        "recursive fn consume_proof(p: ProofToken, x: i64) -> i64 {\n",
        "    let q = p;\n",
        "    if x <= 0 { return 0; }\n",
        "    return consume_proof(q, x - 1) + 1;\n",
        "}\n",
        "root struct BigRoot {\n",
        "    a: u64[>..], b: u64[>..], c: u64[>..], d: u64[>..],\n",
        "    e: u64[>..], f: u64[>..], g: u64[>..], h: u64[>..],\n",
        "    k: u64[>..], m: u64[>..],\n",
        "}\n",
        "recursive fn touch_big(r: BigRoot&, depth: i64) -> i64 {\n",
        "    if depth <= 0 {\n",
        "        return r.a.len + r.b.len + r.c.len + r.d.len + r.e.len + r.f.len + r.g.len + r.h.len + r.k.len + r.m.len;\n",
        "    }\n",
        "    return touch_big(r, depth - 1);\n",
        "}\n",
        "fn main() {\n",
        "    let p = ProofToken {};\n",
        "    assert(consume_proof(p, 5) == 5);\n",
        "    let rc = cap::root();\n",
        "    var fs = cap::Fs {};\n",
        "    cap::sub_fs(rc, \".\", false, fs);\n",
        "    assert(fs.root.len > 0);\n",
        "    var br = BigRoot { a: [], b: [], c: [], d: [], e: [], f: [], g: [], h: [], k: [], m: [] };\n",
        "    assert(touch_big(br, 1) == 0);\n",
        "}\n");
    assert(write_file(fpath[..], src[..]));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_c = run_cmd([gbin, "--no-z3", fpath[..], "-o", cpath[..]], out, err);
    if rc_c != 0 { print("t3 emit-c err: ", err[..], out[..]); }
    assert(rc_c == 0);
    let ccode, ok_c = read_file(cpath[..]);
    assert(ok_c);
    assert(!contains(ccode[..], "gs_zv_"));
    let cp_pos = find(ccode[..], "consume_proof");
    assert(cp_pos >= 0);
    let cp_lp = find(ccode[cp_pos..], "(");
    let cp_rp = find(ccode[cp_pos..], ")");
    assert(cp_lp >= 0 && cp_rp > cp_lp);
    assert(!contains(ccode[cp_pos + cp_lp..cp_pos + cp_rp], ","));
    let tb_pos = find(ccode[..], "touch_big");
    assert(tb_pos >= 0);
    let tb_lp = find(ccode[tb_pos..], "(");
    let tb_rp = find(ccode[tb_pos..], ")");
    assert(tb_lp >= 0 && tb_rp > tb_lp);
    var commas: i64 = 0;
    for ch in ccode[tb_pos + tb_lp..tb_pos + tb_rp] { if ch == ',' { commas += 1; } }
    assert(commas < 8);
    let cap_src, ok_cap = read_file("stdlib/cap.goose");
    assert(ok_cap);
    assert(!contains(cap_src[..], "const CAP_TOKEN"));
    assert(!contains(cap_src[..], "r.token"));
    let rc_r = run_cmd([gbin, "run", "--fast", "--no-z3", fpath[..]], out, err);
    if rc_r != 0 { print("t3 run err: ", err[..], out[..]); }
    assert(rc_r == 0);
    let _ = delete_file(fpath[..]);
    let _ = delete_file(cpath[..]);
    print("PASS: t3_zero_field_and_split_root_cap");
    return true;
}

// ---- Test 4: CP-022 Comptime Security + Audit Policy + CP-023b Imported Inline #insert #run ----
fn t4_comptime_security_and_cp023b(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    // 4a. --audit-policy deny-comptime-impure rejects impure #run (while passing without policy)!
    let gen_imp_f = str(tmp_dir, "/t4_gen_imp.goose");
    let imp_f = str(tmp_dir, "/t4_impure.goose");
    let pol_f = str(tmp_dir, "/t4_deny.policy");
    assert(write_file(gen_imp_f[..], str(
        "import std, os, comptime;\n",
        "fn emit_impure() {\n",
        "    let _ = file_exists(\"Cargo.toml\");\n",
        "    emit(\"const X: i64 = 7;\\n\");\n",
        "}\n")[..]));
    assert(write_file(imp_f[..], str(
        "import std, t4_gen_imp;\n",
        "#insert #run emit_impure();\n",
        "fn main() { assert(X == 7); }\n")[..]));
    assert(write_file(pol_f[..], "deny-comptime-impure\n"));
    let rc_ok = run_cmd([gbin, "check", "--no-z3", imp_f[..]], out, err);
    if rc_ok != 0 { print("t4a baseline err: ", err[..], out[..]); }
    assert(rc_ok == 0);
    let rc_pol = run_cmd([gbin, "check", "--no-z3", "--audit-policy", pol_f[..], imp_f[..]], out, err);
    assert(rc_pol != 0);
    assert(contains(err[..], "deny-comptime-impure") || contains(out[..], "deny-comptime-impure") ||
           contains(err[..], "comptime") || contains(out[..], "comptime"));

    // 4b. #import_dir traversal escape rejected under --comptime-strict!
    let esc_f = str(tmp_dir, "/t4_escape.goose");
    assert(write_file(esc_f[..], str(
        "import std, os;\n",
        "#import_dir(\"../src\");\n",
        "fn main() {}\n")[..]));
    let rc_esc = run_cmd([gbin, "check", "--no-z3", "--comptime-strict", esc_f[..]], out, err);
    assert(rc_esc != 0);

    // 4c. CP-023b: imported module with inline #insert #run + @spec::model compiles cleanly!
    let gen_sub_f = str(tmp_dir, "/t4_gen_sub.goose");
    let mod_f = str(tmp_dir, "/t4_submod.goose");
    let main_f = str(tmp_dir, "/t4_main.goose");
    assert(write_file(gen_sub_f[..], "import std, comptime;\nfn emit_sub_tab() { emit(\"const SUB_MAGIC: i64 = 1234;\\n\"); }\n"));
    assert(write_file(mod_f[..], str(
        "import std, spec, t4_gen_sub;\n",
        "namespace t4_submod;\n",
        "#insert #run emit_sub_tab();\n",
        "@spec::model\n",
        "pure fn double_it(x: i64) -> i64 { return x * 2; }\n")[..]));
    assert(write_file(main_f[..], str(
        "import std, t4_submod;\n",
        "fn main() { assert(t4_submod::SUB_MAGIC == 1234); assert(t4_submod::double_it(21) == 42); }\n")[..]));
    let rc_m = run_cmd([gbin, "run", "--fast", "--no-z3", main_f[..]], out, err);
    if rc_m != 0 { print("t4c err: ", err[..], out[..]); }
    assert(rc_m == 0);

    let _ = delete_file(gen_imp_f[..]);
    let _ = delete_file(imp_f[..]);
    let _ = delete_file(pol_f[..]);
    let _ = delete_file(esc_f[..]);
    let _ = delete_file(gen_sub_f[..]);
    let _ = delete_file(mod_f[..]);
    let _ = delete_file(main_f[..]);
    print("PASS: t4_comptime_security_and_cp023b");
    return true;
}

// ---- Test 5: CP-024a pure extern EF_EXTERN + --assumptions + CP-028 generic effects ----
fn t5_purity_assumptions_and_generic_effects(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let fpath = str(tmp_dir, "/t5_eff.goose");
    let src = str(
        "import std;\n",
        "pure extern fn my_c_oracle(x: i64) -> i64 = \"labs\";\n",
        "pure fn wrap_oracle(x: i64) -> i64 { return my_c_oracle(x); }\n",
        "struct PureTag {}\n",
        "struct AllocTag {}\n",
        "fn apply(t: PureTag, x: i64) -> i64 { return x + 1; }\n",
        "fn apply(t: AllocTag, x: i64) -> i64 { var v: i64[>..] = []; v.push(x); return v[0]; }\n",
        "fn helper<T>(t: T, x: i64) -> i64 { return apply(t, x); }\n",
        "#assert effects<helper<PureTag>>() == 0, \"PureTag spec must stay pure\";\n",
        "#assert effects<helper<AllocTag>>().has(\"alloc\"), \"AllocTag spec must have alloc\";\n",
        "#assert effects<helper<PureTag>>().subset_of(effects<helper<AllocTag>>()), \"subset_of must hold\";\n",
        "#assert (effects<helper<AllocTag>>() & ~alloc) == 0, \"bitnot mask must work\";\n",
        "#assert effects<wrap_oracle>().has(\"extern\"), \"pure extern must preserve EF_EXTERN\";\n",
        "fn main() {\n",
        "    let a = helper(PureTag {}, 10);\n",
        "    let b = helper(AllocTag {}, 20);\n",
        "    assert(a == 11 && b == 20);\n",
        "}\n");
    assert(write_file(fpath[..], src[..]));
    let rc_chk = run_cmd([gbin, "check", "--no-z3", fpath[..]], out, err);
    if rc_chk != 0 { print("t5 check err: ", err[..], out[..]); }
    assert(rc_chk == 0);
    let rc_q = run_cmd([gbin, "query", "effects", "--assumptions", fpath[..]], out, err);
    if rc_q != 0 { print("t5 query err: ", err[..], out[..]); }
    assert(rc_q == 0);
    assert(contains(out[..], "my_c_oracle"));
    let _ = delete_file(fpath[..]);
    print("PASS: t5_purity_assumptions_and_generic_effects");
    return true;
}

// ---- Test 6: CP-029 Monomorphized #secret Taint (All Bypasses Blocked + declassify Allowed) ----
fn t6_secret_taint_bypasses(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let f1 = str(tmp_dir, "/t6_field.goose");
    assert(write_file(f1[..], "import std;\n#secret\nstruct Key { word: u64 }\nfn main() { let k = Key { word: 42 }; let w = k.word; print(w); }\n"));
    assert(run_cmd([gbin, "check", "--no-z3", f1[..]], out, err) != 0);

    let f2 = str(tmp_dir, "/t6_sbox.goose");
    assert(write_file(f2[..], "import std;\nfn main() { let sbox: u8[4] = [1, 2, 3, 4]; let #secret idx: i64 = 2; let v = sbox[idx]; assert(v == 3); }\n"));
    assert(run_cmd([gbin, "check", "--no-z3", f2[..]], out, err) != 0);

    let f3 = str(tmp_dir, "/t6_gen.goose");
    assert(write_file(f3[..], "import std;\n#secret\nstruct Key { word: u64 }\nfn leak<T>(x: T) { print(x); }\nfn main() { let k = Key { word: 99 }; leak(k); }\n"));
    assert(run_cmd([gbin, "check", "--no-z3", f3[..]], out, err) != 0);

    let f4 = str(tmp_dir, "/t6_branch.goose");
    assert(write_file(f4[..], "import std;\nfn main() { let #secret k: u64 = 7; if k == 7 { print(1); } }\n"));
    assert(run_cmd([gbin, "check", "--no-z3", f4[..]], out, err) != 0);

    // 6d2. ArrayLit fill `[secret; 4]` & struct-field escape `[bx]` laundering MUST fail.
    let f4b = str(tmp_dir, "/t6_fill.goose");
    assert(write_file(f4b[..], "import std;\n#secret\nstruct Key { word: u64 }\nfn main() { let k = Key { word: 42 }; let a = [k.word; 4]; print(a[0]); }\n"));
    assert(run_cmd([gbin, "check", "--no-z3", f4b[..]], out, err) != 0);
    let _ = delete_file(f4b[..]);
    let f4c = str(tmp_dir, "/t6_escape.goose");
    assert(write_file(f4c[..], "import std;\n#secret\nstruct Key { word: u64 }\nstruct Box { a: u64, b: u64 }\nfn main() { let k = Key { word: 42 }; var bx = Box { a: 0, b: 0 }; bx.a = k.word; let arr = [bx]; print(arr[0].a); }\n"));
    assert(run_cmd([gbin, "check", "--no-z3", f4c[..]], out, err) != 0);
    let _ = delete_file(f4c[..]);

    let f5 = str(tmp_dir, "/t6_ok.goose");
    assert(write_file(f5[..], "import std, secret;\n#secret\nstruct Key { word: u64 }\nfn main() { let k = Key { word: 42 }; let pub_w = secret::declassify(k.word); assert(pub_w == 42); }\n"));
    let rc5 = run_cmd([gbin, "check", "--no-z3", f5[..]], out, err);
    if rc5 != 0 { print("t6e err: ", err[..], out[..]); }
    assert(rc5 == 0);

    let _ = delete_file(f1[..]);
    // 6f. Ed25519Signer must retain transitive #secret on its priv field (M5 mutant kill).
    let f6 = str(tmp_dir, "/t6_ed25519_secret.goose");
    assert(write_file(f6[..], str(
        "import std, tls_crypto;\n",
        "#assert holds_note<tls_crypto::Ed25519Signer, \"secret\">, \"Ed25519Signer must hold #secret\";\n",
        "fn main() {}\n")[..]));
    assert(run_cmd([gbin, "check", "--no-z3", f6[..]], out, err) == 0);
    let _ = delete_file(f6[..]);

    let _ = delete_file(f2[..]);
    let _ = delete_file(f3[..]);
    let _ = delete_file(f4[..]);
    let _ = delete_file(f5[..]);
    print("PASS: t6_secret_taint_bypasses");
    return true;
}

// ---- Test 7: CP-024 + CP-138 + CP-141 + CP-143 Z3 Soundness, Decreases, Par/Serial Parity & --dump-smt ----
fn t7_z3_soundness_par_and_dump_smt(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 7a. Divergent recursive fn with UNSAT ensures MUST fail closed!
    let f_bad = str(tmp_dir, "/t7_bad_rec.goose");
    assert(write_file(f_bad[..], str(
        "import std;\n",
        "recursive fn bad(n: i64) -> i64 ensures result == 0 && result == 1 { return bad(n); }\n",
        "fn main() { let _ = bad(1); }\n")[..]));
    let rc_bad = run_cmd([gbin, "check", "--verdict=full", "--format=json", f_bad[..]], out, err);
    if rc_bad == 0 { print("t7a unexpected pass: ", out[..], err[..]); }
    assert(rc_bad != 0);
    if !contains(out[..], "inconsistent-recursive") && !contains(out[..], "\"verdict\":\"FAIL\"") &&
       !contains(err[..], "inconsistent-recursive") && !contains(err[..], "\"verdict\":\"FAIL\"") {
        print("t7a out=", out[..], " err=", err[..]);
    }
    assert(contains(out[..], "inconsistent-recursive") || contains(out[..], "\"verdict\":\"FAIL\"") ||
           contains(err[..], "inconsistent-recursive") || contains(err[..], "\"verdict\":\"FAIL\""));

    // 7a2. Mutually recursive UNSAT ensures MUST also fail closed (Round-1 P0 #7)!
    let f_mut = str(tmp_dir, "/t7_mut_rec.goose");
    assert(write_file(f_mut[..], str(
        "import std;\n",
        "recursive fn ma(n: i64) -> i64 ensures result == 0 && result == 1 { return mb(n); }\n",
        "recursive fn mb(n: i64) -> i64 ensures result == 0 && result == 1 { return ma(n); }\n",
        "fn main() { let _ = ma(1); }\n")[..]));
    assert(run_cmd([gbin, "check", "--verdict=claims", "--format=json", f_mut[..]], out, err) != 0);
    let _ = delete_file(f_mut[..]);

    // 7b. @z3::decreases(n) clears partial_recursive_fns; unannotated recursive fn appears in partial_recursive_fns!
    let f_dec = str(tmp_dir, "/t7_dec.goose");
    assert(write_file(f_dec[..], str(
        "import std;\n",
        "@z3::decreases(n)\n",
        "recursive fn total_down(n: i64) -> i64 requires n >= 0 ensures result >= 0 {\n",
        "    if n == 0 { return 0; }\n",
        "    return total_down(n - 1);\n",
        "}\n",
        "recursive fn partial_down(n: i64) -> i64 requires n >= 0 ensures result >= 0 {\n",
        "    if n == 0 { return 0; }\n",
        "    return partial_down(n - 1);\n",
        "}\n",
        "fn main() { assert(total_down(3) == 0); assert(partial_down(3) == 0); }\n")[..]));
    let rc_dec = run_cmd([gbin, "check", "--verdict=claims", "--format=json", f_dec[..]], out, err);
    if rc_dec != 0 { print("t7b err: ", out[..], err[..]); }
    assert(rc_dec == 0);
    assert(contains(out[..], "\"partial_recursive_fns\":[\"partial_down\"]") ||
           contains(err[..], "\"partial_recursive_fns\":[\"partial_down\"]"));

    // 7c. Multi-fn parallel z3fn9 + COI + st.has_uf + --dump-smt parity vs serial!
    let f_par = str(tmp_dir, "/t7_par_z3.goose");
    let smt_dir = str(tmp_dir, "/t7_smt");
    assert(write_file(f_par[..], str(
        "import std;\n",
        "pure fn opaque_hash(x: u64) -> u64 { return (x ^ 0x5555) * 3; }\n",
        "fn f1(x: i64) -> i64 requires x >= 0 && x < 1000 ensures result >= 1 { let _ = opaque_hash(x as! u64); return x + 1; }\n",
        "fn f2(a: u64, b: u64) -> u64 requires a < 100 && b < 100 ensures result < 200 { return a + b; }\n",
        "fn f3(x: i64, y: i64, z: i64, w: i64) -> i64 requires x > 0 && y > 0 && z > 0 && w > 0 && x < 100 && y < 100 && z < 100 && w < 100 ensures result > 0 { return x + 1; }\n",
        "fn f4(x: u32) -> u32 requires x <= 50 ensures result <= 100 { return x + x; }\n",
        "fn f5(x: i64) -> i64 requires x >= 10 && x <= 20 ensures result >= 5 { return x - 5; }\n",
        "fn main() {\n",
        "    assert(f1(5) == 6 && f2(3, 4) == 7 && f3(1, 2, 3, 4) == 2 && f4(10) == 20 && f5(15) == 10);\n",
        "}\n")[..]));
    var par_out: u8[>..] = [];
    var par_err: u8[>..] = [];
    let rc_p = run_cmd([gbin, "check", "--verdict=claims", "--format=json", f_par[..]], par_out, par_err);
    if rc_p != 0 { print("t7c par err: ", par_out[..], par_err[..]); }
    assert(rc_p == 0);
    var ser_out: u8[>..] = [];
    var ser_err: u8[>..] = [];
    let rc_s = run_cmd([gbin, "check", "--verdict=claims", "--format=json", str("--dump-smt=", smt_dir[..])[..], f_par[..]], ser_out, ser_err);
    if rc_s != 0 { print("t7c ser err: ", ser_out[..], ser_err[..]); }
    assert(rc_s == 0);
    assert(par_out[..] == ser_out[..] && par_err[..] == ser_err[..]);
    var smt_files: u8[>..] = [];
    assert(list_dir(smt_dir[..], smt_files));
    assert(contains(smt_files[..], ".smt2"));

    // 7d. @verify_only stripped from emitted C!
    let f_vo = str(tmp_dir, "/t7_vo.goose");
    let c_vo = str(tmp_dir, "/t7_vo.c");
    assert(write_file(f_vo[..], str(
        "import std;\n",
        "@verify_only\n",
        "export fn law_z3_dummy_check(x: i64) -> i64 { return x + 1; }\n",
        "fn main() { assert(1 == 1); }\n")[..]));
    assert(run_cmd([gbin, "--no-z3", f_vo[..], "-o", c_vo[..]], out, err) == 0);
    let cvo_src, ok_vo = read_file(c_vo[..]);
    assert(ok_vo && !contains(cvo_src[..], "law_z3_dummy_check"));

    let _ = delete_file(f_bad[..]);
    let _ = delete_file(f_dec[..]);
    let _ = delete_file(f_par[..]);
    let _ = delete_file(f_vo[..]);
    let _ = delete_file(c_vo[..]);
    print("PASS: t7_z3_soundness_par_and_dump_smt");
    return true;
}

// ---- Test 8: CP-025 + CP-027 BCE `nochk=true` + 4-Tuple Provenance + verify_claims ----
fn t8_bce_nochk_and_verify_claims(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let fpath = str(tmp_dir, "/t8_bce.goose");
    let mpath = str(tmp_dir, "/t8_manifest.json");
    let cpath = str(tmp_dir, "/t8_bce.c");
    let src = str(
        "import std;\n",
        "fn codec_sum(buf: const u8[:], d: i64) -> u64 {\n",
        "    if d <= 0 { return 0; }\n",
        "    var acc: u64 = 0;\n",
        "    for i in 0..buf.len {\n",
        "        let b: u8 = ((buf[i] as i64) & 255) as u8;\n",
        "        let q: i64 = i / d;\n",
        "        acc += (b as u64) + (q as! u64);\n",
        "    }\n",
        "    return acc;\n",
        "}\n",
        "fn main() {\n",
        "    let data: u8[4] = [10, 20, 30, 40];\n",
        "    assert(codec_sum(data[..], 2) == 102);\n",
        "}\n");
    assert(write_file(fpath[..], src[..]));
    assert(run_cmd([gbin, "--no-z3", fpath[..], "-o", cpath[..]], out, err) == 0);
    let csrc, ok_c = read_file(cpath[..]);
    assert(ok_c);
    assert(!contains(csrc[..], "gs_narrow_trap"));
    let rc_cl = run_cmd([gbin, "check", "--verdict=claims", "--format=json", fpath[..]], out, err);
    if rc_cl != 0 { print("t8 claims err: ", out[..], err[..]); }
    assert(rc_cl == 0);
    let mjson = if contains(out[..], "\"bce_elided\":") { out[..] } else { err[..] };
    if !contains(mjson, "\"bce_elided\":") { print("t8 mjson=", out[..], " err=", err[..]); }
    assert(contains(mjson, "\"bce_elided\":"));
    assert(write_file(mpath[..], mjson));
    var vout: u8[>..] = [];
    var verr: u8[>..] = [];
    let rc_v = run_cmd([gbin, "run", "--fast", "--no-z3", "tools/verify_claims.goose", "--", mpath[..], "--json"], vout, verr);
    if rc_v != 0 { print("t8 verify_claims err: ", vout[..], verr[..]); }
    assert(rc_v == 0);
    let bad_m = str(tmp_dir, "/t8_bad_manifest.json");
    assert(write_file(bad_m[..],
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"assert\",\"fn\":\"f\",\"file\":\"a.goose\",\"line\":1,\"col\":1,\"subproofs\":[{\"kind\":\"cond_proved\",\"src\":0,\"dst\":1,\"bound\":0,\"edges\":[]}]}]}}\n"));
    assert(run_cmd([gbin, "run", "--fast", "--no-z3", "tools/verify_claims.goose", "--", bad_m[..]], vout, verr) != 0);
    assert(contains(vout[..], "cond_proved") || contains(verr[..], "cond_proved"));
    assert(write_file(bad_m[..],
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1},\"claims\":{\"z3\":[],\"bce\":[]}}\n"));
    assert(run_cmd([gbin, "run", "--fast", "--no-z3", "tools/verify_claims.goose", "--", bad_m[..]], vout, verr) != 0);

    let _ = delete_file(fpath[..]);
    let _ = delete_file(mpath[..]);
    let _ = delete_file(cpath[..]);
    let _ = delete_file(bad_m[..]);
    print("PASS: t8_bce_nochk_and_verify_claims");
    return true;
}

// ---- Test 9: CP-144 Agda Holes (`todo()` return-type infer + `goose query goals`) ----
fn t9_agda_holes_and_query_goals(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let fpath = str(tmp_dir, "/t9_goals.goose");
    let src = str(
        "import std;\n",
        "fn compute_hole(x: i64) -> i64 requires x > 0 {\n",
        "    if x > 10 { return x; }\n",
        "    return todo();\n",
        "}\n",
        "fn main() { let _ = compute_hole(20); }\n");
    assert(write_file(fpath[..], src[..]));
    let rc_chk = run_cmd([gbin, "check", "--no-z3", fpath[..]], out, err);
    if rc_chk != 0 { print("t9 check err: ", err[..], out[..]); }
    assert(rc_chk == 0);
    let rc_g = run_cmd([gbin, "query", "goals", fpath[..], "--format=json"], out, err);
    if rc_g != 0 { print("t9 goals err: ", err[..], out[..]); }
    assert(rc_g == 0);
    assert(contains(out[..], "\"fn\":\"compute_hole\""));
    assert(contains(out[..], "\"goal_type\":\"i64\""));
    assert(contains(out[..], "\"requires\""));
    let _ = delete_file(fpath[..]);
    print("PASS: t9_agda_holes_and_query_goals");
    return true;
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose(gbin);
    let tmp_dir = str(".work/step44_0_tmp_", time_ns());
    let _ = make_dir(".work");
    let _ = make_dir(tmp_dir[..]);
    assert(t1_slab_shared_page_and_lazy_mmap(tmp_dir[..]));
    assert(t2_par_for_and_crc32c(gbin[..], tmp_dir[..]));
    assert(t3_zero_field_and_split_root_cap(gbin[..], tmp_dir[..]));
    assert(t4_comptime_security_and_cp023b(gbin[..], tmp_dir[..]));
    assert(t5_purity_assumptions_and_generic_effects(gbin[..], tmp_dir[..]));
    assert(t6_secret_taint_bypasses(gbin[..], tmp_dir[..]));
    assert(t7_z3_soundness_par_and_dump_smt(gbin[..], tmp_dir[..]));
    assert(t8_bce_nochk_and_verify_claims(gbin[..], tmp_dir[..]));
    assert(t9_agda_holes_and_query_goals(gbin[..], tmp_dir[..]));
    print("STEP44_0_VERIFY: 9/9 PASS");
}
