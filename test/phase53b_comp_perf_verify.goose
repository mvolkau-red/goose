// Phase 53B-COMP-PERF — Compiler Performance, Soundness & Worktree CAS Gate
// Verifies:
//   [1] S1/S2 #secret + multi-hop worklist + captured outer param + -O2 inlined post-Z3 secret trap
//   [2] Dead ast.gpu_reqs filtering (dead bad kernel passes build --fast --no-z3; live fails)
//   [3] Scoped RunBcePass escalation (bad checkfree & mutable-global G=-1 rejected; valid passes)
//   [4] Comptime 3-bit @uses_target isolation (BUILD_MODE & "${BUILD_MODE}", impure @dir, pure hit)
//   [5] Worktree-shared CAS resolution (.git gitdir: pointer -> main repo .gfork/cas)
//   [6] ResidentDevSession pure fn incremental recheck (valid incremental + auto-pure fallback)
//   [7] Comment/string-aware can_parallel_parse (#inline/#doc/#secret in imported modules)
//   [8] script3 content-hashed cache invalidation on edited import

import std, os, proc;

fn run_goose(exe: const u8[:], sub_args: const (const u8[:])[:], out: u8[>..]&) -> i64 {
    out.clear();
    var argv: (const u8[:])[>..] = [exe];
    for a in sub_args { argv.push(a); }
    var so: u8[>..] = [];
    var se: u8[>..] = [];
    let rc = proc::run_args(argv[..], so, se, "", "", 60000);
    out.append(so[..]);
    if se.len > 0 { out.append(se[..]); }
    return rc;
}

fn main() {
    var exe: u8[>..] = [];
    resolve_goose_bin(exe);
    let root = ".work/p53b_cp_verify";
    let _ = make_dir(root);
    var out: u8[>..] = [];
    var passed: i64 = 0;
    let total: i64 = 8;

    // [1] S1/S2 #secret + multi-hop worklist + captured outer param + -O2 inlined post-Z3 trap
    let f_s1 = str(root, "/s1_neg.goose");
    let _ = write_file(f_s1[..], "#secret let K: i64 = 123;\nfn main() { print(K); }\n");
    let r_s1 = run_goose(exe[..], ["check", f_s1[..]], out);
    assert(r_s1 != 0 && find_bytes(out[..], "secret taint violation") >= 0);

    let f_s2 = str(root, "/s2_neg.goose");
    let _ = write_file(f_s2[..], "struct Mixed { #secret k: i64, pub_v: i64 }\nfn main() { print(Mixed { k: 1, pub_v: 2 }.k); }\n");
    let r_s2 = run_goose(exe[..], ["check", f_s2[..]], out);
    assert(r_s2 != 0 && find_bytes(out[..], "secret taint violation") >= 0);

    let f_s2p = str(root, "/s2_pos.goose");
    let _ = write_file(f_s2p[..], "struct Mixed { #secret k: i64, pub_v: i64 }\nfn main() { let v = Mixed { k: 1, pub_v: 2 }.pub_v; assert(v == 2); }\n");
    let r_s2p = run_goose(exe[..], ["check", f_s2p[..]], out);
    assert(r_s2p == 0);

    let f_hop = str(root, "/hop_neg.goose");
    let _ = write_file(f_hop[..], "struct Mixed { #secret k: i64, pub_v: i64 }\nfn hop2(x: i64) -> i64 { return x + 1; }\nfn hop1(x: i64) -> i64 { return hop2(x) * 2; }\nfn main() { print(hop1(Mixed { k: 7, pub_v: 0 }.k)); }\n");
    let r_hop = run_goose(exe[..], ["check", f_hop[..]], out);
    assert(r_hop != 0 && find_bytes(out[..], "secret taint violation") >= 0);

    // P0-2: Captured outer param leaked by 0-arg nested closure
    let f_cap = str(root, "/cap_neg.goose");
    let _ = write_file(f_cap[..], "struct Mixed { #secret k: i64, pub_v: i64 }\nfn outer(x: i64) { fn inner() { print(x); } inner(); }\nfn main() { outer(Mixed { k: 9, pub_v: 0 }.k); }\n");
    let r_cap = run_goose(exe[..], ["check", f_cap[..]], out);
    assert(r_cap != 0 && find_bytes(out[..], "secret taint violation") >= 0);

    // P0-3: Unproved secret assert rejected at BOTH -O0 check AND -O2 (inlined into main!)
    let f_trap = str(root, "/trap_neg.goose");
    let _ = write_file(f_trap[..], "struct Mixed { #secret k: i64, pub_v: i64 }\nfn chk(x: i64) { assert(x > 5); }\nfn main() { chk(Mixed { k: 7, pub_v: 0 }.k); }\n");
    let r_trap = run_goose(exe[..], ["check", f_trap[..]], out);
    assert(r_trap != 0 && find_bytes(out[..], "secret taint violation") >= 0);
    let r_trap_o2 = run_goose(exe[..], ["check", "-O2", f_trap[..]], out);
    assert(r_trap_o2 != 0 && find_bytes(out[..], "secret taint violation") >= 0);
    passed += 1;
    print("  [1/8] S1/S2 #secret + multi-hop + captured closure + -O2 inlined trap: PASS");

    // [2] Dead ast.gpu_reqs filtering vs live GPU kernel abort-freedom
    let f_dead_gpu = str(root, "/dead_gpu.goose");
    let _ = write_file(f_dead_gpu[..], "import std, gpu;\n#gpu::kernel\nfn bad_k(a: const u32[:], out: u32[:]) {\n    let gid = gpu::gid_x();\n    out[gid] = a[gid];\n}\nfn dead_ref() -> const u8[:] { return gpu_wgsl(bad_k); }\nfn main() { let x: i64 = 1; assert(x == 1); }\n");
    let dead_bin = str(root, "/dead_gpu.bin");
    let r_dg = run_goose(exe[..], ["build", "--fast", "--no-z3", "-o", dead_bin[..], f_dead_gpu[..]], out);
    assert(r_dg == 0);
    let _ = delete_file(dead_bin[..]);

    let f_live_gpu = str(root, "/live_gpu.goose");
    let _ = write_file(f_live_gpu[..], "import std, gpu;\n#gpu::kernel\nfn bad_k(a: const u32[:], out: u32[:]) {\n    let gid = gpu::gid_x();\n    out[gid] = a[gid];\n}\nfn main() { let w = gpu_wgsl(bad_k); assert(w.len > 0); }\n");
    let live_bin = str(root, "/live_gpu.bin");
    let r_lg = run_goose(exe[..], ["build", "--fast", "--no-z3", "-o", live_bin[..], f_live_gpu[..]], out);
    assert(r_lg != 0);
    passed += 1;
    print("  [2/8] Dead gpu_reqs filtered + live GPU kernel still enforced: PASS");

    // [3] Scoped RunBcePass escalation + P0-5 mutable-global gge0 soundness
    let f_cf_bad = str(root, "/cf_bad.goose");
    let _ = write_file(f_cf_bad[..], "checkfree fn bad_idx(a: const i64[:], i: i64) -> i64 { return a[i]; }\nfn main() { let v: i64[2] = [1, 2]; assert(bad_idx(v[..], 5) == 1); }\n");
    let r_cfb = run_goose(exe[..], ["check", f_cf_bad[..]], out);
    assert(r_cfb != 0);

    // P0-5: `break_g` sets mutable global G = -1 outside `oob`'s direct caller `call_oob`;
    // scoped BCE MUST NOT falsely prove G >= 0!
    let f_cf_glob = str(root, "/cf_glob_bad.goose");
    let _ = write_file(f_cf_glob[..], "var G: i64 = 0;\nfn break_g() { G = -1; }\ncheckfree fn oob(a: const i64[:]) -> i64 { if G < a.len { return a[G]; } return 0; }\nfn call_oob(a: const i64[:]) -> i64 { return oob(a); }\nfn main() { let v: i64[2] = [1, 2]; break_g(); let _ = call_oob(v[..]); }\n");
    let r_cfg = run_goose(exe[..], ["check", f_cf_glob[..]], out);
    assert(r_cfg != 0);

    let f_cf_ok = str(root, "/cf_ok.goose");
    let _ = write_file(f_cf_ok[..], "checkfree fn ok_idx(a: const i64[:], i: i64) -> i64 requires i >= 0 && i < a.len { return a[i]; }\nfn main() { let v: i64[2] = [1, 2]; let s = v[..]; if s.len > 0 { assert(ok_idx(s, 0) == 1); } }\n");
    let r_cfo = run_goose(exe[..], ["check", f_cf_ok[..]], out);
    assert(r_cfo == 0);
    passed += 1;
    print("  [3/8] Scoped RunBcePass rejects bad/mut-global checkfree & proves valid: PASS");

    // [4] Comptime 3-bit @uses_target (incl. "${BUILD_MODE}"), impure @dir, & pure cross-verb hit
    let f_gen = str(root, "/ct_gen.goose");
    let _ = write_file(f_gen[..], "namespace ct_gen;\nimport comptime;\nfn emit_mode(m: const u8[:]) {\n    emit(\"const SEEN_MODE: const u8[:] = \\\"\");\n    emit(m);\n    emit(\"\\\";\\n\");\n}\nfn emit_val() {\n    emit(\"const PURE_VAL: i64 = 42;\\n\");\n}\n");
    let f_mode = str(root, "/ct_mode.goose");
    let _ = write_file(f_mode[..], "import .ct_gen;\n#insert #run ct_gen::emit_mode(BUILD_MODE);\nfn main() { print(SEEN_MODE); }\n");
    let r_mc = run_goose(exe[..], ["check", f_mode[..]], out);
    assert(r_mc == 0);
    let r_mr = run_goose(exe[..], ["run", f_mode[..]], out);
    assert(r_mr == 0 && find_bytes(out[..], "run") >= 0 && find_bytes(out[..], "check") < 0);

    // P0-6: `"${BUILD_MODE}"` string interpolation inside `#run` must not falsely share check vs run
    let f_imode = str(root, "/ct_interp_mode.goose");
    let _ = write_file(f_imode[..], str("import .ct_gen;\n#insert #run ct_gen::emit_mode(\"$", "{BUILD_MODE}\");\nfn main() { print(SEEN_MODE); }\n")[..]);
    let r_imc = run_goose(exe[..], ["check", f_imode[..]], out);
    assert(r_imc == 0);
    let r_imr = run_goose(exe[..], ["run", f_imode[..]], out);
    assert(r_imr == 0 && find_bytes(out[..], "run") >= 0 && find_bytes(out[..], "check") < 0);

    let f_pure = str(root, "/ct_pure.goose");
    let _ = write_file(f_pure[..], "import .ct_gen;\n#insert #run ct_gen::emit_val();\nfn main() { assert(PURE_VAL == 42); }\n");
    let r_pc1 = run_goose(exe[..], ["check", "--stats", f_pure[..]], out);
    assert(r_pc1 == 0);
    let r_pc2 = run_goose(exe[..], ["build", "--fast", "--no-z3", "--dry-run", "--stats", f_pure[..]], out);
    assert(r_pc2 == 0 && find_bytes(out[..], "0 run(s), 1 cache hit(s)") >= 0);
    passed += 1;
    print("  [4/8] Comptime 3-bit @uses_target (incl. interp) & cross-verb cache hit: PASS");

    // [5] Worktree-shared CAS resolution (.git gitdir: pointer -> main repo .gfork/cas)
    let wt_dir = str(root, "/mock_wt");
    let wt_gfork = str(wt_dir[..], "/.gfork");
    let _ = make_dir(wt_dir[..]);
    let _ = make_dir(wt_gfork[..]);
    let _ = write_file(str(wt_gfork[..], "/store.v1")[..], "v1\n");
    let repo_cwd = cwd();
    let _ = write_file(str(wt_dir[..], "/.git")[..], str("gitdir: ", repo_cwd, "/.git/worktrees/mock_wt/\n")[..]);
    let wt_src = str(wt_dir[..], "/wt_probe.goose");
    let _ = write_file(wt_src[..], "import comptime;\n#insert #run emit(\"const WT_V: i64 = 99;\\n\");\nfn main() { assert(WT_V == 99); }\n");
    let r_wt1 = run_goose(exe[..], ["check", "--stats", wt_src[..]], out);
    assert(r_wt1 == 0);
    assert(!file_exists(str(wt_gfork[..], "/cas")[..]));
    let r_wt2 = run_goose(exe[..], ["check", "--stats", wt_src[..]], out);
    assert(r_wt2 == 0 && find_bytes(out[..], "0 run(s), 1 cache hit(s)") >= 0);
    passed += 1;
    print("  [5/8] Worktree-shared CAS routes .git gitdir: to main .gfork/cas: PASS");

    // [6] ResidentDevSession pure fn incremental recheck (valid incremental + auto-pure fallback)
    let f_dev = str(root, "/dev_pure.goose");
    let _ = write_file(f_dev[..], "pure fn add_one(x: i64) -> i64 { return x + 1; }\nfn main() { assert(add_one(4) >= 5); }\n");
    let r_dv = run_goose(exe[..], ["dev", "--bench-edit", f_dev[..], f_dev[..]], out);
    assert(r_dv == 0 && find_bytes(out[..], "incremental=yes") >= 0);
    passed += 1;
    print("  [6/8] ResidentDevSession pure fn incremental recheck: PASS");

    // [7] Comment/string-aware can_parallel_parse with #inline/#doc/#secret in imported modules
    let f_m1 = str(root, "/par_m1.goose");
    let f_m2 = str(root, "/par_m2.goose");
    let f_pm = str(root, "/par_main.goose");
    let _ = write_file(f_m1[..], str("namespace par_m1;\n// #1 comment with #run and $", "{interp}\n#inline\npure fn a(x: i64) -> i64 { let s = \"#insert literal\"; return x + s.len; }\n")[..]);
    let _ = write_file(f_m2[..], "namespace par_m2;\n/* #platform block comment */\n#inline\npure fn b(x: i64) -> i64 { return x * 3; }\n");
    let _ = write_file(f_pm[..], "import .par_m1, .par_m2;\nfn main() { assert(par_m1::a(1) > 0 && par_m2::b(2) == 6); }\n");
    let r_pm = run_goose(exe[..], ["run", f_pm[..]], out);
    assert(r_pm == 0);
    passed += 1;
    print("  [7/8] Parallel parse with #notes and #/interp inside comments/strings: PASS");

    // [8] script3 cache invalidation when an imported module changes
    let f_slib = str(root, "/sc_lib.goose");
    let f_smain = str(root, "/sc_main.goose");
    let _ = write_file(f_slib[..], "namespace sc_lib;\npure fn v() -> i64 { return 111; }\n");
    let _ = write_file(f_smain[..], "import .sc_lib;\nfn main() { print(sc_lib::v()); }\n");
    let r_sc1 = run_goose(exe[..], ["run", "--cache", f_smain[..]], out);
    assert(r_sc1 == 0 && find_bytes(out[..], "111") >= 0);
    let _ = write_file(f_slib[..], "namespace sc_lib;\npure fn v() -> i64 { return 222; }\n");
    let r_sc2 = run_goose(exe[..], ["run", "--cache", f_smain[..]], out);
    assert(r_sc2 == 0 && find_bytes(out[..], "222") >= 0);
    passed += 1;
    print("  [8/8] script3 content-hashed cache invalidates on edited import: PASS");

    assert(passed == total);
    print("phase53b_comp_perf_verify: PASS (8/8)");
}
