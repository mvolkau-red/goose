// Phase 37 / Stage 37A Track 4 Verification: Hardened Production WebAssembly (Stages W0-W2).
// Verifies:
//   [1] W0 ABI lock (`_Static_assert` on slices/growables/soa), `#run` host-64/target-32 split,
//       pointer-bake fail-closed rejection, `usesthreads` compile-fail on WASM.
//   [2] W0 shadow-stack fix: `os::read_file` > 160 KiB inside WASI (`wasmtime` + `node:wasi`).
//   [3] W1 pre-write `GS_GROW_CHECK`: open-end tail stack growing > 1.2 MiB on wasm32 (256 KiB init),
//       middle-stack fail-closed `gs_stack_overflow`, and native `-DGS_GROW_CHECK=1 -DGS_STACK_RESERVE=65536` torture.
//   [4] W2 SIMD128 (`v128`) bit-exact parity (`vsimd` pshufb 0..255, movemask, f32 NaN min/max,
//       clmul64(~0ULL), `json`, `blake3`, `gfork_columns`) across Native vs wasm32-simd128 vs wasm32-no-simd vs wasm64.
//   [5] W2 zero-C++ `glue.goose` (`gfork.mjs`/`gfork.d.ts`/`gfork.wit`) + `--target wasm32-wasi --shared`
//       Edge Policy Isolate (`< 150 KiB`), `checks::wasm_safe(true)`, `--audit-policy policies/wasm_sandbox.policy`,
//       and LIVE Node.js ESM execution calling scalar + `u64`/`u32` MSB + `bool` + mutable/const slice exports.
import std, os, proc, fs, test, build;

fn find_tool(cmd: const u8[:], flag: const u8[:]) -> bool {
    var o: u8[>..] = [];
    var e: u8[>..] = [];
    return proc::run_args([cmd, flag], o, e) == 0;
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    if av.len > 1 {
        goose.append(av[1]);
    } else {
        #if TARGET_OS == "windows" { goose.append("build_win/goose.exe"); }
        else { goose.append("build/goose"); }
    }
    let g_s: const u8[:] = goose;

    let has_zig = find_tool("zig", "version");
    let has_wasmtime = find_tool("wasmtime", "--version");
    let has_node = find_tool("node", "--version");

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var work: u8[>..] = [];
    fs::join(work, td, str("goose_37a4_wasm_", pid()));
    let _ = fs::remove_tree(work);
    assert(fs::make_dirs(work));

    var t = test::begin(20261216);

    // -------------------------------------------------------------------------
    // Test 1: Native `-DGS_GROW_CHECK=1 -DGS_STACK_RESERVE=65536` Torture Gate
    //         (proves 100% pre-write bounds checking catches overflow BEFORE SIGSEGV)
    // -------------------------------------------------------------------------
    {
        var tort_src: u8[>..] = [];
        fs::join(tort_src, work, "grow_torture.goose");
        let ts_code = str(
            "import std;\n",
            "fn main() {\n",
            "    var xs: u8[>..] = [];\n",
            "    for i in 0..100000 { xs.push((i & 255) as u8); }\n",
            "    print(xs.len);\n",
            "}\n");
        assert(write_file(tort_src, ts_code));
        var tort_bin: u8[>..] = [];
        #if TARGET_OS == "windows" { fs::join(tort_bin, work, "grow_torture.exe"); }
        else { fs::join(tort_bin, work, "grow_torture"); }
        var bo: u8[>..] = [];
        var be: u8[>..] = [];
        let ec = proc::run_args([g_s, "build", "--standalone", "-D", "GS_GROW_CHECK=1",
                                 "-D", "GS_STACK_RESERVE=65536", tort_src[..], "-o", tort_bin[..]], bo, be);
        var ro: u8[>..] = [];
        var re: u8[>..] = [];
        let tb_s: const u8[:] = tort_bin;
        let rrc = if ec == 0 { proc::run_args([tb_s], ro, re) } else { -1 };
        test::check(t, "w1_native_grow_check_catches_overflow_cleanly",
                    ec == 0 && rrc == 1 && test::contains(re, "data stack overflow"),
                    str("ec=", ec, " rrc=", rrc, " re=", re, " be=", be));
    }

    // -------------------------------------------------------------------------
    // Test 2: Negative Policy & `checks::wasm_safe` Tests (Always Run)
    // -------------------------------------------------------------------------
    {
        var bad_fs: u8[>..] = [];
        fs::join(bad_fs, work, "bad_sandbox_fs.goose");
        assert(write_file(bad_fs, str(
            "import std, os;\n",
            "fn main() { let s, _ = read_file(\"x.txt\"); print(s.len); }\n")));
        var o1: u8[>..] = [];
        var e1: u8[>..] = [];
        let rc1 = proc::run_args([g_s, "check", "--audit-policy", "policies/wasm_sandbox.policy", bad_fs[..]], o1, e1);
        test::check(t, "w2_audit_policy_wasm_sandbox_rejects_fs",
                    rc1 != 0 && test::contains(e1, "disallowed transitive effect Fs"), e1);

        var bad_sec: u8[>..] = [];
        fs::join(bad_sec, work, "bad_wasm_secret.goose");
        assert(write_file(bad_sec, str(
            "import std;\n",
            "#import checks;\n",
            "#secret struct ApiKey { raw: u64 }\n",
            "struct WrappedKey { k: ApiKey }\n",
            "type KeyAlias = WrappedKey;\n",
            "struct FieldSecret { #secret tok: u64 }\n",
            "export fn leak_wrap(k: KeyAlias) -> u64 { return k.k.raw; }\n",
            "export fn leak_field(c: FieldSecret) -> u64 { return c.tok; }\n",
            "#check #run checks::wasm_safe(true);\n",
            "fn main() {}\n")));
        var o2: u8[>..] = [];
        var e2: u8[>..] = [];
        let rc2 = proc::run_args([g_s, "check", bad_sec[..]], o2, e2);
        test::check(t, "w2_checks_wasm_safe_rejects_transitive_secret_exports",
                    rc2 != 0 && test::contains(e2, "leak_wrap") && test::contains(e2, "leak_field"), e2);

        var bad_ab: u8[>..] = [];
        fs::join(bad_ab, work, "bad_wasm_abort.goose");
        assert(write_file(bad_ab, str(
            "import std;\n",
            "#import checks;\n",
            "fn boom(x: i64) -> i64 { assert(x > 0); return x; }\n",
            "#check #run checks::wasm_safe(false, false);\n",
            "fn main() { print(boom(1)); }\n")));
        var o3: u8[>..] = [];
        var e3: u8[>..] = [];
        let rc3 = proc::run_args([g_s, "check", bad_ab[..]], o3, e3);
        test::check(t, "w2_checks_wasm_safe_allow_abort_false_works_outside_sandbox",
                    rc3 != 0 && test::contains(e3, "forbidden WASM effect"), e3);
    }

    // -------------------------------------------------------------------------
    // Test 3: `usesthreads` Compile-Fail & `#run` Pointer-Bake Rejection on WASM
    // -------------------------------------------------------------------------
    {
        var th_src: u8[>..] = [];
        fs::join(th_src, work, "bad_wasm_threads.goose");
        assert(write_file(th_src, str(
            "import std;\n",
            "fn main() { let s = par for i in 0..8 reduce(+) { i }; print(s); }\n")));
        var th_c: u8[>..] = [];
        fs::join(th_c, work, "bad_wasm_threads.c");
        var o1: u8[>..] = [];
        var e1: u8[>..] = [];
        let rc1 = proc::run_args([g_s, "--target", "wasm32-wasi", th_src[..], "-o", th_c[..]], o1, e1);
        test::check(t, "w0_wasm_rejects_threads_at_compile_time",
                    rc1 != 0 && test::contains(e1, "not supported on WebAssembly"), e1);

        var pb_src: u8[>..] = [];
        fs::join(pb_src, work, "bad_wasm_ptr_bake.goose");
        assert(write_file(pb_src, str(
            "import std;\n",
            "fn main() {\n",
            "    let bad: (const u8[:])[2] = #run [\"hi\", \"wasm\"];\n",
            "    print(bad[0].len);\n",
            "}\n")));
        var pb_c: u8[>..] = [];
        fs::join(pb_c, work, "bad_wasm_ptr_bake.c");
        var o2: u8[>..] = [];
        var e2: u8[>..] = [];
        let rc2 = proc::run_args([g_s, "--target", "wasm32-wasi", pb_src[..], "-o", pb_c[..]], o2, e2);
        test::check(t, "w0_wasm32_rejects_cross_ptr_width_bake",
                    rc2 != 0 && (test::contains(e2, "containing pointers/slices") ||
                                 test::contains(e2, "must be flat, fixed-size data")), e2);
    }

    if !has_zig {
        print("  [info] zig not on PATH; skipping live wasm binary execution checks");
        let _ = fs::remove_tree(work);
        let rc = test::finish(t, "phase37a_track4_wasm");
        if rc != 0 { exit(rc); }
        return;
    }

    // -------------------------------------------------------------------------
    // Test 4: W0 ABI Lock (`_Static_assert`, slices in growable arrays, `soa struct`, `#run`)
    //         + W1 Open-End Tail Growth (> 1.2 MiB on 256 KiB wasm32 stack)
    //         + W0 Shadow-Stack Fix (`os::read_file` > 160 KiB)
    // -------------------------------------------------------------------------
    {
        var big_file: u8[>..] = [];
        fs::join(big_file, work, "big_160k.bin");
        var payload: u8[>..] = [];
        for i in 0..165000 { payload.push(((i * 31 + 7) & 255) as u8); }
        assert(write_file(big_file, payload));

        var abi_src: u8[>..] = [];
        fs::join(abi_src, work, "wasm_abi_grow_io.goose");
        var abi_code: u8[>..] = [];
        abi_code.append("import std, os, blake3, crc32;\n");
        abi_code.append("struct TaggedSlice { s: const u8[:], id: i64 }\n");
        abi_code.append("soa struct VecRow { x: i64, y: i64, tag: u8 }\n");
        abi_code.append("fn main() {\n");
        abi_code.append("    let magic = #run crc32::checksum(\"wasm-abi-lock\");\n");
        abi_code.append("    var items: TaggedSlice[>..] = [];\n");
        abi_code.append("    items.push(TaggedSlice { s: \"alpha\", id: 10 });\n");
        abi_code.append("    items.push(TaggedSlice { s: \"beta_wasm\", id: 20 });\n");
        abi_code.append("    var pts: VecRow[>..] = [];\n");
        abi_code.append("    for i in 0..200 { pts.push(VecRow { x: i * 3, y: i * 5, tag: (i & 255) as u8 }); }\n");
        abi_code.append("    var pt_sum: i64 = 0;\n");
        abi_code.append("    for i in 0..pts.len { pt_sum += pts[i].x + pts[i].y + pts[i].tag; }\n");
        abi_code.append("    let av = args();\n");
        abi_code.append("    var f_len: i64 = 0;\n");
        abi_code.append("    var f_b0: u8 = 0;\n");
        abi_code.append("    if av.len > 1 {\n");
        abi_code.append("        let data, ok = read_file(av[1]);\n");
        abi_code.append("        assert(ok);\n");
        abi_code.append("        f_len = data.len;\n");
        abi_code.append("        f_b0 = blake3::hash(data)[0];\n");
        abi_code.append("    }\n");
        abi_code.append("    print(magic, \":\", items[1].s, \":\", pt_sum, \":\", f_len, \":\", f_b0);\n");
        abi_code.append("}\n");
        assert(write_file(abi_src, abi_code));

        // Native JIT reference
        var o_nat: u8[>..] = [];
        var e_nat: u8[>..] = [];
        let rc_nat = proc::run_args([g_s, "run", "--no-cache", abi_src[..], "--", big_file[..]], o_nat, e_nat);
        test::check(t, "w0_w1_native_reference_ok", rc_nat == 0, e_nat);

        // Compile wasm32-wasi
        var w32: u8[>..] = [];
        fs::join(w32, work, "abi_w32.wasm");
        var bo32: u8[>..] = [];
        var be32: u8[>..] = [];
        let b32 = proc::run_args([g_s, "build", "--target", "wasm32-wasi", "--audit-policy", "policies/wasi_portable.policy",
                                  abi_src[..], "-o", w32[..]], bo32, be32);
        test::check(t, "w0_w1_build_wasm32_wasi", b32 == 0, be32);

        if b32 == 0 && has_wasmtime {
            var ow: u8[>..] = [];
            var ew: u8[>..] = [];
            let dir_arg = str("--dir=", work, "::", work);
            let rw = proc::run_args(["wasmtime", dir_arg[..], w32[..], big_file[..]], ow, ew);
            test::check(t, "w0_w1_wasm32_wasmtime_exact_parity",
                        rw == 0 && ow == o_nat, str("rw=", rw, " ow=", ow, " nat=", o_nat, " ew=", ew));
        }
        if b32 == 0 && has_node {
            let bf_s: const u8[:] = big_file;
            let nr = build::run_wasm_node(w32, [bf_s], work);
            test::check(t, "w0_w1_wasm32_node_wasi_exact_parity",
                        nr.code == 0 && nr.out == o_nat,
                        str("rc=", nr.code, " out=", nr.out, " nat=", o_nat, " err=", nr.err));
        }

        // Verify wasm64-wasi C codegen ABI lock (`_Static_assert` 64-bit ptrs: gs_rhdr==16, sl_u8==16),
        // and also build/run live if the installed C toolchain bundles wasm64 wasi-libc.
        var w64_c: u8[>..] = [];
        fs::join(w64_c, work, "abi_w64.c");
        var bo64c: u8[>..] = [];
        var be64c: u8[>..] = [];
        let b64c = proc::run_args([g_s, "--target", "wasm64-wasi", abi_src[..], "-o", w64_c[..]], bo64c, be64c);
        let c64_txt, c64_ok = read_file(w64_c);
        test::check(t, "w0_wasm64_abi_codegen_static_asserts_64bit",
                    b64c == 0 && c64_ok &&
                    test::contains(c64_txt, "_Static_assert(sizeof(gs_rhdr) == 16") &&
                    test::contains(c64_txt, "_Static_assert(sizeof(sl_u8) == 16"),
                    be64c);
        var w64: u8[>..] = [];
        fs::join(w64, work, "abi_w64.wasm");
        var bo64: u8[>..] = [];
        var be64: u8[>..] = [];
        let b64 = proc::run_args([g_s, "build", "--target", "wasm64-wasi", abi_src[..], "-o", w64[..]], bo64, be64);
        if b64 == 0 && has_wasmtime {
            var ow64: u8[>..] = [];
            var ew64: u8[>..] = [];
            let dir_arg = str("--dir=", work, "::", work);
            let rw64 = proc::run_args(["wasmtime", dir_arg[..], w64[..], big_file[..]], ow64, ew64);
            test::check(t, "w0_w1_wasm64_wasmtime_exact_parity",
                        rw64 == 0 && ow64 == o_nat, str("rw=", rw64, " ow=", ow64, " nat=", o_nat, " ew=", ew64));
        }
    }

    // -------------------------------------------------------------------------
    // Test 5: W1 Open-End Tail Growth (> 1.3 MiB on 256 KiB wasm32 stack)
    //         AND Middle-Partition Overflow Fails Closed on wasm32
    // -------------------------------------------------------------------------
    if has_wasmtime || has_node {
        var tail_src: u8[>..] = [];
        fs::join(tail_src, work, "wasm_tail_grow.goose");
        assert(write_file(tail_src, str(
            "import std, blake3;\n",
            "fn main() {\n",
            "    var big: u8[>..] = [];\n",
            "    for i in 0..1300000 { big.push(((i * 13 + 3) & 255) as u8); }\n",
            "    let h = blake3::hash(big[..]);\n",
            "    print(big.len, \":\", h[0]);\n",
            "}\n")));
        var o_tnat: u8[>..] = [];
        var e_tnat: u8[>..] = [];
        let r_tnat = proc::run_args([g_s, "run", "--no-cache", tail_src[..]], o_tnat, e_tnat);
        var wtail: u8[>..] = [];
        fs::join(wtail, work, "wasm_tail_grow.wasm");
        var bot: u8[>..] = [];
        var bet: u8[>..] = [];
        let bt = proc::run_args([g_s, "build", "--target", "wasm32-wasi", tail_src[..], "-o", wtail[..]], bot, bet);
        if r_tnat == 0 && bt == 0 {
            var ot: u8[>..] = [];
            var et: u8[>..] = [];
            let rt = if has_wasmtime { proc::run_args(["wasmtime", wtail[..]], ot, et) }
                     else { let nr = build::run_wasm_node(wtail); ot.append(nr.out); et.append(nr.err); nr.code };
            test::check(t, "w1_wasm32_open_end_tail_grows_past_1_2mib_inplace",
                        rt == 0 && ot == o_tnat,
                        str("rt=", rt, " ot=", ot, " nat=", o_tnat, " et=", et));
        } else {
            test::check(t, "w1_wasm32_open_end_tail_grows_past_1_2mib_inplace", false, bet);
        }

        var mid_src: u8[>..] = [];
        fs::join(mid_src, work, "wasm_mid_overflow.goose");
        assert(write_file(mid_src, str(
            "import std;\n",
            "fn main() {\n",
            "    var a: u8[>..] = [];\n",
            "    var b: u8[>..] = [];\n",
            "    a.push(1);\n",
            "    for i in 0..350000 { b.push((i & 255) as u8); }\n",
            "    print(a.len + b.len);\n",
            "}\n")));
        var wmid: u8[>..] = [];
        fs::join(wmid, work, "wasm_mid_overflow.wasm");
        var bom: u8[>..] = [];
        var bem: u8[>..] = [];
        let bm = proc::run_args([g_s, "build", "--target", "wasm32-wasi", mid_src[..], "-o", wmid[..]], bom, bem);
        if bm == 0 {
            var om: u8[>..] = [];
            var em: u8[>..] = [];
            let rm = if has_wasmtime { proc::run_args(["wasmtime", wmid[..]], om, em) }
                     else { let nr = build::run_wasm_node(wmid); om.append(nr.out); em.append(nr.err); nr.code };
            test::check(t, "w1_wasm32_middle_stack_overflow_fails_closed",
                        rm != 0 && test::contains(em, "data stack overflow"),
                        str("rm=", rm, " em=", em));
        } else {
            test::check(t, "w1_wasm32_middle_stack_overflow_fails_closed", false, bem);
        }
    }

    // -------------------------------------------------------------------------
    // Test 6: W2 SIMD128 `v128` Bit-Exact Parity (vsimd + json + blake3 + gfork_columns)
    // -------------------------------------------------------------------------
    {
        var simd_src: u8[>..] = [];
        fs::join(simd_src, work, "wasm_simd128_parity.goose");
        var sc: u8[>..] = [];
        sc.append("import std, binary, vsimd, json, blake3, gfork_columns;\n");
        sc.append("fn main() {\n");
        sc.append("    var lut: u8[16] = [10,20,30,40,50,60,70,80,90,100,110,120,130,140,150,160];\n");
        sc.append("    var idx: u8[16] = [0,15,16,31,47,127,128,255,1,2,33,64,129,200,7,14];\n");
        sc.append("    let shuf = vsimd::pshufb_u8x16(vsimd::load_u8x16(lut[..], 0), vsimd::load_u8x16(idx[..], 0));\n");
        sc.append("    var shuf_out: u8[16] = [0; 16];\n");
        sc.append("    vsimd::store_u8x16(shuf_out[..], 0, shuf);\n");
        sc.append("    var shuf_chk: u64 = 0;\n");
        sc.append("    for i in 0..16 { shuf_chk = shuf_chk * 131 + shuf_out[i]; }\n");
        sc.append("    let mm16 = vsimd::movemask_u8x16(shuf);\n");
        sc.append("    let pm = vsimd::clmul64(0x123456789ABCDEF0, 0xFFFFFFFFFFFFFFFF);\n");
        sc.append("    let nan_v: f32 = 0.0 / 0.0;\n");
        sc.append("    var fa: f32[8] = [1.5, -2.0, nan_v, 4.0, 5.0, nan_v, -0.0, 9.0];\n");
        sc.append("    var fb: f32[8] = [2.5, -5.0, 3.0, nan_v, 5.0, nan_v, 0.0, -1.0];\n");
        sc.append("    var fmin: f32[8] = [0.0; 8];\n");
        sc.append("    var fmax: f32[8] = [0.0; 8];\n");
        sc.append("    vsimd::store_f32x8(fmin[..], 0, vsimd::min_f32x8(vsimd::load_f32x8(fa[..], 0), vsimd::load_f32x8(fb[..], 0)));\n");
        sc.append("    vsimd::store_f32x8(fmax[..], 0, vsimd::max_f32x8(vsimd::load_f32x8(fa[..], 0), vsimd::load_f32x8(fb[..], 0)));\n");
        sc.append("    var fbits: u64 = 0;\n");
        sc.append("    for i in 0..8 {\n");
        sc.append("        let bi = binary::bits_of_f32(fmin[i]);\n");
        sc.append("        let bx = binary::bits_of_f32(fmax[i]);\n");
        sc.append("        fbits = fbits * 31 + (if (bi & 0x7F800000) == 0x7F800000 && (bi & 0x7FFFFF) != 0 { 0x7FC00000 } else { bi as u64 });\n");
        sc.append("        fbits = fbits * 31 + (if (bx & 0x7F800000) == 0x7F800000 && (bx & 0x7FFFFF) != 0 { 0x7FC00000 } else { bx as u64 });\n");
        sc.append("    }\n");
        sc.append("    var jbuf: u8[>..] = [];\n");
        sc.append("    jbuf.append(\"{\\\"users\\\":[{\\\"id\\\":1,\\\"name\\\":\\\"alice\\\\\\\"x\\\"},{\\\"id\\\":2,\\\"name\\\":\\\"bob\\\"}],\\\"ok\\\":true}\");\n");
        sc.append("    var jdoc: json::Node[>..] = [];\n");
        sc.append("    var jdec: u8[>..] = [];\n");
        sc.append("    let jroot, _ = json::parse(jbuf[..], jdoc, jdec);\n");
        sc.append("    let j_ok = jroot != null && jdoc.len > 0;\n");
        sc.append("    let jh = blake3::hash(jbuf[..]);\n");
        sc.append("    var col: u32[>..] = [];\n");
        sc.append("    for i in 0..128 { col.push(((i * 17) + 500) as u32); }\n");
        sc.append("    var cenc: u8[>..] = [];\n");
        sc.append("    gfork_columns::encode_for_u32(col[..], cenc);\n");
        sc.append("    var cdec: u32[>..] = [];\n");
        sc.append("    assert(gfork_columns::decode_for_u32(cenc[..], cdec));\n");
        sc.append("    var csum: u64 = 0;\n");
        sc.append("    for v in cdec { csum += v; }\n");
        sc.append("    var lut32: u8[32] = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32];\n");
        sc.append("    var idx32: u8[32] = [0,15,16,127,128,255,3,7,1,2,33,64,129,200,7,14,15,0,31,128,4,5,6,7,255,19,20,21,8,9,10,11];\n");
        sc.append("    let shuf32 = vsimd::pshufb_u8x32(vsimd::load_u8x32(lut32[..], 0), vsimd::load_u8x32(idx32[..], 0));\n");
        sc.append("    let mm32 = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(shuf32, vsimd::splat_u8x32(0)));\n");
        sc.append("    var ua: u32[8] = [0x80000001, 5, 0xFFFFFFFF, 0, 100, 200, 300, 400];\n");
        sc.append("    var ub: u32[8] = [1, 0x80000000, 10, 0, 150, 150, 300, 500];\n");
        sc.append("    var perm_i: u32[8] = [7, 6, 5, 4, 3, 2, 1, 0];\n");
        sc.append("    let vu_a = vsimd::load_u32x8(ua[..], 0);\n");
        sc.append("    let vu_b = vsimd::load_u32x8(ub[..], 0);\n");
        sc.append("    let m_gt_u32 = vsimd::movemask_u32x8(vsimd::cmpgt_u32x8(vu_a, vu_b));\n");
        sc.append("    let m_gt_i32 = vsimd::movemask_u32x8(vsimd::cmpgt_i32x8(vu_a, vu_b));\n");
        sc.append("    let v_perm = vsimd::permd_u32x8(vsimd::min_u32x8(vu_a, vu_b), vsimd::load_u32x8(perm_i[..], 0));\n");
        sc.append("    let v_bl32 = vsimd::blendv_u32x8(vu_a, vu_b, vsimd::cmpgt_u32x8(vu_a, vu_b));\n");
        sc.append("    let v_rot8 = vsimd::rotr_u32x8(vsimd::unpacklo_u32x8(vu_a, vu_b), 7) ^ vsimd::rotr_u32x8(vsimd::unpackhi_u32x8(vu_a, vu_b), 16);\n");
        sc.append("    let v_p2 = vsimd::perm2x128_lo_u32x8(vsimd::unpacklo_u64_u32x8(vu_a, vu_b), vsimd::unpackhi_u64_u32x8(vu_a, vu_b)) ^ vsimd::perm2x128_hi_u32x8(vu_a, vu_b);\n");
        sc.append("    let v_r4 = vsimd::rotr_u32x4(vsimd::load_u32x4(ua[..], 0), 12);\n");
        sc.append("    var qa: u64[4] = [0x8000000000000001, 5, 0xFFFFFFFFFFFFFFFF, 10];\n");
        sc.append("    var qb: u64[4] = [1, 0x8000000000000000, 2, 10];\n");
        sc.append("    let vq_a = vsimd::load_u64x4(qa[..], 0);\n");
        sc.append("    let vq_b = vsimd::load_u64x4(qb[..], 0);\n");
        sc.append("    let m_gt_u64 = vsimd::movemask_u64x4(vsimd::cmpgt_u64x4(vq_a, vq_b));\n");
        sc.append("    let m_gt_i64 = vsimd::movemask_u64x4(vsimd::cmpgt_i64x4(vq_a, vq_b));\n");
        sc.append("    let qsum = vsimd::hsum_u64x4(vsimd::max_u64x4(vq_a, vq_b));\n");
        sc.append("    var da: f64[4] = [1.5, -2.0, 0.0 / 0.0, 4.0];\n");
        sc.append("    var db: f64[4] = [2.5, -5.0, 3.0, 0.0 / 0.0];\n");
        sc.append("    let vd_m = vsimd::min_f64x4(vsimd::load_f64x4(da[..], 0), vsimd::load_f64x4(db[..], 0));\n");
        sc.append("    let d_lt = vsimd::movemask_f64x4(vsimd::cmplt_f64x4(vsimd::load_f64x4(da[..], 0), vsimd::load_f64x4(db[..], 0)));\n");
        sc.append("    let simd_extra: u64 = (mm32 as u64) ^ ((m_gt_u32 as u64) << 8) ^ ((m_gt_i32 as u64) << 16) ^ ((m_gt_u64 as u64) << 24) ^ ((m_gt_i64 as u64) << 32) ^ ((d_lt as u64) << 40) ^ (vsimd::hsum_u32x8(v_perm) as u64) ^ (vsimd::hsum_u32x8(v_bl32) as u64) ^ (vsimd::hsum_u32x8(v_rot8) as u64) ^ (vsimd::hsum_u32x8(v_p2) as u64) ^ (v_r4.v[0] as u64) ^ (v_r4.v[3] as u64) ^ qsum ^ (if vd_m.v[0] == 1.5 && vd_m.v[1] == -5.0 { 1 } else { 0 });\n");
        sc.append("    print(shuf_chk, \":\", mm16, \":\", pm, \":\", fbits, \":\", j_ok, \":\", jh[0], \":\", csum, \":\", simd_extra);\n");
        sc.append("}\n");
        assert(write_file(simd_src, sc));

        var o_nat: u8[>..] = [];
        var e_nat: u8[>..] = [];
        let rc_nat = proc::run_args([g_s, "run", "--no-cache", simd_src[..]], o_nat, e_nat);
        test::check(t, "w2_simd128_native_reference_ok", rc_nat == 0, e_nat);

        var ws1: u8[>..] = [];
        fs::join(ws1, work, "simd128.wasm");
        var bo1: u8[>..] = [];
        var be1: u8[>..] = [];
        let b1 = proc::run_args([g_s, "build", "--release", "--target", "wasm32-wasi", simd_src[..], "-o", ws1[..]], bo1, be1);
        test::check(t, "w2_build_wasm32_simd128", b1 == 0, be1);

        var ws0: u8[>..] = [];
        fs::join(ws0, work, "nosimd.wasm");
        var bo0: u8[>..] = [];
        var be0: u8[>..] = [];
        let b0 = proc::run_args([g_s, "build", "--release", "--target", "wasm32-wasi", "--cpu=no-simd", simd_src[..], "-o", ws0[..]], bo0, be0);
        test::check(t, "w2_build_wasm32_nosimd", b0 == 0, be0);

        if b1 == 0 && b0 == 0 && (has_wasmtime || has_node) {
            var o1: u8[>..] = [];
            var e1: u8[>..] = [];
            let r1 = if has_wasmtime { proc::run_args(["wasmtime", ws1[..]], o1, e1) }
                     else { let nr = build::run_wasm_node(ws1); o1.append(nr.out); e1.append(nr.err); nr.code };
            var o0: u8[>..] = [];
            var e0: u8[>..] = [];
            let r0 = if has_wasmtime { proc::run_args(["wasmtime", ws0[..]], o0, e0) }
                     else { let nr = build::run_wasm_node(ws0); o0.append(nr.out); e0.append(nr.err); nr.code };
            test::check(t, "w2_simd128_bit_exact_parity_vs_scalar_and_native",
                        r1 == 0 && r0 == 0 && o1 == o_nat && o0 == o_nat,
                        str("r1=", r1, " o1=", o1, " r0=", r0, " o0=", o0, " nat=", o_nat, " e1=", e1));
        }
    }

    // -------------------------------------------------------------------------
    // Test 7: W2 Zero-C++ `glue.goose` + Freestanding Reactor `--shared` + Edge Policy Isolate
    //         Executed LIVE via Node.js ESM (`gfork.mjs` / `gfork.d.ts` / `gfork.wit`)
    // -------------------------------------------------------------------------
    {
        var iso_dir: u8[>..] = [];
        fs::join(iso_dir, work, "isolate");
        assert(fs::make_dirs(iso_dir));

        var js_path: u8[>..] = [];
        fs::join(js_path, iso_dir, "gfork.mjs");
        var dts_path: u8[>..] = [];
        fs::join(dts_path, iso_dir, "gfork.d.ts");
        var wit_path: u8[>..] = [];
        fs::join(wit_path, iso_dir, "gfork.wit");
        var wasm_path: u8[>..] = [];
        fs::join(wasm_path, iso_dir, "policy_isolate.wasm");
        var iso_src: u8[>..] = [];
        fs::join(iso_src, iso_dir, "policy_isolate.goose");

        // Escape Windows backslashes if any inside Goose string literals
        var jsp_lit: u8[>..] = [];
        for b in js_path { if b == '\\' { jsp_lit.push('/'); } else { jsp_lit.push(b); } }
        var dtsp_lit: u8[>..] = [];
        for b in dts_path { if b == '\\' { dtsp_lit.push('/'); } else { dtsp_lit.push(b); } }
        var witp_lit: u8[>..] = [];
        for b in wit_path { if b == '\\' { witp_lit.push('/'); } else { witp_lit.push(b); } }

        var cwd_buf: u8[>..] = [];
        assert(cwd(cwd_buf));
        var pkg_dir: u8[>..] = [];
        fs::join(pkg_dir, cwd_buf, "packages/gfork_bridge");
        var pkg_lit: u8[>..] = [];
        for b in pkg_dir { if b == '\\' { pkg_lit.push('/'); } else { pkg_lit.push(b); } }

        var src: u8[>..] = [];
        src.append("import std, blake3;\n");
        src.append("#import checks;\n");
        format(src, "import glue from \"", pkg_lit, "\";\n\n");
        src.append("var g_reply: u8[>..] = [];\n\n");
        src.append("export fn score_policy(ex: i64, mem: i64) -> i64 {\n");
        src.append("    return if ex == 1 && mem > 0 { mem * 10 + 1 } else { 0 };\n");
        src.append("}\n\n");
        src.append("export fn hi_u64() -> u64 { return 0xFFFFFFFFFFFFFFF5; }\n");
        src.append("export fn hi_u32() -> u32 { return 0x8000002A; }\n");
        src.append("export fn flip_bool(v: bool) -> bool { return !v; }\n");
        src.append("export fn xor_inplace(buf: u8[:]) -> i64 {\n");
        src.append("    for i in 0..buf.len { buf[i] = buf[i] ^ 0x5A; }\n");
        src.append("    return buf.len;\n");
        src.append("}\n\n");
        src.append("export fn sign_claim(payload: const u8[:]) -> const u8[:] {\n");
        src.append("    let h = blake3::hash(payload);\n");
        src.append("    g_reply.clear();\n");
        src.append("    g_reply.append(\"ok:\");\n");
        src.append("    format(g_reply, h[0], \":\", payload.len);\n");
        src.append("    return g_reply[..];\n");
        src.append("}\n\n");
        src.append("#check #run checks::wasm_safe(true);\n");
        format(src, "#check #run gfork_glue::write_wasm_glue(\"", jsp_lit, "\", \"", dtsp_lit, "\", \"", witp_lit, "\", \"./policy_isolate.wasm\");\n");
        assert(write_file(iso_src, src));

        var bo: u8[>..] = [];
        var be: u8[>..] = [];
        let br = proc::run_args([g_s, "build", "--release", "--target", "wasm32-wasi", "--shared",
                                 "--audit-policy", "policies/wasm_sandbox.policy",
                                 iso_src[..], "-o", wasm_path[..]], bo, be);
        test::check(t, "w2_build_wasi_reactor_policy_isolate", br == 0, be);

        if br == 0 {
            let wb, wok = read_file(wasm_path);
            let dts, dok = read_file(dts_path);
            let wit, wiok = read_file(wit_path);
            test::check(t, "w2_reactor_size_under_150kib",
                        wok && wb.len > 0 && wb.len < 150 * 1024,
                        str("wasm bytes=", wb.len));
            test::check(t, "w2_glue_emits_dts_and_wit",
                        dok && wiok &&
                        test::contains(dts, "score_policy(ex: bigint, mem: bigint): bigint") &&
                        test::contains(dts, "xor_inplace(buf: Uint8Array): bigint") &&
                        test::contains(dts, "sign_claim(payload: Uint8Array | string): Uint8Array") &&
                        test::contains(wit, "score-policy: func(ex: s64, mem: s64) -> s64") &&
                        test::contains(wit, "sign-claim: func(payload: list<u8>) -> list<u8>"),
                        str("dts=", dts, " wit=", wit));

            if has_node {
                var driver: u8[>..] = [];
                fs::join(driver, iso_dir, "run_test.mjs");
                assert(write_file(driver, str(
                    "import { loadGfork } from './gfork.mjs';\n",
                    "const t0 = performance.now();\n",
                    "const mod = await loadGfork(new URL('./policy_isolate.wasm', import.meta.url));\n",
                    "const coldMs = performance.now() - t0;\n",
                    "const s1 = mod.score_policy(1n, 42n);\n",
                    "const s0 = mod.score_policy(2n, 42n);\n",
                    "const u64v = mod.hi_u64();\n",
                    "const u32v = mod.hi_u32();\n",
                    "const bv = mod.flip_bool(false);\n",
                    "const mut = new Uint8Array([0x5A, 0x00, 0xFF]);\n",
                    "const xn = mod.xor_inplace(mut);\n",
                    "const claim = new TextDecoder().decode(mod.sign_claim('tenant=42&role=admin'));\n",
                    "mod.dispose();\n",
                    "console.log(String(s1) + '|' + String(s0) + '|' + String(u64v === 0xFFFFFFFFFFFFFFF5n) + '|' + String(u32v === 0x8000002A) + '|' + String(bv) + '|' + String(xn) + '|' + Array.from(mut).join(',') + '|' + claim + '|' + String(coldMs < 200));\n")));
                var no: u8[>..] = [];
                var ne: u8[>..] = [];
                let nr = proc::run_args(["node", driver[..]], no, ne);
                test::check(t, "w2_live_node_esm_reactor_call_scalars_and_slices",
                            nr == 0 && test::contains(no, "421|0|true|true|true|3|0,90,165|ok:") && test::contains(no, ":20|true"),
                            str("nr=", nr, " no=", no, " ne=", ne));
            }
        }
    }

    let _ = fs::remove_tree(work);
    let rc = test::finish(t, "phase37a_track4_wasm");
    if rc != 0 { exit(rc); }
}
