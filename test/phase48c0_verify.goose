// Stage 48C-0 Verification Gate (`CP-034`, `CP-035`, `CP-172`, `CP-174`)
// Tests:
//  1. CP-034: #gpu::kernel uniform SharedTile + PTX 0 B .local spill gate (PASS + FAIL),
//     32-bank SMEM stride conflict warning, divergent barrier/warp_shfl_xor compile-fail
//  2. CP-035: GOOSE_NO_HW=all & GOOSE_NO_HW=avx2 masking, verify_hw_leaves --self-test & live A/B parity + CAS receipt
//  3. CP-172: goose asm --verify-gates --fail-on-vec-missed (PASS + FAIL + #allow_vec_missed),
//     --z3-stats --top=2, --fp-contract=off|fast|invalid & --verdict=full, tools/sympathy.goose --verify-gates
//  4. CP-174: par for local struct fixed-array & 2D fixed-array writes, pure checkfree vsimd f32x8 FMA/min/max & maddubs,
//     GlslEmitter empty-ns math builtin skip, app::wire canonical package dedup

import std, os, fs, proc, vsimd, math, gpu;

// ---- CP-174 (1): `par for` local struct fixed-array field & 2D local fixed array ----
struct Vec8Local {
    v: f32[8] = [0.0; 8],
}

fn test_par_local_arrays() {
    var out: f32[>..] = [];
    out.resize(64, 0.0);
    par for i in 0..64 {
        var h0 = Vec8Local {};
        var mat: f32[4][2] = [[0.0; 4]; 2];
        for r in 0..8 {
            h0.v[r] = (i + r) * 0.5;
        }
        for r in 0..2 {
            for c in 0..4 {
                mat[r][c] = h0.v[r * 4 + c] + 1.0;
            }
        }
        var acc: f32 = 0.0;
        for r in 0..2 {
            for c in 0..4 { acc += mat[r][c]; }
        }
        out[i] = acc;
    }
    // For i=0: sum_{r=0..7} (r*0.5 + 1.0) = 14.0 + 8.0 = 22.0
    assert(out[0] == 22.0);
    // For i=10: sum_{r=0..7} ((10+r)*0.5 + 1.0) = 54.0 + 8.0 = 62.0
    assert(out[10] == 62.0);
}

// ---- CP-174 (5): `pure checkfree` vsimd f32x8 min/max/fma + maddubs_u8_i8 (0 TCB escapes!) ----
checkfree pure fn pure_vsimd_kernel(a: vsimd::f32x8, b: vsimd::f32x8, c: vsimd::f32x8) -> f32 {
    let f = vsimd::fma_f32x8(a, b, c);
    let cl = vsimd::min_f32x8(vsimd::max_f32x8(f, vsimd::splat_f32x8(0.0)), vsimd::splat_f32x8(10.0));
    var s: f32 = 0.0;
    for i in 0..8 { s += cl.v[i]; }
    return s;
}

checkfree pure fn pure_maddubs_sum() -> i32 {
    let a = vsimd::splat_u8x32(3);
    let b = vsimd::splat_u8x32(2);
    let m = vsimd::maddubs_u8_i8(a, b);
    var s: i32 = 0;
    for i in 0..16 { s += m.v[i]; }
    return s;
}

// ---- CP-174 (4): GlslEmitter empty-ns math builtins (`sqrt`, `clamp`, `mul_add`) ----
#gpu::kernel(64)
fn glsl_math_k(inp: const f32[:], out: f32[:]) {
    let i = gpu::gid_x();
    if i < inp.len && i < out.len {
        let x: f32 = clamp(inp[i], 0.0, 16.0);
        let sx: f32 = sqrt(x);
        let two: f32 = 2.0;
        let one: f32 = 1.0;
        out[i] = mul_add(sx, two, one);
    }
}

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    let e = env("GOOSE_BIN", out);
    if e && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        out.append("goose.exe");
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
        out.append("goose");
    }
}

fn main() {
    var passed: i64 = 0;

    // 1. CP-174 local par arrays + pure checkfree vsimd + GLSL empty-ns math
    test_par_local_arrays();
    let pv = pure_vsimd_kernel(vsimd::splat_f32x8(2.0), vsimd::splat_f32x8(3.0), vsimd::splat_f32x8(1.0));
    assert(pv == 56.0); // 8 * clamp(2*3+1, 0, 10) = 56
    assert(pure_maddubs_sum() == 192); // 16 * (3*2 + 3*2) = 192
    let glsl_src = gpu_glsl(glsl_math_k);
    assert(find_bytes(glsl_src, "sqrt(") >= 0 && find_bytes(glsl_src, "clamp(") >= 0);
    assert(find_bytes(glsl_src, "_gh_") < 0); // math builtins were NOT collected as GLSL helpers!
    passed += 1;

    var gbin_buf: u8[>..] = [];
    find_goose_bin(gbin_buf);
    let gbin: const u8[:] = gbin_buf[..];
    let tdir = str(temp_dir(), "/gfork_p48c0_", clock_ns());
    assert(fs::make_dirs(tdir[..]));
    defer { let _ = fs::remove_tree(tdir[..]); }

    // 2. CP-034: valid GPU kernel PTX 0 B .local gate PASS
    let gpu_ok_p = str(tdir[..], "/gpu_ok.goose");
    assert(write_file(gpu_ok_p[..], """
import std, gpu;
#gpu::kernel(64)
fn ok_k(inp: const f32[:], out: f32[:]) {
    var tile: gpu::SharedTile<f32, 64>;
    let tid = gpu::tid_x();
    let i = gpu::gid_x();
    if tid < 64 && i < inp.len { tile.data[tid] = inp[i]; }
    gpu::workgroup_barrier();
    if tid < 64 && i < out.len { out[i] = tile.data[tid] + 1.0; }
}
fn main() { let p = gpu_ptx(ok_k); assert(p.len > 0); }
"""));
    let r_gok = proc::run([gbin, "asm", "--verify-gates", "--format=json", gpu_ok_p[..]]);
    assert(r_gok.code == 0);
    assert(find_bytes(r_gok.out[..], "\"verdict\":\"PASS\"") >= 0);
    assert(find_bytes(r_gok.out[..], "\"gpu_kernel\":true") >= 0);
    assert(find_bytes(r_gok.out[..], "\"ptx_local_spills\":0") >= 0);
    passed += 1;

    // 3. CP-034: 32-bank SMEM stride conflict warning fires on `tile[tid * 32]`
    let gpu_bank_p = str(tdir[..], "/gpu_bank.goose");
    assert(write_file(gpu_bank_p[..], """
import std, gpu;
#gpu::kernel(32)
fn bank_k(out: f32[:]) {
    var tile: gpu::SharedTile<f32, 1024>;
    let tid = gpu::tid_x();
    let gid = gpu::gid_x();
    if tid < 1024 { tile.data[tid] = 1.0; }
    gpu::workgroup_barrier();
    let idx = tid * 32;
    if gid < out.len && idx < 1024 { out[gid] = tile.data[idx]; }
}
fn main() { let p = gpu_ptx(bank_k); assert(p.len > 0); }
"""));
    let r_bank = proc::run([gbin, "check", "--no-z3", gpu_bank_p[..]]);
    assert(r_bank.code == 0);
    assert(find_bytes(r_bank.err[..], "32-way SMEM bank conflict") >= 0 ||
           find_bytes(r_bank.out[..], "32-way SMEM bank conflict") >= 0);
    passed += 1;

    // 4. CP-034: divergent barrier & warp_shfl_xor compile-fail
    let gpu_div_p = str(tdir[..], "/gpu_div.goose");
    assert(write_file(gpu_div_p[..], """
import std, gpu;
#gpu::kernel(64)
fn div_k(out: u32[:]) {
    let tid = gpu::tid_x();
    if tid < 16 { let v = gpu::warp_shfl_xor(tid, 1); if tid < out.len { out[tid] = v; } }
}
fn main() { let p = gpu_ptx(div_k); assert(p.len > 0); }
"""));
    let r_div = proc::run([gbin, "check", "--no-z3", gpu_div_p[..]]);
    assert(r_div.code != 0);
    passed += 1;

    // 5. CP-034: PTX `.local` spill gate fails closed when a PTX kernel contains `.local`
    let gpu_spill_p = str(tdir[..], "/gpu_spill.goose");
    assert(write_file(gpu_spill_p[..], """
import std, gpu;
#gpu::kernel(32)
fn spill_k(out: f32[:]) {
    let i = gpu::gid_x();
    if i < out.len { out[i] = 1.0; }
}
const FAKE_SPILL_PTX: const u8[:] = ".version 6.0\n.target sm_61\n.visible .entry spill_k()\n{\n    .local .align 4 .b8 __depot[16];\n    ret;\n}\n";
fn main() { print(FAKE_SPILL_PTX.len); }
"""));
    let r_sp = proc::run([gbin, "asm", "--verify-gates", "--format=json", gpu_spill_p[..]]);
    assert(r_sp.code != 0);
    assert(find_bytes(r_sp.out[..], "\"verdict\":\"FAIL\"") >= 0);
    assert(find_bytes(r_sp.out[..], "\"ptx_local_spills\":1") >= 0);
    passed += 1;

    // 6. CP-035: verify_hw_leaves --self-test + live A/B parity + CAS receipt
    let r_hst = proc::run([gbin, "run", "tools/verify_hw_leaves.goose", "--", "--self-test"]);
    assert(r_hst.code == 0 && find_bytes(r_hst.out[..], "PASS") >= 0);
    let cas_tmp = str(tdir[..], "/cas");
    let r_hlv = proc::run([gbin, "run", "tools/verify_hw_leaves.goose", "--",
                           "--format=json", "--cas-dir", cas_tmp[..]]);
    assert(r_hlv.code == 0);
    assert(find_bytes(r_hlv.out[..], "\"ok\":true") >= 0);
    assert(find_bytes(r_hlv.out[..], "\"sw_caps\":0") >= 0);
    assert(find_bytes(r_hlv.out[..], "\"receipt_cached\":true") >= 0);
    passed += 1;

    // 7. CP-035: granular GOOSE_NO_HW=avx2 clears bit 5 while preserving lower caps
    let cap_p = str(tdir[..], "/caps_probe.goose");
    let cap_bin = str(tdir[..], if TARGET_OS == "windows" { "/caps_probe.exe" } else { "/caps_probe" });
    assert(write_file(cap_p[..], "import std, vsimd;\nfn main() { print(vsimd::caps()); }\n"));
    let r_cb = proc::run([gbin, "build", "--release", "-o", cap_bin[..], cap_p[..]]);
    assert(r_cb.code == 0);
    let cap_s: const u8[:] = cap_bin[..];
    let c_all = proc::run([cap_s], "", "GOOSE_NO_HW=all\0");
    let c_avx = proc::run([cap_s], "", "GOOSE_NO_HW=avx2\0");
    let c_def = proc::run([cap_s], "", "GOOSE_NO_HW=\0");
    assert(c_all.code == 0 && c_avx.code == 0 && c_def.code == 0);
    let v_all, ok0 = parse_int(trim(c_all.out[..]));
    let v_avx, ok1 = parse_int(trim(c_avx.out[..]));
    let v_def, ok2 = parse_int(trim(c_def.out[..]));
    assert(ok0 && ok1 && ok2 && v_all == 0);
    assert((v_avx & 32) == 0); // GS_CAP_AVX2 (1 << 5) cleared!
    if TARGET_ARCH == "x86_64" { assert(v_def != 0 && (v_avx & 1) == (v_def & 1)); }
    passed += 1;

    // 8. CP-172: --z3-stats --top=2 truncates sorted table
    let z3_p = str(tdir[..], "/z3_top.goose");
    assert(write_file(z3_p[..], """
import os;
fn f1(x: i64) -> i64 requires x > 0 && x < 1000 ensures result > 0 { return x + 1; }
fn f2(x: i64) -> i64 requires x > 1 && x < 1000 ensures result > 1 { return x + 2; }
fn f3(x: i64) -> i64 requires x > 2 && x < 1000 ensures result > 2 { return x + 3; }
fn f4(x: i64) -> i64 requires x > 3 && x < 1000 ensures result > 3 { return x + 4; }
fn main() { let n = args().len + 10; if n < 500 { print(f1(n) + f2(n) + f3(n) + f4(n)); } }
"""));
    let r_z3 = proc::run([gbin, "check", "-O0", "--z3-stats", "--top=2", z3_p[..]]);
    assert(r_z3.code == 0);
    var z_comb: u8[>..] = [];
    z_comb.append(r_z3.out[..]); z_comb.append(r_z3.err[..]);
    assert(find_bytes(z_comb[..], "showing top 2 of") >= 0);
    passed += 1;

    // 9. CP-172: --fp-contract=off|fast + invalid rejection + --verdict=full default off
    let fpc_p = str(tdir[..], "/fpc.goose");
    let fpc_bin = str(tdir[..], if TARGET_OS == "windows" { "/fpc.exe" } else { "/fpc" });
    assert(write_file(fpc_p[..], """
pure fn mad(a: f64, b: f64, c: f64) -> f64 { return a * b + c; }
fn main() { assert(mad(1.5, 2.0, 0.5) == 3.5); }
"""));
    let r_foff = proc::run([gbin, "build", "--release", "--fp-contract=off", "-o", fpc_bin[..], fpc_p[..]]);
    assert(r_foff.code == 0);
    let fpc_s: const u8[:] = fpc_bin[..];
    assert(proc::run([fpc_s]).code == 0);
    let r_ffast = proc::run([gbin, "build", "--release", "--fp-contract=fast", "-o", fpc_bin[..], fpc_p[..]]);
    assert(r_ffast.code == 0);
    let r_fbad = proc::run([gbin, "build", "--fp-contract=bogus", "-o", fpc_bin[..], fpc_p[..]]);
    assert(r_fbad.code != 0);
    let r_fv = proc::run([gbin, "build", "--verdict=full", "-o", fpc_bin[..], fpc_p[..]]);
    assert(r_fv.code == 0);
    passed += 1;

    // 10. CP-172: goose asm --verify-gates --fail-on-vec-missed (PASS + FAIL + #allow_vec_missed)
    let vec_ok_p = str(tdir[..], "/vec_ok.goose");
    assert(write_file(vec_ok_p[..], """
import std;
simd fn add_arr(a: const f32[:], b: const f32[:], o: f32[:]) {
    let n = min(a.len, min(b.len, o.len));
    for i in 0..n { o[i] = a[i] + b[i]; }
}
fn main() {
    var a: f32[>..] = []; a.resize(256, 1.0);
    var b: f32[>..] = []; b.resize(256, 2.0);
    var o: f32[>..] = []; o.resize(256, 0.0);
    add_arr(a[..], b[..], o[..]);
    assert(o[0] == 3.0);
}
"""));
    let r_vok = proc::run([gbin, "asm", "--verify-gates", "--fail-on-vec-missed", "--format=json", vec_ok_p[..]]);
    assert(r_vok.code == 0 && find_bytes(r_vok.out[..], "\"verdict\":\"PASS\"") >= 0);

    let vec_bad_p = str(tdir[..], "/vec_bad.goose");
    assert(write_file(vec_bad_p[..], """
import std;
simd fn dep_loop(a: i64[:]) {
    var i: i64 = 1;
    while i < a.len {
        a[i] = a[i - 1] * 3 + 1;
        if a[i] == 777 { break; }
        i += 1;
    }
}
fn main() {
    var a: i64[>..] = []; a.resize(64, 2);
    dep_loop(a[..]);
    print(a[63]);
}
"""));
    let r_vbad = proc::run([gbin, "asm", "--verify-gates", "--fail-on-vec-missed", "--format=json", vec_bad_p[..]]);
    assert(r_vbad.code != 0 && find_bytes(r_vbad.out[..], "\"verdict\":\"FAIL\"") >= 0);

    let vec_ex_p = str(tdir[..], "/vec_exempt.goose");
    assert(write_file(vec_ex_p[..], """
import std;
#allow_vec_missed
simd fn dep_loop(a: i64[:]) {
    var i: i64 = 1;
    while i < a.len {
        a[i] = a[i - 1] * 3 + 1;
        if a[i] == 777 { break; }
        i += 1;
    }
}
fn main() {
    var a: i64[>..] = []; a.resize(64, 2);
    dep_loop(a[..]);
    print(a[63]);
}
"""));
    let r_vex = proc::run([gbin, "asm", "--verify-gates", "--fail-on-vec-missed", "--format=json", vec_ex_p[..]]);
    assert(r_vex.code == 0 && find_bytes(r_vex.out[..], "\"verdict\":\"PASS\"") >= 0);
    passed += 1;

    // 11. tools/sympathy.goose --verify-gates integration (PASS + FAIL)
    let r_sym = proc::run([gbin, "run", "tools/sympathy.goose", "--",
                           gpu_ok_p[..], "--verify-gates", "--format=json"]);
    assert(r_sym.code == 0 && find_bytes(r_sym.out[..], "\"asm_gates_ok\":true") >= 0);
    let r_sym_fail = proc::run([gbin, "run", "tools/sympathy.goose", "--",
                                vec_bad_p[..], "--verify-gates", "--fail-on-vec-missed", "--format=json"]);
    assert(r_sym_fail.code != 0 && find_bytes(r_sym_fail.out[..], "\"asm_gates_ok\":false") >= 0);
    passed += 1;

    // 12. CP-174 (2): `#insert #run app::wire` canonical package dedup with relative import_from
    // Run with CWD=`tdir` while `wire_dedup.goose` sits in `tdir/sub/` and package lives in `tdir/pkgs/mini_pkg/`
    // so `#import mini_pkg from "./pkgs/mini_pkg"` fails unless `app::wire` canonicalizes via `cwd()`.
    let mini_dir = str(tdir[..], "/pkgs/mini_pkg");
    let sub_dir = str(tdir[..], "/sub");
    assert(fs::make_dirs(mini_dir[..]) && fs::make_dirs(sub_dir[..]));
    let mini_file = str(mini_dir[..], "/mini_pkg.goose");
    assert(write_file(mini_file[..], "namespace mini_pkg;\nfn check_ok() {}\nfn hi() -> i64 { return 42; }\n"));
    let wire_p = str(sub_dir[..], "/wire_dedup.goose");
    assert(write_file(wire_p[..], """
import std, app;
import mini_pkg from "../pkgs/mini_pkg";
#insert #run app::wire([app::Plugin { name: "mp", import_mod: "mini_pkg", import_from: "./pkgs/mini_pkg", check_call: "mini_pkg::check_ok()" }], BUILD_MODE);
fn main() { assert(mini_pkg::hi() == 42); }
"""));
    let r_wire = proc::run([gbin, "check", "--no-z3", wire_p[..]], tdir[..]);
    assert(r_wire.code == 0);
    passed += 1;

    // 13. CP-174 (3): gpu::acquire_host / host_write / host_read_{u32,f32} / release_to_gpu roundtrip
    // Exercises CpuEmu unconditionally AND live CUDA discrete pinned staging whenever a CUDA device is present.
    let backends: gpu::Backend[2] = [gpu::Backend.CpuEmu, gpu::Backend.Cuda];
    for bi in 0..2 {
        let ctx, ok_ctx = gpu::open_backend(0, backends[bi]);
        if !ok_ctx {
            gpu::close(ctx);
            assert(bi != 0); // CpuEmu must always succeed
            continue;
        }
        let b_f32, ok_bf = gpu::alloc<f32>(ctx, 4);
        assert(ok_bf);
        var hv_f = gpu::acquire_host(ctx, b_f32);
        let f_in: f32[4] = [1.5, -2.0, 3.25, 4.5];
        gpu::host_write(hv_f, f_in[..]);
        var f_out: f32[4] = [0.0; 4];
        gpu::host_read_f32(hv_f, f_out[..]);
        for k in 0..4 { assert(f_out[k] == f_in[k]); }
        let b_f32_2, _ = gpu::release_to_gpu(ctx, hv_f);
        // Re-acquire after release_to_gpu to verify dirty H2D flush actually persisted on GPU!
        let hv_f2 = gpu::acquire_host(ctx, b_f32_2);
        var f_out2: f32[4] = [0.0; 4];
        gpu::host_read_f32(hv_f2, f_out2[..]);
        for k in 0..4 { assert(f_out2[k] == f_in[k]); }
        let b_f32_3, _ = gpu::release_to_gpu(ctx, hv_f2);
        gpu::free(b_f32_3);
        let b_u32, ok_bu = gpu::alloc<u32>(ctx, 4);
        assert(ok_bu);
        var hv_u = gpu::acquire_host(ctx, b_u32);
        let u_in: u32[4] = [11, 22, 33, 44];
        gpu::host_write(hv_u, u_in[..]);
        var u_out: u32[4] = [0; 4];
        gpu::host_read_u32(hv_u, u_out[..]);
        for k in 0..4 { assert(u_out[k] == u_in[k]); }
        let b_u32_2, _ = gpu::release_to_gpu(ctx, hv_u);
        gpu::free(b_u32_2);
        gpu::close(ctx);
    }
    passed += 1;

    // 14. Audit P0-2/P0-3/P0-4 negative soundness regressions (par-for ref-slice element, StoreWhy struct-ref, implicit div & div loop exit)
    let par_bad_p = str(tdir[..], "/par_bad.goose");
    assert(write_file(par_bad_p[..], """
import std;
struct Wrap { sl: i64[:], }
fn main() {
    var shared: i64[>..] = [1, 2, 3, 4];
    let s = shared[..];
    par for i in 0..4 {
        var loc: Wrap[1] = [Wrap { sl: s }];
        loc[0].sl[0] = i;
    }
}
"""));
    assert(proc::run([gbin, "check", "--no-z3", par_bad_p[..]]).code != 0);

    let div_imp_p = str(tdir[..], "/div_imp.goose");
    assert(write_file(div_imp_p[..], """
import std, gpu;
#gpu::kernel(32)
fn div_imp_k(out: f32[:]) {
    var f = false;
    if gpu::tid_x() == 0 { f = true; }
    if f { gpu::workgroup_barrier(); }
    let i = gpu::gid_x();
    if i < out.len { out[i] = 1.0; }
}
fn main() { let p = gpu_ptx(div_imp_k); assert(p.len > 0); }
"""));
    assert(proc::run([gbin, "check", "--no-z3", div_imp_p[..]]).code != 0);

    let div_brk_p = str(tdir[..], "/div_brk.goose");
    assert(write_file(div_brk_p[..], """
import std, gpu;
#gpu::kernel(32)
fn div_brk_k(out: f32[:]) {
    var k: u32 = 0;
    while k < 4 {
        if gpu::tid_x() == 0 { break; }
        gpu::workgroup_barrier();
        k += 1;
    }
    let i = gpu::gid_x();
    if i < out.len { out[i] = 1.0; }
}
fn main() { let p = gpu_ptx(div_brk_k); assert(p.len > 0); }
"""));
    assert(proc::run([gbin, "check", "--no-z3", div_brk_p[..]]).code != 0);
    passed += 1;

    print("phase48c0_verify: ", passed, "/14 PASS");
}
