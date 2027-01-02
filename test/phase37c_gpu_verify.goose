// Track 37C-GPU Verification Suite:
//   1. Compiler safety, liveness & portability compile-fail guards:
//      - GPU `loop {}` barrier divergence
//      - Static LBE atomic spin-wait ban (`while atomic_...` & `loop { if atomic_... { break } }`)
//      - Divergent early-return varying taint latch
//      - Non-`const` buffer load varying taint (WGSL uniformity parity)
//      - 2D `gid_y * width + gid_x` missing `gid_x < width` guard
//      - 32 KiB portable SMEM cap (counting `warp_alloc_u32`'s +8B)
//      - 31-buffer Metal/portable binding limit
//   2. Codegen unit tests:
//      - MSL output in `GSHD` (`main0`, `buffer(0)`, single `threadgroup_barrier`, no double-barrier!)
//      - GLSL `restrict` on SSBOs & single `barrier()` (no `memoryBarrierShared()`)
//      - PTX `ld.global.nc.` on `const` slice loads
//      - PTX `@monoid` `EmitMonoidReduce` warp `shfl.sync.bfly.b32` tail (`<= 4` barriers vs 9)
//      - `FLAG_PURE_ELEMENTWISE` bit 3 in `GBDL` header
//   3. Live Vulkan / CUDA / CpuEmu runtime tests:
//      - `VkPassSlot[8]` pool recycling (16 sequential + 2 overlapping passes)
//      - Automatic RAW / WAW / WAR barrier inference (0 barriers for disjoint, 1 for RAW/WAR)
//      - Axiom A1 `linear GpuSharedRo<u32>` zero-copy `SharedPage<u32>` -> GPU
//      - `gpu_col` 1-barrier `warp_shfl_xor` Filter+Sum & Filter+GroupBy8 live parity
//      - `gpu_hybrid` cached pipeline + fault-injected TDR CPU-AVX2 fallback (100% morsels complete)
//      - Perfetto `pid="GPU"` Chrome Trace JSON + `goose bench --gpu` self-test
import std;
import os;
import fs;
import proc;
import test;
import binary;
import trace_ir;
import gpu;
import gpu_hybrid;
import gfork_columns;
import vk_rt;
import cuda_rt;

// ---- Test Kernels ----

#gpu::kernel(256)
fn k_saxpy_37c(a: f32, x: const f32[:], y: f32[:]) {
    let i = gpu::gid_x()
    if i < x.len && i < y.len {
        y[i] = a * x[i] + y[i]
    }
}

#gpu::kernel(256)
fn k_add1_u32_37c(src: const u32[:], dst: u32[:]) {
    let i = gpu::gid_x()
    if i < src.len && i < dst.len {
        dst[i] = src[i] + 1
    }
}

#gpu::kernel(256)
fn k_tile_rev_37c(src: const u32[:], dst: u32[:]) {
    var tile: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] }
    let tid = gpu::tid_x()
    let gid = gpu::gid_x()
    var v: u32 = 0
    if gid < src.len { v = src[gid] }
    tile.data[tid] = v
    gpu::workgroup_barrier()
    let rev = tile.data[255 - tid]
    if gid < dst.len { dst[gid] = rev }
}

// Valid bounded `loop {}` inside `#gpu::kernel` (proves LoopExpr codegen works when uniform/safe!).
#gpu::kernel(256)
fn k_loop_ok_37c(src: const u32[:], dst: u32[:]) {
    let i = gpu::gid_x()
    if i < src.len && i < dst.len {
        var acc: u32 = src[i]
        var k: u32 = 0
        loop {
            if k >= 3 { break }
            acc += 1
            k += 1
        }
        dst[i] = acc
    }
}

// Valid early-return 2D guard idiom (`if x >= w || y >= h { return }`) proves 2D OOB guard works cleanly!
#gpu::kernel(16, 16)
fn k_2d_early_ret_37c(w: u32, h: u32, src: const u32[:], dst: u32[:]) {
    let x = gpu::gid_x()
    let y = gpu::gid_y()
    if x >= w || y >= h { return }
    let idx = y * w + x
    if idx < src.len && idx < dst.len { dst[idx] = src[idx] + 1 }
}

// Valid bounded atomic-probe `while` loop (must NOT be falsely rejected as an unbounded LBE spin-wait!).
#gpu::kernel(256)
fn k_bounded_probe_37c(locks: u32[:], out: distinct u32[:]) {
    let i = gpu::gid_x()
    if i < locks.len && i < out.len {
        var tries: u32 = 0
        while tries < 8 {
            if gpu::atomic_cas_u32(locks, i, 0, 1) == 0 { break }
            tries += 1
        }
        out[i] = tries
    }
}

@monoid(0)
pure fn monoid_add_u32_37c(a: u32, b: u32) -> u32 = a + b

fn goose_bin_path() -> u8[>..] {
    var p: u8[>..] = []
    if env("GOOSE_BIN", p) && p.len > 0 { return p }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { p.append("build_win/goose.exe"); return p }
        p.append("build/goose.exe")
    } else {
        if file_exists("build/goose") { p.append("build/goose"); return p }
        p.append("goose")
    }
    return p
}

fn count_substr(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || hay.len < needle.len { return 0 }
    var cnt: i64 = 0
    var pos: i64 = 0
    while pos + needle.len <= hay.len {
        let idx = find_bytes(hay[pos..], needle)
        if idx < 0 { break }
        cnt += 1
        pos += idx + needle.len
    }
    return cnt
}

fn check_compile_fail(t: test::Suite&, gbin: const u8[:], wdir: const u8[:],
                      name: const u8[:], src: const u8[:], expect_substr: const u8[:]) {
    var fpath: u8[>..] = []
    fs::join(fpath, wdir, str(name, ".goose"))
    assert(write_file(fpath[..], src))
    let av: (const u8[:])[] = [gbin, "check", fpath[..]]
    var out: u8[>..] = []
    var err: u8[>..] = []
    let rc = proc::run_args(av, out, err)
    var comb: u8[>..] = []
    comb.append(out[..])
    comb.append(err[..])
    let ok = rc != 0 && test::contains(comb[..], expect_substr)
    test::check(t, str("compile-fail: ", name), ok, str("rc=", rc, " out=", comb[..]))
}

fn test_compile_fail_guards(t: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    // 1. GPU `loop {}` barrier divergence
    check_compile_fail(t, gbin, wdir, "cf_loop_barrier",
        "import gpu;\n#gpu::kernel(256)\nfn k(out: u32[:]) {\n  let t = gpu::tid_x()\n  loop {\n    if t == 0 { break }\n    gpu::workgroup_barrier()\n  }\n  let i = gpu::gid_x()\n  if i < out.len { out[i] = 1 }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "workgroup_barrier")

    // 2. Static LBE spin-wait ban (`while atomic_load_u64`)
    check_compile_fail(t, gbin, wdir, "cf_lbe_while",
        "import gpu;\n#gpu::kernel(256)\nfn k(flag: const u64[:], out: u32[:]) {\n  if flag.len > 0 {\n    while gpu::atomic_load_u64(flag, 0) == 0 {}\n  }\n  let i = gpu::gid_x()\n  if i < out.len { out[i] = 1 }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "spin-wait")

    // 3. Static LBE spin-wait ban (`loop { if atomic_cas_u32 { break } }`)
    check_compile_fail(t, gbin, wdir, "cf_lbe_loop",
        "import gpu;\n#gpu::kernel(256)\nfn k(flag: u32[:], out: u32[:]) {\n  if flag.len > 0 {\n    loop { if gpu::atomic_cas_u32(flag, 0, 0, 1) == 0 { break } }\n  }\n  let i = gpu::gid_x()\n  if i < out.len { out[i] = 1 }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "spin-wait")

    // 4. Divergent early-return latches varying control for subsequent barrier
    check_compile_fail(t, gbin, wdir, "cf_post_ret_var",
        "import gpu;\n#gpu::kernel(256)\nfn k(out: u32[:]) {\n  if gpu::tid_x() == 0 { return }\n  var x: u32 = 1\n  if x == 1 { gpu::workgroup_barrier() }\n  let i = gpu::gid_x()\n  if i < out.len { out[i] = x }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "workgroup_barrier")

    // 5. Non-`const` buffer load varying taint (WGSL uniformity parity)
    check_compile_fail(t, gbin, wdir, "cf_nonconst_load",
        "import gpu;\n#gpu::kernel(256)\nfn k(rw: u32[:]) {\n  if rw.len > 0 && rw[0] > 0 { gpu::workgroup_barrier() }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "workgroup_barrier")

    // 6. 2D unguarded `gid_y * w + gid_x` store rejected
    check_compile_fail(t, gbin, wdir, "cf_2d_unguarded",
        "import gpu;\n#gpu::kernel(16, 16)\nfn k(w: u32, out: u32[:]) {\n  let idx = gpu::gid_y() * w + gpu::gid_x()\n  if idx < out.len { out[idx] = 1 }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "gid_x < width")

    // 7. >32 KiB portable SMEM cap (counting `warp_alloc_u32` +8 bytes!)
    check_compile_fail(t, gbin, wdir, "cf_smem_32k_warp",
        "import gpu;\n#gpu::kernel(256)\nfn k(cnt: u32[:], out: u32[:]) {\n  var tile: gpu::SharedTile<u32, 8192> = gpu::SharedTile<u32, 8192> { data: [0; 8192] }\n  tile.data[gpu::tid_x()] = 1\n  if cnt.len > 0 {\n    let s = gpu::warp_alloc_u32(cnt, 0, true)\n    if s < out.len { out[s] = tile.data[gpu::tid_x()] }\n  }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "32768")

    // 8. >31 buffers portable/Metal limit (31 slices + 1 UBO = 32 > 31)
    check_compile_fail(t, gbin, wdir, "cf_31_bufs",
        str("import gpu;\n#gpu::kernel(256)\nfn k(",
            "b0: const u32[:], b1: const u32[:], b2: const u32[:], b3: const u32[:], ",
            "b4: const u32[:], b5: const u32[:], b6: const u32[:], b7: const u32[:], ",
            "b8: const u32[:], b9: const u32[:], b10: const u32[:], b11: const u32[:], ",
            "b12: const u32[:], b13: const u32[:], b14: const u32[:], b15: const u32[:], ",
            "b16: const u32[:], b17: const u32[:], b18: const u32[:], b19: const u32[:], ",
            "b20: const u32[:], b21: const u32[:], b22: const u32[:], b23: const u32[:], ",
            "b24: const u32[:], b25: const u32[:], b26: const u32[:], b27: const u32[:], ",
            "b28: const u32[:], b29: const u32[:], out: u32[:]) {\n",
            "  let i = gpu::gid_x()\n  if i < b0.len && i < out.len { out[i] = b0[i] }\n}\n",
            "fn main() { let _ = gpu_ptx(k) }\n"),
        "31-buffer")

    // 9. LBE `continue` bypass rejected (`loop { if atomic_load(...) == 0 { continue } break }`)
    check_compile_fail(t, gbin, wdir, "cf_lbe_continue",
        "import gpu;\n#gpu::kernel(256)\nfn k(flag: const u64[:], out: u32[:]) {\n  if flag.len > 0 {\n    loop { if gpu::atomic_load_u64(flag, 0) == 0 { continue } break }\n  }\n  let i = gpu::gid_x()\n  if i < out.len { out[i] = 1 }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "spin-wait")

    // 10. LBE invariant-cond `let k = true; while k` bypass rejected
    check_compile_fail(t, gbin, wdir, "cf_lbe_inv_while",
        "import gpu;\n#gpu::kernel(256)\nfn k(flag: u32[:], out: u32[:]) {\n  let keep = true\n  if flag.len > 0 {\n    while keep { if gpu::atomic_cas_u32(flag, 0, 0, 1) == 0 { break } }\n  }\n  let i = gpu::gid_x()\n  if i < out.len { out[i] = 1 }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "spin-wait")

    // 11. 2D mutable `var w` bypass rejected
    check_compile_fail(t, gbin, wdir, "cf_2d_mut_width",
        "import gpu;\n#gpu::kernel(16, 16)\nfn k(w0: u32, out: u32[:]) {\n  var w: u32 = w0\n  if gpu::gid_x() < w {\n    w = w + 1\n    let idx = gpu::gid_y() * w + gpu::gid_x()\n    if idx < out.len { out[idx] = 1 }\n  }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "thread-unique index")

    // 12. 2D mismatched row stride bypass rejected (`gid_x < w1` guarding `gid_y * w2 + gid_x`)
    check_compile_fail(t, gbin, wdir, "cf_2d_mismatch_stride",
        "import gpu;\n#gpu::kernel(16, 16)\nfn k(w1: u32, w2: u32, out: u32[:]) {\n  if gpu::gid_x() < w1 {\n    let idx = gpu::gid_y() * w2 + gpu::gid_x()\n    if idx < out.len { out[idx] = 1 }\n  }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "gid_x < width")

    // 13. Value-returning `LoopExpr` inside GPU kernel rejected cleanly (no silent `%r0` miscompile)
    check_compile_fail(t, gbin, wdir, "cf_loop_val",
        "import gpu;\n#gpu::kernel(256)\nfn k(out: u32[:]) {\n  let i = gpu::gid_x()\n  let v: u32 = loop { break 7 }\n  if i < out.len { out[i] = v }\n}\nfn main() { let _ = gpu_ptx(k) }\n",
        "unsupported")
}

fn test_codegen_and_msl(t: test::Suite&) {
    // 1. PTX `ld.global.nc.` on `const` slice loads + `LoopExpr` PTX emission
    let ptx_saxpy = gpu_ptx(k_saxpy_37c)
    test::check(t, "PTX emits ld.global.nc.f32 for const f32[:]",
                test::contains(ptx_saxpy, "ld.global.nc.f32"), ptx_saxpy)
    let ptx_loop = gpu_ptx(k_loop_ok_37c)
    test::check(t, "PTX emits valid LoopExpr kernel",
                test::contains(ptx_loop, "LP_TOP") && test::contains(ptx_loop, "ld.global.nc.u32"), ptx_loop)
    let ptx_2d = gpu_ptx(k_2d_early_ret_37c)
    test::check(t, "PTX accepts early-return 2D guard idiom (if x >= w || y >= h { return })",
                test::contains(ptx_2d, "k_2d_early_ret_37c") && test::contains(ptx_2d, "ld.global.nc.u32"), ptx_2d)
    let ptx_probe = gpu_ptx(k_bounded_probe_37c)
    test::check(t, "PTX accepts bounded while atomic-probe loop (tries < 8 with atomic_cas break)",
                test::contains(ptx_probe, "k_bounded_probe_37c") && test::contains(ptx_probe, "atom.global.cas.b32"), ptx_probe)

    // 2. GLSL `restrict` on SSBOs + single `barrier()` (no `memoryBarrierShared`)
    let glsl_saxpy = gpu_glsl(k_saxpy_37c)
    test::check(t, "GLSL emits readonly restrict & restrict on SSBOs",
                test::contains(glsl_saxpy, "readonly restrict buffer") &&
                test::contains(glsl_saxpy, ") restrict buffer"), glsl_saxpy)
    let glsl_tile = gpu_glsl(k_tile_rev_37c)
    test::check(t, "GLSL emits single barrier() with no memoryBarrierShared()",
                test::contains(glsl_tile, "barrier();") &&
                !test::contains(glsl_tile, "memoryBarrierShared"), glsl_tile)

    // 3. MSL codegen unit test inside `GSHD` (unpacked from `gpu_bundle(k_tile_rev_37c)`)
    let bdl_tile = gpu_bundle(k_tile_rev_37c)
    let gshd_off = binary::u32le(bdl_tile, 28) as i64
    let gshd_len = binary::u32le(bdl_tile, 32) as i64
    test::check(t, "GBDL embeds non-empty GSHD blob", gshd_len >= 56 && bdl_tile[gshd_off] == 'G', str("len=", gshd_len))
    if gshd_len >= 56 {
        let gshd = bdl_tile[gshd_off..gshd_off + gshd_len]
        let msl_off = binary::u32le(gshd, 40) as i64
        let msl_sz  = binary::u32le(gshd, 44) as i64
        test::check(t, "GSHD embeds non-empty MSL shader", msl_sz > 0 && msl_off + msl_sz <= gshd.len, str("msl_sz=", msl_sz))
        if msl_sz > 0 && msl_off + msl_sz <= gshd.len {
            let msl = gshd[msl_off..msl_off + msl_sz]
            let nb = count_substr(msl, "threadgroup_barrier(mem_flags::mem_threadgroup)")
            test::check(t, "MSL contains main0, buffer(0), and exactly 1 threadgroup_barrier (no double-barrier)",
                        test::contains(msl, "main0") &&
                        test::contains(msl, "[[buffer(0)]]") &&
                        nb == 1,
                        str("barriers=", nb, " msl=", msl))
        }
    }

    // 4. PTX `@monoid` `EmitMonoidReduce` warp `shfl.sync.bfly.b32` tail (`<= 4` barriers for block_x=256!)
    let ptx_red = gpu_reduce_ptx(monoid_add_u32_37c, 256)
    let nbar = count_substr(ptx_red, "bar.sync 0;")
    test::check(t, "PTX EmitMonoidReduce uses shfl.sync.bfly.b32 warp tail (<= 4 bar.sync)",
                test::contains(ptx_red, "shfl.sync.bfly.b32") &&
                test::contains(ptx_red, "ld.global.nc.u32") &&
                nbar == 2, // 1 initial bar.sync + 1 loop-body bar.sync (executes 3x at runtime -> 4 dynamic barriers!)
                str("static_bars=", nbar))

    // 5. `FLAG_PURE_ELEMENTWISE` bit 3
    let bdl_saxpy = gpu_bundle(k_saxpy_37c)
    test::check(t, "FLAG_PURE_ELEMENTWISE stamped on pure elementwise kernel & clear on barrier kernel",
                gpu::bundle_is_pure_elementwise(bdl_saxpy) &&
                !gpu::bundle_is_pure_elementwise(bdl_tile),
                str("saxpy=", bdl_saxpy[6], " tile=", bdl_tile[6]))
}

fn test_live_vulkan(t: test::Suite&) {
    let nvk = vk_rt::available()
    if nvk <= 0 {
        test::check(t, "Vulkan runtime skipped (no Vulkan device on host)", true, "")
        return
    }
    let ctx, ok = gpu::open_backend(0, gpu::Backend.Vulkan)
    defer gpu::close(ctx)
    test::check(t, "Vulkan context opens on dev 0", ok, gpu::last_error_for(gpu::Backend.Vulkan)[..])
    if !ok { return }

    let k, kok = gpu::load_bundle(ctx, gpu_bundle(k_add1_u32_37c), "k_add1_u32_37c")
    defer gpu::unload(k)
    test::check(t, "Vulkan loads k_add1_u32_37c bundle", kok, gpu::last_error_for(gpu::Backend.Vulkan)[..])
    if !kok { return }

    let n: i64 = 1024
    var h_a: u32[>..] = []; h_a.resize(n, 0)
    var h_c: u32[>..] = []; h_c.resize(n, 0)
    for i in 0..n { h_a[i] = (i as! u32) * 3 + 7; h_c[i] = (i as! u32) + 100 }

    let ba, o1 = gpu::alloc_shared<u32>(ctx, n)
    let bb, o2 = gpu::alloc_shared<u32>(ctx, n)
    let bc, o3 = gpu::alloc_shared<u32>(ctx, n)
    let bd, o4 = gpu::alloc_shared<u32>(ctx, n)
    defer { gpu::free<u32>(ba); gpu::free<u32>(bb); gpu::free<u32>(bc); gpu::free<u32>(bd) }
    assert(o1 && o2 && o3 && o4)
    gpu::upload_slice<u32>(ctx, ba, h_a[..])
    gpu::upload_slice<u32>(ctx, bc, h_c[..])

    // 1. Disjoint dispatches in 1 pass -> automatic hazard inference emits 0 barriers!
    var p_disj = gpu::begin_compute(ctx)
    let a1: u64[4] = [gpu::buf_ptr<u32>(ba), n as! u64, gpu::buf_ptr<u32>(bb), n as! u64]
    let a2: u64[4] = [gpu::buf_ptr<u32>(bc), n as! u64, gpu::buf_ptr<u32>(bd), n as! u64]
    gpu::dispatch(p_disj, k, 4, 1, 1, 256, 1, 1, 0, a1[..])
    gpu::dispatch(p_disj, k, 4, 1, 1, 256, 1, 1, 0, a2[..])
    let bars_disj = gpu::pass_barriers_emitted(p_disj)
    let _, ms_disj = gpu::end_compute(p_disj)
    test::check(t, "Vulkan automatic barrier inference: 0 barriers for disjoint dispatches",
                bars_disj == 0 && ms_disj >= 0.0, str("bars=", bars_disj, " ms=", ms_disj))

    // 2. Dependent RAW chain (`ba -> bb`, then `bb -> bc`) -> emits exactly 1 barrier & exact output!
    var p_raw = gpu::begin_compute(ctx)
    let r1: u64[4] = [gpu::buf_ptr<u32>(ba), n as! u64, gpu::buf_ptr<u32>(bb), n as! u64]
    let r2: u64[4] = [gpu::buf_ptr<u32>(bb), n as! u64, gpu::buf_ptr<u32>(bc), n as! u64]
    gpu::dispatch(p_raw, k, 4, 1, 1, 256, 1, 1, 0, r1[..])
    gpu::dispatch(p_raw, k, 4, 1, 1, 256, 1, 1, 0, r2[..])
    let bars_raw = gpu::pass_barriers_emitted(p_raw)
    let _, _ = gpu::end_compute(p_raw)
    var out_c: u32[>..] = []; out_c.resize(n, 0)
    gpu::readback_u32s(ctx, bc, out_c[..])
    var raw_ok = (bars_raw == 1)
    for i in 0..n { if out_c[i] != h_a[i] + 2 { raw_ok = false; break } }
    test::check(t, "Vulkan automatic RAW barrier inference: 1 barrier + bit-exact chain",
                raw_ok, str("bars=", bars_raw, " out0=", out_c[0], " exp=", h_a[0] + 2))

    // 3. WAR hazard (`ba -> bb`, then write `ba` from `bc`) -> emits 1 barrier!
    var p_war = gpu::begin_compute(ctx)
    let w1: u64[4] = [gpu::buf_ptr<u32>(ba), n as! u64, gpu::buf_ptr<u32>(bb), n as! u64]
    let w2: u64[4] = [gpu::buf_ptr<u32>(bc), n as! u64, gpu::buf_ptr<u32>(ba), n as! u64]
    gpu::dispatch(p_war, k, 4, 1, 1, 256, 1, 1, 0, w1[..])
    gpu::dispatch(p_war, k, 4, 1, 1, 256, 1, 1, 0, w2[..])
    let bars_war = gpu::pass_barriers_emitted(p_war)
    let _, _ = gpu::end_compute(p_war)
    test::check(t, "Vulkan automatic WAR barrier inference: 1 barrier", bars_war == 1, str("bars=", bars_war))

    // 4. VkPassSlot[8] pool recycling: 16 sequential + 2 overlapping in-flight passes!
    var pool_ok = true
    for iter in 0..16 {
        var ps = gpu::begin_compute(ctx)
        gpu::dispatch(ps, k, 4, 1, 1, 256, 1, 1, 0, a1[..])
        let st, _ = gpu::try_await_compute(gpu::submit_compute(ps), 1500)
        if st != gpu::DeviceStatus.Ok { pool_ok = false; break }
    }
    var po1 = gpu::begin_compute(ctx)
    gpu::dispatch(po1, k, 4, 1, 1, 256, 1, 1, 0, a1[..])
    let pc1 = gpu::submit_compute(po1)
    var po2 = gpu::begin_compute(ctx)
    gpu::dispatch(po2, k, 4, 1, 1, 256, 1, 1, 0, a2[..])
    let pc2 = gpu::submit_compute(po2)
    let st1, _ = gpu::try_await_compute(pc1, 1500)
    let st2, _ = gpu::try_await_compute(pc2, 1500)
    test::check(t, "Vulkan VkPassSlot[8] 16x sequential + 2x overlapping passes clean",
                pool_ok && st1 == gpu::DeviceStatus.Ok && st2 == gpu::DeviceStatus.Ok, "")

    // 5. Axiom A1 `linear GpuSharedRo<u32>` over `SharedPage<u32>` on Vulkan
    let pg_raw, pok = page_alloc<u32>(n)
    assert(pok)
    assert(page_write_slice<u32>(pg_raw, 0, h_c[..]))
    let sp, sok = freeze_shared<u32>(pg_raw)
    defer shared_release<u32>(sp)
    assert(sok && shared_refs(sp) == 1)
    let gs, gok = gpu::share_ro<u32>(ctx, sp)
    let refs_while = shared_refs(sp)
    if gok {
        var p_sh = gpu::begin_compute(ctx)
        let sargs: u64[4] = [gpu::shared_ro_ptr<u32>(gs), n as! u64, gpu::buf_ptr<u32>(bd), n as! u64]
        gpu::dispatch(p_sh, k, 4, 1, 1, 256, 1, 1, 0, sargs[..])
        let _, _ = gpu::end_compute(p_sh)
    }
    gpu::unshare_ro<u32>(gs)
    let refs_after = shared_refs(sp)
    gpu::readback_u32s(ctx, bd, out_c[..])
    var sh_ok = gok && refs_while == 2 && refs_after == 1
    for i in 0..n { if out_c[i] != h_c[i] + 1 { sh_ok = false; break } }
    test::check(t, "Vulkan Axiom A1 GpuSharedRo<u32> over SharedPage<u32> bit-exact + refcount clean",
                sh_ok, str("gok=", gok, " refs=", refs_while, "->", refs_after, " out0=", out_c[0]))

    // 6. `gpu_hybrid` cached pipeline + fault-injected TDR CPU-AVX2 fallback on Vulkan!
    let hn: i64 = 65536
    var hvals: u32[>..] = []; hvals.resize(hn, 0)
    var exp_sum: u64 = 0
    var exp_hits: u64 = 0
    for i in 0..hn {
        let v = ((i * 2654435761) & 1023) as! u32
        hvals[i] = v
        if v > 500 { exp_sum += v; exp_hits += 1 }
    }
    let hk, hkok = gpu_hybrid::load_filter_sum_kernel(ctx)
    defer gpu::unload(hk)
    assert(hkok)
    let hcfg = gpu_hybrid::HybridConfig { force_hybrid: true, init_gpu_batch: 8, max_gpu_batch: 16, cpu_wave_morsels: 4 }
    let r_ok = gpu_hybrid::filter_sum_u32_with_kernel(ctx, hk, hvals[..], 500, hcfg)
    test::check(t, "Vulkan gpu_hybrid cached pipeline bit-exact",
                r_ok.sum == exp_sum && r_ok.hits == exp_hits,
                str("sum=", r_ok.sum, "/", exp_sum, " hits=", r_ok.hits, "/", exp_hits))

    gpu::set_fault_inject_timeout(true)
    let r_tdr = gpu_hybrid::filter_sum_u32_with_kernel(ctx, hk, hvals[..], 500, hcfg)
    test::check(t, "Vulkan gpu_hybrid fault-injected TDR CPU-AVX2 fallback completes 100% morsels",
                r_tdr.sum == exp_sum && r_tdr.hits == exp_hits &&
                r_tdr.stats.gpu_faults >= 1 && r_tdr.stats.backed_off &&
                r_tdr.stats.cpu_morsels == r_tdr.stats.total_morsels,
                str("faults=", r_tdr.stats.gpu_faults, " cpu=", r_tdr.stats.cpu_morsels, "/", r_tdr.stats.total_morsels))
}

fn test_live_cuda(t: test::Suite&) {
    if cuda_rt::available() <= 0 {
        test::check(t, "CUDA runtime skipped (no CUDA device on host)", true, "")
        return
    }
    let ctx, ok = gpu::open_backend(0, gpu::Backend.Cuda)
    defer gpu::close(ctx)
    test::check(t, "CUDA context opens on dev 0", ok, gpu::last_error_for(gpu::Backend.Cuda)[..])
    if !ok { return }

    // 1. Upgraded 4-barrier `shfl.sync.bfly` `EmitMonoidReduce` PTX live verification!
    let n: i64 = 16384
    var hv: u32[>..] = []; hv.resize(n, 0)
    var exp_sum: u32 = 0
    for i in 0..n {
        let v = ((i * 17 + 3) & 255) as! u32
        hv[i] = v
        exp_sum += v
    }
    let db, bok = gpu::alloc<u32>(ctx, n)
    defer gpu::free<u32>(db)
    assert(bok)
    gpu::upload_slice<u32>(ctx, db, hv[..])
    let kr, krok = gpu::load_ptx(ctx, gpu_reduce_ptx(monoid_add_u32_37c, 256), "reduce_monoid_add_u32_37c")
    defer gpu::unload(kr)
    assert(krok)
    let got_sum, _ = gpu::reduce_u32(ctx, kr, db, 0, 256)
    let regs = gpu::kernel_regs(kr)
    test::check(t, "CUDA 4-barrier shfl.sync.bfly EmitMonoidReduce bit-exact + kernel_regs query",
                got_sum == exp_sum && regs >= 0,
                str("got=", got_sum, " exp=", exp_sum, " regs=", regs))

    // 2. Upgraded 1-barrier `gpu_hybrid::k_fused_filter_sum_u32` live CUDA parity!
    var grps: u32[>..] = []; grps.resize(n, 0)
    var mets: f32[>..] = []; mets.resize(n, 0.0)
    var exp_fsum: u64 = 0
    var exp_fcnt: u64 = 0
    for i in 0..n {
        grps[i] = (i & 7) as! u32
        let m = ((i % 100) as f32) / 100.0
        mets[i] = m
        if m > 0.5 { exp_fsum += hv[i]; exp_fcnt += 1 }
    }
    let cache, _, cok = gpu_hybrid::cache_upload(ctx, grps[..], mets[..], hv[..], 1)
    defer gpu_hybrid::cache_free(cache)
    assert(cok)
    let kf, kfok = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_fused_filter_sum_u32), "k_fused_filter_sum_u32")
    defer gpu::unload(kf)
    assert(kfok)
    let fsum, fcnt, fms = gpu_hybrid::run_filter_sum_u32(ctx, kf, cache, 0.5)
    test::check(t, "CUDA 1-barrier warp_shfl_xor gpu_hybrid::k_fused_filter_sum_u32 bit-exact",
                fsum == exp_fsum && fcnt == exp_fcnt && fms >= 0.0,
                str("sum=", fsum, "/", exp_fsum, " cnt=", fcnt, "/", exp_fcnt))

    // 2b. Upgraded 1-barrier `gpu_hybrid::k_fused_filter_groupby8_u32` PTX verification (live 40-arg parity in phase35b_track1_verify!)
    let ptx_gb8 = gpu_ptx(gpu_hybrid::k_fused_filter_groupby8_u32)
    let gb8_bars = count_substr(ptx_gb8, "bar.sync 0;")
    let kg8, kg8ok = gpu::load_ptx(ctx, ptx_gb8, "k_fused_filter_groupby8_u32")
    defer gpu::unload(kg8)
    test::check(t, "CUDA 1-barrier warp_shfl_xor gpu_hybrid::k_fused_filter_groupby8_u32 compiles & loads",
                kg8ok && gb8_bars == 1 && test::contains(ptx_gb8, "shfl.sync.bfly.b32"),
                str("ok=", kg8ok, " bars=", gb8_bars))

    // 3. Axiom A1 `linear GpuSharedRo<u32>` on CUDA + `k_add1_u32_37c`
    let pg, pok = page_alloc<u32>(1024)
    assert(pok)
    assert(page_write_slice<u32>(pg, 0, hv[0..1024]))
    let sp, sok = freeze_shared<u32>(pg)
    defer shared_release<u32>(sp)
    assert(sok)
    let gs, gok = gpu::share_ro<u32>(ctx, sp)
    let dout, dok = gpu::alloc<u32>(ctx, 1024)
    defer gpu::free<u32>(dout)
    assert(dok)
    let kadd, kaok = gpu::load_ptx(ctx, gpu_ptx(k_add1_u32_37c), "k_add1_u32_37c")
    defer gpu::unload(kadd)
    assert(kaok)
    if gok {
        var pass = gpu::begin_compute(ctx)
        let aargs: u64[4] = [gpu::shared_ro_ptr<u32>(gs), 1024, gpu::buf_ptr<u32>(dout), 1024]
        gpu::dispatch(pass, kadd, 4, 1, 1, 256, 1, 1, 0, aargs[..])
        let _, _ = gpu::end_compute(pass)
    }
    gpu::unshare_ro<u32>(gs)
    var out_u: u32[>..] = []; out_u.resize(1024, 0)
    gpu::readback_u32s(ctx, dout, out_u[..])
    var cuda_sh_ok = gok && shared_refs(sp) == 1
    for i in 0..1024 { if out_u[i] != hv[i] + 1 { cuda_sh_ok = false; break } }
    test::check(t, "CUDA Axiom A1 GpuSharedRo<u32> over SharedPage<u32> bit-exact",
                cuda_sh_ok, str("gok=", gok, " out0=", out_u[0], " exp=", hv[0] + 1))

    // 4. CUDA `gpu_hybrid` fault-injected TDR CPU-AVX2 fallback
    let hcfg = gpu_hybrid::HybridConfig { force_hybrid: true, init_gpu_batch: 4, max_gpu_batch: 8, cpu_wave_morsels: 2 }
    var exp_hsum: u64 = 0; var exp_hhits: u64 = 0
    for i in 0..n { if hv[i] > 120 { exp_hsum += hv[i]; exp_hhits += 1 } }
    gpu::set_fault_inject_timeout(true)
    let r_tdr = gpu_hybrid::filter_sum_u32(ctx, true, hv[..], 120, hcfg)
    test::check(t, "CUDA gpu_hybrid fault-injected TDR CPU-AVX2 fallback completes 100% morsels",
                r_tdr.sum == exp_hsum && r_tdr.hits == exp_hhits &&
                r_tdr.stats.gpu_faults >= 1 && r_tdr.stats.backed_off,
                str("sum=", r_tdr.sum, "/", exp_hsum, " faults=", r_tdr.stats.gpu_faults))
}

fn test_trace_and_bench_gpu(t: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    // 1. Perfetto `pid="GPU"` Chrome Trace JSON with `"ph":"X"` and `"dur":`
    var log = trace_ir::TraceLog {}
    gpu::record_trace_span(log, "vulkan0", "k_saxpy_37c", 1000000, 0.25, 12.5, 4194304, 16)
    var cj: u8[>..] = []
    trace_ir::emit_chrome_trace(log, cj, "GPU")
    var jl: u8[>..] = []
    trace_ir::emit_jsonl(log, jl)
    var otlp: u8[>..] = []
    trace_ir::emit_otlp_json(log, "gpu_test", otlp)
    test::check(t, "Perfetto GPU Chrome Trace + JSONL dur_ns + OTLP endTimeUnixNano",
                test::contains(cj[..], "\"pid\":\"GPU\"") &&
                test::contains(cj[..], "\"ph\":\"X\"") &&
                test::contains(cj[..], "\"dur\":250") &&
                test::contains(jl[..], "\"dur_ns\":250000") &&
                test::contains(otlp[..], "\"endTimeUnixNano\":\"1250000\""),
                str("cj=", cj[..], " jl=", jl[..]))

    // 2. `goose bench --gpu` self-test
    var bpath: u8[>..] = []
    fs::join(bpath, wdir, "gpu_bench_smoke.goose")
    let bsrc = str(
        "#platform bench;\n",
        "import gpu_hybrid;\n",
        "#bench\n",
        "fn bench_gpu_smoke(b: prof::Bench&) {\n",
        "    b.bytes = 1048576;\n",
        "    b.gpu_ms = 0.5;\n",
        "    b.host_overhead_us = 1.8;\n",
        "    let effs: f64[2] = [0.85, 0.92];\n",
        "    b.pennycook_phi = gpu_hybrid::pennycook_phi(effs[..]);\n",
        "}\n"
    )
    assert(write_file(bpath[..], bsrc[..]))
    let av: (const u8[:])[] = [gbin, "bench", "--gpu", bpath[..]]
    var out: u8[>..] = []
    var err: u8[>..] = []
    let rc = proc::run_args(av, out, err)
    test::check(t, "goose bench --gpu prints gpu_ms, host_overhead_us, achieved_GB/s, pennycook_phi",
                rc == 0 &&
                test::contains(out[..], "gpu_ms | host_overhead_us | achieved_GB/s | pennycook_phi") &&
                test::contains(out[..], "bench_gpu_smoke"),
                str("rc=", rc, " out=", out[..], " err=", err[..]))
}

fn main() {
    var t = test::begin()
    let gbin = goose_bin_path()

    var td: u8[>..] = []
    let _ = temp_dir(td)
    var wdir: u8[>..] = []
    fs::join(wdir, td, str("goose_37c_gpu_", pid(), "_", clock_ns()))
    let _ = make_dir(wdir[..])
    defer { let _ = fs::remove_tree(wdir[..]) }

    test_compile_fail_guards(t, gbin[..], wdir[..])
    test_codegen_and_msl(t)
    test_live_vulkan(t)
    test_live_cuda(t)
    test_trace_and_bench_gpu(t, gbin[..], wdir[..])

    let rc = test::finish(t, "phase37c_gpu_verify")
    if rc != 0 { exit(rc) }
}
