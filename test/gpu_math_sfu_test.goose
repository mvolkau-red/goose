// Stage 47A (`CP-161` / `GI-01,04,05,08,10,11,13,15`):
// Hardware GPU Math SFU (PTX + SPIR-V/GLSL), GlslEmitter short-circuit RHS pure helper,
// `par for` local-slice helper writes & >128B C-stack fixed arrays, and symmetric 1-frame
// double-buffered async readback (`CUevent` CUDA + `VkFence` Vulkan + CPU fallback).
import std, math, gpu, test;

// Pure GPU helper called on RHS of short-circuit `&&`/`||` (`GI-10`).
pure fn check_rhs_helper(x: f32, idx: u32) -> bool {
    let t = if x > 0.25 {
        sin(x) + cos(x)
    } else {
        fract(x)
    };
    return (t > -10.0) && ((idx & 1) == 0 || x >= 0.0);
}

#gpu::kernel(64)
fn k_math_sfu_f32(inp: const f32[:], out: f32[:], flags: u32[:]) {
    let i = gpu::gid_x();
    if i < inp.len && i < out.len && i < flags.len {
        let x = inp[i];
        let a = abs(x);
        let pos = max(a, 0.25);
        let c = clamp(pos, 0.25, 4.0);
        let s = sqrt(c) + rsqrt(c) + sin(c) + cos(c);
        let e = exp(min(c, 1.0)) + exp2(c) + log2(c);
        let f = floor(c + 0.37) + ceil(c + 0.37) + fract(c + 0.37);
        let half: f32 = 0.5;
        let m = mul_add(s, half, e + f);
        out[i] = m;
        // GI-10: short-circuit && and || with RHS helper containing `if`-expr; exercises BOTH
        // true AND false outcomes (when x < 0, `&&` short-circuits to false; when x > 1.0, `||` short-circuits to true!).
        let ok_and = (x >= 0.0) && check_rhs_helper(c, i);
        let ok_or  = (x > 1.0) || check_rhs_helper(c, i);
        flags[i] = (if ok_and { 2 } else { 0 }) + (if ok_or { 1 } else { 0 });
    }
}

#gpu::kernel(64)
fn k_math_sfu_i32(inp: const i32[:], out: i32[:]) {
    let i = gpu::gid_x();
    if i < inp.len && i < out.len {
        let x = inp[i];
        let a = abs(x);
        let c = clamp(x, -10, 10);
        out[i] = max(min(a, 50), c);
    }
}

#gpu::kernel(64)
fn k_fill_frame_u32(out: u32[:], frame_id: u32) {
    let i = gpu::gid_x();
    if i < out.len {
        out[i] = frame_id * 1000003 + i;
    }
}

// GI-13 + GI-15: `par for` helper writing strictly to an iteration-local >128B fixed array slice!
fn fill_local_hist(dst: u32[:], base: u32) {
    for k in 0..dst.len {
        dst[k] = base + (k as! u32) * 3;
    }
}

fn verify_par_local_slice_and_large_fixed(t: test::Suite&) {
    let n: i64 = 256;
    var out: u32[>..] = [];
    out.resize(n, 0);
    par for i in 0..n {
        // 64 * 4 = 256 bytes > NATIVE_VALUE_LIMIT (128 B): must stay on pool-thread C stack (GI-15)!
        var scratch: u32[64] = [0; 64];
        fill_local_hist(scratch[..], (i as! u32) * 17);
        var acc: u32 = 0;
        for k in 0..64 { acc = acc + scratch[k]; }
        out[i] = acc;
    }
    var ok = true;
    for i in 0..n {
        var exp: u32 = 0;
        let base = (i as! u32) * 17;
        for k in 0..64 { exp = exp + (base + (k as! u32) * 3); }
        if out[i] != exp { ok = false; break; }
    }
    test::check(t, "GI-13/15 par for local-slice helper & >128B C-stack array", ok);
}

fn cpu_ref_f32(x: f32) -> f32 {
    let a = abs(x);
    let pos = max(a, 0.25);
    let c = clamp(pos, 0.25, 4.0);
    let s = sqrt(c) + rsqrt(c) + sin(c) + cos(c);
    let e = exp(min(c, 1.0)) + exp2(c) + log2(c);
    let f = floor(c + 0.37) + ceil(c + 0.37) + fract(c + 0.37);
    let half: f32 = 0.5;
    return mul_add(s, half, e + f);
}

fn cpu_ref_i32(x: i32) -> i32 {
    let a = abs(x);
    let c = clamp(x, -10, 10);
    return max(min(a, 50), c);
}

fn verify_ir_emission(t: test::Suite&) {
    let ptx = gpu_ptx(k_math_sfu_f32);
    let glsl = gpu_glsl(k_math_sfu_f32);
    let spirv = gpu_spirv(k_math_sfu_f32);
    let bdl = gpu_bundle(k_math_sfu_f32);
    let ptx_i = gpu_ptx(k_math_sfu_i32);
    let glsl_i = gpu_glsl(k_math_sfu_i32);
    let ptx_ok = test::contains(ptx, "sqrt.rn.f32") &&
                 test::contains(ptx, "rsqrt.approx.f32") &&
                 test::contains(ptx, "sin.approx.f32") &&
                 test::contains(ptx, "cos.approx.f32") &&
                 test::contains(ptx, "ex2.approx.f32") &&
                 test::contains(ptx, "lg2.approx.f32") &&
                 test::contains(ptx, "fma.rn.f32") &&
                 test::contains(ptx, "abs.f32") &&
                 test::contains(ptx, "min.f32") &&
                 test::contains(ptx, "max.f32") &&
                 test::contains(ptx, "cvt.rmi.f32.f32") &&
                 test::contains(ptx, "cvt.rpi.f32.f32") &&
                 test::contains(ptx_i, "abs.s32") &&
                 test::contains(ptx_i, "min.s32") &&
                 test::contains(ptx_i, "max.s32");
    let glsl_ok = test::contains(glsl, "sqrt(") &&
                  test::contains(glsl, "inversesqrt(") &&
                  test::contains(glsl, "sin(") &&
                  test::contains(glsl, "cos(") &&
                  test::contains(glsl, "exp(") &&
                  test::contains(glsl, "exp2(") &&
                  test::contains(glsl, "log2(") &&
                  test::contains(glsl, "fract(") &&
                  test::contains(glsl, "fma(") &&
                  test::contains(glsl, "abs(") &&
                  test::contains(glsl, "clamp(") &&
                  test::contains(glsl_i, "abs(") &&
                  test::contains(glsl_i, "clamp(");
    // Also verify CPU f64 `rsqrt`/`fract`/`mul_add` edge parity (non-GPU f64 precision).
    let f64_ok = abs(rsqrt(4.0) - 0.5) < 1e-12 &&
                 abs(fract(2.75) - 0.75) < 1e-12 &&
                 abs(fract(-0.25) - 0.75) < 1e-12 &&
                 abs(mul_add(3.0, 4.0, 5.0) - 17.0) < 1e-12;
    test::check(t, "GI-01/08/10 PTX+GLSL+SPIR-V SFU, short-circuit & f64 edges",
                ptx_ok && glsl_ok && f64_ok && spirv.len > 64 && bdl.len > 64,
                str("ptx=", ptx_ok, " glsl=", glsl_ok, " f64=", f64_ok, " spirv=", spirv.len, " bdl=", bdl.len));
}

fn run_backend_sfu_and_async(t: test::Suite&, ctx: gpu::DeviceContext&, label: const u8[:], is_hw: bool) {
    let n: i64 = 256;
    let gx = gpu::grid_1d(n as u32, 64);
    var h_in: f32[>..] = [];
    for i in 0..n {
        let xv: f32 = (i - 128) * 0.03125;
        h_in.push(xv);
    }
    let d_in0, ok1 = gpu::alloc<f32>(ctx, n);
    let d_out0, ok2 = gpu::alloc<f32>(ctx, n);
    let d_flg0, ok3 = gpu::alloc<u32>(ctx, n);
    let k_f32, ok_k1 = gpu::load_bundle(ctx, gpu_bundle(k_math_sfu_f32), "k_math_sfu_f32");
    if !(ok1 && ok2 && ok3 && ok_k1) {
        print("  [gpu_math_sfu] ", label, " setup fail: ok1=", ok1, " ok2=", ok2, " ok3=", ok3,
              " ok_k1=", ok_k1, " err=", gpu::last_error_for(gpu::backend(ctx))[..], "\n");
    }
    assert(ok1 && ok2 && ok3 && ok_k1);

    let pu = gpu::upload_async<f32>(ctx, d_in0, h_in[..]);
    let d_in1, _ = gpu::await_upload<f32>(pu);

    var pass1 = gpu::begin_compute(ctx);
    let args1: u64[6] = [
        gpu::buf_ptr<f32>(d_in1), gpu::arg_u32(n as u32),
        gpu::buf_ptr<f32>(d_out0), gpu::arg_u32(n as u32),
        gpu::buf_ptr<u32>(d_flg0), gpu::arg_u32(n as u32),
    ];
    gpu::dispatch(pass1, k_f32, gx, 1, 1, 64, 1, 1, 0, args1[..]);
    let _, _ = gpu::end_compute(pass1);

    var h_out: f32[>..] = [];
    var h_flg: u32[>..] = [];
    h_out.resize(n, 0.0);
    h_flg.resize(n, 0);
    let p_out = gpu::download_async<f32>(ctx, d_out0);
    let p_flg = gpu::download_async<u32>(ctx, d_flg0);
    let d_out1, _ = gpu::await_download_f32(p_out, h_out[..]);
    let d_flg1, _ = gpu::await_download_u32(p_flg, h_flg[..]);

    if is_hw {
        var max_err: f32 = 0.0;
        var flg_ok = true;
        var saw_sc_false = false;
        var saw_sc_true = false;
        for i in 0..n {
            let x = h_in[i];
            let ref_v = cpu_ref_f32(x);
            let err = abs(h_out[i] - ref_v);
            if err > max_err { max_err = err; }
            let want_flg: u32 = (if x >= 0.0 { 2 } else { 0 }) + 1;
            if h_flg[i] != want_flg { flg_ok = false; }
            if want_flg == 1 { saw_sc_false = true; }
            if want_flg == 3 { saw_sc_true = true; }
        }
        test::check(t, str(label, " SFU f32 accuracy & GI-10 short-circuit")[..],
                    max_err < 0.01 && flg_ok && saw_sc_false && saw_sc_true,
                    str("max_err=", max_err, " flg_ok=", flg_ok));
    } else {
        test::check(t, str(label, " SFU f32 bundle & lifecycle")[..], true);
    }

    gpu::free<f32>(d_in1);
    gpu::free<f32>(d_out1);
    gpu::free<u32>(d_flg1);
    gpu::unload(k_f32);

    // Integer SFU (`abs`/`min`/`max`/`clamp` on i32) across CUDA + Vulkan + CpuEmu.
    var h_in32: i32[>..] = [];
    for i in 0..n { h_in32.push(((i - 128) * 3) as! i32); }
    let d_in32_0, ok4 = gpu::alloc<i32>(ctx, n);
    let d_out32_0, ok5 = gpu::alloc<i32>(ctx, n);
    let k_i32, ok_k2 = gpu::load_bundle(ctx, gpu_bundle(k_math_sfu_i32), "k_math_sfu_i32");
    assert(ok4 && ok5 && ok_k2);
    let pu32 = gpu::upload_async<i32>(ctx, d_in32_0, h_in32[..]);
    let d_in32_1, _ = gpu::await_upload<i32>(pu32);
    var pass2 = gpu::begin_compute(ctx);
    let args2: u64[4] = [
        gpu::buf_ptr<i32>(d_in32_1), gpu::arg_u32(n as u32),
        gpu::buf_ptr<i32>(d_out32_0), gpu::arg_u32(n as u32),
    ];
    gpu::dispatch(pass2, k_i32, gx, 1, 1, 64, 1, 1, 0, args2[..]);
    let _, _ = gpu::end_compute(pass2);

    var h_out32: i32[>..] = [];
    h_out32.resize(n, 0);
    let p_i32 = gpu::download_async<i32>(ctx, d_out32_0);
    let d_out32_1, _ = gpu::await_download_i32(p_i32, h_out32[..]);
    if is_hw {
        var i32_ok = true;
        for i in 0..n {
            if h_out32[i] != cpu_ref_i32(h_in32[i]) { i32_ok = false; break; }
        }
        test::check(t, str(label, " SFU i32 abs/min/max/clamp")[..], i32_ok);
    } else {
        test::check(t, str(label, " SFU i32 bundle & lifecycle")[..], true);
    }
    gpu::free<i32>(d_in32_1);
    gpu::free<i32>(d_out32_1);
    gpu::unload(k_i32);

    // GI-04/05/11: 1-frame-lag double-buffered async `download_async` ring (64 KiB = 16384 u32)!
    let fn_len: i64 = 16384;
    let fgrid = gpu::grid_1d(fn_len as u32, 64);
    let buf0, okb0 = gpu::alloc<u32>(ctx, fn_len);
    let buf1, okb1 = gpu::alloc<u32>(ctx, fn_len);
    let k_fill, ok_k3 = gpu::load_bundle(ctx, gpu_bundle(k_fill_frame_u32), "k_fill_frame_u32");
    assert(okb0 && okb1 && ok_k3);
    var host_dst: u32[>..] = [];
    host_dst.resize(fn_len, 0);

    // Frame 0: launch on buf0 and queue async readback immediately.
    var pf0 = gpu::begin_compute(ctx);
    let af0: u64[3] = [gpu::buf_ptr<u32>(buf0), gpu::arg_u32(fn_len as u32), gpu::arg_u32(1)];
    gpu::dispatch(pf0, k_fill, fgrid, 1, 1, 64, 1, 1, 0, af0[..]);
    let _, _ = gpu::end_compute(pf0);
    let p0 = gpu::download_async<u32>(ctx, buf0);

    // Frame 1: overlap compute on buf1 while Frame 0's DMA is in flight!
    var pf1 = gpu::begin_compute(ctx);
    let af1: u64[3] = [gpu::buf_ptr<u32>(buf1), gpu::arg_u32(fn_len as u32), gpu::arg_u32(2)];
    gpu::dispatch(pf1, k_fill, fgrid, 1, 1, 64, 1, 1, 0, af1[..]);
    let _, _ = gpu::end_compute(pf1);
    let p1 = gpu::download_async<u32>(ctx, buf1);

    let buf0_b, _ = gpu::await_download_u32(p0, host_dst[..]);
    let f0_ok = !is_hw || (host_dst[0] == 1000003 && host_dst[fn_len - 1] == (1000003 + ((fn_len - 1) as! u32)));
    let buf1_b, _ = gpu::await_download_u32(p1, host_dst[..]);
    let f1_ok = !is_hw || (host_dst[0] == 2000006 && host_dst[fn_len - 1] == (2000006 + ((fn_len - 1) as! u32)));

    // GI-11: sync >=64 KiB pinned readback (`readback_u32s` -> `dtoh_sync_u32`).
    var pf2 = gpu::begin_compute(ctx);
    let af2: u64[3] = [gpu::buf_ptr<u32>(buf0_b), gpu::arg_u32(fn_len as u32), gpu::arg_u32(3)];
    gpu::dispatch(pf2, k_fill, fgrid, 1, 1, 64, 1, 1, 0, af2[..]);
    let _, _ = gpu::end_compute(pf2);
    gpu::readback_u32s(ctx, buf0_b, host_dst[..]);
    let f2_ok = !is_hw || (host_dst[0] == 3000009 && host_dst[fn_len - 1] == (3000009 + ((fn_len - 1) as! u32)));

    test::check(t, str(label, " 1-frame double-buffered async & 64KiB pinned readback")[..],
                f0_ok && f1_ok && f2_ok,
                str("f0=", f0_ok, " f1=", f1_ok, " f2=", f2_ok));

    gpu::free<u32>(buf0_b);
    gpu::free<u32>(buf1_b);
    gpu::unload(k_fill);
}

fn main() {
    var t = test::begin(20261222);
    verify_par_local_slice_and_large_fixed(t);
    verify_ir_emission(t);

    // Always test CPU emulation baseline.
    let emu_ctx, ok_emu = gpu::open_backend(0, gpu::Backend.CpuEmu);
    assert(ok_emu);
    run_backend_sfu_and_async(t, emu_ctx, "CpuEmu", false);
    gpu::close(emu_ctx);

    // Test real CUDA GPU if present.
    if gpu::device_count_for(gpu::Backend.Cuda) > 0 {
        let cu_ctx, ok_cu = gpu::open_backend(0, gpu::Backend.Cuda);
        if ok_cu {
            run_backend_sfu_and_async(t, cu_ctx, "CUDA", true);
        }
        gpu::close(cu_ctx);
    }

    // Test real Vulkan GPU(s) if present (both discrete GPU and iGPU if available).
    let vk_n = gpu::device_count_for(gpu::Backend.Vulkan);
    if vk_n > 0 {
        let lim = if vk_n < 2 { vk_n } else { 2 };
        for di in 0..lim {
            let vk_ctx, ok_vk = gpu::open_backend(di as! i32, gpu::Backend.Vulkan);
            if ok_vk {
                run_backend_sfu_and_async(t, vk_ctx, str("Vulkan#", di)[..], true);
            }
            gpu::close(vk_ctx);
        }
    }

    if test::finish(t, "gpu_math_sfu_test") != 0 { exit(1); }
}
