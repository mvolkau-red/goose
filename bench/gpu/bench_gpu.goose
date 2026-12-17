// Phase 28 GPU Compute Benchmark Suite (Live GTX 1050 Ti sm_61 vs CPU `par for`):
// Measures both Kernel-Only AND End-to-End (H2D + Kernel + D2H) latency, effective GB/s,
// and exact CPU/GPU speedup factors across PCIe break-even sizes for:
//   1. SAXPY (f32 memory bandwidth: 64K .. 8M elements)
//   2. Mandelbrot 2D compute-bound (512x512 & 1024x1024, 256 iters)
//   3. Z3 `@monoid(0)` two-level workgroup tree `gpu reduce` (1M & 8M u32)
import std, os, gpu;

#gpu::kernel(256)
fn bench_saxpy(a: f32, x: const f32[:], y: f32[:]) {
    let i = gpu::gid_x()
    if i < x.len && i < y.len {
        y[i] = a * x[i] + y[i]
    }
}

#gpu::kernel(16, 16)
fn bench_mandel(w: u32, h: u32, max_iter: u32, out: u32[:]) {
    let x = gpu::gid_x()
    let y = gpu::gid_y()
    if x < w && y < h {
        let idx = y * w + x
        if idx < out.len {
            let cx: f32 = -2.0 + ((x as f32) / w) * 3.0
            let cy: f32 = -1.5 + ((y as f32) / h) * 3.0
            var zx: f32 = 0.0; var zy: f32 = 0.0; var it: u32 = 0
            while it < max_iter {
                let zx2 = zx * zx; let zy2 = zy * zy
                if zx2 + zy2 > 4.0 { break }
                let nx = zx2 - zy2 + cx
                let ny = (zx * zy) + (zx * zy) + cy
                zx = nx; zy = ny; it += 1
            }
            out[idx] = it
        }
    }
}

@monoid(0)
pure fn bench_add_u32(a: u32, b: u32) -> u32 = a + b

fn cpu_sum_1t(a: const u32[:], seed: u32) -> u32 {
    var s: u32 = seed
    for i in 0..a.len { s = s + a[i] }
    return s
}

fn safe_div(a: f64, b: f64) -> f64 = if b > 1e-9 { a / b } else { 0.0 }

fn main() {
    let ctx, ok = gpu::open(0)
    if !ok { eprint("gpu::open(0) failed: ", gpu::last_error()[..]); exit(1) }
    print("GPU: ", gpu::device_name(0)[..], " (sm_", ctx.sm_major, ctx.sm_minor,
          ", ", ctx.sm_count, " SMs, ", ctx.smem_bytes, " B SMEM)")

    let ksax, ok1 = gpu::load_ptx(ctx, gpu_ptx(bench_saxpy), "bench_saxpy")
    let kman, ok2 = gpu::load_ptx(ctx, gpu_ptx(bench_mandel), "bench_mandel")
    let kred, ok3 = gpu::load_ptx(ctx, gpu_reduce_ptx(bench_add_u32, 256), "reduce_bench_add_u32")
    assert(ok1 && ok2 && ok3)

    // ---- 1. SAXPY PCIe Break-Even & Memory Bandwidth (12 bytes/elem: read x + read y + write y) ----
    print("\n=== SAXPY (CPU par for vs GTX 1050 Ti: Kernel-Only & E2E w/ PCIe) ===")
    let sax_sizes: i64[5] = [65536, 262144, 1048576, 4194304, 8388608]
    let a:         f32    = 2.5
    for si in 0..5 {
        let n = sax_sizes[si]
        var hx: f32[>..] = []
        var hy: f32[>..] = []
        var ho: f32[>..] = []
        hx.resize(n, 1.25); hy.resize(n, 0.75); ho.resize(n, 0.0)
        // Warmup + timed CPU `par for` (5 runs, best of 5)
        var cpu_ns: i64 = 1000000000000
        for _ in 0..5 {
            let t0 = clock_ns()
            par for i in 0..n { hy[i] = a * hx[i] + hy[i] }
            let dt = clock_ns() - t0
            if dt < cpu_ns { cpu_ns = dt }
        }
        let dx0, okx = gpu::alloc<f32>(ctx, n)
        let dy0, oky = gpu::alloc<f32>(ctx, n)
        assert(okx && oky)
        // Warmup GPU
        var dx, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, dx0, hx[..]))
        var dy, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, dy0, hy[..]))
        var pw = gpu::begin_compute(ctx)
        let wa: u64[5] = [gpu::arg_f32(a), gpu::buf_ptr<f32>(dx), gpu::arg_u32(n as u32),
                          gpu::buf_ptr<f32>(dy), gpu::arg_u32(n as u32)]
        gpu::dispatch(pw, ksax, gpu::grid_1d(n as u32, 256), 1, 1, 256, 1, 1, 0, wa[..])
        let _, _ = gpu::end_compute(pw)

        // Best-of-5 Kernel-Only GPU time
        var best_kms: f32 = 1e9
        for _ in 0..5 {
            var p = gpu::begin_compute(ctx)
            let args: u64[5] = [gpu::arg_f32(a), gpu::buf_ptr<f32>(dx), gpu::arg_u32(n as u32),
                                gpu::buf_ptr<f32>(dy), gpu::arg_u32(n as u32)]
            gpu::dispatch(p, ksax, gpu::grid_1d(n as u32, 256), 1, 1, 256, 1, 1, 0, args[..])
            let _, kms = gpu::end_compute(p)
            if kms < best_kms { best_kms = kms }
        }
        // Best-of-3 End-to-End (H2D + Kernel + D2H)
        var best_e2e_ns: i64 = 1000000000000
        for _ in 0..3 {
            let t0 = clock_ns()
            let dx_u, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, dx, hx[..]))
            let dy_u, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, dy, hy[..]))
            var p = gpu::begin_compute(ctx)
            let args: u64[5] = [gpu::arg_f32(a), gpu::buf_ptr<f32>(dx_u), gpu::arg_u32(n as u32),
                                gpu::buf_ptr<f32>(dy_u), gpu::arg_u32(n as u32)]
            gpu::dispatch(p, ksax, gpu::grid_1d(n as u32, 256), 1, 1, 256, 1, 1, 0, args[..])
            let _, _ = gpu::end_compute(p)
            let dy_d, _ = gpu::await_download_f32(gpu::download_async<f32>(ctx, dy_u), ho[..])
            let dt = clock_ns() - t0
            if dt < best_e2e_ns { best_e2e_ns = dt }
            dx = dx_u; dy = dy_d
        }
        gpu::free<f32>(dx); gpu::free<f32>(dy)
        let cpu_ms = (cpu_ns as f64) / 1e6
        let e2e_ms = (best_e2e_ns as f64) / 1e6
        let kern_ms = best_kms as f64
        let gbs = safe_div(n * 12.0, kern_ms * 1e6)
        // Verify final GPU SAXPY element matches CPU formula (a * 1.25 + hy[0]).
        let want0 = a * hx[0] + hy[0]
        assert(ho[0] - want0 > -1e-3 && ho[0] - want0 < 1e-3)
        print("N=", n, " | CPU par=", cpu_ms, " ms | GPU kern=", kern_ms, " ms (", gbs, " GB/s, ",
              safe_div(cpu_ms, kern_ms), "x) | GPU E2E=", e2e_ms, " ms (", safe_div(cpu_ms, e2e_ms), "x)")
    }

    // ---- 2. Mandelbrot 2D Compute-Bound (512x512 & 1024x1024, 256 iters) ----
    print("\n=== Mandelbrot 256-iter (CPU par for vs GTX 1050 Ti) ===")
    let m_dims: i64[2] = [512, 1024]
    let max_it: u32    = 256
    for di in 0..2 {
        let dim = m_dims[di]
        let mn = dim * dim
        var m_cpu: u32[>..] = []
        var m_gpu: u32[>..] = []
        m_cpu.resize(mn, 0); m_gpu.resize(mn, 0)
        var cpu_ns: i64 = 1000000000000
        for _ in 0..3 {
            let t0 = clock_ns()
            par for idx in 0..mn {
                let y = idx / dim; let x = idx % dim
                let cx: f32 = -2.0 + ((x as f32) / dim) * 3.0
                let cy: f32 = -1.5 + ((y as f32) / dim) * 3.0
                var zx: f32 = 0.0; var zy: f32 = 0.0; var it: u32 = 0
                while it < max_it {
                    let zx2 = zx * zx; let zy2 = zy * zy
                    if zx2 + zy2 > 4.0 { break }
                    let nx = zx2 - zy2 + cx
                    let ny = (zx * zy) + (zx * zy) + cy
                    zx = nx; zy = ny; it += 1
                }
                m_cpu[idx] = it
            }
            let dt = clock_ns() - t0
            if dt < cpu_ns { cpu_ns = dt }
        }
        var dm, okm = gpu::alloc<u32>(ctx, mn)
        assert(okm)
        // Warmup GPU Mandelbrot
        var pw = gpu::begin_compute(ctx)
        let wa: u64[5] = [gpu::arg_u32(dim as u32), gpu::arg_u32(dim as u32),
                          gpu::arg_u32(max_it), gpu::buf_ptr<u32>(dm), gpu::arg_u32(mn as u32)]
        gpu::dispatch(pw, kman, gpu::grid_1d(dim as u32, 16), gpu::grid_1d(dim as u32, 16), 1,
                      16, 16, 1, 0, wa[..])
        let _, _ = gpu::end_compute(pw)
        var best_kms:    f32 = 1e9
        var best_e2e_ns: i64 = 1000000000000
        for _ in 0..3 {
            let t0 = clock_ns()
            var p = gpu::begin_compute(ctx)
            let args: u64[5] = [gpu::arg_u32(dim as u32), gpu::arg_u32(dim as u32),
                                gpu::arg_u32(max_it), gpu::buf_ptr<u32>(dm), gpu::arg_u32(mn as u32)]
            gpu::dispatch(p, kman, gpu::grid_1d(dim as u32, 16), gpu::grid_1d(dim as u32, 16), 1,
                          16, 16, 1, 0, args[..])
            let _, kms = gpu::end_compute(p)
            let dm2, _ = gpu::await_download_u32(gpu::download_async<u32>(ctx, dm), m_gpu[..])
            let dt = clock_ns() - t0
            if kms < best_kms { best_kms = kms }
            if dt < best_e2e_ns { best_e2e_ns = dt }
            dm = dm2
        }
        gpu::free<u32>(dm)
        var mm = 0
        for i in 0..mn { if m_gpu[i] != m_cpu[i] { mm += 1 } }
        assert(mm == 0)
        let cpu_ms = (cpu_ns as f64) / 1e6
        let e2e_ms = (best_e2e_ns as f64) / 1e6
        let kern_ms = best_kms as f64
        print("dim=", dim, "x", dim, " | CPU par=", cpu_ms, " ms | GPU kern=", kern_ms,
              " ms (", safe_div(cpu_ms, kern_ms), "x) | GPU E2E=", e2e_ms, " ms (",
              safe_div(cpu_ms, e2e_ms), "x) | mismatches=", mm)
    }

    // ---- 3. Z3 `@monoid(0)` Workgroup Tree Reduction (1M & 8M u32) ----
    print("\n=== Z3 @monoid(0) GPU Tree Reduce (u32 sum) ===")
    let red_sizes: i64[2] = [1048576, 8388608]
    for ri in 0..2 {
        let n = red_sizes[ri]
        var hu: u32[>..] = []
        hu.resize(n, 0)
        for i in 0..n { hu[i] = ((i * 2654435761) & 0xFFFF) as u32 }
        var cpu_ns: i64 = 1000000000000
        var cpu_s:  u32 = 0
        for iter in 0..5 {
            let seed = iter as u32
            let t0 = clock_ns()
            let s = cpu_sum_1t(hu[..], seed)
            let dt = clock_ns() - t0
            if iter == 0 { cpu_s = s } else { assert(s == cpu_s + seed) }
            if dt < cpu_ns { cpu_ns = dt }
        }
        // CPU `par for` chunked reduction baseline (64 chunks)
        let nchunks: i64 = 64
        let csz = n / nchunks
        var partials: u32[>..] = []
        partials.resize(nchunks, 0)
        var par_ns: i64 = 1000000000000
        var par_s:  u32 = 0
        for _ in 0..5 {
            let t0 = clock_ns()
            par for c in 0..nchunks {
                let lo = c * csz
                let hi = lo + csz
                var ps: u32 = 0
                for j in lo..hi { ps = ps + hu[j] }
                partials[c] = ps
            }
            var tot: u32 = 0
            for c in 0..nchunks { tot = tot + partials[c] }
            let dt = clock_ns() - t0
            par_s = tot
            if dt < par_ns { par_ns = dt }
        }
        assert(par_s == cpu_s)
        let du0, oku = gpu::alloc<u32>(ctx, n)
        assert(oku)
        let du1, _ = gpu::await_upload<u32>(gpu::upload_async<u32>(ctx, du0, hu[..]))
        let nb = gpu::reduce_blocks(n, 256)
        let ta, okta = gpu::alloc<u32>(ctx, nb)
        let tb, oktb = gpu::alloc<u32>(ctx, gpu::reduce_blocks(nb, 256))
        assert(okta && oktb)
        // Warmup
        let _, _, _ = gpu::reduce_u32_timed(ctx, kred, du1, ta, tb, 0, 256)
        var best_kms:     f32 = 1e9
        var best_wall_ns: i64 = 1000000000000
        var gs:           u32 = 0
        for _ in 0..5 {
            let t0 = clock_ns()
            let v, kms, _ = gpu::reduce_u32_timed(ctx, kred, du1, ta, tb, 0, 256)
            let dt = clock_ns() - t0
            gs = v
            if kms < best_kms { best_kms = kms }
            if dt < best_wall_ns { best_wall_ns = dt }
        }
        gpu::free<u32>(ta); gpu::free<u32>(tb); gpu::free<u32>(du1)
        assert(gs == cpu_s)
        let cpu_ms = (cpu_ns as f64) / 1e6
        let par_ms = (par_ns as f64) / 1e6
        let kern_ms = best_kms as f64
        let wall_ms = (best_wall_ns as f64) / 1e6
        let gbs = safe_div(n * 4.0, kern_ms * 1e6)
        print("N=", n, " | CPU 1T=", cpu_ms, " ms | CPU par=", par_ms, " ms | GPU kern=", kern_ms,
              " ms (", gbs, " GB/s, ", safe_div(par_ms, kern_ms), "x vs par, ", safe_div(cpu_ms, kern_ms),
              "x vs 1T) | GPU+readback=", wall_ms, " ms (", safe_div(par_ms, wall_ms), "x vs par) | bit-exact=", gs == cpu_s)
    }

    gpu::unload(ksax); gpu::unload(kman); gpu::unload(kred)
    gpu::close(ctx)
}
