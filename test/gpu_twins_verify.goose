// Phase 28B + 28C Verification Suite — Proven `abortfree` `#gpu::kernel` (PTX + GLSL/SPIR-V),
// `soa struct` columns, `SharedTile<T, N>` + Uniform `workgroup_barrier()`, Z3 `@monoid`
// two-level workgroup tree `gpu reduce`, `--verdict --format=sarif`, & negative compile-fail guards.
import std, os, fs, proc, test, gpu;

// ---- Stage 28B Kernel 1: SAXPY via Phase 27C typed `#gpu::kernel(256)` ----
#gpu::kernel(256)
fn k_saxpy(a: f32, x: const f32[:], y: f32[:]) {
    let i = gpu::gid_x()
    if i < x.len && i < y.len {
        y[i] = a * x[i] + y[i]
    }
}

// ---- Stage 28B Kernel 2: `soa struct` coalesced column transform ----
soa struct Particle {
    px: f32,
    py: f32,
    vx: f32,
    vy: f32,
}

#gpu::kernel(256)
fn k_step_particles(dt: f32, p: Particle[:]) {
    let i = gpu::gid_x()
    if i < p.len {
        p[i].px = p[i].px + p[i].vx * dt
        p[i].py = p[i].py + p[i].vy * dt
    }
}

// ---- Stage 28B Kernel 3: 2D Mandelbrot (`u32` exact integer parity) ----
#gpu::kernel(16, 16)
fn k_mandelbrot(w: u32, h: u32, max_iter: u32, out: u32[:]) {
    let x = gpu::gid_x()
    let y = gpu::gid_y()
    if x < w && y < h {
        let idx = y * w + x
        if idx < out.len {
            let cx: f32 = -2.0 + ((x as f32) / w) * 3.0
            let cy: f32 = -1.5 + ((y as f32) / h) * 3.0
            var zx: f32 = 0.0
            var zy: f32 = 0.0
            var it: u32 = 0
            while it < max_iter {
                let zx2 = zx * zx
                let zy2 = zy * zy
                if zx2 + zy2 > 4.0 { break }
                let nx = zx2 - zy2 + cx
                let ny = (zx * zy) + (zx * zy) + cy
                zx = nx
                zy = ny
                it += 1
            }
            out[idx] = it
        }
    }
}

// ---- Stage 28C Kernel 4: `SharedTile<f32, 256>` + structurally uniform `workgroup_barrier()` ----
#assert sizeof<gpu::SharedTile<f32, 256>> <= gpu::GPU_SMEM_BYTES, "tile must fit in 48 KiB SMEM";

#gpu::kernel(256)
fn k_block_reverse(src: const f32[:], dst: f32[:]) {
    var tile: gpu::SharedTile<f32, 256>
    let tid = gpu::tid_x()
    let gid = gpu::gid_x()
    var v: f32 = 0.0
    if gid < src.len { v = src[gid] }
    tile.data[tid] = v
    gpu::workgroup_barrier()
    let rev: u32 = 255 - tid
    let out_v = tile.data[rev]
    if gid < dst.len { dst[gid] = out_v }
}

// ---- Stage 28C Z3-verified `@monoid(0)` combiners ----
@monoid(0)
pure fn add_u32(a: u32, b: u32) -> u32 = a + b

@monoid(0)
pure fn xor_u32(a: u32, b: u32) -> u32 = a ^ b

@monoid(0)
pure fn add_i32(a: i32, b: i32) -> i32 = ((a as! u32) + (b as! u32)) as! i32

// Non-commutative associative monoid with identity 0: Z3 proves monoid but NOT commutativity,
// so `gpu_reduce_ptx` emits the order-preserving contiguous chunk reduction path.
@monoid(0)
pure fn first_nonzero_u32(a: u32, b: u32) -> u32 = if a != 0 { a } else { b }

fn abs_f32(v: f32) -> f32 = if v < 0.0 { -v } else { v }

fn check_compile_fail(exe: const u8[:], wdir: const u8[:], name: const u8[:],
                      src: const u8[:], expect: const u8[:], env_s: const u8[:]) -> bool {
    let p = fs::join(wdir, str(name, ".goose")[..])
    let _ = write_file(p[..], src)
    let res = proc::run([exe, "--check", p[..]], "", env_s)
    let diag = str(res.out[..], res.err[..])
    return res.code != 0 && test::contains(diag[..], expect)
}

fn main() {
    var r = test::begin(20261211)
    let ctx, ok_ctx = gpu::open(0)
    if !ok_ctx { eprint("gpu::open(0) failed: ", gpu::last_error()[..]); gpu::close(ctx); exit(1) }

    // ---- Test 1: `#gpu::kernel` SAXPY PTX + GLSL + SPIR-V (cute_spirv) + live GTX 1050 Ti ----
    let sax_ptx = gpu_ptx(k_saxpy)
    let sax_glsl = gpu_glsl(k_saxpy)
    let sax_spirv = gpu_spirv(k_saxpy)
    let n: i64 = 65536
    var hx:     f32[>..] = []
    var hy_cpu: f32[>..] = []
    var hy_gpu: f32[>..] = []
    hx.resize(n, 0.0)
    hy_cpu.resize(n, 0.0)
    hy_gpu.resize(n, 0.0)
    let a: f32 = 3.25
    for i in 0..n {
        hx[i] = (i % 500) * 0.5
        let y0: f32 = (i % 127) * 0.25
        hy_cpu[i] = y0
        hy_gpu[i] = y0
    }
    par for i in 0..n { hy_cpu[i] = a * hx[i] + hy_cpu[i] }

    let dx0, ok_dx = gpu::alloc<f32>(ctx, n)
    let dy0, ok_dy = gpu::alloc<f32>(ctx, n)
    let ksax, ok_ks = gpu::load_ptx(ctx, sax_ptx, "k_saxpy")
    assert(ok_dx && ok_dy && ok_ks)
    let px = gpu::upload_async<f32>(ctx, dx0, hx[..])
    let py = gpu::upload_async<f32>(ctx, dy0, hy_gpu[..])
    let dx1, _ = gpu::await_upload<f32>(px)
    let dy1, _ = gpu::await_upload<f32>(py)
    var pass1 = gpu::begin_compute(ctx)
    let sax_args: u64[5] = [
        gpu::arg_f32(a),
        gpu::buf_ptr<f32>(dx1), gpu::arg_u32(n as u32),
        gpu::buf_ptr<f32>(dy1), gpu::arg_u32(n as u32),
    ]
    gpu::dispatch(pass1, ksax, gpu::grid_1d(n as u32, 256), 1, 1, 256, 1, 1, 0, sax_args[..])
    let _, _ = gpu::end_compute(pass1)
    let pd = gpu::download_async<f32>(ctx, dy1)
    let dy2, _ = gpu::await_download_f32(pd, hy_gpu[..])
    gpu::free<f32>(dx1)
    gpu::free<f32>(dy2)
    gpu::unload(ksax)

    var max_err: f32 = 0.0
    for i in 0..n {
        let e = abs_f32(hy_gpu[i] - hy_cpu[i])
        if e > max_err { max_err = e }
    }
    test::check(r, "1_gpu_kernel_saxpy_ptx_glsl_spirv_live",
                sax_ptx.len > 100 && test::contains(sax_ptx, ".reqntid 256, 1, 1") &&
                test::contains(sax_glsl, "#version 450") && sax_spirv.len > 64 && max_err <= 1e-5,
                str("ptx=", sax_ptx.len, " glsl=", sax_glsl.len, " spirv=", sax_spirv.len, " err=", max_err))

    // ---- Test 2: `soa struct` Particle column kernel on live GTX 1050 Ti ----
    let soa_ptx = gpu_ptx(k_step_particles)
    let soa_spirv = gpu_spirv(k_step_particles)
    let pn: i64 = 16384
    let dt: f32 = 0.016
    var p_px: f32[>..] = []
    var p_py: f32[>..] = []
    var p_vx: f32[>..] = []
    var p_vy: f32[>..] = []
    var c_px: f32[>..] = []
    var c_py: f32[>..] = []
    p_px.resize(pn, 0.0); p_py.resize(pn, 0.0); p_vx.resize(pn, 0.0); p_vy.resize(pn, 0.0)
    c_px.resize(pn, 0.0); c_py.resize(pn, 0.0)
    for i in 0..pn {
        p_px[i] = (i % 100) * 1.0; c_px[i] = p_px[i]
        p_py[i] = (i % 50) * 2.0;  c_py[i] = p_py[i]
        p_vx[i] = 1.5; p_vy[i] = -0.75
    }
    par for i in 0..pn { c_px[i] = c_px[i] + p_vx[i] * dt }
    par for i in 0..pn { c_py[i] = c_py[i] + p_vy[i] * dt }

    let dpx0, ok_px = gpu::alloc<f32>(ctx, pn)
    let dpy0, ok_py = gpu::alloc<f32>(ctx, pn)
    let dvx0, ok_vx = gpu::alloc<f32>(ctx, pn)
    let dvy0, ok_vy = gpu::alloc<f32>(ctx, pn)
    let ksoa, ok_ksoa = gpu::load_ptx(ctx, soa_ptx, "k_step_particles")
    assert(ok_px && ok_py && ok_vx && ok_vy && ok_ksoa)
    let dpx1, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, dpx0, p_px[..]))
    let dpy1, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, dpy0, p_py[..]))
    let dvx1, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, dvx0, p_vx[..]))
    let dvy1, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, dvy0, p_vy[..]))
    var pass2 = gpu::begin_compute(ctx)
    let soa_args: u64[6] = [
        gpu::arg_f32(dt),
        gpu::buf_ptr<f32>(dpx1), gpu::buf_ptr<f32>(dpy1),
        gpu::buf_ptr<f32>(dvx1), gpu::buf_ptr<f32>(dvy1),
        gpu::arg_u32(pn as u32),
    ]
    gpu::dispatch(pass2, ksoa, gpu::grid_1d(pn as u32, 256), 1, 1, 256, 1, 1, 0, soa_args[..])
    let _, _ = gpu::end_compute(pass2)
    let dpx2, _ = gpu::await_download_f32(gpu::download_async<f32>(ctx, dpx1), p_px[..])
    let dpy2, _ = gpu::await_download_f32(gpu::download_async<f32>(ctx, dpy1), p_py[..])
    gpu::free<f32>(dpx2); gpu::free<f32>(dpy2); gpu::free<f32>(dvx1); gpu::free<f32>(dvy1)
    gpu::unload(ksoa)

    var soa_err: f32 = 0.0
    for i in 0..pn {
        let ex = abs_f32(p_px[i] - c_px[i])
        let ey = abs_f32(p_py[i] - c_py[i])
        if ex > soa_err { soa_err = ex }
        if ey > soa_err { soa_err = ey }
    }
    test::check(r, "2_soa_struct_gpu_kernel_live_and_spirv",
                soa_spirv.len > 64 && soa_err <= 1e-5, str("err=", soa_err, " spirv=", soa_spirv.len))

    // ---- Test 3: 2D Mandelbrot compiled from Goose `#gpu::kernel` (exact integer parity + SPIR-V w/ `out` param) ----
    let man_ptx = gpu_ptx(k_mandelbrot)
    let man_spirv = gpu_spirv(k_mandelbrot)
    let mw: i64 = 128
    let mh: i64 = 128
    let mn = mw * mh
    let max_it: u32 = 64
    var m_cpu: u32[>..] = []
    var m_gpu: u32[>..] = []
    m_cpu.resize(mn, 0); m_gpu.resize(mn, 0)
    par for idx in 0..mn {
        let y = idx / mw
        let x = idx % mw
        let cx: f32 = -2.0 + ((x as f32) / mw) * 3.0
        let cy: f32 = -1.5 + ((y as f32) / mh) * 3.0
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
    let dm0, ok_dm = gpu::alloc<u32>(ctx, mn)
    let kman, ok_km = gpu::load_ptx(ctx, man_ptx, "k_mandelbrot")
    assert(ok_dm && ok_km)
    var pass3 = gpu::begin_compute(ctx)
    let man_args: u64[5] = [
        gpu::arg_u32(mw as u32), gpu::arg_u32(mh as u32), gpu::arg_u32(max_it),
        gpu::buf_ptr<u32>(dm0), gpu::arg_u32(mn as u32),
    ]
    gpu::dispatch(pass3, kman, gpu::grid_1d(mw as u32, 16), gpu::grid_1d(mh as u32, 16), 1,
                  16, 16, 1, 0, man_args[..])
    let _, _ = gpu::end_compute(pass3)
    let dm1, _ = gpu::await_download_u32(gpu::download_async<u32>(ctx, dm0), m_gpu[..])
    gpu::free<u32>(dm1); gpu::unload(kman)
    var m_diff: i64 = 0
    for i in 0..mn { if m_gpu[i] != m_cpu[i] { m_diff += 1 } }
    test::check(r, "3_mandelbrot_2d_compiled_goose_kernel_exact",
                m_diff == 0 && man_spirv.len > 64, str("diff=", m_diff, " spirv=", man_spirv.len))

    // ---- Test 4: Stage 28C `SharedTile<f32, 256>` + uniform `workgroup_barrier()` ----
    let rev_ptx = gpu_ptx(k_block_reverse)
    let rev_glsl = gpu_glsl(k_block_reverse)
    let rev_spirv = gpu_spirv(k_block_reverse)
    let rn: i64 = 16384
    var rsrc: f32[>..] = []
    var rdst: f32[>..] = []
    rsrc.resize(rn, 0.0); rdst.resize(rn, 0.0)
    for i in 0..rn { rsrc[i] = i * 1.0 }
    let drs0, ok_rs = gpu::alloc<f32>(ctx, rn)
    let drd0, ok_rd = gpu::alloc<f32>(ctx, rn)
    let krev, ok_kr = gpu::load_ptx(ctx, rev_ptx, "k_block_reverse")
    assert(ok_rs && ok_rd && ok_kr && test::contains(rev_glsl, "barrier()") && !test::contains(rev_glsl, "memoryBarrierShared"))
    let drs1, _ = gpu::await_upload<f32>(gpu::upload_async<f32>(ctx, drs0, rsrc[..]))
    var pass4 = gpu::begin_compute(ctx)
    let rev_args: u64[4] = [
        gpu::buf_ptr<f32>(drs1), gpu::arg_u32(rn as u32),
        gpu::buf_ptr<f32>(drd0), gpu::arg_u32(rn as u32),
    ]
    gpu::dispatch(pass4, krev, gpu::grid_1d(rn as u32, 256), 1, 1, 256, 1, 1, 0, rev_args[..])
    let _, _ = gpu::end_compute(pass4)
    let drd1, _ = gpu::await_download_f32(gpu::download_async<f32>(ctx, drd0), rdst[..])
    gpu::free<f32>(drs1); gpu::free<f32>(drd1); gpu::unload(krev)
    var rev_ok = rev_spirv.len > 64
    for i in 0..rn {
        let blk = (i / 256) * 256
        let want = rsrc[blk + (255 - (i % 256))]
        if rdst[i] != want { rev_ok = false; break }
    }
    test::check(r, "4_shared_tile_and_uniform_barrier_live", rev_ok)

    // ---- Test 5: Stage 28C Z3 `@monoid(0)` `gpu_reduce_ptx` across power-of-2 & non-power-of-2 sizes ----
    let red_add_ptx = gpu_reduce_ptx(add_u32, 256)
    let red_xor_ptx = gpu_reduce_ptx(xor_u32, 256)
    let red_i32_ptx = gpu_reduce_ptx(add_i32, 128)
    let red_fnz_ptx = gpu_reduce_ptx(first_nonzero_u32, 256)
    let k_radd, ok_ra = gpu::load_ptx(ctx, red_add_ptx, "reduce_add_u32")
    let k_rxor, ok_rx = gpu::load_ptx(ctx, red_xor_ptx, "reduce_xor_u32")
    let k_ri32, ok_ri = gpu::load_ptx(ctx, red_i32_ptx, "reduce_add_i32")
    let k_rfnz, ok_rf = gpu::load_ptx(ctx, red_fnz_ptx, "reduce_first_nonzero_u32")
    assert(ok_ra && ok_rx && ok_ri && ok_rf)

    let sizes: i64[7] = [1, 7, 255, 256, 257, 65537, 262145]
    var red_all_ok = true
    for si in 0..7 {
        let sz = sizes[si]
        var hu: u32[>..] = []
        hu.resize(sz, 0)
        var cpu_sum: u32 = 0
        var cpu_xor: u32 = 0
        for i in 0..sz {
            let v: u32 = ((i * 2654435761) & 0xFFFF) as u32
            hu[i] = v
            cpu_sum = cpu_sum + v
            cpu_xor = cpu_xor ^ v
        }
        let du0, ok_du = gpu::alloc<u32>(ctx, sz)
        assert(ok_du)
        let du1, _ = gpu::await_upload<u32>(gpu::upload_async<u32>(ctx, du0, hu[..]))
        let g_sum, _ = gpu::reduce_u32(ctx, k_radd, du1, 0, 256)
        let g_xor, _ = gpu::reduce_u32(ctx, k_rxor, du1, 0, 256)
        gpu::free<u32>(du1)
        if g_sum != cpu_sum || g_xor != cpu_xor {
            eprint("reduce mismatch sz=", sz, " sum=", g_sum, "/", cpu_sum, " xor=", g_xor, "/", cpu_xor)
            red_all_ok = false
        }
    }
    // Also test signed i32 reduction with block_x=128 on non-power-of-two length 10003.
    var hi: i32[>..] = []
    hi.resize(10003, 0)
    var cpu_isum: i32 = 0
    for i in 0..10003 {
        let v: i32 = ((i % 17) - 8) as i32
        hi[i] = v
        cpu_isum += v
    }
    let di0, ok_di = gpu::alloc<i32>(ctx, 10003)
    assert(ok_di)
    let di1, _ = gpu::await_upload<i32>(gpu::upload_async<i32>(ctx, di0, hi[..]))
    let g_isum, _ = gpu::reduce_i32(ctx, k_ri32, di1, 0, 128)
    gpu::free<i32>(di1)
    if g_isum != cpu_isum { red_all_ok = false }
    // Verify non-commutative monoid preserves strict left-to-right element order across >65536 elements.
    var hnz: u32[>..] = []
    hnz.resize(100003, 0)
    hnz[77777] = 424242
    hnz[88888] = 999999
    let dnz0, ok_dnz = gpu::alloc<u32>(ctx, 100003)
    assert(ok_dnz)
    let dnz1, _ = gpu::await_upload<u32>(gpu::upload_async<u32>(ctx, dnz0, hnz[..]))
    let g_fnz, _ = gpu::reduce_u32(ctx, k_rfnz, dnz1, 0, 256)
    gpu::free<u32>(dnz1)
    if g_fnz != 424242 { eprint("non-comm monoid order mismatch: got ", g_fnz); red_all_ok = false }
    gpu::unload(k_radd); gpu::unload(k_rxor); gpu::unload(k_ri32); gpu::unload(k_rfnz)
    gpu::close(ctx)
    test::check(r, "5_z3_monoid_gpu_reduce_bit_exact_all_sizes", red_all_ok)

    // ---- Test 6 & 7: `--verdict --format=sarif` + Negative compile-fail safety guards ----
    var exe: u8[>..] = []
    let av = args()
    if av.len > 1 { exe.append(av[1]) }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 {
        exe.clear()
        exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" })
    }
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td)
    let wdir = fs::join(td[..], str("goose_28bc_neg_", pid())[..])
    let _ = fs::remove_tree(wdir[..])
    assert(fs::make_dirs(wdir[..]))
    defer { let _ = fs::remove_tree(wdir[..]) }
    let env_s = str("GOOSE_HOME=", wdir[..])

    let ok_src = fs::join(wdir[..], "verdict_gpu_ok.goose")
    let _ = write_file(ok_src[..], """
import gpu;
#gpu::kernel(256)
fn k_inc(y: u32[:]) {
    let i = gpu::gid_x()
    if i < y.len { y[i] = y[i] + 1 }
}
@monoid(0)
pure fn m_add(a: u32, b: u32) -> u32 = a + b
fn main() {
    let _p = gpu_ptx(k_inc)
    let _r = gpu_reduce_ptx(m_add, 256)
}
""")
    let exe_s: const u8[:] = exe[..]
    assert(file_exists(exe_s))
    let rv_sarif = proc::run([exe_s, "--check", "--verdict", "--format=sarif", ok_src[..]], "", env_s[..])
    let shay = str(rv_sarif.out[..], rv_sarif.err[..])
    test::check(r, "6_verdict_sarif_gpu_kernel_proof_counts",
                rv_sarif.code == 0 && test::contains(shay[..], "\"gpuKernelsProved\":2") &&
                test::contains(shay[..], "\"goose/gpu/proved\"") && test::contains(shay[..], "\"verdict\":\"PASS\""),
                str("rc=", rv_sarif.code, " out=", shay[..]))

    // 7a: Unproven OOB index -> must reject as not abortfree
    let fail_oob = check_compile_fail(exe[..], wdir[..], "neg_oob", """
import gpu;
#gpu::kernel(256)
fn k_oob(y: u32[:]) {
    let i = gpu::gid_x()
    y[i] = 1
}
fn main() { let _ = gpu_ptx(k_oob) }
""", "abortfree", env_s[..])

    // 7b: Write race (`y[i + 1]`) -> must reject in ParCheck
    let fail_race = check_compile_fail(exe[..], wdir[..], "neg_race", """
import gpu;
#gpu::kernel(256)
fn k_race(y: u32[:]) {
    let i = gpu::gid_x()
    if i + 1 < y.len { y[i + 1] = 1 }
}
fn main() { let _ = gpu_ptx(k_race) }
""", "thread-unique", env_s[..])

    // 7c: Non-uniform `workgroup_barrier()` inside varying `if` -> must reject in ParCheck
    let fail_div_bar = check_compile_fail(exe[..], wdir[..], "neg_div_bar", """
import gpu;
#gpu::kernel(256)
fn k_div(y: u32[:]) {
    let tid = gpu::tid_x()
    if tid < 128 { gpu::workgroup_barrier() }
    let i = gpu::gid_x()
    if i < y.len { y[i] = tid }
}
fn main() { let _ = gpu_ptx(k_div) }
""", "workgroup_barrier", env_s[..])

    // 7d: SharedTile exceeding 48 KiB SMEM limit -> must reject in ParCheck
    let fail_smem = check_compile_fail(exe[..], wdir[..], "neg_smem", """
import gpu;
#gpu::kernel(256)
fn k_big_smem(y: u32[:]) {
    var tile: gpu::SharedTile<f32, 16384>
    let tid = gpu::tid_x()
    tile.data[tid] = 1.0
    let i = gpu::gid_x()
    if i < y.len { y[i] = tid }
}
fn main() { let _ = gpu_ptx(k_big_smem) }
""", "SharedTile", env_s[..])

    // 7e: Non-associative `@monoid(0)` combiner `a - b` -> must reject in Z3
    let fail_monoid = check_compile_fail(exe[..], wdir[..], "neg_monoid", """
import gpu;
@monoid(0)
pure fn bad_sub(a: i32, b: i32) -> i32 = a - b
fn main() { let _ = gpu_reduce_ptx(bad_sub, 256) }
""", "monoid", env_s[..])

    // 7f: Reassigned `var i = gid_x(); i = 0; y[i] = 1` -> must reject in ParCheck
    let fail_mut_idx = check_compile_fail(exe[..], wdir[..], "neg_mut_idx", """
import gpu;
#gpu::kernel(256)
fn k_mut_idx(y: u32[:]) {
    var i = gpu::gid_x()
    i = 0
    if i < y.len { y[i] = 1 }
}
fn main() { let _ = gpu_ptx(k_mut_idx) }
""", "thread-unique", env_s[..])

    // 7g: Cross-thread SharedTile read without intervening `workgroup_barrier()` -> must reject
    let fail_smem_raw = check_compile_fail(exe[..], wdir[..], "neg_smem_raw", """
import gpu;
#gpu::kernel(256)
fn k_smem_raw(y: f32[:]) {
    var tile: gpu::SharedTile<f32, 256>
    let tid = gpu::tid_x()
    let i = gpu::gid_x()
    tile.data[tid] = 1.0
    if i < y.len { y[i] = tile.data[255 - tid] }
}
fn main() { let _ = gpu_ptx(k_smem_raw) }
""", "workgroup_barrier", env_s[..])

    // 7h: `workgroup_barrier()` after varying `return` inside inner block -> must reject
    let fail_bar_ret = check_compile_fail(exe[..], wdir[..], "neg_bar_ret", """
import gpu;
#gpu::kernel(256)
fn k_bar_ret(y: u32[:]) {
    let tid = gpu::tid_x()
    if y.len > 0 { if tid < 128 { return } }
    gpu::workgroup_barrier()
    let i = gpu::gid_x()
    if i < y.len { y[i] = tid }
}
fn main() { let _ = gpu_ptx(k_bar_ret) }
""", "workgroup_barrier", env_s[..])

    // 7i: Unproven integer division by zero -> must reject as not abortfree
    let fail_div0 = check_compile_fail(exe[..], wdir[..], "neg_div0", """
import gpu;
#gpu::kernel(256)
fn k_div0(d: u32, y: u32[:]) {
    let i = gpu::gid_x()
    if i < y.len { y[i] = i / d }
}
fn main() { let _ = gpu_ptx(k_div0) }
""", "abortfree", env_s[..])

    // 7j: RAW read of written output buffer at non-self index `y[i + 1]` -> must reject
    let fail_raw = check_compile_fail(exe[..], wdir[..], "neg_raw", """
import gpu;
#gpu::kernel(256)
fn k_raw(y: u32[:]) {
    let i = gpu::gid_x()
    if i + 1 < y.len { y[i] = y[i + 1] }
}
fn main() { let _ = gpu_ptx(k_raw) }
""", "own index", env_s[..])

    // 7k: Wrong `@monoid(1)` identity for `+` -> must reject in Z3
    let fail_bad_id = check_compile_fail(exe[..], wdir[..], "neg_bad_id", """
import gpu;
@monoid(1)
pure fn bad_id(a: u32, b: u32) -> u32 = a + b
fn main() { let _ = gpu_reduce_ptx(bad_id, 256) }
""", "monoid", env_s[..])

    // 7l: Divergent `if` SharedTile RAW race across then/else branches -> must reject
    let fail_div_smem = check_compile_fail(exe[..], wdir[..], "neg_div_smem", """
import gpu;
#gpu::kernel(256)
fn k_div_smem(y: f32[:]) {
    var tile: gpu::SharedTile<f32, 256>
    let tid = gpu::tid_x()
    let i = gpu::gid_x()
    if tid < 128 { tile.data[tid] = 1.0 }
    else { if i < y.len { y[i] = tile.data[tid - 128] } }
}
fn main() { let _ = gpu_ptx(k_div_smem) }
""", "workgroup_barrier", env_s[..])

    // 7m: 0-iteration loop barrier bypass before cross-thread SharedTile read -> must reject
    let fail_zero_bar = check_compile_fail(exe[..], wdir[..], "neg_zero_bar", """
import gpu;
#gpu::kernel(256)
fn k_zero_bar(n: u32, y: f32[:]) {
    var tile: gpu::SharedTile<f32, 256>
    let tid = gpu::tid_x()
    let i = gpu::gid_x()
    tile.data[tid] = 1.0
    for _ in 0..n { gpu::workgroup_barrier() }
    if i < y.len { y[i] = tile.data[255 - tid] }
}
fn main() { let _ = gpu_ptx(k_zero_bar) }
""", "workgroup_barrier", env_s[..])

    // 7n: Inner varying loop early return inside outer barrier loop -> must reject
    let fail_inner_ret = check_compile_fail(exe[..], wdir[..], "neg_inner_ret", """
import gpu;
#gpu::kernel(256)
fn k_inner_ret(y: u32[:]) {
    let tid = gpu::tid_x()
    for _ in 0..2 {
        gpu::workgroup_barrier()
        while tid < 128 { return }
    }
    let i = gpu::gid_x()
    if i < y.len { y[i] = tid }
}
fn main() { let _ = gpu_ptx(k_inner_ret) }
""", "workgroup_barrier", env_s[..])

    // 7o: Narrowing `gid_x() as u8` store index wraps mod 256 (write race) -> must reject
    let fail_narrow_idx = check_compile_fail(exe[..], wdir[..], "neg_narrow_idx", """
import gpu;
#gpu::kernel(256)
fn k_narrow_idx(y: u32[:]) {
    let i = gpu::gid_x() as u8
    if i < y.len { y[i] = 1 }
}
fn main() { let _ = gpu_ptx(k_narrow_idx) }
""", "thread-unique", env_s[..])

    test::check(r, "7_negative_compile_fail_gpu_safety_guards",
                fail_oob && fail_race && fail_div_bar && fail_smem && fail_monoid &&
                fail_mut_idx && fail_smem_raw && fail_bar_ret && fail_div0 && fail_raw &&
                fail_bad_id && fail_div_smem && fail_zero_bar && fail_inner_ret && fail_narrow_idx,
                str("oob=", fail_oob, " race=", fail_race, " div_bar=", fail_div_bar,
                    " smem=", fail_smem, " monoid=", fail_monoid, " mut_idx=", fail_mut_idx,
                    " smem_raw=", fail_smem_raw, " bar_ret=", fail_bar_ret,
                    " div0=", fail_div0, " raw=", fail_raw, " bad_id=", fail_bad_id,
                    " div_smem=", fail_div_smem, " zero_bar=", fail_zero_bar,
                    " inner_ret=", fail_inner_ret, " narrow_idx=", fail_narrow_idx))

    let rc = test::finish(r, "gpu_twins_verify")
    if rc != 0 { exit(rc) }
}
