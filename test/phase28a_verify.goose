// Phase 28A Verification Suite — Safe Linear GPU Host Runtime + Zero-SDK CUDA Driver:
//   1. Live GTX 1050 Ti (sm_61) device open, attributes & 0-byte sealed witnesses
//   2. SAXPY (65,536 f32) on live GPU vs CPU `par for` (<= 1e-5 / <= 1 ULP)
//   3. 2D 3x3 Box Blur (128x128) with `TileView<f32>` on live GPU vs CPU `par for`
//   4. Mandelbrot (128x128 u32) on live GPU vs CPU `par for` (exact integer parity)
//   5. Double-buffered async `PendingUpload`/`PendingDownload` pipeline + `await_download<u32>` generic decode
//   6. Compile-fail safety: leaked `linear GpuBuf`, unawaited `PendingUpload`, unclosed `ComputePass`, forged `Synced`
import std, os, fs, proc, test, gpu;

const PTX_SAXPY: const u8[:] = """
.version 6.0
.target sm_61
.address_size 64

.visible .entry saxpy(
    .param .u32 n,
    .param .f32 a,
    .param .u64 x_ptr,
    .param .u64 y_ptr
) {
    .reg .pred %p<2>;
    .reg .b32 %r<5>;
    .reg .f32 %f<5>;
    .reg .b64 %rd<7>;

    ld.param.u32 %r1, [n];
    mov.u32 %r2, %ctaid.x;
    mov.u32 %r3, %ntid.x;
    mov.u32 %r4, %tid.x;
    mad.lo.u32 %r2, %r2, %r3, %r4;
    setp.ge.u32 %p1, %r2, %r1;
    @%p1 bra DONE;

    ld.param.f32 %f1, [a];
    ld.param.u64 %rd1, [x_ptr];
    ld.param.u64 %rd2, [y_ptr];
    mul.wide.u32 %rd3, %r2, 4;
    add.s64 %rd4, %rd1, %rd3;
    add.s64 %rd5, %rd2, %rd3;
    ld.global.f32 %f2, [%rd4];
    ld.global.f32 %f3, [%rd5];
    mul.rn.f32 %f4, %f1, %f2;
    add.rn.f32 %f4, %f4, %f3;
    st.global.f32 [%rd5], %f4;
DONE:
    ret;
}
""";

const PTX_BLUR: const u8[:] = """
.version 6.0
.target sm_61
.address_size 64

.visible .entry blur3x3(
    .param .u32 width,
    .param .u32 height,
    .param .u64 src_ptr,
    .param .u64 dst_ptr
) {
    .reg .pred %p<5>;
    .reg .b32 %r<16>;
    .reg .f32 %f<12>;
    .reg .b64 %rd<12>;

    ld.param.u32 %r1, [width];
    ld.param.u32 %r2, [height];
    mov.u32 %r3, %ctaid.x;
    mov.u32 %r4, %ntid.x;
    mov.u32 %r5, %tid.x;
    mad.lo.u32 %r6, %r3, %r4, %r5;   // x
    mov.u32 %r7, %ctaid.y;
    mov.u32 %r8, %ntid.y;
    mov.u32 %r9, %tid.y;
    mad.lo.u32 %r10, %r7, %r8, %r9;  // y

    setp.ge.u32 %p1, %r6, %r1;
    @%p1 bra DONE;
    setp.ge.u32 %p2, %r10, %r2;
    @%p2 bra DONE;

    ld.param.u64 %rd1, [src_ptr];
    ld.param.u64 %rd2, [dst_ptr];

    // Copy border pixels unchanged; average 3x3 interior.
    sub.u32 %r11, %r1, 1;
    sub.u32 %r12, %r2, 1;
    setp.eq.u32 %p3, %r6, 0;
    @%p3 bra BORDER;
    setp.eq.u32 %p3, %r10, 0;
    @%p3 bra BORDER;
    setp.ge.u32 %p3, %r6, %r11;
    @%p3 bra BORDER;
    setp.ge.u32 %p3, %r10, %r12;
    @%p3 bra BORDER;

    // Row y-1, y, y+1 base indices
    sub.u32 %r13, %r10, 1;
    mad.lo.u32 %r14, %r13, %r1, %r6; // (y-1)*w + x
    mov.f32 %f1, 0f00000000;

    sub.u32 %r15, %r14, 1;
    mul.wide.u32 %rd3, %r15, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;
    mul.wide.u32 %rd3, %r14, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;
    add.u32 %r15, %r14, 1;
    mul.wide.u32 %rd3, %r15, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;

    add.u32 %r14, %r14, %r1; // y*w + x
    sub.u32 %r15, %r14, 1;
    mul.wide.u32 %rd3, %r15, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;
    mul.wide.u32 %rd3, %r14, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;
    add.u32 %r15, %r14, 1;
    mul.wide.u32 %rd3, %r15, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;

    add.u32 %r14, %r14, %r1; // (y+1)*w + x
    sub.u32 %r15, %r14, 1;
    mul.wide.u32 %rd3, %r15, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;
    mul.wide.u32 %rd3, %r14, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;
    add.u32 %r15, %r14, 1;
    mul.wide.u32 %rd3, %r15, 4; add.s64 %rd4, %rd1, %rd3; ld.global.f32 %f2, [%rd4]; add.rn.f32 %f1, %f1, %f2;

    div.rn.f32 %f1, %f1, 0f41100000; // / 9.0f
    mad.lo.u32 %r14, %r10, %r1, %r6;
    mul.wide.u32 %rd3, %r14, 4;
    add.s64 %rd5, %rd2, %rd3;
    st.global.f32 [%rd5], %f1;
    bra DONE;

BORDER:
    mad.lo.u32 %r14, %r10, %r1, %r6;
    mul.wide.u32 %rd3, %r14, 4;
    add.s64 %rd4, %rd1, %rd3;
    add.s64 %rd5, %rd2, %rd3;
    ld.global.f32 %f2, [%rd4];
    st.global.f32 [%rd5], %f2;
DONE:
    ret;
}
""";

const PTX_MANDEL: const u8[:] = """
.version 6.0
.target sm_61
.address_size 64

.visible .entry mandelbrot(
    .param .u32 width,
    .param .u32 height,
    .param .u32 max_iter,
    .param .u64 out_ptr
) {
    .reg .pred %p<5>;
    .reg .b32 %r<14>;
    .reg .f32 %f<12>;
    .reg .b64 %rd<4>;

    ld.param.u32 %r1, [width];
    ld.param.u32 %r2, [height];
    ld.param.u32 %r3, [max_iter];
    mov.u32 %r4, %ctaid.x;
    mov.u32 %r5, %ntid.x;
    mov.u32 %r6, %tid.x;
    mad.lo.u32 %r7, %r4, %r5, %r6; // x
    mov.u32 %r8, %ctaid.y;
    mov.u32 %r9, %ntid.y;
    mov.u32 %r10, %tid.y;
    mad.lo.u32 %r11, %r8, %r9, %r10; // y

    setp.ge.u32 %p1, %r7, %r1;
    @%p1 bra DONE;
    setp.ge.u32 %p2, %r11, %r2;
    @%p2 bra DONE;

    // cx = -2.0 + 3.0 * x / width; cy = -1.5 + 3.0 * y / height
    cvt.rn.f32.u32 %f1, %r7;
    cvt.rn.f32.u32 %f2, %r1;
    div.rn.f32 %f1, %f1, %f2;
    mul.rn.f32 %f1, %f1, 0f40400000; // * 3.0
    add.rn.f32 %f1, %f1, 0fC0000000; // - 2.0 -> cx

    cvt.rn.f32.u32 %f2, %r11;
    cvt.rn.f32.u32 %f3, %r2;
    div.rn.f32 %f2, %f2, %f3;
    mul.rn.f32 %f2, %f2, 0f40400000; // * 3.0
    add.rn.f32 %f2, %f2, 0fBFC00000; // - 1.5 -> cy

    mov.f32 %f3, 0f00000000; // zx
    mov.f32 %f4, 0f00000000; // zy
    mov.u32 %r12, 0;         // iter

LOOP:
    setp.ge.u32 %p3, %r12, %r3;
    @%p3 bra STORE;
    mul.rn.f32 %f5, %f3, %f3; // zx*zx
    mul.rn.f32 %f6, %f4, %f4; // zy*zy
    add.rn.f32 %f7, %f5, %f6; // zx^2 + zy^2
    setp.gt.f32 %p4, %f7, 0f40800000; // > 4.0
    @%p4 bra STORE;
    sub.rn.f32 %f8, %f5, %f6;
    add.rn.f32 %f8, %f8, %f1; // nx = zx^2 - zy^2 + cx
    mul.rn.f32 %f9, %f3, %f4;
    add.rn.f32 %f9, %f9, %f9;
    add.rn.f32 %f4, %f9, %f2; // ny = 2*zx*zy + cy
    mov.f32 %f3, %f8;
    add.u32 %r12, %r12, 1;
    bra LOOP;

STORE:
    ld.param.u64 %rd1, [out_ptr];
    mad.lo.u32 %r13, %r11, %r1, %r7;
    mul.wide.u32 %rd2, %r13, 4;
    add.s64 %rd3, %rd1, %rd2;
    st.global.u32 [%rd3], %r12;
DONE:
    ret;
}
""";

fn abs_f32(v: f32) -> f32 = if v < 0.0 { -v } else { v }

fn check_compile_fail(exe: const u8[:], wdir: const u8[:], name: const u8[:],
                      src: const u8[:], expect: const u8[:], env_s: const u8[:]) -> bool {
    let p = fs::join(wdir, str(name, ".goose")[..])
    let _ = write_file(p[..], src)
    let res = proc::run([exe, "--check", "--no-z3", p[..]], "", env_s)
    let diag = str(res.out[..], res.err[..])
    return res.code != 0 && test::contains(diag[..], expect)
}

fn main() {
    var r = test::begin(20261211)

    let ndev = gpu::device_count()
    let dname = gpu::device_name(0)
    let ctx, ok_ctx = gpu::open(0)
    let _cw = gpu::coalesced_witness<f32>()
    #assert sizeof<gpu::SharedTile<f32, 256>> <= gpu::GPU_SMEM_BYTES, "256-float tile fits in 48 KiB SMEM";
    test::check(r, "1_cuda_device_open_and_sm61_attrs",
                ndev >= 1 && ok_ctx && ctx.sm_major >= 6 && ctx.smem_bytes >= 49152 && dname.len > 0,
                str("ndev=", ndev, " name=", dname[..], " sm=", ctx.sm_major, ".", ctx.sm_minor, " err=", gpu::last_error()[..]))
    if !ok_ctx {
        gpu::close(ctx)
        let rc = test::finish(r, "phase28a_verify")
        if rc != 0 { exit(rc) }
        return
    }

    // ---- Test 2: SAXPY (65,536 f32) live GPU vs CPU `par for` ----
    let n_sax: i64 = 65536
    var hx: f32[>..] = []
    var hy_cpu: f32[>..] = []
    var hy_gpu: f32[>..] = []
    hx.resize(n_sax, 0.0)
    hy_cpu.resize(n_sax, 0.0)
    hy_gpu.resize(n_sax, 0.0)
    let a: f32 = 2.5
    for i in 0..n_sax {
        hx[i] = (i % 1000) * 0.25
        let y0 = (i % 251) * 0.5
        hy_cpu[i] = y0
        hy_gpu[i] = y0
    }
    par for i in 0..n_sax {
        hy_cpu[i] = a * hx[i] + hy_cpu[i]
    }

    let dx0, ok_dx = gpu::alloc<f32>(ctx, n_sax)
    let dy0, ok_dy = gpu::alloc<f32>(ctx, n_sax)
    let k_sax, ok_ksax = gpu::load_ptx(ctx, PTX_SAXPY, "saxpy")
    assert(ok_dx && ok_dy && ok_ksax)

    let px = gpu::upload_async<f32>(ctx, dx0, hx[..])
    let py = gpu::upload_async<f32>(ctx, dy0, hy_gpu[..])
    let dx1, _sx = gpu::await_upload<f32>(px)
    let dy1, _sy = gpu::await_upload<f32>(py)

    var pass1 = gpu::begin_compute(ctx)
    let sax_args: u64[4] = [
        gpu::arg_u32(n_sax as u32),
        gpu::arg_f32(a),
        gpu::buf_ptr<f32>(dx1),
        gpu::buf_ptr<f32>(dy1),
    ]
    gpu::dispatch(pass1, k_sax, gpu::grid_1d(n_sax as u32, 256), 1, 1,
                  256, 1, 1, 0, sax_args[..])
    let _s1, sax_ms = gpu::end_compute(pass1)

    let pd = gpu::download_async<f32>(ctx, dy1)
    let dy2, _sd = gpu::await_download_f32(pd, hy_gpu[..])
    gpu::free<f32>(dx1)
    gpu::free<f32>(dy2)
    gpu::unload(k_sax)

    var sax_max_err: f32 = 0.0
    for i in 0..n_sax {
        let e = abs_f32(hy_gpu[i] - hy_cpu[i])
        if e > sax_max_err { sax_max_err = e }
    }
    test::check(r, "2_saxpy_gpu_vs_cpu_par_for",
                sax_max_err <= 1e-5 && sax_ms >= 0.0,
                str("max_err=", sax_max_err, " gpu_ms=", sax_ms))

    // ---- Test 3: 2D 3x3 Box Blur (128x128) with TileView<f32> ----
    let bw: i64 = 128
    let bh: i64 = 128
    let bn = bw * bh
    var bsrc: f32[>..] = []
    var bdst_cpu: f32[>..] = []
    var bdst_gpu: f32[>..] = []
    bsrc.resize(bn, 0.0)
    bdst_cpu.resize(bn, 0.0)
    bdst_gpu.resize(bn, 0.0)
    for i in 0..bn { bsrc[i] = ((i * 37) % 256) * 0.01 }
    par for idx in 0..bn {
        let y = idx / bw
        let x = idx % bw
        if x == 0 || y == 0 || x == bw - 1 || y == bh - 1 {
            bdst_cpu[idx] = bsrc[idx]
        } else {
            let s = bsrc[(y - 1) * bw + x - 1] + bsrc[(y - 1) * bw + x] + bsrc[(y - 1) * bw + x + 1] +
                    bsrc[y * bw + x - 1] + bsrc[y * bw + x] + bsrc[y * bw + x + 1] +
                    bsrc[(y + 1) * bw + x - 1] + bsrc[(y + 1) * bw + x] + bsrc[(y + 1) * bw + x + 1]
            bdst_cpu[idx] = s / 9.0
        }
    }

    let dbs0, ok_bs = gpu::alloc<f32>(ctx, bn)
    let dbd0, ok_bd = gpu::alloc<f32>(ctx, bn)
    let k_blur, ok_kb = gpu::load_ptx(ctx, PTX_BLUR, "blur3x3")
    assert(ok_bs && ok_bd && ok_kb)
    let _tv, _cl = gpu::tile_view<f32>(dbs0, bw as u32, bh as u32, bw as u32)
    let pbs = gpu::upload_async<f32>(ctx, dbs0, bsrc[..])
    let dbs1, _sbs = gpu::await_upload<f32>(pbs)
    var pass2 = gpu::begin_compute(ctx)
    let blur_args: u64[4] = [
        gpu::arg_u32(bw as u32),
        gpu::arg_u32(bh as u32),
        gpu::buf_ptr<f32>(dbs1),
        gpu::buf_ptr<f32>(dbd0),
    ]
    gpu::dispatch(pass2, k_blur, gpu::grid_1d(bw as u32, 16), gpu::grid_1d(bh as u32, 16), 1,
                  16, 16, 1, 0, blur_args[..])
    let _s2, blur_ms = gpu::end_compute(pass2)
    let pbd = gpu::download_async<f32>(ctx, dbd0)
    let dbd1, _sbd = gpu::await_download_f32(pbd, bdst_gpu[..])
    gpu::free<f32>(dbs1)
    gpu::free<f32>(dbd1)
    gpu::unload(k_blur)

    var blur_max_err: f32 = 0.0
    for i in 0..bn {
        let e = abs_f32(bdst_gpu[i] - bdst_cpu[i])
        if e > blur_max_err { blur_max_err = e }
    }
    test::check(r, "3_blur3x3_2d_gpu_vs_cpu_par_for",
                blur_max_err <= 1e-5 && blur_ms >= 0.0,
                str("max_err=", blur_max_err, " gpu_ms=", blur_ms))

    // ---- Test 4: Mandelbrot (128x128 u32) exact integer parity + generic `await_download<u32>` ----
    let mw: i64 = 128
    let mh: i64 = 128
    let mn = mw * mh
    let max_it: u32 = 64
    var m_cpu: u32[>..] = []
    m_cpu.resize(mn, 0)
    par for idx in 0..mn {
        let y = idx / mw
        let x = idx % mw
        let cx: f32 = -2.0 + ((x as f32) / mw) * 3.0
        let cy: f32 = -1.5 + ((y as f32) / mh) * 3.0
        var zx: f32 = 0.0
        var zy: f32 = 0.0
        var it: u32 = 0
        while it < max_it {
            let zx2 = zx * zx
            let zy2 = zy * zy
            if zx2 + zy2 > 4.0 { break }
            let nx = zx2 - zy2 + cx
            let ny = (zx * zy) + (zx * zy) + cy
            zx = nx
            zy = ny
            it += 1
        }
        m_cpu[idx] = it
    }

    let dm0, ok_dm = gpu::alloc<u32>(ctx, mn)
    let k_man, ok_km = gpu::load_ptx(ctx, PTX_MANDEL, "mandelbrot")
    assert(ok_dm && ok_km)
    var pass3 = gpu::begin_compute(ctx)
    let man_args: u64[4] = [
        gpu::arg_u32(mw as u32),
        gpu::arg_u32(mh as u32),
        gpu::arg_u32(max_it),
        gpu::buf_ptr<u32>(dm0),
    ]
    gpu::dispatch(pass3, k_man, gpu::grid_1d(mw as u32, 16), gpu::grid_1d(mh as u32, 16), 1,
                  16, 16, 1, 0, man_args[..])
    let _s3, man_ms = gpu::end_compute(pass3)
    let pm = gpu::download_async<u32>(ctx, dm0)
    let dm1, m_gpu, _sm = gpu::await_download<u32>(pm)
    gpu::free<u32>(dm1)
    gpu::unload(k_man)

    var m_mismatches: i64 = 0
    for i in 0..mn {
        if m_gpu[i] != m_cpu[i] { m_mismatches += 1 }
    }
    test::check(r, "4_mandelbrot_exact_integer_parity",
                m_gpu.len == mn && m_mismatches == 0 && man_ms >= 0.0,
                str("mismatches=", m_mismatches, " gpu_ms=", man_ms))

    // ---- Test 5: Double-buffered async PendingUpload/PendingDownload ring (2 buffers in flight) ----
    let da0, ok_a = gpu::alloc<f32>(ctx, 1024)
    let db0, ok_b = gpu::alloc<f32>(ctx, 1024)
    assert(ok_a && ok_b)
    var sbuf: f32[>..] = []
    sbuf.resize(1024, 0.0)
    for i in 0..1024 { sbuf[i] = i * 1.5 }
    let pa = gpu::upload_async<f32>(ctx, da0, sbuf[..])
    let pb = gpu::upload_async<f32>(ctx, db0, sbuf[..])
    let da1, _sa1 = gpu::await_upload<f32>(pa)
    let db1, _sb1 = gpu::await_upload<f32>(pb)
    let pda = gpu::download_async<f32>(ctx, da1)
    let pdb = gpu::download_async<f32>(ctx, db1)
    let da2, out_a, _sda = gpu::await_download<f32>(pda)
    let db2, out_b, _sdb = gpu::await_download<f32>(pdb)
    gpu::free<f32>(da2)
    gpu::free<f32>(db2)
    let _sfin = gpu::sync(ctx)
    gpu::close(ctx)
    test::check(r, "5_double_buffered_pending_copy_seam",
                out_a.len == 1024 && out_b.len == 1024 &&
                out_a[1023] == sbuf[1023] && out_b[512] == sbuf[512])

    // ---- Test 6: Compile-fail linear & sealed witness enforcement ----
    var exe: u8[>..] = []
    let av = args()
    if av.len > 1 { exe.append(av[1]) }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 {
        exe.clear()
        exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" })
    }
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td)
    let wdir = fs::join(td[..], str("goose_28a_neg_", pid())[..])
    let _ = fs::remove_tree(wdir[..])
    assert(fs::make_dirs(wdir[..]))
    defer { let _ = fs::remove_tree(wdir[..]) }
    let env_s = str("GOOSE_HOME=", wdir[..])

    assert(file_exists(exe[..]))
    let fail_leak_buf = check_compile_fail(exe[..], wdir[..], "leak_buf", """
import gpu;
fn main() {
    let ctx, ok = gpu::open(0 as i32)
    if ok { let b, _ = gpu::alloc<f32>(ctx, 16) }
    gpu::close(ctx)
}
""", "linear", env_s[..])

    let fail_unawaited = check_compile_fail(exe[..], wdir[..], "unawaited_copy", """
import gpu;
fn main() {
    let ctx, _ = gpu::open(0 as i32)
    let b, _ = gpu::alloc<f32>(ctx, 4)
    let src: f32[4] = [1.0 as f32, 2.0 as f32, 3.0 as f32, 4.0 as f32]
    let p = gpu::upload_async<f32>(ctx, b, src[..])
    gpu::close(ctx)
}
""", "linear", env_s[..])

    let fail_pass = check_compile_fail(exe[..], wdir[..], "unclosed_pass", """
import gpu;
fn main() {
    let ctx, _ = gpu::open(0 as i32)
    let pass = gpu::begin_compute(ctx)
    gpu::close(ctx)
}
""", "linear", env_s[..])

    let fail_forged = check_compile_fail(exe[..], wdir[..], "forged_synced", """
import gpu;
fn main() { let _s = gpu::Synced {}; }
""", "sealed", env_s[..])

    let fail_ctx_leak = check_compile_fail(exe[..], wdir[..], "unclosed_ctx", """
import gpu;
fn main() { let ctx, _ = gpu::open(0 as i32); }
""", "linear", env_s[..])

    let fail_uam_buf = check_compile_fail(exe[..], wdir[..], "uam_buf", """
import gpu;
fn main() {
    let ctx, _ = gpu::open(0 as i32)
    let b, _ = gpu::alloc<f32>(ctx, 4)
    let src: f32[4] = [1.0 as f32, 2.0 as f32, 3.0 as f32, 4.0 as f32]
    let p = gpu::upload_async<f32>(ctx, b, src[..])
    let _bad = gpu::buf_ptr<f32>(b)
    let b2, _ = gpu::await_upload<f32>(p)
    gpu::free<f32>(b2)
    gpu::close(ctx)
}
""", "consumed", env_s[..])

    let fail_dir_mismatch = check_compile_fail(exe[..], wdir[..], "dir_mismatch", """
import gpu;
fn main() {
    let ctx, _ = gpu::open(0 as i32)
    let b, _ = gpu::alloc<f32>(ctx, 4)
    let src: f32[4] = [1.0 as f32, 2.0 as f32, 3.0 as f32, 4.0 as f32]
    var dst: f32[4] = [0.0 as f32, 0.0 as f32, 0.0 as f32, 0.0 as f32]
    let p = gpu::upload_async<f32>(ctx, b, src[..])
    let b2, _ = gpu::await_download_f32(p, dst[..])
    gpu::free<f32>(b2)
    gpu::close(ctx)
}
""", "PendingDownload", env_s[..])

    let fail_bad_coal = check_compile_fail(exe[..], wdir[..], "bad_coal", """
import gpu;
fn main() { let _c = gpu::coalesced_witness<u8>(); }
""", "CoalescedLayout", env_s[..])

    test::check(r, "6_linear_and_sealed_compile_fail_guards",
                fail_leak_buf && fail_unawaited && fail_pass && fail_forged &&
                fail_ctx_leak && fail_uam_buf && fail_dir_mismatch && fail_bad_coal,
                str("leak=", fail_leak_buf, " unawaited=", fail_unawaited, " pass=", fail_pass,
                    " forged=", fail_forged, " ctx=", fail_ctx_leak, " uam=", fail_uam_buf,
                    " dir=", fail_dir_mismatch, " coal=", fail_bad_coal))

    let rc = test::finish(r, "phase28a_verify")
    if rc != 0 { exit(rc) }
}
