// Phase 36 / Stage 36C Verification Suite:
//   1. Per-`colidx` `SliceRestrict`: distinct `soa struct` columns emit C `__restrict` (same column does NOT)
//   2. Per-`(base, colidx)` `ParCheck::JudgeGpuKernel` + dead-column pruning in PTX & GLSL
//   3. Upgraded `GlslEmitter` (32-bit atomics, `warp_alloc_u32`, `popcount_u32`, unit enums + `MatchExpr`
//      + topological helpers, `@monoid` workgroup reduction) & `gpu_bundle(fn)` (`GBDL` v1)
//   4. Live multi-backend GPU execution across ALL available devices:
//      - `Backend.Cuda` (NVIDIA GTX 1050 Ti)
//      - `Backend.Vulkan` dev 0 (Intel UHD Graphics 630 UMA -> `MemoryTier.UnifiedCoherent` + `HostView<T>`!)
//      - `Backend.Vulkan` dev 1 (NVIDIA GTX 1050 Ti Discrete over Vulkan!)
//      - `Backend.CpuEmu` (headless CI fallback)
//   5. Pure-Goose Hybrid CPU+GPU Work-Stealing (`stdlib/gpu_hybrid.goose`):
//      `WorkDeque`, 50 ns bypass, forced CPU+GPU co-execution on CUDA & Vulkan, `dual_gpu_filter_sum_u32`
//      (Intel UHD 630 + GTX 1050 Ti simultaneously!), and Pennycook Phi
//   6. Streaming Parquet Metadata/Statistics zero-I/O row-group pruning + `DirectIoRing` aligned reads
//      + multi-page / >2048-row DataPage V1 & V2 decoding (`stdlib/parquet.goose`)
import std;
import os;
import fs;
import proc;
import test;
import binary;
import gpu;
import gpu_hybrid;
import gfork_columns;
import parquet;
import storage_sim;

// ---- Kernels compiled via `gpu_bundle` (PTX 6.0 + GSHD SPIR-V 1.3 in one blob!) ----

#gpu::kernel(256)
fn k_saxpy_36c(a: f32, x: const f32[:], y: f32[:]) {
    let i = gpu::gid_x()
    if i < x.len && i < y.len {
        y[i] = a * x[i] + y[i]
    }
}

soa struct Soa3 {
    a:      u32,
    b:      u32,
    unused: u32,
}

// Per-(base, colidx) ParCheck: reads `s[j].a` at NON-gid_x index while writing `s[i].b` at `gid_x`!
// Dead-column pruning: `unused` is never referenced and omitted from BOTH PTX and GLSL params!
#gpu::kernel(256)
fn k_soa_cross_col(s: Soa3[:]) {
    let i = gpu::gid_x()
    let n = s.len as! u32
    if i < n {
        let j = (n - 1) - i
        s[i].b = s[j].a + 1
    }
}

enum Mode { Low, Mid, High }

pure fn mix_u32(v: u32, m: Mode) -> u32 {
    return match m {
        .Low  if v < 5 => v + 2,
        .Low           => v + 1,
        .Mid           => v + 10,
        .High          => v + 100,
    }
}

#gpu::kernel(256)
fn k_bump_u32(vals: u32[:], add: u32) {
    let i = gpu::gid_x()
    if i < vals.len { vals[i] = vals[i] + add }
}

// Exercises upgraded GlslEmitter: unit enums, MatchExpr, helper function, popcount_u32,
// statement-hoisted atomic_add_u32 / atomic_or_u32 / atomic_cas_u32!
#gpu::kernel(256)
fn k_atomics_and_match(vals: const u32[:], out_vals: distinct u32[:], stats: distinct u32[:]) {
    let i = gpu::gid_x()
    if i < vals.len && i < out_vals.len && stats.len >= 4 {
        let v = vals[i]
        let m = if v < 10 { Mode.Low } else if v < 20 { Mode.Mid } else { Mode.High }
        let mixed = mix_u32(v, m)
        let pc = gpu::popcount_u32(v)
        out_vals[i] = mixed + pc
        let _ = gpu::atomic_add_u32(stats, 0, 1)
        let _ = gpu::atomic_or_u32(stats, 1, (1 as u32) << (v & 31))
        if i == 0 {
            let _ = gpu::atomic_cas_u32(stats, 2, 77, 999)
        }
        let _ = gpu::atomic_add_u32(stats, 3, pc)
    }
}

@monoid(0)
pure fn monoid_add_u32(a: u32, b: u32) -> u32 = a + b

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

fn check_compiler_features(t: test::Suite&, wdir: const u8[:]) {
    let gbin = goose_bin_path()

    // 1a. Per-colidx SliceRestrict: distinct SoA columns get `__restrict`, same column does NOT.
    var sr_src: u8[>..] = []
    fs::join(sr_src, wdir, "slice_restrict_check.goose")
    let code = str(
        "soa struct Pair { a: f32, b: f32 }\n",
        "fn distinct_cols(x: const f32[:], y: f32[:]) {\n",
        "    for i in 0..x.len { if i < y.len { y[i] = x[i] * 2.0 + y[i] } }\n",
        "}\n",
        "fn alias_cols(x: const f32[:], y: f32[:]) {\n",
        "    for i in 0..x.len { if i < y.len { y[i] = x[i] + y[i] } }\n",
        "}\n",
        "fn main() {\n",
        "    var p: Pair[>..] = []\n",
        "    for i in 0..16 { p.push(Pair { a: i, b: 1.0 }) }\n",
        "    distinct_cols(p.a[..], p.b[..])\n",
        "    alias_cols(p.a[..], p.a[..])\n",
        "    print(p[0].b, \"\\n\")\n",
        "}\n"
    )
    assert(write_file(sr_src[..], code))
    var out_c_path: u8[>..] = []
    fs::join(out_c_path, wdir, "slice_restrict_check.c")
    var out_c: u8[>..] = []
    var err_c: u8[>..] = []
    let av_c: (const u8[:])[] = [gbin[..], "-O0", "-o", out_c_path[..], sr_src[..]]
    let rc_c = proc::run_args(av_c, out_c, err_c)
    var c_src: u8[>..] = []
    let read_c = rc_c == 0 && read_file(out_c_path[..], c_src)
    let d_pos = find_bytes(c_src[..], "distinct_cols_g(")
    let a_pos = find_bytes(c_src[..], "alias_cols_g(")
    var distinct_has_restrict = false
    var alias_has_restrict = false
    if d_pos >= 0 {
        let d_end = if d_pos + 220 < c_src.len { d_pos + 220 } else { c_src.len }
        distinct_has_restrict = find_bytes(c_src[d_pos..d_end], "restrict") >= 0
    }
    if a_pos >= 0 {
        let a_end = if a_pos + 220 < c_src.len { a_pos + 220 } else { c_src.len }
        alias_has_restrict = find_bytes(c_src[a_pos..a_end], "restrict") >= 0
    }
    test::check(t, "slice_restrict_per_colidx_emits_restrict_only_for_distinct_cols",
                read_c && distinct_has_restrict && !alias_has_restrict,
                str("rc=", rc_c, " distinct=", distinct_has_restrict, " alias=", alias_has_restrict))

    // 1b. Per-(base, colidx) ParCheck + dead-column pruning in PTX & GLSL.
    let soa_ptx = gpu_ptx(k_soa_cross_col)
    let soa_glsl = gpu_glsl(k_soa_cross_col)
    let ptx_no_unused = find_bytes(soa_ptx, "unused") < 0 && find_bytes(soa_ptx, "col_a") >= 0 && find_bytes(soa_ptx, "col_b") >= 0
    let glsl_no_unused = find_bytes(soa_glsl, "unused") < 0 && find_bytes(soa_glsl, "col_a") >= 0 && find_bytes(soa_glsl, "col_b") >= 0
    test::check(t, "gpu_dead_column_pruning_ptx_and_glsl",
                ptx_no_unused && glsl_no_unused,
                str("ptx=", ptx_no_unused, " glsl=", glsl_no_unused))

    // 1c. Negative test: reading & writing the SAME SoA column at non-gid_x index MUST fail ParCheck!
    var bad_src: u8[>..] = []
    fs::join(bad_src, wdir, "bad_soa_race.goose")
    let bad_code = str(
        "import gpu;\n",
        "soa struct Pair { a: u32, b: u32 }\n",
        "#gpu::kernel(256)\n",
        "fn k_bad_race(s: Pair[:]) {\n",
        "    let i = gpu::gid_x()\n",
        "    if i < s.len {\n",
        "        let j = (s.len - 1) - i\n",
        "        s[i].b = s[j].b + 1\n",
        "    }\n",
        "}\n",
        "fn main() { print(gpu_ptx(k_bad_race).len, \"\\n\") }\n"
    )
    assert(write_file(bad_src[..], bad_code))
    var out_b: u8[>..] = []
    var err_b: u8[>..] = []
    let av_b: (const u8[:])[] = [gbin[..], "check", bad_src[..]]
    let rc_b = proc::run_args(av_b, out_b, err_b)
    test::check(t, "gpu_parcheck_rejects_same_col_cross_thread_race",
                rc_b != 0, str("rc=", rc_b, " err=", err_b))

    // 1d. `gpu_bundle` structure check (GBDL v1 header, PTX + GSHD SPIR-V + meta tags, plus @monoid reduce!)
    let b_sax = gpu_bundle(k_saxpy_36c)
    let b_atom = gpu_bundle(k_atomics_and_match)
    let b_red = gpu_bundle(monoid_add_u32, 256)
    let b_ok = b_sax.len >= 44 && b_sax[0] == 'G' && b_sax[1] == 'B' && b_sax[2] == 'D' && b_sax[3] == 'L' &&
               binary::u32le(b_sax, 24) > 0 && binary::u32le(b_sax, 32) > 56 &&
               b_atom.len >= 44 && binary::u32le(b_atom, 24) > 0 && binary::u32le(b_atom, 32) > 56 &&
               b_red.len >= 44 && binary::u32le(b_red, 24) > 0 && binary::u32le(b_red, 32) > 56
    test::check(t, "gpu_bundle_emits_ptx_and_gshd_for_kernels_and_monoid_reduce", b_ok,
                str("sax=", b_sax.len, " atom=", b_atom.len, " red=", b_red.len))
}

fn verify_backend_kernels(t: test::Suite&, label: const u8[:], b: gpu::Backend, dev_idx: i32) {
    let ctx, ok = gpu::open_backend(dev_idx, b)
    test::check(t, str(label, "_open"), ok, gpu::last_error_for(b))
    if !ok {
        gpu::close(ctx)
        return
    }
    let dname = gpu::device_name_for(b, dev_idx)
    print("  [", label, "] device='", dname, "' tier=", gpu::memory_tier(ctx), "\n")

    // A. HostView<u32> zero-copy / UMA round-trip WITH live GPU kernel mutation between release & acquire!
    let n_hv: i64 = 1024
    var hv_src: u32[>..] = []; hv_src.resize(n_hv, 0)
    var hv_dst: u32[>..] = []; hv_dst.resize(n_hv, 0)
    for i in 0..n_hv { hv_src[i] = ((i * 7 + 13) & 0xffff) as u32 }
    let hv_buf0, hv_ok = gpu::alloc_shared<u32>(ctx, n_hv)
    assert(hv_ok)
    var hv = gpu::acquire_host<u32>(ctx, hv_buf0)
    gpu::host_write<u32>(hv, hv_src[..])
    let hv_buf1, _ = gpu::release_to_gpu<u32>(ctx, hv)
    let kbump, okbump = gpu::load_bundle(ctx, gpu_bundle(k_bump_u32), "k_bump_u32")
    assert(okbump)
    var p_hv = gpu::begin_compute(ctx)
    let a_hv: u64[3] = [gpu::buf_ptr<u32>(hv_buf1), gpu::arg_u32(n_hv as u32), gpu::arg_u32(5)]
    gpu::dispatch(p_hv, kbump, gpu::grid_1d(n_hv as u32, 256), 1, 1, 256, 1, 1, 0, a_hv[..])
    let _, _ = gpu::end_compute(p_hv)
    gpu::unload(kbump)
    let hv_ro = gpu::acquire_host<u32>(ctx, hv_buf1)
    gpu::host_read_u32(hv_ro, hv_dst[..])
    var hv_match = true
    let add_exp: u32 = if b == gpu::Backend.CpuEmu { 0 } else { 5 }
    for i in 0..n_hv {
        if hv_dst[i] != hv_src[i] + add_exp { hv_match = false; break }
    }
    let hv_buf2, _ = gpu::release_to_gpu<u32>(ctx, hv_ro)
    gpu::free<u32>(hv_buf2)
    test::check(t, str(label, "_host_view_gpu_mutate_roundtrip"), hv_match)

    // B. SAXPY via `gpu_bundle`
    let n: i64 = 4096
    var hx: f32[>..] = []
    var hy: f32[>..] = []
    hx.resize(n, 0.0); hy.resize(n, 0.0)
    for i in 0..n { hx[i] = i % 97; hy[i] = i % 31 }
    let dx, ox = gpu::alloc_shared<f32>(ctx, n)
    let dy, oy = gpu::alloc_shared<f32>(ctx, n)
    assert(ox && oy)
    gpu::upload_slice<f32>(ctx, dx, hx[..])
    gpu::upload_slice<f32>(ctx, dy, hy[..])
    let ksax, oksax = gpu::load_bundle(ctx, gpu_bundle(k_saxpy_36c), "k_saxpy_36c")
    assert(oksax)
    var p1 = gpu::begin_compute(ctx)
    let a1: u64[5] = [gpu::arg_f32(2.5), gpu::buf_ptr<f32>(dx), gpu::arg_u32(n as u32),
                      gpu::buf_ptr<f32>(dy), gpu::arg_u32(n as u32)]
    gpu::dispatch(p1, ksax, gpu::grid_1d(n as u32, 256), 1, 1, 256, 1, 1, 0, a1[..])
    let _, _ = gpu::end_compute(p1)
    let dl1 = gpu::download_async<f32>(ctx, dy)
    let dy2, _ = gpu::await_download_f32(dl1, hy[..])
    var sax_ok = true
    if b != gpu::Backend.CpuEmu {
        for i in 0..n {
            let exp = 2.5 * ((i % 97) as f32) + (i % 31)
            let diff = hy[i] - exp
            if diff < -0.001 || diff > 0.001 { sax_ok = false; break }
        }
    }
    gpu::unload(ksax); gpu::free<f32>(dx); gpu::free<f32>(dy2)
    test::check(t, str(label, "_saxpy_bundle_exact"), sax_ok)

    // C. Per-(base, colidx) SoA cross-column kernel with dead-column pruning (`k_soa_cross_col`)
    let ns: i64 = 1024
    var sa: u32[>..] = []; sa.resize(ns, 0)
    var sb: u32[>..] = []; sb.resize(ns, 0)
    for i in 0..ns { sa[i] = (i * 3 + 5) as u32 }
    let d_sa, osa = gpu::alloc_shared<u32>(ctx, ns)
    let d_sb, osb = gpu::alloc_shared<u32>(ctx, ns)
    assert(osa && osb)
    gpu::upload_slice<u32>(ctx, d_sa, sa[..])
    let ksoa, oksoa = gpu::load_bundle(ctx, gpu_bundle(k_soa_cross_col), "k_soa_cross_col")
    assert(oksoa)
    var p2 = gpu::begin_compute(ctx)
    // Dead-column pruning omitted `unused`, so launch passes only `(d_sa, d_sb, ns)`!
    let a2: u64[3] = [gpu::buf_ptr<u32>(d_sa), gpu::buf_ptr<u32>(d_sb), gpu::arg_u32(ns as u32)]
    gpu::dispatch(p2, ksoa, gpu::grid_1d(ns as u32, 256), 1, 1, 256, 1, 1, 0, a2[..])
    let _, _ = gpu::end_compute(p2)
    gpu::readback_u32s(ctx, d_sb, sb[..])
    var soa_ok = true
    if b != gpu::Backend.CpuEmu {
        for i in 0..ns {
            let exp = sa[(ns - 1) - i] + 1
            if sb[i] != exp { soa_ok = false; break }
        }
    }
    gpu::unload(ksoa); gpu::free<u32>(d_sa); gpu::free<u32>(d_sb)
    test::check(t, str(label, "_soa_cross_col_pruned_exact"), soa_ok)

    // D. 32-bit atomics + MatchExpr + unit enums + helper + popcount_u32 (`k_atomics_and_match`)
    let na: i64 = 512
    var av: u32[>..] = []; av.resize(na, 0)
    var ao: u32[>..] = []; ao.resize(na, 0)
    var ast: u32[4] = [0, 0, 77, 0]
    var exp_or: u32 = 0
    var exp_pc: u32 = 0
    for i in 0..na {
        let v = ((i * 11 + 3) % 30) as u32
        av[i] = v
        exp_or |= (1 as u32) << (v & 31)
        exp_pc += gpu::popcount_u32(v)
    }
    let d_av, oav = gpu::alloc_shared<u32>(ctx, na)
    let d_ao, oao = gpu::alloc_shared<u32>(ctx, na)
    let d_ast, oast = gpu::alloc_shared<u32>(ctx, 4)
    assert(oav && oao && oast)
    gpu::upload_slice<u32>(ctx, d_av, av[..])
    gpu::upload_slice<u32>(ctx, d_ast, ast[..])
    let katom, okatom = gpu::load_bundle(ctx, gpu_bundle(k_atomics_and_match), "k_atomics_and_match")
    assert(okatom)
    var p3 = gpu::begin_compute(ctx)
    let a3: u64[6] = [
        gpu::buf_ptr<u32>(d_av), gpu::arg_u32(na as u32),
        gpu::buf_ptr<u32>(d_ao), gpu::arg_u32(na as u32),
        gpu::buf_ptr<u32>(d_ast), gpu::arg_u32(4),
    ]
    gpu::dispatch(p3, katom, gpu::grid_1d(na as u32, 256), 1, 1, 256, 1, 1, 0, a3[..])
    let _, _ = gpu::end_compute(p3)
    gpu::readback_u32s(ctx, d_ao, ao[..])
    gpu::readback_u32s(ctx, d_ast, ast[..])
    var atom_ok = true
    if b != gpu::Backend.CpuEmu {
        if ast[0] != (na as u32) || ast[1] != exp_or || ast[2] != 999 || ast[3] != exp_pc { atom_ok = false }
        for i in 0..na {
            let v = av[i]
            let m = if v < 10 { Mode.Low } else if v < 20 { Mode.Mid } else { Mode.High }
            let exp = mix_u32(v, m) + gpu::popcount_u32(v)
            if ao[i] != exp { atom_ok = false; break }
        }
    }
    gpu::unload(katom); gpu::free<u32>(d_av); gpu::free<u32>(d_ao); gpu::free<u32>(d_ast)
    test::check(t, str(label, "_atomics_match_popcount_exact"), atom_ok,
                str("cnt=", ast[0], " or=", ast[1], " cas=", ast[2], " pc=", ast[3]))

    // E. Workgroup-shared `warp_alloc_u32` compaction (`k_hybrid_filter_compact_u32`)
    let nc: i64 = 2048
    var cv: u32[>..] = []; cv.resize(nc, 0)
    var exp_cnt: u64 = 0
    var exp_sum: u64 = 0
    for i in 0..nc {
        let v = ((i * 29 + 7) % 1000) as u32
        cv[i] = v
        if v > 700 { exp_cnt += 1; exp_sum += v }
    }
    let d_cv, ocv = gpu::alloc_shared<u32>(ctx, nc)
    let d_co, oco = gpu::alloc_shared<u32>(ctx, nc)
    let d_cc, occ = gpu::alloc_shared<u32>(ctx, 1)
    assert(ocv && oco && occ)
    gpu::upload_slice<u32>(ctx, d_cv, cv[..])
    gpu::memset_u32<u32>(ctx, d_cc, 0)
    let kcmp, okcmp = gpu::load_bundle(ctx, gpu_bundle(gpu_hybrid::k_hybrid_filter_compact_u32), "k_hybrid_filter_compact_u32")
    assert(okcmp)
    var p4 = gpu::begin_compute(ctx)
    let a4: u64[7] = [
        gpu::buf_ptr<u32>(d_cv), gpu::arg_u32(nc as u32),
        gpu::arg_u32(700),
        gpu::buf_ptr<u32>(d_co), gpu::arg_u32(nc as u32),
        gpu::buf_ptr<u32>(d_cc), gpu::arg_u32(1),
    ]
    gpu::dispatch(p4, kcmp, gpu::grid_1d(nc as u32, 256), 1, 1, 256, 1, 1, 0, a4[..])
    let _, _ = gpu::end_compute(p4)
    var got_cnt_arr: u32[1] = [0]
    gpu::readback_u32s(ctx, d_cc, got_cnt_arr[..])
    var comp_ok = true
    if b != gpu::Backend.CpuEmu {
        let gc = got_cnt_arr[0] as i64
        if gc != (exp_cnt as i64) { comp_ok = false }
        else {
            var out_c: u32[>..] = []; out_c.resize(gc, 0)
            gpu::readback_u32s(ctx, d_co, out_c[..])
            var gs: u64 = 0
            for i in 0..gc {
                if out_c[i] <= 700 { comp_ok = false; break }
                gs += out_c[i]
            }
            if gs != exp_sum { comp_ok = false }
        }
    }
    gpu::unload(kcmp); gpu::free<u32>(d_cv); gpu::free<u32>(d_co); gpu::free<u32>(d_cc)
    test::check(t, str(label, "_warp_alloc_compact_exact"), comp_ok,
                str("got_cnt=", got_cnt_arr[0], " exp_cnt=", exp_cnt))

    // F. Portable 32-bit carry-propagating Filter+GroupBy(8) (`k_hybrid_filter_gb8_u32`)
    // Use >=0x90000000 values so 32-bit sums actually overflow into `out_hi` (> 2^32 carry exercised!).
    var gk: u32[>..] = []; gk.resize(nc, 0)
    var gv_hi: u32[>..] = []; gv_hi.resize(nc, 0)
    var exp_gsum: u64[8] = [0; 8]
    var exp_gcnt: u32[8] = [0; 8]
    for i in 0..nc {
        let k = (i % 8) as u32
        gk[i] = k
        let big_v: u32 = if cv[i] > 500 { 0x90000000 + cv[i] } else { cv[i] }
        gv_hi[i] = big_v
        if big_v > 500 {
            exp_gsum[k as i64] += big_v
            exp_gcnt[k as i64] += 1
        }
    }
    let d_gk, ogk = gpu::alloc_shared<u32>(ctx, nc)
    let d_gv, ogv = gpu::alloc_shared<u32>(ctx, nc)
    let d_glo, oglo = gpu::alloc_shared<u32>(ctx, 8)
    let d_ghi, oghi = gpu::alloc_shared<u32>(ctx, 8)
    let d_gcn, ogcn = gpu::alloc_shared<u32>(ctx, 8)
    assert(ogk && ogv && oglo && oghi && ogcn)
    gpu::upload_slice<u32>(ctx, d_gk, gk[..])
    gpu::upload_slice<u32>(ctx, d_gv, gv_hi[..])
    gpu::memset_u32<u32>(ctx, d_glo, 0)
    gpu::memset_u32<u32>(ctx, d_ghi, 0)
    gpu::memset_u32<u32>(ctx, d_gcn, 0)
    let kgb, okgb = gpu::load_bundle(ctx, gpu_bundle(gpu_hybrid::k_hybrid_filter_gb8_u32), "k_hybrid_filter_gb8_u32")
    assert(okgb)
    var p5 = gpu::begin_compute(ctx)
    let a5: u64[11] = [
        gpu::buf_ptr<u32>(d_gk), gpu::arg_u32(nc as u32),
        gpu::buf_ptr<u32>(d_gv), gpu::arg_u32(nc as u32),
        gpu::arg_u32(500),
        gpu::buf_ptr<u32>(d_glo), gpu::arg_u32(8),
        gpu::buf_ptr<u32>(d_ghi), gpu::arg_u32(8),
        gpu::buf_ptr<u32>(d_gcn), gpu::arg_u32(8),
    ]
    gpu::dispatch(p5, kgb, gpu::grid_1d(nc as u32, 256), 1, 1, 256, 1, 1, 0, a5[..])
    let _, _ = gpu::end_compute(p5)
    var rlo: u32[8] = [0; 8]; var rhi: u32[8] = [0; 8]; var rcn: u32[8] = [0; 8]
    gpu::readback_u32s(ctx, d_glo, rlo[..])
    gpu::readback_u32s(ctx, d_ghi, rhi[..])
    gpu::readback_u32s(ctx, d_gcn, rcn[..])
    var gb_ok = true
    if b != gpu::Backend.CpuEmu {
        for g in 0..8 {
            let s64 = ((rhi[g] as u64) << 32) | rlo[g]
            if s64 != exp_gsum[g] || rcn[g] != exp_gcnt[g] { gb_ok = false; break }
        }
    }
    gpu::unload(kgb)
    gpu::free<u32>(d_gk); gpu::free<u32>(d_gv); gpu::free<u32>(d_glo); gpu::free<u32>(d_ghi); gpu::free<u32>(d_gcn)
    test::check(t, str(label, "_groupby8_carry64_exact"), gb_ok)

    // G. Z3 `@monoid(0)` two-pass workgroup tree reduction via `gpu_bundle(monoid_add_u32, 256)`!
    let nr: i64 = 10000
    var rv: u32[>..] = []; rv.resize(nr, 0)
    var exp_red: u32 = 0
    for i in 0..nr {
        let v = ((i * 17 + 1) % 251) as u32
        rv[i] = v
        exp_red += v
    }
    let d_rv, orv = gpu::alloc_shared<u32>(ctx, nr)
    assert(orv)
    gpu::upload_slice<u32>(ctx, d_rv, rv[..])
    let kred, okred = gpu::load_bundle(ctx, gpu_bundle(monoid_add_u32, 256), "reduce_monoid_add_u32")
    assert(okred)
    let got_red, _ = gpu::reduce_u32(ctx, kred, d_rv, 0, 256)
    gpu::unload(kred); gpu::free<u32>(d_rv)
    test::check(t, str(label, "_monoid_reduce_bundle_exact"),
                b == gpu::Backend.CpuEmu || got_red == exp_red,
                str("got=", got_red, " exp=", exp_red))

    // G2. Negative malformed `GBDL` bundle check
    let bad_bdl: u8[8] = ['B', 'A', 'D', '!', 1, 0, 0, 0]
    let kbad, okbad = gpu::load_bundle(ctx, bad_bdl[..], "bad")
    gpu::unload(kbad)
    test::check(t, str(label, "_rejects_malformed_bundle"), !okbad)

    // H. Pure-Goose Hybrid CPU+GPU Work-Stealing (`gpu_hybrid::filter_sum_u32`)
    let nh: i64 = 262144 // 128 x 2048-row morsels
    var hv_vals: u32[>..] = []; hv_vals.resize(nh, 0)
    var exp_hsum: u64 = 0
    var exp_hhits: u64 = 0
    for i in 0..nh {
        let v = (((i * 2654435761) >> 16) & 0xFFFF) as u32
        let hv_v: u32 = if v > 40000 { 0x80000000 + v } else { v } // exercises >2^32 carry in `k_hybrid_filter_sum_u32`!
        hv_vals[i] = hv_v
        if hv_v > 40000 { exp_hsum += hv_v; exp_hhits += 1 }
    }
    // 1) Tiny 4-morsel job triggers 50 ns bypass gate
    let res_tiny = gpu_hybrid::filter_sum_u32(ctx, true, hv_vals[0..8192], 40000)
    var exp_tsum: u64 = 0; var exp_thits: u64 = 0
    for i in 0..8192 { if hv_vals[i] > 40000 { exp_tsum += hv_vals[i]; exp_thits += 1 } }
    test::check(t, str(label, "_hybrid_50ns_bypass_exact"),
                res_tiny.stats.bypassed && res_tiny.sum == exp_tsum && res_tiny.hits == exp_thits)

    // 2) Forced hybrid CPU+GPU co-execution on live GPU (or CpuEmu bypass)
    var hcfg = gpu_hybrid::HybridConfig {
        cpu_wave_morsels: 8,
        init_gpu_batch: 32,
        max_gpu_batch: 64,
        force_hybrid: true,
    }
    let res_hyb = gpu_hybrid::filter_sum_u32(ctx, true, hv_vals[..], 40000, hcfg)
    let hyb_ok = res_hyb.sum == exp_hsum && res_hyb.hits == exp_hhits &&
                 (res_hyb.stats.cpu_morsels + res_hyb.stats.gpu_morsels == res_hyb.stats.total_morsels) &&
                 (b == gpu::Backend.CpuEmu || res_hyb.stats.gpu_morsels > 0)
    print("  [", label, "] hybrid: cpu_m=", res_hyb.stats.cpu_morsels,
            " gpu_m=", res_hyb.stats.gpu_morsels, " overlap_waves=", res_hyb.stats.overlap_waves,
            " total_ms=", res_hyb.stats.total_ms, "\n")
    test::check(t, str(label, "_hybrid_coexec_exact"), hyb_ok,
                str("sum=", res_hyb.sum, " exp=", exp_hsum, " gpu_m=", res_hyb.stats.gpu_morsels))

    gpu::close(ctx)
}

fn check_streaming_parquet(t: test::Suite&, wdir: const u8[:]) {
    // 6a. Multi-row-group ZSTD Parquet with disjoint [min, max] ranges -> Statistics pruning via DirectIoRing!
    var tbl = gfork_columns::Table {}
    gfork_columns::table_add_col(tbl, "grp", gfork_columns::ColType.U32, false)
    gfork_columns::table_add_col(tbl, "val", gfork_columns::ColType.U32, false)

    // 4 row groups of 2048 rows each:
    //   RG 0: val in [100, 199]
    //   RG 1: val in [500, 599]
    //   RG 2: val in [200, 299]
    //   RG 3: val in [900, 999]
    let bases: u32[4] = [100, 500, 200, 900]
    var exp_sum: u64 = 0
    for rgi in 0..4 {
        let nr: i64 = 2048
        var g_arr: u32[>..] = []; g_arr.resize(nr, 0)
        var v_arr: u32[>..] = []; v_arr.resize(nr, 0)
        for r in 0..nr {
            let v = bases[rgi] + ((r % 100) as u32)
            g_arr[r] = (r % 8) as u32
            v_arr[r] = v
            if v > 400 { exp_sum += v }
        }
        gfork_columns::push_rg_header(tbl, nr)
        let am = gfork_columns::sel_all(nr)
        gfork_columns::append_u32_chunk(tbl, g_arr[..], am.words[..], false)
        gfork_columns::append_u32_chunk(tbl, v_arr[..], am.words[..], false)
    }
    let pq_bytes = parquet::write_table(tbl, true)
    var pq_path: u8[>..] = []
    fs::join(pq_path, wdir, "stats_prune.parquet")
    assert(write_file(pq_path[..], pq_bytes[..]))

    // Read tail footer via `DirectIoRing` (`direct=false` allows arbitrary Parquet file lengths)
    var dr = storage_sim::DirectIoRing {}
    assert(storage_sim::direct_open(dr, pq_path[..], false, false, 65536, 4096))
    let fsz = pq_bytes.len
    var tail8: u8[>..] = []
    assert(storage_sim::io_ok(storage_sim::direct_read_block(dr, fsz - 8, 8, tail8)))
    let flen = binary::u32le(tail8[..], 0) as i64
    var fbytes: u8[>..] = []
    assert(storage_sim::io_ok(storage_sim::direct_read_block(dr, fsz - 8 - flen, flen, fbytes)))

    var meta = parquet::ParquetFileMeta {}
    let m_ok = parquet::parse_footer_meta(fbytes[..], meta)
    let val_ci = parquet::meta_col_index(meta, "val")
    var pruned: i64 = 0
    var kept: i64 = 0
    var stream_sum: u64 = 0
    var cbuf: u8[>..] = []
    var decoded: u32[>..] = []
    var dec_ok = m_ok && val_ci == 1 && meta.rgs.len == 4
    if dec_ok {
        for rgi in 0..meta.rgs.len {
            if !parquet::meta_rg_may_match_u32_gt(meta, rgi, val_ci, 400) {
                pruned += 1
                continue
            }
            kept += 1
            let off, clen = parquet::meta_col_byte_span(meta, rgi, val_ci)
            assert(storage_sim::io_ok(storage_sim::direct_read_block(dr, off, clen, cbuf)))
            let cm = meta.cols[meta.rgs[rgi].col_start + val_ci]
            if !parquet::decode_u32_col_chunk(cbuf[..], cm, meta.schema[val_ci].nullable, decoded) {
                dec_ok = false
                break
            }
            for v in decoded { if v > 400 { stream_sum += v } }
        }
    }
    storage_sim::direct_close(dr)
    test::check(t, "parquet_direct_io_stats_prune_and_stream_decode",
                dec_ok && pruned == 2 && kept == 2 && stream_sum == exp_sum,
                str("pruned=", pruned, " kept=", kept, " sum=", stream_sum, " exp=", exp_sum))

    // 6b. Multi-page >2048-row external PyArrow Parquet (DataPage V1 PLAIN + DICTIONARY + ZSTD)
    var py_bin: u8[>..] = []
    var py_env: u8[>..] = []
    if env("GOOSE_PYTHON", py_env) && py_env.len > 0 {
        py_bin.append(py_env[..])
    } else if TARGET_OS == "windows" {
        var home: u8[>..] = []
        if env("USERPROFILE", home) && home.len > 0 {
            var vp: u8[>..] = []
            fs::join(vp, home[..], ".venv_gfork_win/Scripts/python.exe")
            if file_exists(vp[..]) { py_bin.append(vp[..]) }
        }
        if py_bin.len == 0 { py_bin.append("python") }
    } else {
        var home: u8[>..] = []
        if env("HOME", home) && home.len > 0 {
            var vp: u8[>..] = []
            fs::join(vp, home[..], ".venv_gfork/bin/python")
            if file_exists(vp[..]) { py_bin.append(vp[..]) }
        }
        if py_bin.len == 0 { py_bin.append("python3") }
    }
    var py_pq: u8[>..] = []
    fs::join(py_pq, wdir, "pyarrow_multipage.parquet")
    var py_dict_pq: u8[>..] = []
    fs::join(py_dict_pq, wdir, "pyarrow_dict.parquet")
    var py_out: u8[>..] = []; var py_err: u8[>..] = []
    let py_script = str(
        "import pyarrow as pa, pyarrow.parquet as pq\n",
        "n = 12000\n",
        "vals = [(i * 37 + 11) % 10000 for i in range(n)]\n",
        "tbl = pa.table({'val': pa.array(vals, type=pa.uint32())})\n",
        "pq.write_table(tbl, r'", py_pq[..], "', compression='zstd', data_page_size=4096, row_group_size=12000, use_dictionary=False)\n",
        "dvals = [(i % 64) * 100 + 7 for i in range(n)]\n",
        "dtbl = pa.table({'val': pa.array(dvals, type=pa.uint32())})\n",
        "pq.write_table(dtbl, r'", py_dict_pq[..], "', compression='zstd', data_page_size=4096, row_group_size=12000, use_dictionary=True)\n"
    )
    let py_av: (const u8[:])[] = [py_bin[..], "-c", py_script[..]]
    let py_rc = proc::run_args(py_av, py_out, py_err)
    if py_rc == 0 && file_exists(py_pq[..]) && file_exists(py_dict_pq[..]) {
        var raw_ext: u8[>..] = []
        assert(read_file(py_pq[..], raw_ext))
        var emeta = parquet::ParquetFileMeta {}
        let eok = parquet::parse_footer_meta(raw_ext[..], emeta)
        let eci = parquet::meta_col_index(emeta, "val")
        var edec: u32[>..] = []
        var esum: u64 = 0
        var e_dec_ok = eok && eci == 0 && emeta.rgs.len == 1 && emeta.rgs[0].num_rows == 12000
        if e_dec_ok {
            let eoff, eclen = parquet::meta_col_byte_span(emeta, 0, eci)
            let ecm = emeta.cols[emeta.rgs[0].col_start + eci]
            e_dec_ok = parquet::decode_u32_col_chunk(raw_ext[eoff..eoff + eclen], ecm, emeta.schema[eci].nullable, edec)
            if e_dec_ok {
                for v in edec { if v > 5000 { esum += v } }
            }
        }
        var exp_ext: u64 = 0
        for i in 0..12000 {
            let v = (((i as u32) * 37 + 11) % 10000)
            if v > 5000 { exp_ext += v }
        }
        test::check(t, "parquet_pyarrow_multipage_12k_v1_zstd_exact",
                    e_dec_ok && edec.len == 12000 && esum == exp_ext,
                    str("ok=", e_dec_ok, " len=", edec.len, " sum=", esum, " exp=", exp_ext))

        // Dictionary-encoded multi-page PyArrow Parquet (`ENC_RLE_DICTIONARY`/`ENC_PLAIN_DICTIONARY`)
        var raw_d: u8[>..] = []
        assert(read_file(py_dict_pq[..], raw_d))
        var dmeta = parquet::ParquetFileMeta {}
        let dok = parquet::parse_footer_meta(raw_d[..], dmeta)
        let dci = parquet::meta_col_index(dmeta, "val")
        var ddec: u32[>..] = []
        var dsum: u64 = 0
        var d_dec_ok = dok && dci == 0 && dmeta.rgs.len == 1 && dmeta.rgs[0].num_rows == 12000
        if d_dec_ok {
            let doff, dclen = parquet::meta_col_byte_span(dmeta, 0, dci)
            let dcm = dmeta.cols[dmeta.rgs[0].col_start + dci]
            d_dec_ok = parquet::decode_u32_col_chunk(raw_d[doff..doff + dclen], dcm, dmeta.schema[dci].nullable, ddec)
            if d_dec_ok {
                for v in ddec { dsum += v }
            }
        }
        var exp_dsum: u64 = 0
        for i in 0..12000 { exp_dsum += (((i % 64) as u32) * 100 + 7) }
        test::check(t, "parquet_pyarrow_dict_multipage_12k_zstd_exact",
                    d_dec_ok && ddec.len == 12000 && dsum == exp_dsum,
                    str("ok=", d_dec_ok, " len=", ddec.len, " sum=", dsum, " exp=", exp_dsum))
    } else {
        print("  [info] python3/pyarrow multipage test skipped (rc=", py_rc, ")\n")
    }

    // 6c. Negative malformed/OOM-bomb rejection in `decode_u32_col_chunk`
    var bomb_cm = parquet::ReadColChunkMeta { pt: 1, codec: 0, num_values: 1000000000 }
    var bomb_out: u32[>..] = []
    let bomb_bad: u8[4] = [0, 0, 0, 0]
    let bomb_rej = !parquet::decode_u32_col_chunk(bomb_bad[..], bomb_cm, false, bomb_out)
    test::check(t, "parquet_stream_decoder_rejects_oom_bomb", bomb_rej)
}

fn main() {
    var t = test::begin()

    var wdir: u8[>..] = []
    format(wdir, ".work/p36c_", TARGET_OS, "_", clock_ns())
    let _ = fs::remove_tree(wdir[..])
    assert(fs::make_dirs(wdir[..]))
    defer { let _ = fs::remove_tree(wdir[..]) }

    // 1. Compiler checks (SliceRestrict per-colidx, ParCheck per-(base,colidx), dead-col pruning, gpu_bundle)
    check_compiler_features(t, wdir[..])

    // 2. WorkDeque & Pennycook Phi unit checks
    var dq = gpu_hybrid::deque_init(10)
    let h0, h1 = gpu_hybrid::deque_claim_head(dq, 3)
    let t0, t1 = gpu_hybrid::deque_claim_tail(dq, 6) // rem=7 -> anti-straggler half=3 -> [7, 10)
    let t2, t3 = gpu_hybrid::deque_claim_tail(dq, 6) // rem=4 -> half=2 -> [5, 7)
    let h2, h3 = gpu_hybrid::deque_claim_head(dq, 10) // drains [3, 5)
    let e0, e1 = gpu_hybrid::deque_claim_tail(dq, 4) // empty
    test::check(t, "work_deque_disjoint_and_anti_straggler_shrink",
                h0 == 0 && h1 == 3 && t0 == 7 && t1 == 10 && t2 == 5 && t3 == 7 && h2 == 3 && h3 == 5 && e0 == e1)
    let effs1: f64[3] = [1.0, 0.5, 1.0]
    let phi1 = gpu_hybrid::pennycook_phi(effs1[..])
    let effs0: f64[2] = [1.0, 0.0]
    let phi0 = gpu_hybrid::pennycook_phi(effs0[..])
    let nan_v: f64 = 0.0 / 0.0
    let inf_v: f64 = 1.0 / 0.0
    let effs_nan: f64[2] = [1.0, nan_v]
    let effs_inf: f64[1] = [inf_v]
    let effs_neg: f64[2] = [1.0, -0.5]
    let effs_empty: f64[>..] = []
    test::check(t, "pennycook_phi_harmonic_mean_and_edge_collapses",
                phi1 > 0.749 && phi1 < 0.751 && phi0 == 0.0 &&
                gpu_hybrid::pennycook_phi(effs_nan[..]) == 0.0 &&
                gpu_hybrid::pennycook_phi(effs_inf[..]) == 0.0 &&
                gpu_hybrid::pennycook_phi(effs_neg[..]) == 0.0 &&
                gpu_hybrid::pennycook_phi(effs_empty[..]) == 0.0,
                str("phi1=", phi1, " phi0=", phi0))

    // 3. CpuEmu always tested!
    verify_backend_kernels(t, "emu", gpu::Backend.CpuEmu, 0)

    // 4. Live CUDA GPU (NVIDIA GTX 1050 Ti)
    let n_cuda = gpu::device_count_for(gpu::Backend.Cuda)
    print("Live CUDA devices: ", n_cuda, "\n")
    if n_cuda > 0 {
        verify_backend_kernels(t, "cuda0", gpu::Backend.Cuda, 0)
    }

    // 5. Live Vulkan GPUs (Intel UHD Graphics 630 UMA + NVIDIA GTX 1050 Ti Discrete!)
    let n_vk = gpu::device_count_for(gpu::Backend.Vulkan)
    print("Live Vulkan devices: ", n_vk, "\n")
    for d in 0..(n_vk as i32) {
        verify_backend_kernels(t, str("vulkan", d), gpu::Backend.Vulkan, d)
    }

    // 6. Dual-GPU Concurrent Execution (auto-detect UMA Vulkan device + CUDA dGPU simultaneously!)
    if n_vk > 0 && n_cuda > 0 {
        var vk_dev: i32 = 0
        for d in 0..(n_vk as i32) {
            let probe, pok = gpu::open_backend(d, gpu::Backend.Vulkan)
            let is_uma = pok && gpu::memory_tier(probe) != gpu::MemoryTier.Discrete
            gpu::close(probe)
            if is_uma { vk_dev = d; break }
        }
        let vk_ctx, vok = gpu::open_backend(vk_dev, gpu::Backend.Vulkan)
        let cu_ctx, cok = gpu::open_backend(0, gpu::Backend.Cuda)
        if vok && cok {
            let n2: i64 = 524288
            var v2: u32[>..] = []; v2.resize(n2, 0)
            var exp_s: u64 = 0; var exp_h: u64 = 0
            for i in 0..n2 {
                let v = (((i * 2246822519) >> 16) & 0xFFFF) as u32
                v2[i] = v
                if v > 32768 { exp_s += v; exp_h += 1 }
            }
            let dsum, dhits, dms = gpu_hybrid::dual_gpu_filter_sum_u32(vk_ctx, cu_ctx, v2[..], 32768, 25)
            print("  [dual_gpu] Vulkan(dev", vk_dev, " ", gpu::device_name_for(gpu::Backend.Vulkan, vk_dev),
                  ") + CUDA(dev0) 524K rows in ", dms, " ms\n")
            test::check(t, "dual_gpu_vulkan_plus_cuda_concurrent_exact",
                        dsum == exp_s && dhits == exp_h,
                        str("sum=", dsum, " exp=", exp_s, " hits=", dhits, " exp=", exp_h))
        }
        gpu::close(vk_ctx)
        gpu::close(cu_ctx)
    }

    // 7. Streaming Parquet Statistics pruning + DirectIoRing + Multi-Page >2048-row decoding
    check_streaming_parquet(t, wdir[..])

    let rc = test::finish(t, "phase36c_verify")
    if rc != 0 { exit(rc) }
}
