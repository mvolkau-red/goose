// Phase 35 / Stage 35B Track 1 Verification Suite:
//   1. Compiler PTX/GLSL lowering: `gpu::warp_shfl_xor` (`shfl.sync.bfly.b32`),
//      `gpu::popcount_u32` (`popc.b32`), `select` (`selp`), & removed `% 32` warp block check
//   2. `Backend.CpuEmu` (`GOOSE_GPU_BACKEND=emu` & explicit `open_backend`) + `MemoryTier` +
//      Axiom A1 `linear HostView<T>` (`alloc_shared` / `acquire_host` / `release_to_gpu`)
//   3. Zero-SDK `cuda_rt` hardening: bounded 64 MiB pinned staging pool reuse & drain,
//      lifted >32-arg `cuLaunchKernel` (40-arg 8-group GroupBy), per-thread `ctx_bind`
//   4. Live CUDA VRAM `GpuColCache`: fused Filter+Sum, 2-pass Filter+`@monoid` Reduce,
//      fused 8-group Filter+GroupBy, SMEM-DFA multi-pattern filter + `warp_ballot`/`popcount_u32`
//      sparse compaction, warp-32 `warp_shfl_xor` bitonic sort, & `SharedTile<u32, 256>` bitonic sort
//   5. Zero-OLTP-Tax Async WAL -> `GforkColumns` CDC (`WalCdcTailer`)
import std, test, gpu, gpu_hybrid, sort_simd, gfork_columns, gfork_core, storage_sim, sim, binary;

// Non-multiple-of-32 kernel using warp_ballot (verifies hardcoded `% 32` check removed in par.h!).
#gpu::kernel(16)
fn k_portable_subgroup_pop(src: const u32[:], out: u32[:]) {
    let i = gpu::gid_x();
    let pred = i < src.len && src[i] > 10;
    let m = gpu::warp_ballot(pred);
    let c = gpu::popcount_u32(m);
    if i < out.len {
        out[i] = select(pred, c, 0 as u32);
    }
}

// GLSL portability check for `select` and `popcount_u32`.
#gpu::kernel(64)
fn k_glsl_select_pop(src: const u32[:], out: u32[:]) {
    let i = gpu::gid_x();
    if i < src.len && i < out.len {
        let p = gpu::popcount_u32(src[i]);
        out[i] = select(p > 2, p, 0 as u32);
    }
}

fn test_ptx_and_glsl_codegen(s: test::Suite&) {
    let ptx_sum = gpu_ptx(gpu_hybrid::k_fused_filter_sum_u32);
    test::check(s, "ptx_fused_sum_has_selp",
                find_bytes(ptx_sum, "selp.b64") >= 0 && find_bytes(ptx_sum, "selp.b32") >= 0 &&
                find_bytes(ptx_sum, "bar.sync 0") >= 0);

    let ptx_gb8 = gpu_ptx(gpu_hybrid::k_fused_filter_groupby8_u32);
    test::check(s, "ptx_groupby8_40args_compiles",
                find_bytes(ptx_gb8, "selp.b64") >= 0 && find_bytes(ptx_gb8, "selp.b32") >= 0);

    let ptx_dfa = gpu_ptx(gpu_hybrid::k_smem_dfa_filter);
    test::check(s, "ptx_smem_dfa_has_ballot_popc",
                find_bytes(ptx_dfa, "vote.sync.ballot.b32") >= 0 && find_bytes(ptx_dfa, "popc.b32") >= 0);

    let ptx_wsort = gpu_ptx(gpu_hybrid::k_warp_sort32_u32);
    test::check(s, "ptx_warp_sort32_has_shfl_bfly_selp",
                find_bytes(ptx_wsort, "shfl.sync.bfly.b32") >= 0 && find_bytes(ptx_wsort, "selp.b32") >= 0);

    let ptx_tsort = gpu_ptx(gpu_hybrid::k_tile_sort256_u32);
    test::check(s, "ptx_tile_sort256_has_selp_bar",
                find_bytes(ptx_tsort, "selp.b32") >= 0 && find_bytes(ptx_tsort, "bar.sync 0") >= 0);

    // Partial-warp block (16 < 32) MUST emit exact 16-lane active mask `65535`, never `0xffffffff`.
    let ptx_sub = gpu_ptx(k_portable_subgroup_pop);
    test::check(s, "ptx_non32_block_subgroup_allowed",
                find_bytes(ptx_sub, "vote.sync.ballot.b32") >= 0 &&
                find_bytes(ptx_sub, "65535") >= 0 &&
                find_bytes(ptx_sub, "0xffffffff") < 0 &&
                find_bytes(ptx_sub, "popc.b32") >= 0);

    let glsl_sp = gpu_glsl(k_glsl_select_pop);
    test::check(s, "glsl_select_and_bitcount",
                find_bytes(glsl_sp, "bitCount") >= 0 && find_bytes(glsl_sp, " ? ") >= 0);
}

fn test_cpu_emu_and_host_view(s: test::Suite&) {
    let ctx, ok = gpu::open_backend(0, gpu::Backend.CpuEmu);
    test::check(s, "cpu_emu_open_coherent",
                ok && gpu::backend(ctx) == gpu::Backend.CpuEmu &&
                gpu::memory_tier(ctx) == gpu::MemoryTier.UnifiedCoherent);

    let ptx_sum = gpu_ptx(gpu_hybrid::k_fused_filter_sum_u32);
    let k, kok = gpu::load_ptx(ctx, ptx_sum, "k_fused_filter_sum_u32");
    test::check(s, "cpu_emu_load_ptx_validates", kok);

    // Axiom A1 linear HostView<u32> + HostView<f32> (write + read-only non-dirty cycle) on CpuEmu
    let buf, bok = gpu::alloc_shared<u32>(ctx, 64);
    test::check(s, "cpu_emu_alloc_shared", bok && gpu::buf_is_shared<u32>(buf));
    var hv = gpu::acquire_host<u32>(ctx, buf);
    var src64: u32[64] = [0; 64];
    for i in 0..64 { src64[i] = ((i * 7) + 3) as! u32; }
    gpu::host_write<u32>(hv, src64[..]);
    var hv_r: u32[64] = [0; 64];
    gpu::host_read_u32(hv, hv_r[..]);
    let buf2, _ = gpu::release_to_gpu<u32>(ctx, hv);
    // Read-only borrow (dirty == false)
    let hv_ro = gpu::acquire_host<u32>(ctx, buf2);
    var hv_ro_r: u32[64] = [0; 64];
    gpu::host_read_u32(hv_ro, hv_ro_r[..]);
    let buf3, _ = gpu::release_to_gpu<u32>(ctx, hv_ro);
    var rb: u32[64] = [0; 64];
    gpu::readback_u32s(ctx, buf3, rb[..]);
    var hv_ok = true;
    for i in 0..64 {
        let exp = ((i * 7) + 3) as! u32;
        if hv_r[i] != exp || hv_ro_r[i] != exp || rb[i] != exp { hv_ok = false; }
    }
    let fbuf, fbok = gpu::alloc_shared<f32>(ctx, 16);
    var fhv = gpu::acquire_host<f32>(ctx, fbuf);
    var fsrc: f32[16] = [0.0; 16];
    for i in 0..16 { fsrc[i] = (i * 2) + 0.5; }
    gpu::host_write<f32>(fhv, fsrc[..]);
    var frd: f32[16] = [0.0; 16];
    gpu::host_read_f32(fhv, frd[..]);
    for i in 0..16 { if frd[i] != fsrc[i] { hv_ok = false; } }
    let fbuf2, _ = gpu::release_to_gpu<f32>(ctx, fhv);
    gpu::free<f32>(fbuf2);
    test::check(s, "cpu_emu_host_view_roundtrip", fbok && hv_ok);
    gpu::free<u32>(buf3);

    // GpuColCache upload + filter_sum on CpuEmu (reads directly from cache, 0 extra slice args!)
    var grps: u32[256] = [0; 256];
    var mets: f32[256] = [0.0; 256];
    var vals: u32[256] = [0; 256];
    var exp_s: u64 = 0;
    var exp_c: u64 = 0;
    for i in 0..256 {
        grps[i] = (i & 7) as! u32;
        mets[i] = (i % 100);
        vals[i] = (100000000 + i * 3) as! u32; // tests u64 sum > 2^32 on CpuEmu too!
        if mets[i] > 50.0 { exp_s += vals[i]; exp_c += 1; }
    }
    let cache, _, cok = gpu_hybrid::cache_upload(ctx, grps[..], mets[..], vals[..], 42);
    let gs, gc, _ = gpu_hybrid::run_filter_sum_u32(ctx, k, cache, 50.0);
    test::check(s, "cpu_emu_gpu_col_filter_sum", cok && gs == exp_s && gc == exp_c && gs > 4294967295);
    gpu_hybrid::cache_free(cache);
    gpu::unload(k);
    gpu::close(ctx);

    // SmemDfa negative & edge cases (empty pattern, >7 distinct bytes, >32 states, overlapping, empty string)
    let p_empty: const u8[:][1] = [""];
    let _, ok_emp = gpu_hybrid::build_multi_literal_dfa(p_empty[..]);
    let p_cls8: const u8[:][1] = ["abcdefgh"];
    let _, ok_c8 = gpu_hybrid::build_multi_literal_dfa(p_cls8[..]);
    let p_ov: const u8[:][2] = ["aba", "ba"];
    let dfa_ov, ok_ov = gpu_hybrid::build_multi_literal_dfa(p_ov[..]);
    let p_long: const u8[:][1] = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]; // 32 'a's -> 33 states > 32
    let _, ok_st33 = gpu_hybrid::build_multi_literal_dfa(p_long[..]);
    test::check(s, "smem_dfa_edge_cases",
                !ok_emp && !ok_c8 && !ok_st33 && ok_ov &&
                !gpu_hybrid::smem_dfa_match_cpu(dfa_ov, "") &&
                gpu_hybrid::smem_dfa_match_cpu(dfa_ov, "ba") &&
                gpu_hybrid::smem_dfa_match_cpu(dfa_ov, "xxabaxx") &&
                !gpu_hybrid::smem_dfa_match_cpu(dfa_ov, "ab"));
}

fn test_live_cuda_gpu_col(s: test::Suite&) {
    let ctx, ok = gpu::open(0);
    if !ok || gpu::backend(ctx) != gpu::Backend.Cuda {
        gpu::close(ctx);
        print("NOTE: live CUDA unavailable or GOOSE_GPU_BACKEND=emu; skipping live CUDA checks.\n");
        return;
    }
    let tier = gpu::memory_tier(ctx);
    test::check(s, "cuda_memory_tier_valid",
                tier == gpu::MemoryTier.Discrete || tier == gpu::MemoryTier.UnifiedZeroCopy ||
                tier == gpu::MemoryTier.UnifiedCoherent);

    // 1. Axiom A1 linear HostView<u32> roundtrip on live CUDA + staging pool reuse check
    let hbuf, hok = gpu::alloc_shared<u32>(ctx, 512);
    test::check(s, "cuda_alloc_shared_ok", hok);
    var hv = gpu::acquire_host<u32>(ctx, hbuf);
    var w512: u32[512] = [0; 512];
    for i in 0..512 { w512[i] = (i * 11 + 5) as! u32; }
    gpu::host_write<u32>(hv, w512[..]);
    let hbuf2, _ = gpu::release_to_gpu<u32>(ctx, hv);
    let hv2 = gpu::acquire_host<u32>(ctx, hbuf2);
    var r512: u32[512] = [0; 512];
    gpu::host_read_u32(hv2, r512[..]);
    var hv_eq = true;
    for i in 0..512 { if r512[i] != (i * 11 + 5) as! u32 { hv_eq = false; } }
    let hbuf3, _ = gpu::release_to_gpu<u32>(ctx, hv2);
    gpu::free<u32>(hbuf3);
    let pbytes = gpu::staging_pool_bytes();
    let pool_ok = if tier == gpu::MemoryTier.Discrete { pbytes > 0 && pbytes <= 67108864 } else { pbytes <= 67108864 };
    test::check(s, "cuda_host_view_and_staging_pool_bounded", hv_eq && pool_ok);

    // 2. VRAM GpuColCache: Grid-stride N=70001 (>65536, non-multiple of 256) + u64 sums > 2^32!
    let N: i64 = 70001;
    var grps: u32[>..] = [];
    var mets: f32[>..] = [];
    var vals: u32[>..] = [];
    grps.resize(N, 0);
    mets.resize(N, 0.0);
    vals.resize(N, 0);
    var exp_sum: u64 = 0;
    var exp_cnt: u64 = 0;
    var exp_gs: u64[8] = [0; 8];
    var exp_gc: u64[8] = [0; 8];
    for i in 0..N {
        let g = (i * 5 + 3) & 7;
        let m: f32 = (i * 17) % 100;
        let v: u32 = (2000000 + (i % 251)) as! u32; // per-group sum ~8.57B (> 2^32) -> proves u64 sum parity!
        grps[i] = g as! u32;
        mets[i] = m;
        vals[i] = v;
        if m > 50.0 {
            exp_sum += v;
            exp_cnt += 1;
            exp_gs[g] += v;
            exp_gc[g] += 1;
        }
    }
    let cache, _, cok = gpu_hybrid::cache_upload(ctx, grps[..], mets[..], vals[..], 99);
    test::check(s, "cuda_gpu_col_cache_upload", cok);

    let k_fsum, ok_ks = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_fused_filter_sum_u32), "k_fused_filter_sum_u32");
    let gs, gc, _ = gpu_hybrid::run_filter_sum_u32(ctx, k_fsum, cache, 50.0);
    test::check(s, "cuda_fused_filter_sum_exact", ok_ks && gs == exp_sum && gc == exp_cnt && gs > 4294967295);
    gpu::unload(k_fsum);

    // 2-pass filter_project + `@monoid(0)` gpu_reduce_ptx (small values so u32 monoid doesn't wrap)
    let k_proj, ok_kp = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_filter_project_u32), "k_filter_project_u32");
    let k_red, ok_kr = gpu::load_ptx(ctx, gpu_reduce_ptx(gpu_hybrid::col_add_u32), "reduce_col_add_u32");
    let M: i64 = 16384;
    var m_vals: u32[>..] = [];
    m_vals.resize(M, 0);
    var exp_m32: u64 = 0;
    for i in 0..M {
        m_vals[i] = ((i % 251) + 1) as! u32;
        if mets[i] > 50.0 { exp_m32 += m_vals[i]; }
    }
    let d_mval, ok_dm = gpu::alloc<u32>(ctx, M);
    let d_proj, ok_dp = gpu::alloc<u32>(ctx, M);
    assert(ok_dm && ok_dp);
    gpu::upload_slice<u32>(ctx, d_mval, m_vals[..]);
    let pargs: u64[8] = [
        gpu::arg_u32(M as! u32), gpu::arg_f32(50.0),
        cache.p_metric,             M as! u64,
        gpu::buf_ptr<u32>(d_mval),  M as! u64,
        gpu::buf_ptr<u32>(d_proj),  M as! u64,
    ];
    var ppass = gpu::begin_compute(ctx);
    gpu::dispatch(ppass, k_proj, gpu::grid_1d(M as! u32, 256), 1, 1, 256, 1, 1, 0, pargs[..]);
    let _, _ = gpu::end_compute(ppass);
    let red_v, _ = gpu::reduce_u32(ctx, k_red, d_proj, 0, 256);
    test::check(s, "cuda_2pass_monoid_reduce_exact", ok_kp && ok_kr && red_v == exp_m32);
    gpu::free<u32>(d_mval);
    gpu::free<u32>(d_proj);
    gpu::unload(k_proj);
    gpu::unload(k_red);

    // 3. Fused 8-Group 64-bit Filter+GroupBy (40 PTX launch args > 32, nb=64 < 256 tests dynamic grid stride!)
    let k_gb8, ok_gb8 = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_fused_filter_groupby8_u32), "k_fused_filter_groupby8_u32");
    let nb: u32 = 64; // intentionally < 256 while N=70001 > 65536 -> verifies dynamic grid stride!
    let ds0, ok_ds0 = gpu::alloc<u64>(ctx, 64); let ds1, ok_ds1 = gpu::alloc<u64>(ctx, 64);
    let ds2, ok_ds2 = gpu::alloc<u64>(ctx, 64); let ds3, ok_ds3 = gpu::alloc<u64>(ctx, 64);
    let ds4, ok_ds4 = gpu::alloc<u64>(ctx, 64); let ds5, ok_ds5 = gpu::alloc<u64>(ctx, 64);
    let ds6, ok_ds6 = gpu::alloc<u64>(ctx, 64); let ds7, ok_ds7 = gpu::alloc<u64>(ctx, 64);
    let dc0, ok_dc0 = gpu::alloc<u32>(ctx, 64); let dc1, ok_dc1 = gpu::alloc<u32>(ctx, 64);
    let dc2, ok_dc2 = gpu::alloc<u32>(ctx, 64); let dc3, ok_dc3 = gpu::alloc<u32>(ctx, 64);
    let dc4, ok_dc4 = gpu::alloc<u32>(ctx, 64); let dc5, ok_dc5 = gpu::alloc<u32>(ctx, 64);
    let dc6, ok_dc6 = gpu::alloc<u32>(ctx, 64); let dc7, ok_dc7 = gpu::alloc<u32>(ctx, 64);
    assert(ok_ds0 && ok_ds1 && ok_ds2 && ok_ds3 && ok_ds4 && ok_ds5 && ok_ds6 && ok_ds7 &&
           ok_dc0 && ok_dc1 && ok_dc2 && ok_dc3 && ok_dc4 && ok_dc5 && ok_dc6 && ok_dc7);
    let gb_args: u64[40] = [
        gpu::arg_u32(N as! u32), gpu::arg_f32(50.0),
        cache.p_grp,    N as! u64,
        cache.p_metric, N as! u64,
        cache.p_val,    N as! u64,
        gpu::buf_ptr<u64>(ds0), 64, gpu::buf_ptr<u64>(ds1), 64,
        gpu::buf_ptr<u64>(ds2), 64, gpu::buf_ptr<u64>(ds3), 64,
        gpu::buf_ptr<u64>(ds4), 64, gpu::buf_ptr<u64>(ds5), 64,
        gpu::buf_ptr<u64>(ds6), 64, gpu::buf_ptr<u64>(ds7), 64,
        gpu::buf_ptr<u32>(dc0), 64, gpu::buf_ptr<u32>(dc1), 64,
        gpu::buf_ptr<u32>(dc2), 64, gpu::buf_ptr<u32>(dc3), 64,
        gpu::buf_ptr<u32>(dc4), 64, gpu::buf_ptr<u32>(dc5), 64,
        gpu::buf_ptr<u32>(dc6), 64, gpu::buf_ptr<u32>(dc7), 64,
    ];
    var gpass = gpu::begin_compute(ctx);
    gpu::dispatch(gpass, k_gb8, nb, 1, 1, 256, 1, 1, 0, gb_args[..]);
    let _, _ = gpu::end_compute(gpass);
    var hs: u64[64] = [0; 64];
    var hc: u32[64] = [0; 64];
    var gb_ok = ok_gb8;
    // Verify all 8 groups bit-exact (including u64 totals > 2^32 per group)!
    gpu::readback_u64s(ctx, ds0, hs[..nb]); gpu::readback_u32s(ctx, dc0, hc[..nb]);
    var a0: u64 = 0; var b0: u64 = 0; for i in 0..nb { a0 += hs[i]; b0 += hc[i]; }
    if a0 != exp_gs[0] || b0 != exp_gc[0] || a0 <= 4294967295 { gb_ok = false; }
    gpu::readback_u64s(ctx, ds1, hs[..nb]); gpu::readback_u32s(ctx, dc1, hc[..nb]);
    var a1: u64 = 0; var b1: u64 = 0; for i in 0..nb { a1 += hs[i]; b1 += hc[i]; }
    if a1 != exp_gs[1] || b1 != exp_gc[1] { gb_ok = false; }
    gpu::readback_u64s(ctx, ds2, hs[..nb]); gpu::readback_u32s(ctx, dc2, hc[..nb]);
    var a2: u64 = 0; var b2: u64 = 0; for i in 0..nb { a2 += hs[i]; b2 += hc[i]; }
    if a2 != exp_gs[2] || b2 != exp_gc[2] { gb_ok = false; }
    gpu::readback_u64s(ctx, ds3, hs[..nb]); gpu::readback_u32s(ctx, dc3, hc[..nb]);
    var a3: u64 = 0; var b3: u64 = 0; for i in 0..nb { a3 += hs[i]; b3 += hc[i]; }
    if a3 != exp_gs[3] || b3 != exp_gc[3] { gb_ok = false; }
    gpu::readback_u64s(ctx, ds4, hs[..nb]); gpu::readback_u32s(ctx, dc4, hc[..nb]);
    var a4: u64 = 0; var b4: u64 = 0; for i in 0..nb { a4 += hs[i]; b4 += hc[i]; }
    if a4 != exp_gs[4] || b4 != exp_gc[4] { gb_ok = false; }
    gpu::readback_u64s(ctx, ds5, hs[..nb]); gpu::readback_u32s(ctx, dc5, hc[..nb]);
    var a5: u64 = 0; var b5: u64 = 0; for i in 0..nb { a5 += hs[i]; b5 += hc[i]; }
    if a5 != exp_gs[5] || b5 != exp_gc[5] { gb_ok = false; }
    gpu::readback_u64s(ctx, ds6, hs[..nb]); gpu::readback_u32s(ctx, dc6, hc[..nb]);
    var a6: u64 = 0; var b6: u64 = 0; for i in 0..nb { a6 += hs[i]; b6 += hc[i]; }
    if a6 != exp_gs[6] || b6 != exp_gc[6] { gb_ok = false; }
    gpu::readback_u64s(ctx, ds7, hs[..nb]); gpu::readback_u32s(ctx, dc7, hc[..nb]);
    var a7: u64 = 0; var b7: u64 = 0; for i in 0..nb { a7 += hs[i]; b7 += hc[i]; }
    if a7 != exp_gs[7] || b7 != exp_gc[7] { gb_ok = false; }
    test::check(s, "cuda_groupby8_40args_exact", gb_ok);
    gpu::free<u64>(ds0); gpu::free<u64>(ds1); gpu::free<u64>(ds2); gpu::free<u64>(ds3);
    gpu::free<u64>(ds4); gpu::free<u64>(ds5); gpu::free<u64>(ds6); gpu::free<u64>(ds7);
    gpu::free<u32>(dc0); gpu::free<u32>(dc1); gpu::free<u32>(dc2); gpu::free<u32>(dc3);
    gpu::free<u32>(dc4); gpu::free<u32>(dc5); gpu::free<u32>(dc6); gpu::free<u32>(dc7);
    gpu::unload(k_gb8);
    gpu_hybrid::cache_free(cache);

    // 4. Zero-divergence SMEM-DFA multi-pattern string filter + warp_ballot/popcount_u32 compaction
    let pats: const u8[:][2] = ["err", "warn"];
    let dfa, dok = gpu_hybrid::build_multi_literal_dfa(pats[..]);
    test::check(s, "smem_dfa_build_ok", dok);
    let NS: i64 = 1024;
    var s_offs: u32[>..] = [0];
    var s_data: u8[>..] = [];
    var cpu_hits: u32[>..] = [];
    let samples: const u8[:][6] = ["ok-request", "fatal-err-42", "info-log", "disk-warn-9", "clean", "err"];
    for i in 0..NS {
        let sv = samples[i % 6];
        for b in sv { s_data.push(b); }
        s_offs.push(s_data.len as! u32);
        if gpu_hybrid::smem_dfa_match_cpu(dfa, sv) { cpu_hits.push(i as! u32); }
    }
    let d_cls, ok_d0 = gpu::alloc<u32>(ctx, 256);
    let d_dfa, ok_d1 = gpu::alloc<u32>(ctx, 256);
    let d_so,  ok_d2 = gpu::alloc<u32>(ctx, s_offs.len);
    let d_sd,  ok_d3 = gpu::alloc<u8>(ctx, s_data.len);
    let d_cnt, ok_d4 = gpu::alloc<u32>(ctx, 1);
    let d_out, ok_d5 = gpu::alloc<u32>(ctx, NS);
    let d_wpop, ok_d6 = gpu::alloc<u32>(ctx, NS);
    assert(ok_d0 && ok_d1 && ok_d2 && ok_d3 && ok_d4 && ok_d5 && ok_d6);
    gpu::upload_slice<u32>(ctx, d_cls, dfa.cls_tbl[..]);
    gpu::upload_slice<u32>(ctx, d_dfa, dfa.dfa_tbl[..]);
    gpu::upload_slice<u32>(ctx, d_so, s_offs[..]);
    gpu::upload_slice<u8>(ctx, d_sd, s_data[..]);
    gpu::memset_u32<u32>(ctx, d_cnt, 0);
    gpu::memset_u32<u32>(ctx, d_wpop, 0);
    let k_dfa, ok_kd = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_smem_dfa_filter), "k_smem_dfa_filter");
    let dargs: u64[16] = [
        gpu::arg_u32(NS as! u32), dfa.accept_mask,
        gpu::buf_ptr<u32>(d_cls),  256,
        gpu::buf_ptr<u32>(d_dfa),  256,
        gpu::buf_ptr<u32>(d_so),   s_offs.len as! u64,
        gpu::buf_ptr<u8>(d_sd),    s_data.len as! u64,
        gpu::buf_ptr<u32>(d_cnt),  1,
        gpu::buf_ptr<u32>(d_out),  NS as! u64,
        gpu::buf_ptr<u32>(d_wpop), NS as! u64,
    ];
    var dpass = gpu::begin_compute(ctx);
    gpu::dispatch(dpass, k_dfa, gpu::grid_1d(NS as! u32, 256), 1, 1, 256, 1, 1, 0, dargs[..]);
    let _, _ = gpu::end_compute(dpass);
    var cnt_h: u32[1] = [0];
    gpu::readback_u32s(ctx, d_cnt, cnt_h[..]);
    var gpu_hits: u32[>..] = [];
    gpu_hits.resize(cnt_h[0], 0);
    gpu::readback_u32s(ctx, d_out, gpu_hits[..]);
    sort_simd::sort_u32(gpu_hits[..]);
    var wpop_h: u32[>..] = [];
    wpop_h.resize(NS, 0);
    gpu::readback_u32s(ctx, d_wpop, wpop_h[..]);
    var dfa_ok = ok_kd && cnt_h[0] == cpu_hits.len && wpop_h[0] == 16;
    if dfa_ok {
        for i in 0..cpu_hits.len { if gpu_hits[i] != cpu_hits[i] { dfa_ok = false; } }
    }
    test::check(s, "cuda_smem_dfa_and_warp_popcount_exact", dfa_ok);
    gpu::free<u32>(d_cls); gpu::free<u32>(d_dfa); gpu::free<u32>(d_so); gpu::free<u8>(d_sd);
    gpu::free<u32>(d_cnt); gpu::free<u32>(d_out); gpu::free<u32>(d_wpop);
    gpu::unload(k_dfa);

    // 5. Warp-32 (`warp_shfl_xor` + `selp`) & SharedTile-256 Bitonic Sorts (non-multiple-of-32/256 SN=291 + 0xffffffff!)
    let SN: i64 = 291;
    var s_in: u32[>..] = [];
    var s_w:  u32[>..] = [];
    var s_t:  u32[>..] = [];
    s_in.resize(SN, 0); s_w.resize(SN, 0); s_t.resize(SN, 0);
    var rng: u64 = 0x123456789ABCDEF0;
    for i in 0..SN {
        rng = rng * 6364136223846793005 + 1442695040888963407;
        s_in[i] = if i == 17 || i == 290 { 0xffffffff } else { (rng >> 32) as! u32 };
    }
    let d_sin, ok_s0 = gpu::alloc<u32>(ctx, SN);
    let d_sw,  ok_s1 = gpu::alloc<u32>(ctx, SN);
    let d_st,  ok_s2 = gpu::alloc<u32>(ctx, SN);
    assert(ok_s0 && ok_s1 && ok_s2);
    gpu::upload_slice<u32>(ctx, d_sin, s_in[..]);
    let k_ws, ok_ws = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_warp_sort32_u32), "k_warp_sort32_u32");
    let k_ts, ok_ts = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_tile_sort256_u32), "k_tile_sort256_u32");
    let wargs: u64[5] = [gpu::arg_u32(SN as! u32), gpu::buf_ptr<u32>(d_sin), SN as! u64, gpu::buf_ptr<u32>(d_sw), SN as! u64];
    let targs: u64[5] = [gpu::arg_u32(SN as! u32), gpu::buf_ptr<u32>(d_sin), SN as! u64, gpu::buf_ptr<u32>(d_st), SN as! u64];
    var spass = gpu::begin_compute(ctx);
    gpu::dispatch(spass, k_ws, gpu::grid_1d(SN as! u32, 256), 1, 1, 256, 1, 1, 0, wargs[..]);
    gpu::dispatch(spass, k_ts, gpu::grid_1d(SN as! u32, 256), 1, 1, 256, 1, 1, 0, targs[..]);
    let _, _ = gpu::end_compute(spass);
    gpu::readback_u32s(ctx, d_sw, s_w[..]);
    gpu::readback_u32s(ctx, d_st, s_t[..]);
    var ws_ok = ok_ws;
    var ts_ok = ok_ts;
    var ref32: u32[32] = [0; 32];
    for b in 0..((SN + 31) / 32) {
        let base = b * 32;
        let cnt = if base + 32 <= SN { 32 } else { SN - base };
        for i in 0..32 { ref32[i] = if i < cnt { s_in[base + i] } else { 0xffffffff }; }
        sort_simd::sort_u32(ref32[..]);
        for i in 0..cnt { if s_w[base + i] != ref32[i] { ws_ok = false; } }
    }
    var ref256: u32[256] = [0; 256];
    for b in 0..((SN + 255) / 256) {
        let base = b * 256;
        let cnt = if base + 256 <= SN { 256 } else { SN - base };
        for i in 0..256 { ref256[i] = if i < cnt { s_in[base + i] } else { 0xffffffff }; }
        sort_simd::sort_u32(ref256[..]);
        for i in 0..cnt { if s_t[base + i] != ref256[i] { ts_ok = false; } }
    }
    test::check(s, "cuda_warp_sort32_shfl_xor_exact", ws_ok);
    test::check(s, "cuda_tile_sort256_smem_exact", ts_ok);
    gpu::free<u32>(d_sin); gpu::free<u32>(d_sw); gpu::free<u32>(d_st);
    gpu::unload(k_ws); gpu::unload(k_ts);

    gpu::close(ctx);
    test::eq_i64(s, "cuda_staging_pool_drained_on_close", gpu::staging_pool_bytes(), 0);
}

fn test_async_wal_cdc(s: test::Suite&) {
    var sm = sim::Sim { .. };
    sim::init_seed(sm, 351, 10000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 524288, disk_cap_bytes: 1048576, .. };
    let ok_o = gfork_core::open_sim(core, dev, sm, cfg);
    test::check(s, "cdc_core_open", ok_o);

    var tbl = gfork_columns::Table {};
    gpu_hybrid::cdc_init_table(tbl);
    // Filter strictly to table_id == 1 (1 << 1 == 2) so writes to table_id == 2 are ignored!
    var tailer = gpu_hybrid::WalCdcTailer { sub: gfork_core::sub_new(64, 2, 0) };

    var key: u8[8] = ['r', 'o', 'w', '_', '0', '0', '0', '0'];
    var val: u8[>..] = [];
    var exp_sum: f64 = 0.0;
    var exp_cnt: i64 = 0;
    var all_committed = true;
    // Commit 80 batches x 32 ops = 2,560 rows (spans 2 RGs: 2048 + 512), rotating WAL mid-stream at batch 40!
    // Also inject table_id=2 16B rows, non-16B table_id=1 rows, and OP_DEL to prove clean filtering.
    for batch in 0..80 {
        for j in 0..32 {
            let rid = batch * 32 + j;
            key[4] = ('0' + ((rid / 1000) % 10)) as! u8;
            key[5] = ('0' + ((rid / 100) % 10)) as! u8;
            key[6] = ('0' + ((rid / 10) % 10)) as! u8;
            key[7] = ('0' + (rid % 10)) as! u8;
            let grp = (rid & 7) as! u32;
            let met: f32 = (rid % 100);
            let fv: f64 = (rid % 50) * 1.5;
            gpu_hybrid::cdc_encode_row(grp, met, fv, val);
            let _ = gfork_core::enqueue_put(core, 0, 1, key[..], val[..], (rid + 1) as! u64);
            if fv > 30.0 { exp_sum += fv; exp_cnt += 1; }
        }
        if batch == 10 {
            // Unrelated table_id=2 16B PUT + short non-16B PUT on table_id=1 + OP_DEL -> all must be ignored!
            let _ = gfork_core::enqueue_put(core, 0, 2, "other_t2", val[..], 90001);
            let _ = gfork_core::enqueue_put(core, 0, 1, "short_v1", "tiny", 90002);
            let _ = gfork_core::enqueue_del(core, 0, 1, "short_v1", 90003);
        }
        let cr = gfork_core::commit_batch(core, dev, sm);
        if !cr.ok { all_committed = false; }
        let _ = gpu_hybrid::cdc_poll(core, tailer, tbl, false);
        if batch == 40 {
            gfork_core::freeze_warm(core);
            let fl_ok = gfork_core::flush_cold(core, dev, sm);
            let rot_ok = gfork_core::rotate_wal(core, dev, sm);
            if !fl_ok || !rot_ok { all_committed = false; }
        }
    }
    let _ = gpu_hybrid::cdc_poll(core, tailer, tbl, true);
    let psum, pcnt = gfork_columns::par_filter_sum_f64(tbl, 2, 30.0, 2);
    test::check(s, "cdc_wal_to_gfork_columns_exact",
                all_committed && tbl.rg_rows.len == 2 &&
                tailer.ingested_rows == 2560 && tbl.total_rows == 2560 &&
                tailer.crc_errors == 0 && tailer.lsn_gaps == 0 &&
                pcnt == exp_cnt && abs(psum - exp_sum) < 1e-6);

    // NeedResync + cdc_resync recovery check (pre-staged unflushed rows must be dropped on cdc_resync!)
    var laggard = gpu_hybrid::WalCdcTailer { sub: gfork_core::sub_new(64, 2, 0) };
    laggard.st_grp.push(7); laggard.st_met.push(1.0); laggard.st_val.push(99.0);
    var lag_tbl = gfork_columns::Table {};
    gpu_hybrid::cdc_init_table(lag_tbl);
    let lag_a = gpu_hybrid::cdc_poll(core, laggard, lag_tbl, false);
    let saw_resync = lag_a == 0 && laggard.resyncs == 1;
    gpu_hybrid::cdc_resync(core, laggard, core.bounds.tail);
    let staged_cleared = laggard.st_grp.len == 0 && laggard.st_met.len == 0 && laggard.st_val.len == 0;
    gpu_hybrid::cdc_encode_row(3, 99.0, 42.0, val);
    let _ = gfork_core::enqueue_put(core, 0, 1, "post_rs0", val[..], 99999);
    let cr2 = gfork_core::commit_batch(core, dev, sm);
    let lag_b = gpu_hybrid::cdc_poll(core, laggard, lag_tbl, true);
    test::check(s, "cdc_rotate_and_resync_recovery",
                saw_resync && staged_cleared && cr2.ok && lag_b == 1 && lag_tbl.total_rows == 1);
}

fn run_packed_on_ctx(s: test::Suite&, ctx: const gpu::DeviceContext&,
                     emu_ctx: const gpu::DeviceContext&, tag: const u8[:]) {
    let dummy4: u32[4] = [1, 2, 3, 4];

    // Verify `upload_shared_uma_or_dma` picks UMA HostView iff non-Discrete + shared (0 leak!)
    let ubuf, ubok = gpu::alloc_shared<u32>(ctx, 32);
    let exp_uma = gpu::memory_tier(ctx) != gpu::MemoryTier.Discrete && gpu::buf_is_shared<u32>(ubuf);
    let src32: u32[32] = [7; 32];
    let ubuf2, used_uma = gpu_hybrid::upload_shared_uma_or_dma<u32>(ctx, ubuf, src32[..]);
    var rb32: u32[32] = [0; 32];
    gpu::readback_u32s(ctx, ubuf2, rb32[..]);
    gpu::free<u32>(ubuf2);
    var uma_ok = ubok && used_uma == exp_uma;
    for i in 0..32 { if rb32[i] != 7 { uma_ok = false; } }
    test::check(s, str(tag, "_uma_hostview_or_dma_upload")[..], uma_ok);

    // Warp-aligned bitpacked upload across power-of-2 & non-power-of-2 bitwidths `[1,3,4,5,7,8,13,16,31,32]`
    // on non-multiple-of-32/1024 tail (`N = 10003`) + `thresh = 0` tail mask + oversized buffer + `u64` > 2^32!
    let N: i64 = 10003;
    let bws: u32[10] = [1, 3, 4, 5, 7, 8, 13, 16, 31, 32];
    let k_wp, ok_kwp = gpu_hybrid::load_warp_bitpacked_filter_sum_kernel(ctx);
    defer gpu::unload(k_wp);
    var wp_all_ok = true;
    var saw_u64_carry_wp = false;
    var vals: u32[>..] = [];
    var packed: u32[>..] = [];
    for bw in bws {
        let mask: u32 = if bw >= 32 { 0xFFFFFFFF } else { (1 << bw) - 1 };
        vals.clear(); vals.resize(N, 0);
        var exp_s0: u64 = 0; var exp_h0: u64 = 0;
        var exp_st: u64 = 0; var exp_ht: u64 = 0;
        let thr: u32 = if bw == 1 { 1 } else { mask / 2 };
        for i in 0..N {
            let v: u32 = if bw >= 31 {
                ((10000000 + (i * 131)) as! u32) & mask
            } else {
                (((i * 2654435761) >> 16) as! u32) & mask
            };
            vals[i] = v;
            exp_s0 += v; exp_h0 += 1;
            if v >= thr { exp_st += v; exp_ht += 1; }
        }
        if bw == 32 && exp_s0 > 4294967295 { saw_u64_carry_wp = true; }
        if !gpu_hybrid::pack_warp_aligned_u32(vals[..], bw, packed) { wp_all_ok = false; break; }
        // Truncated `packed.len` fails closed on both CPU and GPU!
        let _, _, ok_tr_c = gpu_hybrid::cpu_warp_bitpacked_filter_sum_u32(packed[..packed.len - 1], N, bw, thr);
        let _, _, _, ok_tr_g = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, packed[..packed.len - 1], N, bw, thr);
        if ok_tr_c || ok_tr_g { wp_all_ok = false; break; }

        // Tail-mask check (`thresh = 0`): hits MUST equal exact `N`, NOT `n_tiles * 32 * vpw`!
        let es0, eh0, _, ok_e0 = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32(emu_ctx, packed[..], N, bw, 0);
        let gs0, gh0, _, ok_g0 = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, packed[..], N, bw, 0);
        if !ok_e0 || !ok_g0 || es0 != exp_s0 || eh0 != exp_h0 || gs0 != exp_s0 || gh0 != exp_h0 {
            wp_all_ok = false; break;
        }
        // Threshold filter parity + oversized `packed` (trailing non-zero words beyond `req` ignored cleanly)!
        packed.push(0xDEADBEEF);
        packed.push(0xFFFFFFFF);
        let est, eht, _, ok_et = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32(emu_ctx, packed[..], N, bw, thr);
        let gst, ght, _, ok_gt = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, packed[..], N, bw, thr);
        if !ok_et || !ok_gt || est != exp_st || eht != exp_ht || gst != exp_st || ght != exp_ht {
            wp_all_ok = false; break;
        }
    }
    // Per-thread 64-bit carry test (`N_c = 65600 > 256*8*32` -> warps iterate >= 2 tiles with values >= 0x90000000)!
    let nc: i64 = 65600;
    var c_vals: u32[>..] = [];
    c_vals.resize(nc, 0);
    var exp_cs: u64 = 0;
    for i in 0..nc {
        let v: u32 = (0x90000000 + (i & 65535)) as! u32;
        c_vals[i] = v;
        exp_cs += v;
    }
    var c_pk: u32[>..] = [];
    let ok_cpk = gpu_hybrid::pack_warp_aligned_u32(c_vals[..], 32, c_pk);
    let gcs, gch, _, ok_gc = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, c_pk[..], nc, 32, 0);
    if !ok_cpk || !ok_gc || gcs != exp_cs || gch != (nc as! u64) { wp_all_ok = false; }

    // Zero-row (`n_vals == 0`), negative (`n_vals == -1`), `bw == 0`, and `bw == 33` edge checks!
    let z0s, z0h, _, ok_z0 = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, dummy4[..0], 0, 8, 0);
    let _, _, _, ok_neg = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, dummy4[..], -1, 8, 0);
    let _, _, _, ok_bw0 = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, dummy4[..], 1, 0, 0);
    let _, _, _, ok_bw33 = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, dummy4[..], 1, 33, 0);
    test::check(s, str(tag, "_warp_bitpacked_all_bw_tail_and_carry")[..],
                wp_all_ok && saw_u64_carry_wp && ok_z0 && z0s == 0 && z0h == 0 && !ok_neg && !ok_bw0 && !ok_bw33 &&
                (gpu::backend(ctx) == gpu::Backend.CpuEmu || ok_kwp));

    // Hardened sequential `stream_bitpacked_filter_sum_u32_with_kernel` rejects truncated `packed.len`!
    let k_bp, ok_kbp = gpu_hybrid::load_bitpacked_filter_sum_kernel(ctx);
    defer gpu::unload(k_bp);
    let one_w: u32[1] = [0x04030201];
    let _, _, _, ok_bp_tr = gpu_hybrid::stream_bitpacked_filter_sum_u32_with_kernel(ctx, k_bp, one_w[..], 5, 8, 0);
    let bps, bph, _, ok_bp_ok = gpu_hybrid::stream_bitpacked_filter_sum_u32_with_kernel(ctx, k_bp, one_w[..], 4, 8, 2);
    test::check(s, str(tag, "_seq_bitpacked_truncated_reject")[..],
                !ok_bp_tr && ok_bp_ok && bps == 9 && bph == 3 &&
                (gpu::backend(ctx) == gpu::Backend.CpuEmu || ok_kbp));

    // FastLanesDict `u8` 4x-compressed upload (`N = 10003` tail, per-thread `u64` carry > 2^32, oversized & fail-closed)!
    var codes8: u8[>..] = [];
    codes8.resize(N, 0);
    let mask_all: u32[8] = [0xFFFFFFFF; 8];
    let mask_even: u32[8] = [0x55555555; 8];
    var dvals: u32[256] = [0; 256];
    for c in 0..256 { dvals[c] = (0x50000000 + c * 13 + 7) as! u32; }
    var exp_all_s: u64 = 0; var exp_all_h: u64 = 0;
    var exp_ev_s:  u64 = 0; var exp_ev_h:  u64 = 0;
    for i in 0..N {
        let code = ((i * 37 + 11) & 255) as! u8;
        codes8[i] = code;
        exp_all_s += dvals[code]; exp_all_h += 1;
        if (code & 1) == 0 { exp_ev_s += dvals[code]; exp_ev_h += 1; }
    }
    var fl_pk: u32[>..] = [];
    gpu_hybrid::pack_u8_codes_to_u32(codes8[..], fl_pk);
    let k_fl, ok_kfl = gpu_hybrid::load_fastlanes_dict_u8_kernel(ctx);
    defer gpu::unload(k_fl);
    let fas, fah, _, ok_fa = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..], N, mask_all[..], dvals[..]);
    fl_pk.push(0xFFFFFFFF); // oversized packed buffer check
    let fes, feh, _, ok_fe = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..], N, mask_even[..], dvals[..]);
    let ees, eeh, _, ok_ee = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum(emu_ctx, codes8[..], mask_even[..], dvals[..]);
    let fz_s, fz_h, _, ok_fz = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..0], 0, mask_even[..], dvals[..]);
    let _, _, _, ok_fl_neg = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..], -1, mask_even[..], dvals[..]);
    let _, _, _, ok_fl_tr = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..fl_pk.len - 2], N, mask_even[..], dvals[..]);
    let _, _, _, ok_fl_mk = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..], N, mask_even[..7], dvals[..]);
    let _, _, _, ok_fl_dv = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..], N, mask_even[..], dvals[..255]);
    test::check(s, str(tag, "_fastlanes_dict_u8_4x_tail_and_carry")[..],
                ok_fa && ok_fe && ok_ee && ok_fz && fz_s == 0 && fz_h == 0 &&
                !ok_fl_neg && !ok_fl_tr && !ok_fl_mk && !ok_fl_dv &&
                fas == exp_all_s && fah == exp_all_h && fas > 4294967295 &&
                fes == exp_ev_s && feh == exp_ev_h &&
                ees == exp_ev_s && eeh == exp_ev_h &&
                (gpu::backend(ctx) == gpu::Backend.CpuEmu || ok_kfl));
}

fn test_packed_upload_and_uma_hostview(s: test::Suite&) {
    // 1. Fail-closed validation (bw=0 div0, bw=33, negative n_vals)
    var bad_pk: u32[>..] = [];
    let dummy4: u32[4] = [1, 2, 3, 4];
    test::check(s, "warp_pack_rejects_bw0_and_bw33",
                !gpu_hybrid::pack_warp_aligned_u32(dummy4[..], 0, bad_pk) &&
                !gpu_hybrid::pack_warp_aligned_u32(dummy4[..], 33, bad_pk) &&
                gpu_hybrid::bitpacked_required_words(10, 0) < 0 &&
                gpu_hybrid::bitpacked_required_words(10, 33) < 0 &&
                gpu_hybrid::bitpacked_required_words(-1, 8) < 0 &&
                gpu_hybrid::warp_bitpacked_required_words(10, 0) < 0 &&
                gpu_hybrid::warp_bitpacked_required_words(10, 33) < 0 &&
                gpu_hybrid::warp_bitpacked_required_words(-1, 8) < 0);

    // 2. Unconditional CpuEmu (UnifiedCoherent UMA HostView<T> path — passes on 0-GPU headless CI!)
    let emu_ctx, emu_ok = gpu::open_backend(0, gpu::Backend.CpuEmu);
    defer gpu::close(emu_ctx);
    test::check(s, "packed_emu_ctx_open", emu_ok);
    run_packed_on_ctx(s, emu_ctx, emu_ctx, "emu");

    // 3. Live best HW device (e.g. CUDA dGPU DMA fallback) — gated on `hw_ok` for headless CI safety!
    let hw_ctx, hw_ok = gpu::open_best();
    defer gpu::close(hw_ctx);
    if hw_ok && gpu::backend(hw_ctx) != gpu::Backend.CpuEmu {
        run_packed_on_ctx(s, hw_ctx, emu_ctx, "hw_best");
    }

    // 4. Every live non-software Vulkan device (exercises live SPIR-V 1.3 + Intel UHD 630 UMA HostView<T>!)
    let n_vk = gpu::device_count_for(gpu::Backend.Vulkan);
    for di in 0..n_vk {
        if gpu::is_software_device(gpu::Backend.Vulkan, di as! i32) { continue; }
        let vctx, vok = gpu::open_backend(di as! i32, gpu::Backend.Vulkan);
        if vok && gpu::backend(vctx) == gpu::Backend.Vulkan {
            run_packed_on_ctx(s, vctx, emu_ctx, str("vk", di)[..]);
        }
        gpu::close(vctx);
    }
}

fn main() {
    var s = test::begin();
    test_ptx_and_glsl_codegen(s);
    test_cpu_emu_and_host_view(s);
    test_live_cuda_gpu_col(s);
    test_async_wal_cdc(s);
    test_packed_upload_and_uma_hostview(s);
    if test::finish(s, "phase35b_track1") != 0 { exit(1); }
}
