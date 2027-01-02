// Phase 35 / Stage 35B Live GTX 1050 Ti VRAM `GpuColCache` Benchmark:
//   1. 10,000,000-row Fused Filter + 64-bit Sum + Count (80 MB VRAM read -> target >= 60-85 GB/s!)
//   2. 10,000,000-row Fused Filter + 8-Group 64-bit GroupBy (120 MB VRAM read, 40 launch args > 32)
//   3. 4,194,304-elem Warp-32 (`warp_shfl_xor`) & SharedTile-256 Bitonic Comparator-Network Sorts
import gpu, gpu_hybrid;

fn main() {
    let ctx, ok = gpu::open(0);
    if !ok || gpu::backend(ctx) != gpu::Backend.Cuda {
        print("No live CUDA device available (backend != Cuda); exiting.\n");
        gpu::close(ctx);
        return;
    }
    print("=== Stage 35B VRAM GpuColCache Live GPU Benchmark (", gpu::device_name(0), ") ===\n");

    let N: i64 = 10000000;
    var grps: u32[>..] = [];
    var mets: f32[>..] = [];
    var vals: u32[>..] = [];
    grps.resize(N, 0);
    mets.resize(N, 0.0);
    vals.resize(N, 0);
    var cpu_sum: u64 = 0;
    var cpu_cnt: u64 = 0;
    for i in 0..N {
        let g = (i & 7) as! u32;
        let m: f32 = (i % 100);
        let v: u32 = ((i % 250) + 1) as! u32;
        grps[i] = g;
        mets[i] = m;
        vals[i] = v;
        if m > 50.0 { cpu_sum += v; cpu_cnt += 1; }
    }

    let cache, _, cok = gpu_hybrid::cache_upload(ctx, grps[..], mets[..], vals[..], 1);
    assert(cok);

    // 1. Fused Filter + Sum + Count (8 B/row = 80 MB scanned)
    let k_fsum, ok1 = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_fused_filter_sum_u32), "k_fused_filter_sum_u32");
    assert(ok1);
    let _, _, _ = gpu_hybrid::run_filter_sum_u32(ctx, k_fsum, cache, 50.0); // warmup
    var best_fsum: f32 = 1e9;
    var gs: u64 = 0;
    var gc: u64 = 0;
    for _ in 0..10 {
        let s, c, ms = gpu_hybrid::run_filter_sum_u32(ctx, k_fsum, cache, 50.0);
        gs = s; gc = c;
        if ms < best_fsum { best_fsum = ms; }
    }
    assert(gs == cpu_sum && gc == cpu_cnt);
    let bw_fsum = (N * 8) / ((best_fsum as f64) * 1e6);
    print("GPU_Fused_FilterSum_10M      : ", best_fsum, " ms  (", bw_fsum, " GB/s, ",
          N / ((best_fsum as f64) * 1e3), " M rows/s, hits=", gc, " EXACT)");
    gpu::unload(k_fsum);

    // 2. Fused 8-Group Filter + 64-bit GroupBy (12 B/row = 120 MB scanned, 40 launch args)
    let k_gb8, ok2 = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_fused_filter_groupby8_u32), "k_fused_filter_groupby8_u32");
    assert(ok2);
    let ds0, ok_ds0 = gpu::alloc<u64>(ctx, 256); let ds1, ok_ds1 = gpu::alloc<u64>(ctx, 256);
    let ds2, ok_ds2 = gpu::alloc<u64>(ctx, 256); let ds3, ok_ds3 = gpu::alloc<u64>(ctx, 256);
    let ds4, ok_ds4 = gpu::alloc<u64>(ctx, 256); let ds5, ok_ds5 = gpu::alloc<u64>(ctx, 256);
    let ds6, ok_ds6 = gpu::alloc<u64>(ctx, 256); let ds7, ok_ds7 = gpu::alloc<u64>(ctx, 256);
    let dc0, ok_dc0 = gpu::alloc<u32>(ctx, 256); let dc1, ok_dc1 = gpu::alloc<u32>(ctx, 256);
    let dc2, ok_dc2 = gpu::alloc<u32>(ctx, 256); let dc3, ok_dc3 = gpu::alloc<u32>(ctx, 256);
    let dc4, ok_dc4 = gpu::alloc<u32>(ctx, 256); let dc5, ok_dc5 = gpu::alloc<u32>(ctx, 256);
    let dc6, ok_dc6 = gpu::alloc<u32>(ctx, 256); let dc7, ok_dc7 = gpu::alloc<u32>(ctx, 256);
    assert(ok_ds0 && ok_ds1 && ok_ds2 && ok_ds3 && ok_ds4 && ok_ds5 && ok_ds6 && ok_ds7 &&
           ok_dc0 && ok_dc1 && ok_dc2 && ok_dc3 && ok_dc4 && ok_dc5 && ok_dc6 && ok_dc7);
    let gb_args: u64[40] = [
        gpu::arg_u32(N as! u32), gpu::arg_f32(50.0),
        cache.p_grp,    N as! u64,
        cache.p_metric, N as! u64,
        cache.p_val,    N as! u64,
        gpu::buf_ptr<u64>(ds0), 256, gpu::buf_ptr<u64>(ds1), 256,
        gpu::buf_ptr<u64>(ds2), 256, gpu::buf_ptr<u64>(ds3), 256,
        gpu::buf_ptr<u64>(ds4), 256, gpu::buf_ptr<u64>(ds5), 256,
        gpu::buf_ptr<u64>(ds6), 256, gpu::buf_ptr<u64>(ds7), 256,
        gpu::buf_ptr<u32>(dc0), 256, gpu::buf_ptr<u32>(dc1), 256,
        gpu::buf_ptr<u32>(dc2), 256, gpu::buf_ptr<u32>(dc3), 256,
        gpu::buf_ptr<u32>(dc4), 256, gpu::buf_ptr<u32>(dc5), 256,
        gpu::buf_ptr<u32>(dc6), 256, gpu::buf_ptr<u32>(dc7), 256,
    ];
    // Warmup dispatch before timing
    var gpw = gpu::begin_compute(ctx);
    gpu::dispatch(gpw, k_gb8, 256, 1, 1, 256, 1, 1, 0, gb_args[..]);
    let _, _ = gpu::end_compute(gpw);
    var best_gb8: f32 = 1e9;
    for _ in 0..10 {
        var gp = gpu::begin_compute(ctx);
        gpu::dispatch(gp, k_gb8, 256, 1, 1, 256, 1, 1, 0, gb_args[..]);
        let _, ms = gpu::end_compute(gp);
        if ms < best_gb8 { best_gb8 = ms; }
    }
    var hs64: u64[256] = [0; 256];
    var hc32: u32[256] = [0; 256];
    var gb_tot_s: u64 = 0;
    var gb_tot_c: u64 = 0;
    gpu::readback_u64s(ctx, ds0, hs64[..]); gpu::readback_u32s(ctx, dc0, hc32[..]);
    for i in 0..256 { gb_tot_s += hs64[i]; gb_tot_c += hc32[i]; }
    gpu::readback_u64s(ctx, ds1, hs64[..]); gpu::readback_u32s(ctx, dc1, hc32[..]);
    for i in 0..256 { gb_tot_s += hs64[i]; gb_tot_c += hc32[i]; }
    gpu::readback_u64s(ctx, ds2, hs64[..]); gpu::readback_u32s(ctx, dc2, hc32[..]);
    for i in 0..256 { gb_tot_s += hs64[i]; gb_tot_c += hc32[i]; }
    gpu::readback_u64s(ctx, ds3, hs64[..]); gpu::readback_u32s(ctx, dc3, hc32[..]);
    for i in 0..256 { gb_tot_s += hs64[i]; gb_tot_c += hc32[i]; }
    gpu::readback_u64s(ctx, ds4, hs64[..]); gpu::readback_u32s(ctx, dc4, hc32[..]);
    for i in 0..256 { gb_tot_s += hs64[i]; gb_tot_c += hc32[i]; }
    gpu::readback_u64s(ctx, ds5, hs64[..]); gpu::readback_u32s(ctx, dc5, hc32[..]);
    for i in 0..256 { gb_tot_s += hs64[i]; gb_tot_c += hc32[i]; }
    gpu::readback_u64s(ctx, ds6, hs64[..]); gpu::readback_u32s(ctx, dc6, hc32[..]);
    for i in 0..256 { gb_tot_s += hs64[i]; gb_tot_c += hc32[i]; }
    gpu::readback_u64s(ctx, ds7, hs64[..]); gpu::readback_u32s(ctx, dc7, hc32[..]);
    for i in 0..256 { gb_tot_s += hs64[i]; gb_tot_c += hc32[i]; }
    assert(gb_tot_s == cpu_sum && gb_tot_c == cpu_cnt);
    let bw_gb8 = (N * 12) / ((best_gb8 as f64) * 1e6);
    print("GPU_Fused_FilterGroupBy8_10M : ", best_gb8, " ms  (", bw_gb8, " GB/s, ",
          N / ((best_gb8 as f64) * 1e3), " M rows/s, 40 args EXACT)");
    gpu::free<u64>(ds0); gpu::free<u64>(ds1); gpu::free<u64>(ds2); gpu::free<u64>(ds3);
    gpu::free<u64>(ds4); gpu::free<u64>(ds5); gpu::free<u64>(ds6); gpu::free<u64>(ds7);
    gpu::free<u32>(dc0); gpu::free<u32>(dc1); gpu::free<u32>(dc2); gpu::free<u32>(dc3);
    gpu::free<u32>(dc4); gpu::free<u32>(dc5); gpu::free<u32>(dc6); gpu::free<u32>(dc7);
    gpu::unload(k_gb8);

    // 3. Warp-32 (`warp_shfl_xor`) & SharedTile-256 Bitonic Sort over 4,194,304 u32 (16 MB in + 16 MB out = 32 MB)
    let SN: i64 = 4194304;
    let d_s_out, ok_sout = gpu::alloc<u32>(ctx, SN);
    let k_ws, ok_ws = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_warp_sort32_u32), "k_warp_sort32_u32");
    let k_ts, ok_ts = gpu::load_ptx(ctx, gpu_ptx(gpu_hybrid::k_tile_sort256_u32), "k_tile_sort256_u32");
    assert(ok_sout && ok_ws && ok_ts);
    let sargs: u64[5] = [gpu::arg_u32(SN as! u32), cache.p_val, SN as! u64, gpu::buf_ptr<u32>(d_s_out), SN as! u64];
    var best_ws: f32 = 1e9;
    var best_ts: f32 = 1e9;
    var chk256: u32[256] = [0; 256];
    for iter in 0..8 {
        var wp = gpu::begin_compute(ctx);
        gpu::dispatch(wp, k_ws, gpu::grid_1d(SN as! u32, 256), 1, 1, 256, 1, 1, 0, sargs[..]);
        let _, wms = gpu::end_compute(wp);
        if wms < best_ws { best_ws = wms; }
        if iter == 0 {
            gpu::readback_u32s(ctx, d_s_out, chk256[..]);
            for w in 0..8 {
                for j in 1..32 { assert(chk256[w * 32 + j - 1] <= chk256[w * 32 + j]); }
            }
        }
        var tp = gpu::begin_compute(ctx);
        gpu::dispatch(tp, k_ts, gpu::grid_1d(SN as! u32, 256), 1, 1, 256, 1, 1, 0, sargs[..]);
        let _, tms = gpu::end_compute(tp);
        if tms < best_ts { best_ts = tms; }
        if iter == 0 {
            gpu::readback_u32s(ctx, d_s_out, chk256[..]);
            for j in 1..256 { assert(chk256[j - 1] <= chk256[j]); }
        }
    }
    print("GPU_WarpSort32_4M (shfl_xor) : ", best_ws, " ms  (", (SN * 8) / ((best_ws as f64) * 1e6), " GB/s, ",
          SN / ((best_ws as f64) * 1e3), " M elem/s EXACT)");
    print("GPU_TileSort256_4M (SMEM)    : ", best_ts, " ms  (", (SN * 8) / ((best_ts as f64) * 1e6), " GB/s, ",
          SN / ((best_ts as f64) * 1e3), " M elem/s EXACT)");
    gpu::free<u32>(d_s_out);
    gpu::unload(k_ws);
    gpu::unload(k_ts);

    // 4. Stage 54B: 4x-Compressed Warp-Aligned Bitpacked (`bw=8`) & FastLanesDict `u8` Upload (10 MB vs 40 MB PCIe!)
    var wp_in: u32[>..] = [];
    assert(gpu_hybrid::pack_warp_aligned_u32(vals[..], 8, wp_in));
    let k_wp, ok_wp = gpu_hybrid::load_warp_bitpacked_filter_sum_kernel(ctx);
    assert(ok_wp);
    let _, _, _, _ = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, wp_in[..], N, 8, 128);
    var best_wp: f64 = 1e9;
    var wp_s: u64 = 0; var wp_h: u64 = 0;
    for _ in 0..5 {
        let s, h, ms, ok = gpu_hybrid::stream_warp_bitpacked_filter_sum_u32_with_kernel(ctx, k_wp, wp_in[..], N, 8, 128);
        assert(ok);
        wp_s = s; wp_h = h;
        if ms < best_wp { best_wp = ms; }
    }
    let exp_wp_s, exp_wp_h, ok_cwp = gpu_hybrid::cpu_warp_bitpacked_filter_sum_u32(wp_in[..], N, 8, 128);
    assert(ok_cwp && wp_s == exp_wp_s && wp_h == exp_wp_h);
    print("GPU_WarpBitpack8_10M (4x cut): ", best_wp, " ms  (hits=", wp_h, " EXACT, ", wp_in.len * 4 / 1048576, " MiB PCIe)");
    gpu::unload(k_wp);

    var codes8: u8[>..] = [];
    codes8.resize(N, 0);
    for i in 0..N { codes8[i] = (vals[i] & 255) as! u8; }
    var d_mask: u32[8] = [0; 8];
    var d_vals: u32[256] = [0; 256];
    for c in 0..256 {
        d_vals[c] = c as! u32;
        if c >= 128 { d_mask[c >> 5] |= (1 as u32) << ((c & 31) as! u32); }
    }
    var fl_pk: u32[>..] = [];
    gpu_hybrid::pack_u8_codes_to_u32(codes8[..], fl_pk);
    let k_fl, ok_fl = gpu_hybrid::load_fastlanes_dict_u8_kernel(ctx);
    assert(ok_fl);
    let _, _, _, _ = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..], N, d_mask[..], d_vals[..]);
    var best_fl: f64 = 1e9;
    var fl_s: u64 = 0; var fl_h: u64 = 0;
    for _ in 0..5 {
        let s, h, ms, ok = gpu_hybrid::stream_fastlanes_dict_u8_filter_sum_with_kernel(ctx, k_fl, fl_pk[..], N, d_mask[..], d_vals[..]);
        assert(ok);
        fl_s = s; fl_h = h;
        if ms < best_fl { best_fl = ms; }
    }
    let exp_fl_s, exp_fl_h, ok_cfl = gpu_hybrid::cpu_fastlanes_dict_u8_filter_sum(fl_pk[..], N, d_mask[..], d_vals[..]);
    assert(ok_cfl && fl_s == exp_fl_s && fl_h == exp_fl_h);
    print("GPU_FastLanesDict8_10M (4x)  : ", best_fl, " ms  (hits=", fl_h, " EXACT, ", fl_pk.len * 4 / 1048576, " MiB PCIe)");
    gpu::unload(k_fl);

    gpu_hybrid::cache_free(cache);
    gpu::close(ctx);
}
