// Track 37C-Perf-3 Verification Suite:
//   1. `vsimd::fma_f32x8` & `fma_f64x4` (`<= 1 ULP` parity + `goose asm` `vfmadd*` check)
//   2. 5 bit-exact `i16x16`/`u16x16` widening & dot intrinsics (`add_i16x16`, `cvtepi8_i16x16`,
//      `madd_i16`, `maddubs_u8_i8`, `sign_i8x32`) + native `i16x16`/`u16x16` vector ops +
//      verified T-MAC/RaBitQ 4-bit nibble-LUT GEMV + `goose asm` instruction verification
//   3. Portable `gpu_hybrid` prior table (`default_config_for`) + persistent `HybridState` EWMA
//   4. `GforkRecords`: 16-way SIMD SwissTable `I64Idx`/`StrIdx` + AMAC `mget` + fused AVX2
//      `filter_score_soa` == `gpu_hybrid::filter_score_topk_gpu` over `SharedPage` -> `GpuSharedRo`
//   5. `GforkColumns` + `parquet_par`: 512 B stack `u64[64]` dict-bitmask filter, direct dict-code
//      GroupBy, branchless FMA `filter_score_agg_f32`/`f64`, fused `parquet_par::filter_groupby_u32_chunks`,
//      & GPU `dict_mask_filter_gpu` / `quant_scan_i8x4_gpu` differential parity
//   6. `GforkKV`: 3-stage AMAC `kv_mget_indices`, zero-copy `kv_scan_range_filter_agg`, &
//      split-32-bit `kv_export_hash_snap32` -> `hash_probe_bulk_gpu` -> `kv_verify_gpu_mget` parity
import std, os, fs, proc, math, sim, test, regex, vsimd, gpu, gpu_hybrid, gfork_records, gfork_columns, parquet, parquet_par, storage_sim, gfork_core, gfork_kv;

fn detect_goose_exe(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if TARGET_OS != "windows" && file_exists("build/goose") { out.append("build/goose"); return; }
    out.append("goose");
}

// ---- 1. SIMD FMA (`<= 1 ULP`) & 5 Bit-Exact Integer Widening/Dot Intrinsics ----
simd fn simd_fma_f32_eval(a: vsimd::f32x8, b: vsimd::f32x8, c: vsimd::f32x8) -> vsimd::f32x8 {
    return vsimd::fma_f32x8(a, b, c);
}
simd fn simd_fma_f64_eval(a: vsimd::f64x4, b: vsimd::f64x4, c: vsimd::f64x4) -> vsimd::f64x4 {
    return vsimd::fma_f64x4(a, b, c);
}
simd fn simd_add_i16_eval(a: vsimd::i16x16, b: vsimd::i16x16) -> vsimd::i16x16 {
    return vsimd::add_i16x16(a, b);
}
simd fn simd_cvtepi8_eval(a: vsimd::u8x16) -> vsimd::i16x16 {
    return vsimd::cvtepi8_i16x16(a);
}
simd fn simd_madd_i16_eval(a: vsimd::i16x16, b: vsimd::i16x16) -> vsimd::u32x8 {
    return vsimd::madd_i16(a, b);
}
simd fn simd_maddubs_eval(a: vsimd::u8x32, b: vsimd::u8x32) -> vsimd::i16x16 {
    return vsimd::maddubs_u8_i8(a, b);
}
simd fn simd_sign_i8_eval(a: vsimd::u8x32, b: vsimd::u8x32) -> vsimd::u8x32 {
    return vsimd::sign_i8x32(a, b);
}

// Verified T-MAC / RaBitQ 4-bit nibble-LUT GEMV inner kernel using `pshufb` + `cvtepi8_i16x16` + `add_i16x16`.
simd fn tmac_nibble_lut_dot(lut16: vsimd::u8x16, nibbles: const u8[:]) -> i32 {
    let lut32 = vsimd::broadcast16_u8x32(lut16);
    let mask_lo = vsimd::splat_u8x32(0x0F);
    var acc = vsimd::splat_i16x16(0);
    var i: i64 = 0;
    while i + 32 <= nibbles.len {
        let raw = vsimd::load_u8x32(nibbles, i);
        let lo = vsimd::pshufb_u8x32(lut32, raw & mask_lo);
        let hi = vsimd::pshufb_u8x32(lut32, vsimd::shr4_u8x32(raw));
        var lo_a = vsimd::u8x16 { v: [0; 16] };
        var lo_b = vsimd::u8x16 { v: [0; 16] };
        var hi_a = vsimd::u8x16 { v: [0; 16] };
        var hi_b = vsimd::u8x16 { v: [0; 16] };
        for k in 0..16 {
            lo_a.v[k] = lo.v[k];
            lo_b.v[k] = lo.v[16 + k];
            hi_a.v[k] = hi.v[k];
            hi_b.v[k] = hi.v[16 + k];
        }
        acc = vsimd::add_i16x16(acc, vsimd::cvtepi8_i16x16(lo_a));
        acc = vsimd::add_i16x16(acc, vsimd::cvtepi8_i16x16(lo_b));
        acc = vsimd::add_i16x16(acc, vsimd::cvtepi8_i16x16(hi_a));
        acc = vsimd::add_i16x16(acc, vsimd::cvtepi8_i16x16(hi_b));
        i += 32;
    }
    return vsimd::hsum_i16x16(acc);
}

fn ulp_diff_f32(a: f32, b: f32) -> u64 {
    let ua: u32 = float_text::f32_to_bits(a);
    let ub: u32 = float_text::f32_to_bits(b);
    let sign: u32 = 0x80000000;
    let oa: u64 = if (ua & sign) != 0 { sign - (ua & ~sign) } else { ua | sign };
    let ob: u64 = if (ub & sign) != 0 { sign - (ub & ~sign) } else { ub | sign };
    return if oa >= ob { oa - ob } else { ob - oa };
}

fn ulp_diff_f64(a: f64, b: f64) -> u64 {
    let ua = float_text::f64_to_bits(a);
    let ub = float_text::f64_to_bits(b);
    let sign: u64 = 0x8000000000000000;
    let oa = if (ua & sign) != 0 { sign - (ua & ~sign) } else { ua | sign };
    let ob = if (ub & sign) != 0 { sign - (ub & ~sign) } else { ub | sign };
    return if oa >= ob { oa - ob } else { ob - oa };
}

simd fn simd_mul_add_f32_ref(a: vsimd::f32x8, b: vsimd::f32x8, c: vsimd::f32x8) -> vsimd::f32x8 {
    var o = vsimd::f32x8 { v: [0.0; 8] };
    for i in 0..8 { o.v[i] = mul_add(a.v[i], b.v[i], c.v[i]); }
    return o;
}
simd fn simd_mul_add_f64_ref(a: vsimd::f64x4, b: vsimd::f64x4, c: vsimd::f64x4) -> vsimd::f64x4 {
    var o = vsimd::f64x4 { v: [0.0; 4] };
    for i in 0..4 { o.v[i] = mul_add(a.v[i], b.v[i], c.v[i]); }
    return o;
}

fn test_simd_fma_and_i16_intrinsics(r: test::Suite&) {
    // 1a. FMA f32x8 & f64x4 parity (portable across GCC/Clang/MSVC):
    //   - <= 1 ULP against `mul_add` & `a*b+c` (`fma_*_ref`) on non-cancelling same-sign inputs,
    //   - <= 1 ULP of `|a*b| + |c|` across arbitrary cancelling signs!
    var f32_ok = true;
    var f64_ok = true;
    for step in 0..32 {
        var a32 = vsimd::f32x8 { v: [0.0; 8] };
        var b32 = vsimd::f32x8 { v: [0.0; 8] };
        var c32 = vsimd::f32x8 { v: [0.0; 8] };
        for j in 0..8 {
            let k = step * 8 + j;
            a32.v[j] = ((k % 37) - 18) * 0.375 + 0.123456;
            b32.v[j] = ((k % 29) - 14) * 0.625 - 0.098765;
            c32.v[j] = ((k % 41) - 20) * 1.125 + 0.54321;
        }
        let got32 = simd_fma_f32_eval(a32, b32, c32);
        let ma32 = simd_mul_add_f32_ref(a32, b32, c32);
        let ref32 = vsimd::fma_f32x8_ref(a32, b32, c32);
        for j in 0..8 {
            let prod = a32.v[j] * b32.v[j];
            let scale = abs(prod) + abs(c32.v[j]) + 1.0;
            if abs(got32.v[j] - ma32.v[j]) > scale * 1.2e-7 { f32_ok = false; }
            if abs(got32.v[j] - ref32.v[j]) > scale * 1.2e-7 { f32_ok = false; }
            if (prod >= 0.0 && c32.v[j] >= 0.0) || (prod <= 0.0 && c32.v[j] <= 0.0) {
                if ulp_diff_f32(got32.v[j], ref32.v[j]) > 1 { f32_ok = false; }
                if ulp_diff_f32(got32.v[j], ma32.v[j]) > 1 { f32_ok = false; }
            }
        }
        var a64 = vsimd::f64x4 { v: [0.0; 4] };
        var b64 = vsimd::f64x4 { v: [0.0; 4] };
        var c64 = vsimd::f64x4 { v: [0.0; 4] };
        for j in 0..4 {
            let k = step * 4 + j;
            a64.v[j] = ((k % 31) - 15) * 1.3333333333 + 0.1428571428;
            b64.v[j] = ((k % 23) - 11) * 0.7777777777 - 0.3141592653;
            c64.v[j] = ((k % 19) - 9) * 2.7182818284;
        }
        let got64 = simd_fma_f64_eval(a64, b64, c64);
        let ma64 = simd_mul_add_f64_ref(a64, b64, c64);
        let ref64 = vsimd::fma_f64x4_ref(a64, b64, c64);
        for j in 0..4 {
            let prod = a64.v[j] * b64.v[j];
            let scale = abs(prod) + abs(c64.v[j]) + 1.0;
            if abs(got64.v[j] - ma64.v[j]) > scale * 2.5e-16 { f64_ok = false; }
            if abs(got64.v[j] - ref64.v[j]) > scale * 2.5e-16 { f64_ok = false; }
            if (prod >= 0.0 && c64.v[j] >= 0.0) || (prod <= 0.0 && c64.v[j] <= 0.0) {
                if ulp_diff_f64(got64.v[j], ref64.v[j]) > 1 { f64_ok = false; }
                if ulp_diff_f64(got64.v[j], ma64.v[j]) > 1 { f64_ok = false; }
            }
        }
    }
    test::check(r, "vsimd_fma_f32x8_f64x4_1ulp_parity", f32_ok && f64_ok,
                str("f32_ok=", f32_ok, " f64_ok=", f64_ok));

    // 1b. All 5 bit-exact i16x16/u16x16/i8x32 widening & dot intrinsics + adversarial edges!
    var i16a = vsimd::i16x16 { v: [-32768, 32767, -1, 1, 12345, -12345, 0, 32767, -32768, -32768, 20000, -20000, 7, -8, 100, -100] };
    var i16b = vsimd::i16x16 { v: [-32768, 1, -1, 32767, 25000, -25000, 0, -32768, -32768, -32768, 20000, -20000, -7, 8, -100, 100] };
    let add_got = simd_add_i16_eval(i16a, i16b);
    let add_ref = vsimd::add_i16x16_ref(i16a, i16b);
    let madd_got = simd_madd_i16_eval(i16a, i16b);
    let madd_ref = vsimd::madd_i16_ref(i16a, i16b);

    // Native GS_VEC i16x16 / u16x16 operators (+, -, *, ^, ~).
    let u16a = vsimd::u16x16 { v: [65535, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] };
    let u16b = vsimd::u16x16 { v: [2, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150] };
    let u16_sum = u16a + u16b;
    let u16_not = ~u16a;
    let vec_op_ok = u16_sum.v[0] == 1 && u16_sum.v[1] == 11 && u16_not.v[0] == 0;

    var raw16 = vsimd::u8x16 { v: [0, 1, 127, 128, 255, 200, 50, 129, 254, 10, 20, 30, 190, 210, 220, 240] };
    let cvt_got = simd_cvtepi8_eval(raw16);
    let cvt_ref = vsimd::cvtepi8_i16x16_ref(raw16);

    // Adversarial `maddubs_u8_i8`: max +sat (255*127*2 -> 32767) & min -sat (255*(-128)*2 -> -32768)!
    var ua32 = vsimd::u8x32 { v: [0; 32] };
    var ib32 = vsimd::u8x32 { v: [0; 32] };
    ua32.v[0] = 255; ua32.v[1] = 255; ib32.v[0] = 127; ib32.v[1] = 127;
    ua32.v[2] = 255; ua32.v[3] = 255; ib32.v[2] = 128; ib32.v[3] = 128; // -128 * 255 * 2 -> -32768
    for i in 4..32 {
        ua32.v[i] = ((i * 37) & 255) as! u8;
        ib32.v[i] = ((i * 53 + 11) & 255) as! u8;
    }
    let mub_got = simd_maddubs_eval(ua32, ib32);
    let mub_ref = vsimd::maddubs_u8_i8_ref(ua32, ib32);

    // Adversarial `sign_i8x32`: -(-128) wraps to -128 (0x80), b==0 -> 0, b>0 -> a!
    var sa32 = vsimd::u8x32 { v: [128, 128, 128, 127, 1, 255, 42, 0, 10, 20, 30, 40, 50, 60, 70, 80,
                                  128, 129, 130, 200, 250, 255, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10] };
    var sb32 = vsimd::u8x32 { v: [255, 0, 1, 128, 255, 255, 0, 255, 1, 255, 0, 127, 128, 254, 0, 5,
                                  128, 255, 0, 1, 255, 128, 0, 1, 255, 0, 1, 255, 128, 127, 0, 255] };
    let sgn_got = simd_sign_i8_eval(sa32, sb32);
    let sgn_ref = vsimd::sign_i8x32_ref(sa32, sb32);

    var int5_ok = vec_op_ok && mub_got.v[0] == 32767 && mub_got.v[1] == -32768 &&
                  sgn_got.v[0] == 128 && sgn_got.v[1] == 0 && sgn_got.v[2] == 128;
    for i in 0..16 {
        if add_got.v[i] != add_ref.v[i] || cvt_got.v[i] != cvt_ref.v[i] || mub_got.v[i] != mub_ref.v[i] {
            int5_ok = false;
        }
    }
    for i in 0..8 {
        if madd_got.v[i] != madd_ref.v[i] { int5_ok = false; }
    }
    for i in 0..32 {
        if sgn_got.v[i] != sgn_ref.v[i] { int5_ok = false; }
    }
    test::check(r, "vsimd_5_i16_u16_i8_intrinsics_bit_exact", int5_ok, "integer SIMD parity mismatch");

    // 1c. Verified T-MAC / RaBitQ 4-bit nibble-LUT GEMV micro-kernel parity!
    var lut16 = vsimd::u8x16 { v: [0; 16] };
    for idx in 0..16 {
        let signed_val: i8 = ((idx * 13) - 96) as! i8;
        lut16.v[idx] = signed_val as! u8;
    }
    var nibs: u8[128] = [0; 128];
    var ref_dot: i32 = 0;
    for i in 0..128 {
        nibs[i] = ((i * 73 + 19) & 255) as! u8;
        let lo = (nibs[i] & 15) as i64;
        let hi = (nibs[i] >> 4) as i64;
        ref_dot += (lut16.v[lo] as! i8);
        ref_dot += (lut16.v[hi] as! i8);
    }
    let got_dot = tmac_nibble_lut_dot(lut16, nibs[..]);
    test::check(r, "vsimd_tmac_4bit_nibble_lut_gemv_exact", got_dot == ref_dot,
                str("got=", got_dot, " ref=", ref_dot));

    // 1d. `goose asm` hardware instruction verification (`vfmadd*` & `vpshufb`/`vpmadd*`/`vpsignb`).
    var exe: u8[>..] = [];
    detect_goose_exe(exe);
    let wdir_s = str(".work/perf3_asm_", clock_ns());
    let wdir: const u8[:] = wdir_s[..];
    let _ = fs::make_dirs(wdir);
    defer { let _ = fs::remove_tree(wdir); };
    var p_asm: u8[>..] = [];
    fs::join(p_asm, wdir, "asm_chk.goose");
    assert(write_file(p_asm[..], """
import std, vsimd;
simd fn check_fma_and_i16(a: vsimd::f32x8, b: vsimd::f32x8, c: vsimd::f32x8,
                          x: vsimd::u8x32, y: vsimd::u8x32) -> f32, i32 {
    let f = vsimd::fma_f32x8(a, b, c);
    let s = vsimd::sign_i8x32(x, y);
    let m = vsimd::maddubs_u8_i8(x, s);
    return vsimd::hsum_f32x8(f), vsimd::hsum_i16x16(m);
}
fn main() {
    let a = vsimd::splat_f32x8(1.5);
    let b = vsimd::splat_f32x8(2.0);
    let c = vsimd::splat_f32x8(0.5);
    let x = vsimd::splat_u8x32(3);
    let y = vsimd::splat_u8x32(255);
    let rf, ri = check_fma_and_i16(a, b, c, x, y);
    print(rf, " ", ri);
}
"""));
    let exe_c: const u8[:] = exe[..];
    let p_c: const u8[:] = p_asm[..];
    var ao: u8[>..] = []; var ae: u8[>..] = [];
    let arc = proc::run_args([exe_c, "asm", p_c, "check_fma_and_i16"], ao, ae);
    let has_fma = find_bytes(ao[..], "vfmadd") >= 0;
    let has_maddub = find_bytes(ao[..], "vpmaddubsw") >= 0;
    let has_sign = find_bytes(ao[..], "vpsignb") >= 0;
    test::check(r, "goose_asm_emits_vfmadd_vpmaddubsw_vpsignb",
                arc == 0 && has_fma && has_maddub && has_sign,
                str("rc=", arc, " fma=", has_fma, " maddub=", has_maddub, " sign=", has_sign, " err=", ae[..]));
}

// ---- 2. Portable `gpu_hybrid` Prior Table & Persistent `HybridState` ----
fn test_gpu_hybrid_priors_and_state(r: test::Suite&) {
    let c_scan_uma_res = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.Scan, gpu::MemoryTier.UnifiedCoherent, gpu_hybrid::Residency.Resident);
    let c_scan_uma_cold = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.Scan, gpu::MemoryTier.UnifiedCoherent, gpu_hybrid::Residency.ColdUpload);
    let c_scan_disc_cold = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.Scan, gpu::MemoryTier.Discrete, gpu_hybrid::Residency.ColdUpload);
    let c_fma_uma_res = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.FmaScore, gpu::MemoryTier.UnifiedCoherent, gpu_hybrid::Residency.Resident);
    let priors_ok = c_fma_uma_res.min_gpu_morsels_uma <= c_scan_uma_res.min_gpu_morsels_uma &&
                    c_scan_uma_res.min_gpu_morsels_uma <= c_scan_uma_cold.min_gpu_morsels_uma &&
                    c_scan_uma_res.min_gpu_morsels_disc <= c_scan_disc_cold.min_gpu_morsels_disc;
    test::check(r, "gpu_hybrid_portable_prior_table_monotonic", priors_ok, "prior ordering failed");

    // Verify persistent `HybridState` accumulates across calls on CpuEmu (zero per-call reset!).
    let ctx, cok = gpu::open_backend(0, gpu::Backend.CpuEmu);
    assert(cok);
    let kern, _ = gpu_hybrid::load_filter_sum_kernel(ctx);
    var vals: u32[>..] = [];
    for i in 0..8192 { vals.push((i % 500) as! u32); }
    var st = gpu_hybrid::HybridState {};
    let cfg = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.Scan, gpu::memory_tier(ctx), gpu_hybrid::Residency.ColdUpload);
    let r1 = gpu_hybrid::filter_sum_u32_stateful(ctx, kern, vals[..], 250, cfg, st);
    let r2 = gpu_hybrid::filter_sum_u32_stateful(ctx, kern, vals[..], 250, cfg, st);
    gpu::unload(kern);
    gpu::close(ctx);
    test::check(r, "gpu_hybrid_persistent_state_carries_across_calls",
                st.calls == 2 && r1.sum == r2.sum && r1.hits == r2.hits && r1.hits > 0,
                str("calls=", st.calls, " sum=", r1.sum, " hits=", r1.hits));
}

// ---- 3. `GforkRecords` SwissTable + AMAC `mget` + Fused `filter_score_soa` (CPU + GPU) ----
fn test_gfork_records_perf3(r: test::Suite&) {
    // 3a. 16-way SIMD SwissTable `I64Idx` + AMAC `i64_idx_mget`.
    var iidx = gfork_records::I64Idx {};
    for i in 0..400 { gfork_records::i64_idx_put(iidx, (i * 17) - 2000, i as! i32); }
    for i in 0..100 { assert(gfork_records::i64_idx_del(iidx, (i * 17) - 2000)); }
    var qk: i64[>..] = [];
    for i in 0..420 { qk.push((i * 17) - 2000); }
    var got_i: i32[>..] = [];
    gfork_records::i64_idx_mget(iidx, qk[..], got_i);
    var i_ok = iidx.count == 300 && got_i.len == 420;
    for i in 0..420 {
        let exp: i32 = if i >= 100 && i < 400 { i as! i32 } else { gfork_records::IDX_EMPTY };
        if got_i[i] != exp || gfork_records::i64_idx_get(iidx, qk[i]) != exp { i_ok = false; break; }
    }
    test::check(r, "records_i64_swisstable_and_amac_mget", i_ok, str("count=", iidx.count));

    // 3b. 16-way SIMD SwissTable `StrIdx` + 2-hop AMAC `str_idx_mget`.
    var arena = gfork_records::VarArena {};
    var sidx = gfork_records::StrIdx {};
    var qbuf: u8[>..] = [];
    var qoffs: i64[>..] = [];
    var qlens: i64[>..] = [];
    for i in 0..320 {
        let qo = qbuf.len;
        format(qbuf, "rec:key:", i);
        let ql = qbuf.len - qo;
        qoffs.push(qo);
        qlens.push(ql);
        if i < 300 {
            let h = gfork_records::arena_put(arena, qbuf[qo..qo + ql]);
            gfork_records::str_idx_put(sidx, arena, h, i as! i32);
        }
    }
    for i in 0..60 {
        assert(gfork_records::str_idx_del(sidx, arena, qbuf[qoffs[i]..qoffs[i] + qlens[i]]));
    }
    var got_s: i32[>..] = [];
    gfork_records::str_idx_mget(sidx, arena, qbuf[..], qoffs[..], qlens[..], got_s);
    var s_ok = sidx.count == 240 && got_s.len == 320;
    for i in 0..320 {
        let exp: i32 = if i >= 60 && i < 300 { i as! i32 } else { gfork_records::IDX_EMPTY };
        let k = qbuf[qoffs[i]..qoffs[i] + qlens[i]];
        if got_s[i] != exp || gfork_records::str_idx_get(sidx, arena, k) != exp { s_ok = false; break; }
    }
    test::check(r, "records_str_swisstable_and_amac_mget", s_ok, str("count=", sidx.count));

    // 3c. Single-pass fused AVX2 `filter_score_soa` == GPU `filter_score_topk_gpu` over `SharedPage` -> `GpuSharedRo`!
    let n: i64 = 4096;
    var f0: f32[>..] = []; var f1: f32[>..] = []; var f2: f32[>..] = [];
    var tags: u8[>..] = [];
    var ptags: u32[>..] = [];
    ptags.resize((n + 3) / 4, 0);
    for i in 0..n {
        let tg = (i % 5) as! u8;
        tags.push(tg);
        ptags[i >> 2] |= (tg as u32) << (((i & 3) * 8) as! u32);
        f0.push(((i * 37) % 1000) * 0.1);
        f1.push(((i * 53) % 700) * 0.05);
        f2.push(((i * 19) % 400) * 0.02);
    }
    var cpu_rows: i64[>..] = []; var cpu_sc: f32[>..] = [];
    gfork_records::filter_score_soa(f0[..], f1[..], f2[..], tags[..], 2, 50.0, 1.5, 2.0, 0.5, 1.0, 16, cpu_rows, cpu_sc);

    // Freeze into `SharedPage` -> `GpuSharedRo` and test both CpuEmu + real GPU (if available)!
    let pg0, ok0 = page_alloc<f32>(n); assert(ok0); page_write_slice<f32>(pg0, 0, f0[..]);
    let sp0, fok0 = freeze_shared<f32>(pg0); assert(fok0);
    let pg1, ok1 = page_alloc<f32>(n); assert(ok1); page_write_slice<f32>(pg1, 0, f1[..]);
    let sp1, fok1 = freeze_shared<f32>(pg1); assert(fok1);
    let pg2, ok2 = page_alloc<f32>(n); assert(ok2); page_write_slice<f32>(pg2, 0, f2[..]);
    let sp2, fok2 = freeze_shared<f32>(pg2); assert(fok2);
    let pgt, okt = page_alloc<u32>(ptags.len); assert(okt); page_write_slice<u32>(pgt, 0, ptags[..]);
    let spt, fokt = freeze_shared<u32>(pgt); assert(fokt);

    let ctx, ctx_ok = gpu::open(0); // Auto-selects real CUDA/Vulkan GPU if present, else CpuEmu!
    assert(ctx_ok);
    let ro0, rok0 = gpu::share_ro<f32>(ctx, sp0); assert(rok0);
    let ro1, rok1 = gpu::share_ro<f32>(ctx, sp1); assert(rok1);
    let ro2, rok2 = gpu::share_ro<f32>(ctx, sp2); assert(rok2);
    let rot, rokt = gpu::share_ro<u32>(ctx, spt); assert(rokt);
    var cfg = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.FmaScore, gpu::memory_tier(ctx), gpu_hybrid::Residency.Resident);
    cfg.force_hybrid = true;
    var st = gpu_hybrid::HybridState {};
    var gpu_rows: i64[>..] = []; var gpu_sc: f32[>..] = [];
    let _ = gpu_hybrid::filter_score_topk_gpu(ctx, ro0, ro1, ro2, rot, f0[..], f1[..], f2[..], ptags[..],
                                              2, 50.0, 1.5, 2.0, 0.5, 1.0, 16, cfg, st, gpu_rows, gpu_sc);
    gpu::unshare_ro<f32>(ro0); gpu::unshare_ro<f32>(ro1); gpu::unshare_ro<f32>(ro2); gpu::unshare_ro<u32>(rot);
    gpu::close(ctx);
    shared_release<f32>(sp0); shared_release<f32>(sp1); shared_release<f32>(sp2); shared_release<u32>(spt);

    var sc_ok = cpu_rows.len == 16 && gpu_rows.len == 16;
    for i in 0..min(cpu_rows.len, gpu_rows.len) {
        if cpu_rows[i] != gpu_rows[i] || abs(cpu_sc[i] - gpu_sc[i]) > 1e-3 { sc_ok = false; break; }
    }
    test::check(r, "records_filter_score_soa_avx2_vs_gpu_shared_ro_parity", sc_ok,
                str("cpu=", cpu_rows.len, " gpu=", gpu_rows.len));
}

// ---- 4. `GforkColumns` + `parquet_par` Compressed-Domain, FMA & GPU Parity ----
fn test_gfork_columns_and_parquet_perf3(r: test::Suite&) {
    // 4a. 512 B stack `u64[64]` dict-bitmask filter (single-hit AVX2, <=64 mask, and >64 200-dict mask) + direct dict GroupBy.
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "tag", gfork_columns::ColType.Str, false);
    gfork_columns::table_add_col(tbl, "met", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(tbl, "val", gfork_columns::ColType.F64, false);
    var pool_buf: u8[>..] = [];
    var s_offs: i64[>..] = [];
    var s_lens: i64[>..] = [];
    for d in 0..200 {
        let o = pool_buf.len;
        format(pool_buf, if d == 137 { "needle_only_one" } else if (d % 10) == 0 { "match_dec_" } else { "other_str_" }, d);
        s_offs.push(o);
        s_lens.push(pool_buf.len - o);
    }
    var strs: (const u8[:])[>..] = [];
    var mets: f32[>..] = [];
    var vals: f64[>..] = [];
    for i in 0..1000 {
        let d = i % 200;
        strs.push(pool_buf[s_offs[d]..s_offs[d] + s_lens[d]]);
        mets.push((i % 100) * 1.0);
        vals.push((i % 50) + 1.0);
    }
    gfork_columns::push_rg_header(tbl, 1000);
    gfork_columns::append_str_chunk(tbl, strs[..], [], false);
    gfork_columns::append_f32_chunk(tbl, mets[..]);
    gfork_columns::append_f64_chunk(tbl, vals[..]);

    let c_str = gfork_columns::chunk_at(tbl, 0, 0);
    let c_met = gfork_columns::chunk_at(tbl, 0, 1);
    let c_val = gfork_columns::chunk_at(tbl, 0, 2);
    let m1 = gfork_columns::filter_str_contains(tbl, c_str, "needle_only_one");
    let m20 = gfork_columns::filter_str_contains(tbl, c_str, "match_dec_");
    let re = regex::compile("^match_dec_[0-9]+$");
    let mre = gfork_columns::filter_str_regex(tbl, c_str, re);
    test::check(r, "columns_dict_bitmask_512b_single_and_multi_200",
                c_str.codec == gfork_columns::Codec.Dict && c_str.dict_count == 200 &&
                gfork_columns::sel_count(m1) == 5 &&
                gfork_columns::sel_count(m20) == 100 &&
                gfork_columns::sel_count(mre) == 100,
                str("d=", c_str.dict_count, " c1=", gfork_columns::sel_count(m1),
                    " c20=", gfork_columns::sel_count(m20), " cre=", gfork_columns::sel_count(mre)));

    // Direct dict-code GroupBy (0 string decompression!).
    var d_sums: f64[>..] = []; var d_cnts: i64[>..] = [];
    let ok_dgb = gfork_columns::filter_dict_groupby_f64(tbl, c_str, c_val, c_met, 50.0, d_sums, d_cnts);
    var ref_cnt_sum: i64 = 0;
    var ref_val_sum: f64 = 0.0;
    for i in 0..1000 {
        if mets[i] > 50.0 { ref_cnt_sum += 1; ref_val_sum += vals[i]; }
    }
    var got_cnt_sum: i64 = 0;
    var got_val_sum: f64 = 0.0;
    for d in 0..d_cnts.len { got_cnt_sum += d_cnts[d]; got_val_sum += d_sums[d]; }
    test::check(r, "columns_direct_dict_code_groupby_exact",
                ok_dgb && got_cnt_sum == ref_cnt_sum && abs(got_val_sum - ref_val_sum) < 1e-6,
                str("cnt=", got_cnt_sum, "/", ref_cnt_sum));

    // 4b. Branchless AVX2 `filter_score_agg_f32` & `filter_score_agg_f64`.
    var fa: f32[>..] = []; var fb: f32[>..] = []; var fc: f32[>..] = [];
    var da: f64[>..] = []; var db: f64[>..] = []; var dc: f64[>..] = [];
    var ref_s32: f64 = 0.0; var ref_h32: i64 = 0;
    var ref_s64: f64 = 0.0; var ref_h64: i64 = 0;
    for i in 0..517 {
        let x: f32 = ((i % 40) - 10) * 0.5;
        let y: f32 = ((i % 15) + 1) * 0.25;
        let z: f32 = 2.0;
        fa.push(x); fb.push(y); fc.push(z);
        let s32 = x * y + z;
        if s32 > 10.0 { ref_s32 += s32; ref_h32 += 1; }
        let xd: f64 = ((i % 40) - 10) * 0.5;
        let yd: f64 = ((i % 15) + 1) * 0.25;
        let zd: f64 = 2.0;
        da.push(xd); db.push(yd); dc.push(zd);
        let s64 = xd * yd + zd;
        if s64 > 10.0 { ref_s64 += s64; ref_h64 += 1; }
    }
    let gs32, gh32 = gfork_columns::filter_score_agg_f32(fa[..], fb[..], fc[..], 10.0);
    let gs64, gh64 = gfork_columns::filter_score_agg_f64(da[..], db[..], dc[..], 10.0);
    test::check(r, "columns_fma_filter_score_agg_f32_f64_exact",
                gh32 == ref_h32 && abs(gs32 - ref_s32) < 1e-2 &&
                gh64 == ref_h64 && abs(gs64 - ref_s64) < 1e-6,
                str("h32=", gh32, "/", ref_h32, " h64=", gh64, "/", ref_h64));

    // 4c. Fused `parquet_par::filter_groupby_u32_chunks` (multi-RG ZSTD decode -> filter -> groupby in workers!).
    var ptbl = gfork_columns::Table {};
    gfork_columns::table_add_col(ptbl, "v", gfork_columns::ColType.U32, false);
    var ref_gb_s: u64[8] = [0; 8];
    var ref_gb_c: i64[8] = [0; 8];
    for rgi in 0..4 {
        var vs: u32[>..] = [];
        for i in 0..1024 {
            let v = ((rgi * 1024 + i) * 7 + 3) as! u32;
            vs.push(v);
            if v > 5000 {
                let g: i64 = v % 8;
                ref_gb_s[g] += v;
                ref_gb_c[g] += 1;
            }
        }
        gfork_columns::push_rg_header(ptbl, 1024);
        gfork_columns::append_u32_chunk(ptbl, vs[..]);
    }
    let pq_bytes = parquet::write_table(ptbl, true);
    var pmeta = parquet::ParquetFileMeta {};
    assert(parquet::parse_footer_meta(pq_bytes[..], pmeta));
    var kept: i64[>..] = []; var co: i64[>..] = []; var cl: i64[>..] = [];
    for rgi in 0..pmeta.rgs.len {
        let boff, blen = parquet::meta_col_byte_span(pmeta, rgi, 0);
        kept.push(rgi);
        co.push(boff);
        cl.push(blen);
    }
    var got_gb_s: u64[>..] = []; var got_gb_c: i64[>..] = [];
    let ok_pq = parquet_par::filter_groupby_u32_chunks(pq_bytes[..], pmeta, 0, kept[..], co[..], cl[..],
                                                       5000, 8, got_gb_s, got_gb_c);
    var pq_ok = ok_pq && got_gb_s.len == 8 && got_gb_c.len == 8;
    for g in 0..8 {
        if got_gb_s[g] != ref_gb_s[g] || got_gb_c[g] != ref_gb_c[g] { pq_ok = false; break; }
    }
    test::check(r, "parquet_par_fused_filter_groupby_u32_exact", pq_ok, "fused parquet_par groupby mismatch");

    // 4d. GPU `dict_mask_filter_gpu` & `quant_scan_i8x4_gpu` differential parity over `GpuSharedRo<u32>`.
    let ctx, ctx_ok = gpu::open(0);
    assert(ctx_ok);
    var qdata: u32[>..] = [];
    for i in 0..4096 {
        let b0: u32 = ((i * 7) & 255) as! u32;
        let b1: u32 = ((i * 13 + 3) & 255) as! u32;
        let b2: u32 = ((i * 29 + 7) & 255) as! u32;
        let b3: u32 = ((i * 41 + 11) & 255) as! u32;
        qdata.push(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24));
    }
    let w_pack: u32 = 2 | ((253 as u32) << 8) | ((5 as u32) << 16) | ((255 as u32) << 24);
    let pgq, okq = page_alloc<u32>(qdata.len); assert(okq); page_write_slice<u32>(pgq, 0, qdata[..]);
    let spq, fokq = freeze_shared<u32>(pgq); assert(fokq);
    let roq, rokq = gpu::share_ro<u32>(ctx, spq); assert(rokq);
    var qcfg = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.Scan, gpu::memory_tier(ctx), gpu_hybrid::Residency.Resident);
    qcfg.force_hybrid = true;
    var qst = gpu_hybrid::HybridState {};
    let q_cpu = gfork_columns::quant_scan_i8x4_cpu(qdata[..], w_pack, 100);
    let q_gpu, _ = gpu_hybrid::quant_scan_i8x4_gpu(ctx, roq, qdata[..], w_pack, 100, qcfg, qst);

    // Dict-mask GPU filter parity on `c_str` codes!
    let codes_sl = tbl.u32s[c_str.off..c_str.off + c_str.len];
    let pgc, okc = page_alloc<u32>(codes_sl.len); assert(okc); page_write_slice<u32>(pgc, 0, codes_sl);
    let spc, fokc = freeze_shared<u32>(pgc); assert(fokc);
    let roc, rokc = gpu::share_ro<u32>(ctx, spc); assert(rokc);
    var dmask32: u32[128] = [0; 128];
    for d in 0..c_str.dict_count {
        if find_bytes(gfork_columns::dict_entry(tbl, c_str, d), "match_dec_") >= 0 {
            dmask32[d >> 5] |= (1 as u32) << ((d & 31) as! u32);
        }
    }
    let dm_gpu, _ = gpu_hybrid::dict_mask_filter_gpu(ctx, roc, codes_sl, dmask32[..], c_str.dict_count, qcfg, qst);
    gpu::unshare_ro<u32>(roq); gpu::unshare_ro<u32>(roc);
    gpu::close(ctx);
    shared_release<u32>(spq); shared_release<u32>(spc);
    test::check(r, "columns_gpu_quant_scan_and_dict_mask_parity",
                q_gpu == q_cpu && q_cpu > 0 && dm_gpu == 100,
                str("quant=", q_gpu, "/", q_cpu, " dm=", dm_gpu));
}

// ---- 5. `GforkKV` AMAC `kv_mget_indices`, Zero-Copy `kv_scan_range_filter_agg` & Bulk GPU Probe ----
fn test_gfork_kv_perf3(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 3703, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 4 * 1024 * 1024);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       4,
        durability:     gfork_kv::Durability.Volatile,
        ordered:        true,
        tamper_evident: false,
        wal_zone_bytes: 262144,
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));

    var qbuf: u8[>..] = [];
    var qoffs: i64[>..] = [];
    var qlens: i64[>..] = [];
    var vbuf: u8[>..] = [];
    for i in 0..260 {
        let qo = qbuf.len;
        let zp = if i < 10 { "00" } else if i < 100 { "0" } else { "" };
        format(qbuf, "k:", zp, i);
        let ql = qbuf.len - qo;
        qoffs.push(qo);
        qlens.push(ql);
        if i < 240 {
            vbuf.clear();
            format(vbuf, if (i % 3) == 0 { "hot:" } else { "std:" }, i, ":payload");
            let _, ok = gfork_kv::kv_put(kv, core, dev, s, qbuf[qo..qo + ql], vbuf[..]);
            assert(ok);
        }
    }
    // Delete every 20th key to verify tombstone filtering across AMAC mget, scan_range_filter_agg & GPU probe.
    for i in 0..240 {
        if (i % 20) == 0 {
            let _, ok = gfork_kv::kv_del(kv, core, dev, s, qbuf[qoffs[i]..qoffs[i] + qlens[i]]);
            assert(ok);
        }
    }

    // 5a. 3-stage AMAC `kv_mget_indices` parity.
    var mget_ents: i64[>..] = [];
    gfork_kv::kv_mget_indices(kv, qbuf[..], qoffs[..], qlens[..], mget_ents);
    var amac_ok = mget_ents.len == 260;
    for i in 0..260 {
        let k = qbuf[qoffs[i]..qoffs[i] + qlens[i]];
        let _, hit = gfork_kv::kv_get_view(kv, k);
        let got_hit = mget_ents[i] >= 0;
        if got_hit != hit { amac_ok = false; break; }
    }
    test::check(r, "kv_amac_3stage_mget_indices_exact", amac_ok, "AMAC mget mismatch");

    // 5b. Zero-copy fused `kv_scan_range_filter_agg` exact parity!
    let agg = gfork_kv::kv_scan_range_filter_agg(kv, "k:020", "k:180", "hot:", 12);
    var ref_m: i64 = 0;
    var ref_b: i64 = 0;
    for i in 20..180 {
        if (i % 20) == 0 { continue; }
        if (i % 3) == 0 {
            vbuf.clear();
            format(vbuf, "hot:", i, ":payload");
            if vbuf.len >= 12 { ref_m += 1; ref_b += vbuf.len; }
        }
    }
    test::check(r, "kv_zero_copy_scan_range_filter_agg_exact",
                agg.matched == ref_m && agg.total_bytes == ref_b && ref_m > 0,
                str("got=", agg.matched, "/", agg.total_bytes, " exp=", ref_m, "/", ref_b));

    // 5c. Split-32-bit `kv_export_hash_snap32` -> `GpuSharedRo<u32>` -> `hash_probe_bulk_gpu` -> `kv_verify_gpu_mget`!
    var thi: u32[>..] = []; var tlo: u32[>..] = []; var tent: u32[>..] = [];
    let mask = gfork_kv::kv_export_hash_snap32(kv, thi, tlo, tent);
    var qhi: u32[>..] = []; var qlo: u32[>..] = [];
    for i in 0..260 {
        let h = gfork_kv::kv_hash64(qbuf[qoffs[i]..qoffs[i] + qlens[i]]);
        qhi.push((h >> 32) as! u32);
        qlo.push((h & 0xFFFFFFFF) as! u32);
    }
    let pghi, ok1 = page_alloc<u32>(thi.len); assert(ok1); page_write_slice<u32>(pghi, 0, thi[..]);
    let sphi, f1 = freeze_shared<u32>(pghi); assert(f1);
    let pglo, ok2 = page_alloc<u32>(tlo.len); assert(ok2); page_write_slice<u32>(pglo, 0, tlo[..]);
    let splo, f2 = freeze_shared<u32>(pglo); assert(f2);
    let pgen, ok3 = page_alloc<u32>(tent.len); assert(ok3); page_write_slice<u32>(pgen, 0, tent[..]);
    let spen, f3 = freeze_shared<u32>(pgen); assert(f3);

    let ctx, ctx_ok = gpu::open(0);
    assert(ctx_ok);
    let rohi, r1 = gpu::share_ro<u32>(ctx, sphi); assert(r1);
    let rolo, r2 = gpu::share_ro<u32>(ctx, splo); assert(r2);
    let roen, r3 = gpu::share_ro<u32>(ctx, spen); assert(r3);
    var hcfg = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.HashProbe, gpu::memory_tier(ctx), gpu_hybrid::Residency.Resident);
    hcfg.force_hybrid = true;
    var hst = gpu_hybrid::HybridState {};
    var cands: u32[>..] = [];
    let _ = gpu_hybrid::hash_probe_bulk_gpu(ctx, rohi, rolo, roen, thi[..], tlo[..], tent[..],
                                            mask, qhi[..], qlo[..], hcfg, hst, cands);
    gpu::unshare_ro<u32>(rohi); gpu::unshare_ro<u32>(rolo); gpu::unshare_ro<u32>(roen);
    gpu::close(ctx);
    shared_release<u32>(sphi); shared_release<u32>(splo); shared_release<u32>(spen);

    var gpu_ents: i64[>..] = [];
    gfork_kv::kv_verify_gpu_mget(kv, qbuf[..], qoffs[..], qlens[..], cands[..], gpu_ents);
    var gkv_ok = gpu_ents.len == mget_ents.len;
    for i in 0..mget_ents.len {
        if gpu_ents[i] != mget_ents[i] { gkv_ok = false; break; }
    }
    test::check(r, "kv_mget_bulk_gpu_split32_and_cpu_verify_exact", gkv_ok, "GPU bulk hash probe mismatch");
}

// ---- 6. Audit Edge-Case Hardening (NaN heap safety, probe-cap overflow, dict > 4096, bounds) ----
fn test_perf3_audit_edge_cases(r: test::Suite&) {
    // 6a. `filter_score_soa`: scalar tail (n=37) + NaN row score must NOT freeze `argtopk_desc`!
    let n: i64 = 37;
    var f0: f32[>..] = []; var f1: f32[>..] = []; var f2: f32[>..] = []; var tags: u8[>..] = [];
    for i in 0..n {
        f0.push(10.0 + i);
        f1.push(if i == 0 || i == 3 { NAN } else { 1.0 });
        f2.push(2.0);
        tags.push(1);
    }
    var out_r: i64[>..] = []; var out_s: f32[>..] = [];
    gfork_records::filter_score_soa(f0[..], f1[..], f2[..], tags[..], 1, 0.0, 1.0, 1.0, 1.0, 0.0, 5, out_r, out_s);
    // Top-5 must be rows 36, 35, 34, 33, 32 (finite scores, tail included, NaN rows excluded!).
    let nan_ok = out_r.len == 5 && out_r[0] == 36 && out_r[1] == 35 && out_r[4] == 32 &&
                 !is_nan(out_s[0]) && abs(out_s[0] - 49.0) < 0.01;
    test::check(r, "edge_filter_score_soa_nan_and_scalar_tail", nan_ok,
                str("len=", out_r.len, " r0=", if out_r.len > 0 { out_r[0] } else { -1 }));

    // 6b. `dict_mask_filter_gpu` CPU fallback handles `dict_count > 4096` without dropping codes >= 4096!
    let ctx, cok = gpu::open_backend(0, gpu::Backend.CpuEmu);
    assert(cok);
    var big_codes: u32[>..] = [10, 4095, 4096, 4500, 4999, 5000];
    var big_mask: u32[>..] = [];
    big_mask.resize(160, 0); // 5120 bits
    big_mask[10 >> 5] |= (1 as u32) << (10 & 31);
    big_mask[4096 >> 5] |= (1 as u32) << (4096 & 31);
    big_mask[4500 >> 5] |= (1 as u32) << (4500 & 31);
    big_mask[4999 >> 5] |= (1 as u32) << (4999 & 31);
    let pg, pok = page_alloc<u32>(big_codes.len); assert(pok);
    page_write_slice<u32>(pg, 0, big_codes[..]);
    let sp, fok = freeze_shared<u32>(pg); assert(fok);
    let ro, rok = gpu::share_ro<u32>(ctx, sp); assert(rok);
    var dcfg = gpu_hybrid::default_config_for(gpu_hybrid::HybridOp.Scan, gpu::MemoryTier.UnifiedCoherent, gpu_hybrid::Residency.Resident);
    var dst = gpu_hybrid::HybridState {};
    let big_hits, ran_g = gpu_hybrid::dict_mask_filter_gpu(ctx, ro, big_codes[..], big_mask[..], 5000, dcfg, dst);
    gpu::unshare_ro<u32>(ro);
    gpu::close(ctx);
    shared_release<u32>(sp);
    test::check(r, "edge_dict_mask_gt_4096_cpu_fallback", !ran_g && big_hits == 4,
                str("hits=", big_hits, " ran_g=", ran_g));

    // 6c. `GforkKV` `kv_verify_gpu_mget` handles untrusted OOB `cand_ents`, `0xFFFFFFFE` probe-cap overflow,
    //     and `kv_scan_range_filter_agg` with `lo > hi` cleanly!
    var s = sim::Sim {};
    sim::init_seed(s, 3733, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 4 * 1024 * 1024);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       4,
        durability:     gfork_kv::Durability.Volatile,
        ordered:        true,
        tamper_evident: false,
        wal_zone_bytes: 262144,
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));
    let _, p1 = gfork_kv::kv_put(kv, core, dev, s, "alpha", "hot:111111"); assert(p1);
    let _, p2 = gfork_kv::kv_put(kv, core, dev, s, "beta", "hot:222222"); assert(p2);
    // Build a table whose probe chain exceeds 64 slots (`0xFFFFFFFE` overflow) + untrusted OOB cand (999999).
    let qbuf: const u8[:] = "alphabetamiss";
    let qoffs: i64[3] = [0, 5, 9];
    let qlens: i64[3] = [5, 4, 4];
    let cands: u32[3] = [gpu_hybrid::PROBE_OVERFLOW_U32, 999999, gpu_hybrid::PROBE_MISS_U32];
    var out_e: i64[>..] = [];
    gfork_kv::kv_verify_gpu_mget(kv, qbuf, qoffs[..], qlens[..], cands[..], out_e);
    let empty_rng = gfork_kv::kv_scan_range_filter_agg(kv, "zzz", "aaa", "hot:", 1);
    // Also verify `hash_probe_bulk_gpu` CPU fallback emits `PROBE_OVERFLOW_U32` when 64 non-empty slots wrap without empty!
    var full_hi: u32[>..] = []; var full_lo: u32[>..] = []; var full_en: u32[>..] = [];
    full_hi.resize(128, 7); full_lo.resize(128, 9); full_en.resize(128, 0);
    let ctx2, cok2 = gpu::open_backend(0, gpu::Backend.CpuEmu); assert(cok2);
    let p_a, a1 = page_alloc<u32>(128); assert(a1); page_write_slice<u32>(p_a, 0, full_hi[..]);
    let s_a, sa1 = freeze_shared<u32>(p_a); assert(sa1);
    let r_a, ra1 = gpu::share_ro<u32>(ctx2, s_a); assert(ra1);
    let qh1: u32[1] = [123]; let ql1: u32[1] = [456];
    var probe_out: u32[>..] = [];
    var pst = gpu_hybrid::HybridState {};
    let _ = gpu_hybrid::hash_probe_bulk_gpu(ctx2, r_a, r_a, r_a, full_hi[..], full_lo[..], full_en[..],
                                            127, qh1[..], ql1[..], dcfg, pst, probe_out);
    gpu::unshare_ro<u32>(r_a); gpu::close(ctx2); shared_release<u32>(s_a);
    let kv_edge_ok = out_e.len == 3 && out_e[0] >= 0 && out_e[1] >= 0 && out_e[2] == -1 &&
                     empty_rng.matched == 0 && empty_rng.scanned == 0 &&
                     probe_out.len == 1 && probe_out[0] == gpu_hybrid::PROBE_OVERFLOW_U32;
    test::check(r, "edge_kv_probe_overflow_oob_cand_and_empty_range", kv_edge_ok,
                str("e0=", out_e[0], " e1=", out_e[1], " e2=", out_e[2], " po=", probe_out[0]));

    // 6d. `parquet_par::filter_groupby_u32_chunks` empty/invalid args + `filter_dict_groupby_f64` mismatch rejection!
    var psums: u64[>..] = []; var pcnts: i64[>..] = [];
    let empty_meta = parquet::ParquetFileMeta {};
    var empty_u8: u8[>..] = [];
    var empty_i64: i64[>..] = [];
    let pq_bad_ng = !parquet_par::filter_groupby_u32_chunks(empty_u8[..], empty_meta, 0, empty_i64[..], empty_i64[..], empty_i64[..], 0, 0, psums, pcnts);
    let pq_empty_ok = parquet_par::filter_groupby_u32_chunks(empty_u8[..], empty_meta, 0, empty_i64[..], empty_i64[..], empty_i64[..], 0, 8, psums, pcnts) &&
                      psums.len == 8 && pcnts.len == 8;
    var mtbl = gfork_columns::Table {};
    var dsums: f64[>..] = []; var dcnts: i64[>..] = [];
    let bad_cm = gfork_columns::ChunkMeta { codec: gfork_columns::Codec.Dict, dict_count: 4, len: 10 };
    let mis_cm = gfork_columns::ChunkMeta { col_type: gfork_columns::ColType.F64, codec: gfork_columns::Codec.Plain, len: 5 };
    let pr_cm = gfork_columns::ChunkMeta { col_type: gfork_columns::ColType.F32, codec: gfork_columns::Codec.Plain, len: 10 };
    let gb_rej = !gfork_columns::filter_dict_groupby_f64(mtbl, bad_cm, mis_cm, pr_cm, 0.0, dsums, dcnts);
    test::check(r, "edge_parquet_par_and_dict_groupby_validation", pq_bad_ng && pq_empty_ok && gb_rej,
                str("bad_ng=", pq_bad_ng, " empty=", pq_empty_ok, " gb_rej=", gb_rej));
}

fn main() {
    var r = test::begin();
    test_simd_fma_and_i16_intrinsics(r);
    test_gpu_hybrid_priors_and_state(r);
    test_gfork_records_perf3(r);
    test_gfork_columns_and_parquet_perf3(r);
    test_gfork_kv_perf3(r);
    test_perf3_audit_edge_cases(r);
    let code = test::finish(r, "phase37c_perf3_verify");
    if code != 0 { exit(code); }
}
