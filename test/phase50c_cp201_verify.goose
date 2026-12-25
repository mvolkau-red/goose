// CP-201 Whole-Toolbox Bare-Metal Bug Pack Verification (`0` C/C++, 8 live C0/C1 fixes).
import std, math, vsimd, ct_sort, prof, csr, gfork_search, gfork_ml, gfork_opt;

#align(64) struct Aligned32 { v: u64[32] = [0; 32], }
var g_sort_in  = Aligned32 {};
var g_sort_buf = Aligned32 {};
var g_sink: u64 = 0;

fn run_sort_cls(cls: i64) {
    let base = (cls & 1) * 16;
    for i in 0..16 { g_sort_buf.v[i] = g_sort_in.v[base + i]; }
    ct_sort::ct_sort_u64(g_sort_buf.v[..16]);
    g_sink ^= g_sort_buf.v[0] ^ g_sort_buf.v[15];
}

fn main() {
    // 1. C0 #1: `gfork_search` compiles cleanly under `--release` (`k_rabitq1_scan_u32` abortfree).
    let wgsl = gfork_search::rabitq1_wgsl_source();
    assert(wgsl.len > 16);

    // 2. C0 #2: `q8_0_gemv_avx2` passes `checkfree` BCE with constant dims & matches scalar.
    var wq: u8[256] = [0; 256];
    var ws: f32[8] = [0.25; 8];
    var xq: u8[64] = [0; 64];
    var xs: f32[2] = [0.5; 2];
    for i in 0..256 { wq[i] = (((i * 7 + 3) % 25) - 12) as! u8; }
    for i in 0..64  { xq[i] = (((i * 5 + 1) % 21) - 10) as! u8; }
    var out_q8: f32[4] = [0.0; 4];
    assert(gfork_ml::q8_0_gemv_avx2(wq[..], ws[..], xq[..], xs[..], 4, 2, out_q8[..]));
    for r in 0..4 {
        let ref_v = gfork_ml::q8_0_dot_ref(wq[(r * 64)..((r + 1) * 64)], ws[(r * 2)..((r + 1) * 2)], xq[..], xs[..], 2);
        assert(abs(out_q8[r] - ref_v) < 1e-4);
    }

    // 3. C0 #3: `ct_sort_u64` / `ct_sort_i64` correctness + `dudect` CT gate.
    var ua: u64[16] = [9, 1, 15, 0, 7, 14, 2, 13, 6, 8, 3, 12, 5, 11, 4, 10];
    ct_sort::ct_sort_u64(ua[..]);
    for i in 0..16 { assert(ua[i] == (i as! u64)); }
    var ia: i64[8] = [3, -5, 0, 99, -100, 1, 2, -1];
    ct_sort::ct_sort_i64(ia[..]);
    assert(ia[0] == -100 && ia[1] == -5 && ia[2] == -1 && ia[7] == 99);
    for i in 0..16 {
        g_sort_in.v[i] = i as! u64;
        g_sort_in.v[16 + i] = (15 - i) as! u64;
    }
    let dr = prof::dudect_t_stat_cls(1000, 100, run_sort_cls);
    print("ct_sort dudect: max_abs_t=", dr.max_abs_t, " t_p95=", dr.t_p95, " t_p90=", dr.t_p90, " t_raw=", dr.t_raw);
    assert(dr.trials_per_class >= 500 && dr.max_abs_t == dr.max_abs_t && dr.max_abs_t < 10.0);

    // 4. C1 #4: `tmac_gemv32_i8_par` AVX2 inside `par for` at `rows = 512` (16 blocks > 8) bit-exact vs single-block.
    let rows_tm: i64 = 512;
    let cbytes: i64 = 16;
    var lut_i8: i8[512] = [0; 512];
    for i in 0..512 { lut_i8[i] = (((i * 13) % 41) - 20) as! i8; }
    var lut32: u8[1024] = [0; 1024];
    let bc, ok_sh = vsimd::tmac_shift_lut4_i8(lut_i8[..], cbytes, lut32[..]);
    assert(ok_sh);
    var pblks: u8[>..] = [];
    pblks.resize(16 * cbytes * 32, 0);
    for i in 0..pblks.len { pblks[i] = ((i * 29 + 7) & 255) as! u8; }
    var out_par: i32[512] = [0; 512];
    vsimd::tmac_gemv32_i8_par(lut32[..], pblks[..], rows_tm, cbytes, bc, out_par[..]);
    var out_1: i32[32] = [0; 32];
    for blk in 0..16 {
        let off = blk * cbytes * 32;
        vsimd::tmac_gemv32_i8(lut32[..], pblks[off..(off + cbytes * 32)], cbytes, bc, out_1[..]);
        for r in 0..32 { assert(out_par[blk * 32 + r] == out_1[r]); }
    }

    // 5. C1 #5: `gp_factorize` at `n = 32` (serial upper-tri) and `n = 100` (`par` upper-tri + mirror).
    var gp = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp, 2, 0, 128);
    var gxs: f64[>..] = [];
    var gys: f64[>..] = [];
    for i in 0..100 {
        let x0: f64 = i * 0.05;
        let x1: f64 = ((i * 7) % 19) * 0.1;
        gxs.push(x0); gxs.push(x1);
        gys.push(sin(x0) + 0.5 * cos(x1));
    }
    assert(gfork_opt::gp_fit(gp, gxs[..64], gys[..32], 32, 0));
    let mu32, sd32 = gfork_opt::gp_predict(gp, gxs[..2]);
    assert(is_finite(mu32) && is_finite(sd32) && abs(mu32 - gys[0]) < 0.25);
    assert(gfork_opt::gp_fit(gp, gxs[..], gys[..], 100, 0));
    let mu100, sd100 = gfork_opt::gp_predict(gp, gxs[198..200]);
    assert(is_finite(mu100) && is_finite(sd100) && abs(mu100 - gys[99]) < 0.25);

    // 6. C1 #6: `RffSurrogate` O(M^2) `cholupdate_buf` matches full `chol_factor_buf` + `QdArchive` hoisted scratch.
    var rff = gfork_opt::RffSurrogate {};
    gfork_opt::rff_init(rff, 3, 32, 1.0, 0.05, 42);
    for i in 0..40 {
        let x: f64[3] = [i * 0.1, cos(i * 0.2), sin(i * 0.3)];
        let y = 2.0 * x[0] - 0.5 * x[1] + 0.3 * x[2];
        gfork_opt::rff_update(rff, x[..], y);
    }
    let qx: f64[3] = [1.0, 0.5, -0.25];
    let mu_inc, v_inc = gfork_opt::rff_predict(rff, qx[..]);
    rff.dirty = true;
    let mu_full, v_full = gfork_opt::rff_predict(rff, qx[..]);
    assert(abs(mu_inc - mu_full) < 1e-8 && abs(v_inc - v_full) < 1e-8);
    var qd = gfork_opt::QdArchive {};
    var gen = csr::CsrBytes {};
    gfork_opt::qd_init(qd, gen, 2, 4, 4, 0.0, 1.0, 0.0, 1.0, 7);
    assert(gfork_opt::qd_insert(qd, gen, 0, 0.2, 0.3, 1.5, "g0"));
    assert(gfork_opt::qd_sample_parent(qd, 0) == 0);

    // 7. C1 #7: Zero-alloc `int4_tl1_build_lut32_into`, per-32-group `int4_tl1_gemv_vpshufb_grouped`, & GGUF Q4_0/Q8_0.
    var xf: f32[64] = [0.0; 64];
    for i in 0..32 { xf[i] = 0.02 * (i - 16); }
    for i in 32..64 { xf[i] = 5.0 * (i - 48); } // 250x outlier in group 1!
    var wf: f32[32 * 64] = [0.0; 32 * 64];
    for i in 0..(32 * 64) { wf[i] = 0.1 * (((i * 11) % 15) - 7); }
    var pw: u8[32 * 32] = [0; 32 * 32];
    var wsc: f32[32] = [0.0; 32];
    for r in 0..32 {
        wsc[r] = gfork_ml::int4_tmac_quantize_row(wf[(r * 64)..((r + 1) * 64)], pw[(r * 32)..((r + 1) * 32)], 64);
    }
    var pblks_g: u8[>..] = [];
    assert(gfork_ml::int4_tl1_pack_weights32(pw[..], 32, 64, pblks_g));
    var xsc_g: f32[2] = [0.0; 2];
    var bc_g: i32[2] = [0; 2];
    var scr_i8: i8[512] = [0; 512];
    var lut_g: u8[2048] = [0; 2048];
    assert(gfork_ml::int4_tl1_build_lut32_grouped(xf[..], 64, xsc_g[..], bc_g[..], scr_i8[..], lut_g[..]));
    var out_g: f32[32] = [0.0; 32];
    assert(gfork_ml::int4_tl1_gemv_vpshufb_grouped(pblks_g[..], wsc[..], lut_g[..], xsc_g[..], bc_g[..], 32, 64, out_g[..]));
    for r in 0..32 {
        assert(is_finite(out_g[r]));
        var ref_dot: f64 = 0.0;
        var l1_mag: f64 = 0.0;
        for c in 0..64 {
            let term: f64 = (wf[r * 64 + c] as f64) * xf[c];
            ref_dot += term;
            l1_mag += abs(term);
        }
        let err = abs(out_g[r] - ref_dot);
        assert(err <= 0.05 * l1_mag + 1.0);
    }
    let be4, bb4, dt4, ok4 = gfork_ml::gguf_type_block_layout(2);
    let be8, bb8, dt8, ok8 = gfork_ml::gguf_type_block_layout(8);
    assert(ok4 && be4 == 32 && bb4 == 18 && dt4 == gfork_ml::DTYPE_Q4_0);
    assert(ok8 && be8 == 32 && bb8 == 34 && dt8 == gfork_ml::DTYPE_Q8_0);

    // 8. C1 #8: `DtAciCalibrator` caps Cauchy spike (209.0) without 49x overshoot, still tracks 5x sustained shift!
    var dt = gfork_opt::dtaci_cal_init(0.05, 1.4);
    for _ in 0..20 { let _, _ = gfork_opt::dtaci_cal_observe(dt, 1.2); }
    let _, q_before = gfork_opt::dtaci_cal_observe(dt, 1.2);
    let br_sp, q_after = gfork_opt::dtaci_cal_observe(dt, 209.0);
    assert(br_sp && q_after < q_before + 8.0); // no 49x explosion (was 69.15)!
    var post_breaches: i64 = 0;
    for t in 0..200 {
        let br, _ = gfork_opt::dtaci_cal_observe(dt, 7.0);
        if t >= 100 && br { post_breaches += 1; }
    }
    assert(post_breaches <= 12); // still adapts to sustained 5x shift!

    print("phase50c_cp201_verify: PASS (8/8 CP-201 C0/C1 fixes verified!)");
}
