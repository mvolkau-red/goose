// Phase 54B Verification: `54B-PKG-GFORK-GFX` (`packages/gfork_gfx/`)
// Verifies:
//   T1: `math_sdf` + `oklab` scalar math, MapSynth band-limiting/LEADR/strata, G-buffer oct normals,
//       0-DC-bias OKLab delta packing, semantic classifier, and fail-closed `pack_cam_basis`.
//   T2: `sculpt_clay` CPU mirror (`UNION`/`SUB`/`PAINT`, `SPHERE`/`BOX`/`ELLIPSOID`), 1-Lipschitz gradient,
//       and fail-closed OOB/NaN/Inf/invalid-enum clay stamp guards (Hazard #2).
//   T3: `water_sim` CPU helpers + `shinkai_w2_assets` table integrity (`896` puffs, `2916` LUT9, `4096` NTC64).
//   T4: Compile-time non-empty SPIR-V (`GSHD`) + PTX emission across ALL 16 `#gpu::kernel` shaders (Hazard #1).
//   T5: Live GPU parity (`k_clay_stamp` vs `clay_stamp_cpu` + `mip12`, SWE mass conservation + CFL/NaN guard,
//       and Wave-2 `k_bilat_neck_60x34` + `k_lut9_tetra_grade` grading); skipped cleanly under `--cpu-only`.
import std, math, os, gpu;
import gfork_gfx from "../packages/gfork_gfx";

fn f32_nan() -> f32 = 0.0 / 0.0;
fn f32_inf() -> f32 = 1.0 / 0.0;

fn check_bundle(name: const u8[:], ptx: const u8[:], spv: const u8[:], bdl: const u8[:]) {
    if ptx.len <= 100 || spv.len <= 100 || bdl.len <= 100 || find_bytes(bdl, "GSHD") < 0 {
        print("FAIL kernel bundle: ", name, " ptx=", ptx.len, " spv=", spv.len, " bdl=", bdl.len);
        assert(false);
    }
}

fn test_t1_math_sdf_and_oklab() {
    let nan32 = f32_nan();
    assert(gfork_gfx::f_clamp(nan32, -1.0, 2.0) == -1.0);
    assert(gfork_gfx::f_clamp01(nan32) == 0.0);

    // f_atan2 accuracy across all 4 quadrants + zero
    let ang_xs: f32[5] = [1.0, -1.0, -1.0, 1.0, 0.0];
    let ang_ys: f32[5] = [0.5, 0.7, -0.4, -0.9, 0.0];
    for i in 0..5 {
        let got = gfork_gfx::f_atan2(ang_ys[i], ang_xs[i]);
        let ref_a: f64 = if i == 4 { 0.0 } else { atan2(ang_ys[i], ang_xs[i]) };
        assert(abs(got - ref_a) < 0.005);
    }

    // f_asin accuracy + OOB clamping
    assert(abs(gfork_gfx::f_asin(0.5) - asin(0.5)) < 2.0e-4);
    assert(abs(gfork_gfx::f_asin(-0.85) - asin(-0.85)) < 2.0e-4);
    assert(abs((gfork_gfx::f_asin(2.5) as f64) - 1.5707963) < 2.0e-4);

    // f_cbrt accuracy + NaN/negative guard
    assert(gfork_gfx::f_cbrt(nan32) == 0.0);
    assert(gfork_gfx::f_cbrt(-3.0) == 0.0);
    assert(abs((gfork_gfx::f_cbrt(8.0) as f64) - 2.0) < 2.0e-5);
    assert(abs((gfork_gfx::f_cbrt(0.125) as f64) - 0.5) < 2.0e-5);

    // f_tanh Pade accuracy & saturation
    assert(abs(gfork_gfx::f_tanh(0.0)) < 1.0e-6);
    assert(abs(gfork_gfx::f_tanh(0.4) - tanh(0.4)) < 0.003);
    assert(abs(gfork_gfx::f_tanh(0.8) - tanh(0.8)) < 0.015);
    assert(gfork_gfx::f_tanh(10.0) == 1.0 && gfork_gfx::f_tanh(-10.0) == -1.0);

    // sRGB <-> linear & RGB <-> OKLab roundtrip
    let cr: f32[6] = [0.10, 0.92, 0.22, 0.18, 0.85, 0.50];
    let cg: f32[6] = [0.12, 0.88, 0.68, 0.42, 0.35, 0.50];
    let cb: f32[6] = [0.85, 0.78, 0.24, 0.82, 0.20, 0.50];
    for i in 0..6 {
        let lin = gfork_gfx::srgb_to_lin(cr[i]);
        assert(abs(gfork_gfx::lin_to_srgb(lin) - cr[i]) < 0.015);
        let L, a, b = gfork_gfx::rgb_to_oklab_f64(cr[i], cg[i], cb[i]);
        assert(L >= 0.0 && L <= 1.05);
        let rr, rg, rb = gfork_gfx::oklab_to_rgb_f32(L as! f32, a as! f32, b as! f32);
        assert(abs(rr - cr[i]) < 0.015);
        assert(abs(rg - cg[i]) < 0.015);
        assert(abs(rb - cb[i]) < 0.015);
    }

    // Analytic SDFs & smooth min/max & secant_snap
    assert(abs((gfork_gfx::sd_sphere(3.0, 4.0, 0.0, 2.0) as f64) - 3.0) < 1.0e-5);
    assert(abs((gfork_gfx::sd_round_box(0.0, 0.0, 0.0, 1.0, 2.0, 3.0, 0.2) as f64) + 1.0) < 1.0e-5);
    assert(abs((gfork_gfx::sd_capsule(0.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.25) as f64) + 0.25) < 1.0e-5);
    assert(abs((gfork_gfx::sd_ellipsoid(2.0, 0.0, 0.0, 2.0, 1.0, 1.0) as f64)) < 1.0e-5);
    assert(abs((gfork_gfx::sd_ellipsoid(0.0, 0.0, 0.0, 2.0, 1.0, 1.0) as f64) + 1.0) < 1.0e-5);
    assert(abs((gfork_gfx::sd_box2d(0.0, 0.0, 1.0, 2.0, 0.1) as f64) + 1.0) < 1.0e-5);
    assert(abs((gfork_gfx::sd_seg2d(0.5, 0.3, 0.0, 0.0, 1.0, 0.0) as f64) - 0.3) < 1.0e-5);
    assert(gfork_gfx::f_smin(1.0, 1.0, 0.4) < 1.0 && gfork_gfx::f_smax(1.0, 1.0, 0.4) > 1.0);
    assert(abs((gfork_gfx::secant_snap(1.0, 0.2, 2.0, -0.2) as f64) - 1.5) < 1.0e-5);

    // MapSynth band-limiting, LEADR roughness folding, 3D strata & wet roughness
    assert(gfork_gfx::band_keep(0.5, 0.05) == 1.0);
    assert(gfork_gfx::band_keep(0.05, 0.10) == 0.0);
    assert(gfork_gfx::fbm2_px(1.2, 3.4, 2.0, 1.0) == 0.5);
    assert(gfork_gfx::fbm3_px(1.2, 3.4, 5.6, 2.0, 1.0) == 0.5);
    assert(gfork_gfx::fbm2_px(1.2, 3.4, 0.01, 1.0) != 0.5);
    let r_near = gfork_gfx::leadr_rough_fold(0.25, 0.3, 1.0);
    let r_far = gfork_gfx::leadr_rough_fold(0.25, 0.3, 0.0);
    assert(abs((r_near as f64) - 0.25) < 1.0e-4 && r_far > r_near + 0.35);
    assert(gfork_gfx::strata_solid_band(1.3, 2.7, 0.9, 1.0) == 0.0);
    assert(gfork_gfx::strata_solid_band(1.3, 2.7, 0.9, 0.01) != 0.0);
    assert(abs((gfork_gfx::strata_wet_rough(0.7, 0.2, 0.5) as f64) - 0.04) < 1.0e-4);
    assert(gfork_gfx::micro_glint_spark(1.0, 2.0, 3.0, 0.0, 1.0, 0.0, 0.5, 0.2) == 0.0);

    // G-buffer octahedral normal roundtrip (positive & negative Z) + 0-DC-bias OKLab delta + semantic cls
    let nxs: f32[4] = [0.0, 0.57735, -0.6, 0.3];
    let nys: f32[4] = [1.0, 0.57735, 0.0, -0.4];
    let nzs: f32[4] = [0.0, 0.57735, -0.8, -0.866025];
    for i in 0..4 {
        let gb = gfork_gfx::pack_gbuf_anime(12.5, nxs[i], nys[i], nzs[i], 7);
        let ux, uy, uz = gfork_gfx::unpack_gbuf_normal(gb);
        let dot = nxs[i] * ux + nys[i] * uy + nzs[i] * uz;
        assert(dot > 0.985);
        assert(gfork_gfx::oct_dot_aux(nxs[i], nys[i], nzs[i], gb) > 0.985);
        assert(((gb >> 26) & 63) == 7);
    }
    let z_delta = gfork_gfx::pack_oklab_delta(0.0, 0.0, 0.0);
    assert(gfork_gfx::unpack_oklab_dL(z_delta) == 0.0);
    assert(gfork_gfx::unpack_oklab_da(z_delta) == 0.0);
    assert(gfork_gfx::unpack_oklab_db(z_delta) == 0.0);
    let p_delta = gfork_gfx::pack_oklab_delta(0.10, -0.05, 0.08);
    assert(abs((gfork_gfx::unpack_oklab_dL(p_delta) as f64) - 0.10) < 0.004);
    assert(abs((gfork_gfx::unpack_oklab_da(p_delta) as f64) + 0.05) < 0.004);
    assert(abs((gfork_gfx::unpack_oklab_db(p_delta) as f64) - 0.08) < 0.004);

    assert(gfork_gfx::gbuf_semantic_cls(65535, 0, 0.0, 0.0) == 1);      // sky
    assert(gfork_gfx::gbuf_semantic_cls(1000, 0, 0.0, -0.05) == 2);    // water
    assert(gfork_gfx::gbuf_semantic_cls(1000, 4, 0.0, 0.0) == 3);      // grass
    assert(gfork_gfx::gbuf_semantic_cls(1000, 5, 0.0, 0.0) == 4);      // hero
    assert(gfork_gfx::gbuf_semantic_cls(1000, 2, 0.01, 0.01) == 0);    // stone

    // pack_cam_basis orthonormality + NaN fail-closed
    var cam: f32[12] = [0.0; 12];
    gfork_gfx::pack_cam_basis(cam[..], 1.0, 2.0, 3.0, 0.7, -0.3);
    let flen = sqrt((cam[3] * cam[3] + cam[4] * cam[4] + cam[5] * cam[5]) as f64);
    let rlen = sqrt((cam[6] * cam[6] + cam[7] * cam[7] + cam[8] * cam[8]) as f64);
    let ulen = sqrt((cam[9] * cam[9] + cam[10] * cam[10] + cam[11] * cam[11]) as f64);
    assert(abs(flen - 1.0) < 1.0e-5 && abs(rlen - 1.0) < 1.0e-5 && abs(ulen - 1.0) < 1.0e-5);
    assert(abs((cam[3] * cam[6] + cam[4] * cam[7] + cam[5] * cam[8]) as f64) < 1.0e-5);
    assert(abs((cam[3] * cam[9] + cam[4] * cam[10] + cam[5] * cam[11]) as f64) < 1.0e-5);
    let saved_cam0 = cam[0];
    let saved_cam3 = cam[3];
    gfork_gfx::pack_cam_basis(cam[..], nan32, 2.0, 3.0, 0.7, -0.3);
    gfork_gfx::pack_cam_basis(cam[..], 1.0, 2.0, 3.0, f32_inf(), -0.3);
    assert(cam[0] == saved_cam0 && cam[3] == saved_cam3);
    print("T1 PASS: math_sdf + oklab + MapSynth + G-buffer + cam_basis");
}

fn fnv1a_u32_slice(xs: const u32[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for i in 0..xs.len {
        h = (h ^ xs[i]) * 1099511628211;
    }
    return h;
}

fn test_t2_sculpt_clay_lipschitz_and_oob() {
    let nan32 = f32_nan();
    let inf32 = f32_inf();
    let base_mat = gfork_gfx::pack_clay_rgb16(0.55, 0.80, 0.45, 0);
    let red_mat = gfork_gfx::pack_clay_rgb16(0.95, 0.25, 0.25, 1);
    let cream_mat = gfork_gfx::pack_clay_rgb16(0.98, 0.94, 0.82, 0);

    var vol: u32[>..] = [];
    vol.resize(gfork_gfx::CLAY_N as i64, gfork_gfx::pack_clay_vox(16.0, base_mat));

    // Stamp UNION sphere at (0, 2.0, 0) r=2.4, UNION box at (3.2, 1.2, 0), SUB ellipsoid crater, PAINT splat
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              0.0, 2.0, 0.0, 2.4, 2.4, 2.4, 0.3, base_mat);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_UNION,
                              3.2, 1.2, 0.0, 1.2, 1.0, 1.2, 0.35, cream_mat);
    let d_pre_sub = gfork_gfx::clay_sample_sdf_cpu(vol[..], -1.6, 2.8, 0.0);
    assert(d_pre_sub < -0.4);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_ELLIPSOID, gfork_gfx::CLAY_OP_SUB,
                              -1.6, 2.8, 0.0, 1.0, 0.8, 1.0, 0.25, red_mat);
    let d_post_sub = gfork_gfx::clay_sample_sdf_cpu(vol[..], -1.6, 2.8, 0.0);
    assert(d_post_sub > 0.3);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_PAINT,
                              0.0, 4.4, 0.0, 0.8, 0.8, 0.8, 0.4, red_mat);

    // Accuracy checks: interior < -0.5, top surface near y=4.4, exterior > 0.5
    let d_in = gfork_gfx::clay_sample_sdf_cpu(vol[..], 0.0, 2.0, 0.0);
    let d_out = gfork_gfx::clay_sample_sdf_cpu(vol[..], 0.0, 6.4, 0.0);
    let gy = gfork_gfx::clay_ground_y_cpu(vol[..], 0.0, 0.0, 4.6);
    assert(d_in < -0.7 && d_in > -1.0 && d_out > 1.9);
    assert(abs((gy as f64) - 4.4) < 0.12);

    // 1-Lipschitz central finite-difference gradient check across interior arena
    let eps: f32 = 0.40;
    var max_grad: f64 = 0.0;
    for iz in -4..5 {
        for iy in 0..8 {
            for ix in -4..5 {
                let wx: f32 = ix * 0.8;
                let wy: f32 = iy * 0.8;
                let wz: f32 = iz * 0.8;
                let gx = (gfork_gfx::clay_sample_sdf_cpu(vol[..], wx + eps, wy, wz)
                        - gfork_gfx::clay_sample_sdf_cpu(vol[..], wx - eps, wy, wz)) / (2.0 * eps);
                let gy_d = (gfork_gfx::clay_sample_sdf_cpu(vol[..], wx, wy + eps, wz)
                          - gfork_gfx::clay_sample_sdf_cpu(vol[..], wx, wy - eps, wz)) / (2.0 * eps);
                let gz = (gfork_gfx::clay_sample_sdf_cpu(vol[..], wx, wy, wz + eps)
                        - gfork_gfx::clay_sample_sdf_cpu(vol[..], wx, wy, wz - eps)) / (2.0 * eps);
                let gn = sqrt((gx * gx + gy_d * gy_d + gz * gz) as f64);
                assert(is_finite(gn));
                if gn > max_grad { max_grad = gn; }
            }
        }
    }
    assert(max_grad > 0.7 && max_grad <= 1.25);

    // Hazard #2: OOB, NaN, Inf, negative radius, invalid op/prim, truncated slice MUST NOT mutate a single voxel!
    let h_before = fnv1a_u32_slice(vol[..]);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              nan32, 2.0, 0.0, 1.5, 1.5, 1.5, 0.3, red_mat);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                              nan32, 2.0, 0.0, 1.5, 1.5, 1.5, 0.3, red_mat);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              inf32, 2.0, 0.0, 1.5, 1.5, 1.5, 0.3, red_mat);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              0.0, 2.0, 0.0, -1.0, 1.5, 1.5, 0.3, red_mat);
    gfork_gfx::clay_stamp_cpu(vol[..], 99, gfork_gfx::CLAY_OP_UNION,
                              0.0, 2.0, 0.0, 1.5, 1.5, 1.5, 0.3, red_mat);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, 99,
                              0.0, 2.0, 0.0, 1.5, 1.5, 1.5, 0.3, red_mat);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                              500.0, 2.0, 0.0, 1.5, 1.5, 1.5, 0.3, red_mat);
    gfork_gfx::clay_stamp_cpu(vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_PAINT,
                              500.0, 2.0, 0.0, 1.5, 1.5, 1.5, 0.3, red_mat);
    gfork_gfx::clay_stamp_cpu(vol[0..100], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              0.0, 2.0, 0.0, 5.0, 5.0, 5.0, 0.3, red_mat);
    assert(fnv1a_u32_slice(vol[..]) == h_before);

    // Thick-clay 1-Lipschitz SUB verification: r=4.0 sphere carved with r=0.5 crater must have no margin discontinuity!
    var thick_vol: u32[>..] = [];
    thick_vol.resize(gfork_gfx::CLAY_N as i64, gfork_gfx::pack_clay_vox(16.0, base_mat));
    gfork_gfx::clay_stamp_cpu(thick_vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION,
                              0.0, 4.0, 0.0, 4.0, 4.0, 4.0, 0.2, base_mat);
    gfork_gfx::clay_stamp_cpu(thick_vol[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB,
                              0.0, 4.0, 0.0, 0.5, 0.5, 0.5, 0.2, red_mat);
    var thick_max_grad: f64 = 0.0;
    for ix in -8..9 {
        let wx: f32 = ix * 0.4;
        let gx = (gfork_gfx::clay_sample_sdf_cpu(thick_vol[..], wx + eps, 4.0, 0.0)
                - gfork_gfx::clay_sample_sdf_cpu(thick_vol[..], wx - eps, 4.0, 0.0)) / (2.0 * eps);
        let gn = abs(gx as f64);
        if gn > thick_max_grad { thick_max_grad = gn; }
    }
    assert(thick_max_grad > 0.8 && thick_max_grad <= 1.25);

    // Direct clay_apply_op & sampler NaN/Inf guards
    let v0 = vol[0];
    assert(gfork_gfx::clay_apply_op(v0, nan32, 0.2, gfork_gfx::CLAY_OP_UNION, red_mat) == v0);
    assert(gfork_gfx::clay_apply_op(v0, -inf32, 0.2, gfork_gfx::CLAY_OP_UNION, red_mat) == v0);
    assert(gfork_gfx::clay_sample_sdf_cpu(vol[..], nan32, 0.0, 0.0) == 16.0);
    assert(gfork_gfx::clay_sample_sdf_cpu(vol[..], inf32, 0.0, 0.0) == 16.0);
    assert(gfork_gfx::clay_ground_y_cpu(vol[..], nan32, 0.0, 1.0) == 0.0);
    assert(gfork_gfx::clay_ground_y_cpu(vol[..], inf32, 0.0, 1.0) == 0.0);
    print("T2 PASS: sculpt_clay CPU 1-Lipschitz (max_grad=", max_grad, ") + OOB/NaN fail-closed");
}

fn test_t3_water_cpu_and_shinkai_assets() {
    let c0 = gfork_gfx::eval_water_caustic(1.0, 2.0, 0.0);
    let c1 = gfork_gfx::eval_water_caustic(2.3, 4.1, 1.5);
    assert(c0 >= 0.0 && c0 <= 1.0 && c1 >= 0.0 && c1 <= 1.0 && c0 != c1);
    let rnx = gfork_gfx::eval_water_ripple_nx(1.5, 2.5, 0.7);
    let rnz = gfork_gfx::eval_water_ripple_nz(1.5, 2.5, 0.7);
    assert(is_finite(rnx as f64) && is_finite(rnz as f64));
    assert(abs(rnx as f64) <= 0.1 && abs(rnz as f64) <= 0.1);

    // Shinkai Wave-2 baked asset tables
    assert(gfork_gfx::W2_PUFF_PSNR_128 > gfork_gfx::W2_PUFF_PSNR_BASE);
    assert(gfork_gfx::W2_MUON_RMSE < gfork_gfx::W2_SGD_RMSE);
    assert(gfork_gfx::SHINKAI_CLOUD_PUFFS.len == 896);
    for k in 0..128 {
        let base = k * 7;
        for j in 0..7 {
            assert(is_finite(gfork_gfx::SHINKAI_CLOUD_PUFFS[base + j] as f64));
        }
        assert(gfork_gfx::SHINKAI_CLOUD_PUFFS[base + 2] > 0.0);
        assert(gfork_gfx::SHINKAI_CLOUD_PUFFS[base + 3] > 0.0);
    }
    assert(gfork_gfx::SHINKAI_LUT9_U32.len == 2916);
    assert(gfork_gfx::SHINKAI_NTC64_U32.len == 4096);
    var nz_lut: i64 = 0;
    for i in 0..2916 { if gfork_gfx::SHINKAI_LUT9_U32[i] != 0 { nz_lut += 1; } }
    var nz_ntc: i64 = 0;
    for i in 0..4096 { if gfork_gfx::SHINKAI_NTC64_U32[i] != 0 { nz_ntc += 1; } }
    assert(nz_lut > 2800 && nz_ntc > 4000);
    print("T3 PASS: water_sim CPU + shinkai_w2_assets (896 puffs, 2916 LUT9, 4096 NTC64)");
}

fn test_t4_all_16_kernels_spirv_and_ptx() {
    check_bundle("k_tinymlp_oklab",         gpu_ptx(gfork_gfx::k_tinymlp_oklab),         gpu_spirv(gfork_gfx::k_tinymlp_oklab),         gpu_bundle(gfork_gfx::k_tinymlp_oklab));
    check_bundle("k_tinymlp_oklab_r2",      gpu_ptx(gfork_gfx::k_tinymlp_oklab_r2),      gpu_spirv(gfork_gfx::k_tinymlp_oklab_r2),      gpu_bundle(gfork_gfx::k_tinymlp_oklab_r2));
    check_bundle("k_clay_stamp",            gpu_ptx(gfork_gfx::k_clay_stamp),            gpu_spirv(gfork_gfx::k_clay_stamp),            gpu_bundle(gfork_gfx::k_clay_stamp));
    check_bundle("k_clay_mip_l1",           gpu_ptx(gfork_gfx::k_clay_mip_l1),           gpu_spirv(gfork_gfx::k_clay_mip_l1),           gpu_bundle(gfork_gfx::k_clay_mip_l1));
    check_bundle("k_clay_mip_pack12",       gpu_ptx(gfork_gfx::k_clay_mip_pack12),       gpu_spirv(gfork_gfx::k_clay_mip_pack12),       gpu_bundle(gfork_gfx::k_clay_mip_pack12));
    check_bundle("k_clay_cone_prepass",     gpu_ptx(gfork_gfx::k_clay_cone_prepass),     gpu_spirv(gfork_gfx::k_clay_cone_prepass),     gpu_bundle(gfork_gfx::k_clay_cone_prepass));
    check_bundle("k_atrous_half",           gpu_ptx(gfork_gfx::k_atrous_half),           gpu_spirv(gfork_gfx::k_atrous_half),           gpu_bundle(gfork_gfx::k_atrous_half));
    check_bundle("k_swe_flux",              gpu_ptx(gfork_gfx::k_swe_flux),              gpu_spirv(gfork_gfx::k_swe_flux),              gpu_bundle(gfork_gfx::k_swe_flux));
    check_bundle("k_swe_step",              gpu_ptx(gfork_gfx::k_swe_step),              gpu_spirv(gfork_gfx::k_swe_step),              gpu_bundle(gfork_gfx::k_swe_step));
    check_bundle("k_erosion_step",          gpu_ptx(gfork_gfx::k_erosion_step),          gpu_spirv(gfork_gfx::k_erosion_step),          gpu_bundle(gfork_gfx::k_erosion_step));
    check_bundle("k_vortex_spray_step",     gpu_ptx(gfork_gfx::k_vortex_spray_step),     gpu_spirv(gfork_gfx::k_vortex_spray_step),     gpu_bundle(gfork_gfx::k_vortex_spray_step));
    check_bundle("k_rc25d_trace",           gpu_ptx(gfork_gfx::k_rc25d_trace),           gpu_spirv(gfork_gfx::k_rc25d_trace),           gpu_bundle(gfork_gfx::k_rc25d_trace));
    check_bundle("k_rc25d_merge",           gpu_ptx(gfork_gfx::k_rc25d_merge),           gpu_spirv(gfork_gfx::k_rc25d_merge),           gpu_bundle(gfork_gfx::k_rc25d_merge));
    check_bundle("k_blend_cloud_puffs_sky", gpu_ptx(gfork_gfx::k_blend_cloud_puffs_sky), gpu_spirv(gfork_gfx::k_blend_cloud_puffs_sky), gpu_bundle(gfork_gfx::k_blend_cloud_puffs_sky));
    check_bundle("k_bilat_neck_60x34",      gpu_ptx(gfork_gfx::k_bilat_neck_60x34),      gpu_spirv(gfork_gfx::k_bilat_neck_60x34),      gpu_bundle(gfork_gfx::k_bilat_neck_60x34));
    check_bundle("k_lut9_tetra_grade",      gpu_ptx(gfork_gfx::k_lut9_tetra_grade),      gpu_spirv(gfork_gfx::k_lut9_tetra_grade),      gpu_bundle(gfork_gfx::k_lut9_tetra_grade));
    print("T4 PASS: 16/16 #gpu::kernel shaders emitted non-empty SPIR-V (GSHD) + PTX");
}

fn test_t5_live_gpu_parity() {
    var has_cuda = false;
    var has_igpu = false;
    var igpu_idx: i64 = -1;
    gfork_gfx::probe_gpus(has_cuda, has_igpu, igpu_idx);

    let ctx, ok = gfork_gfx::open_vulkan_or_best();
    defer gpu::close(ctx);
    if !ok || ctx.backend == gpu::Backend.CpuEmu {
        print("T5 SKIP: no hardware GPU backend available (has_cuda=", has_cuda, ", has_igpu=", has_igpu, ")");
        return;
    }

    // 5a: GPU `k_clay_stamp` vs CPU `clay_stamp_cpu` parity + `mip12` + NaN OOB guard
    let base_mat = gfork_gfx::pack_clay_rgb16(0.55, 0.80, 0.45, 0);
    let red_mat = gfork_gfx::pack_clay_rgb16(0.95, 0.25, 0.25, 1);
    var vol_cpu: u32[>..] = [];
    vol_cpu.resize(gfork_gfx::CLAY_N as i64, gfork_gfx::pack_clay_vox(16.0, base_mat));

    let d_vol = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_N);
    let d_l1 = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_L1_N);
    let d_mip12 = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_MIP12_N);
    gpu::upload_slice<u32>(ctx, d_vol, vol_cpu[..]);

    let k_stamp, ok_st = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_stamp), "k_clay_stamp");
    let k_ml1, ok_m1 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_mip_l1), "k_clay_mip_l1");
    let k_mp12, ok_m2 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_mip_pack12), "k_clay_mip_pack12");
    assert(ok_st && ok_m1 && ok_m2);

    gfork_gfx::clay_stamp_cpu(vol_cpu[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION, 0.0, 2.0, 0.0, 2.4, 2.4, 2.4, 0.3, base_mat);
    gfork_gfx::clay_stamp_cpu(vol_cpu[..], gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_SUB, 0.8, 3.2, 0.0, 0.9, 0.9, 0.9, 0.25, red_mat);
    gfork_gfx::clay_stamp_cpu(vol_cpu[..], gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_PAINT, 0.0, 4.4, 0.0, 0.8, 0.8, 0.8, 0.4, red_mat);
    let _ = gfork_gfx::dispatch_clay_stamp(ctx, k_stamp, d_vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_UNION, 0.0, 2.0, 0.0, 2.4, 2.4, 2.4, 0.3, base_mat);
    let _ = gfork_gfx::dispatch_clay_stamp(ctx, k_stamp, d_vol, gfork_gfx::CLAY_PRIM_BOX, gfork_gfx::CLAY_OP_SUB, 0.8, 3.2, 0.0, 0.9, 0.9, 0.9, 0.25, red_mat);
    let _ = gfork_gfx::dispatch_clay_stamp(ctx, k_stamp, d_vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_PAINT, 0.0, 4.4, 0.0, 0.8, 0.8, 0.8, 0.4, red_mat);
    // Direct GPU kernel dispatch (bypassing host guard!) to exercise shader-side NaN + invalid-enum fail-closed guards!
    let bad_nan_args: u64[12] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::arg_u32(gfork_gfx::CLAY_PRIM_SPHERE), gpu::arg_u32(gfork_gfx::CLAY_OP_UNION),
        gpu::arg_f32(f32_nan()), gpu::arg_f32(2.0), gpu::arg_f32(0.0),
        gpu::arg_f32(2.4), gpu::arg_f32(2.4), gpu::arg_f32(2.4),
        gpu::arg_f32(0.3), gpu::arg_u32(red_mat),
    ];
    let bad_op_args: u64[12] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::arg_u32(gfork_gfx::CLAY_PRIM_SPHERE), gpu::arg_u32(99),
        gpu::arg_f32(0.0), gpu::arg_f32(2.0), gpu::arg_f32(0.0),
        gpu::arg_f32(2.4), gpu::arg_f32(2.4), gpu::arg_f32(2.4),
        gpu::arg_f32(0.3), gpu::arg_u32(red_mat),
    ];
    let bad_prim_args: u64[12] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::arg_u32(99), gpu::arg_u32(gfork_gfx::CLAY_OP_UNION),
        gpu::arg_f32(0.0), gpu::arg_f32(2.0), gpu::arg_f32(0.0),
        gpu::arg_f32(4.0), gpu::arg_f32(4.0), gpu::arg_f32(4.0),
        gpu::arg_f32(0.3), gpu::arg_u32(red_mat),
    ];
    let bad_neg_r_args: u64[12] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::arg_u32(gfork_gfx::CLAY_PRIM_SPHERE), gpu::arg_u32(gfork_gfx::CLAY_OP_UNION),
        gpu::arg_f32(6.0), gpu::arg_f32(4.0), gpu::arg_f32(0.0),
        gpu::arg_f32(-5.0), gpu::arg_f32(1.0), gpu::arg_f32(1.0),
        gpu::arg_f32(0.3), gpu::arg_u32(red_mat),
    ];
    var p_bad_c = gpu::begin_compute(ctx);
    gpu::dispatch(p_bad_c, k_stamp, gfork_gfx::CLAY_N / 256, 1, 1, 256, 1, 1, 0, bad_nan_args[..]);
    gpu::dispatch(p_bad_c, k_stamp, gfork_gfx::CLAY_N / 256, 1, 1, 256, 1, 1, 0, bad_op_args[..]);
    gpu::dispatch(p_bad_c, k_stamp, gfork_gfx::CLAY_N / 256, 1, 1, 256, 1, 1, 0, bad_prim_args[..]);
    gpu::dispatch(p_bad_c, k_stamp, gfork_gfx::CLAY_N / 256, 1, 1, 256, 1, 1, 0, bad_neg_r_args[..]);
    let _, _ = gpu::end_compute(p_bad_c);
    let _ = gfork_gfx::dispatch_clay_stamp(ctx, k_stamp, d_vol, gfork_gfx::CLAY_PRIM_SPHERE, gfork_gfx::CLAY_OP_SUB, 500.0, 2.0, 0.0, 2.4, 2.4, 2.4, 0.3, red_mat);

    var p_mip = gpu::begin_compute(ctx);
    gfork_gfx::dispatch_clay_mip_build(p_mip, k_ml1, k_mp12, d_vol, d_l1, d_mip12);
    let _, _ = gpu::end_compute(p_mip);

    var vol_gpu: u32[>..] = [];
    vol_gpu.resize(gfork_gfx::CLAY_N as i64, 0);
    let d_vol2, _ = gpu::await_download_u32(gpu::download_async<u32>(ctx, d_vol), vol_gpu[..]);
    var mip_gpu: u32[>..] = [];
    mip_gpu.resize(gfork_gfx::CLAY_MIP12_N as i64, 0);
    let d_mip12_2, _ = gpu::await_download_u32(gpu::download_async<u32>(ctx, d_mip12), mip_gpu[..]);

    var max_sdf_err: f64 = 0.0;
    var mat_mismatch: i64 = 0;
    for i in 0..vol_cpu.len {
        let dc = gfork_gfx::unpack_clay_sdf(vol_cpu[i]) as f64;
        let dg = gfork_gfx::unpack_clay_sdf(vol_gpu[i]) as f64;
        let e = abs(dc - dg);
        if e > max_sdf_err { max_sdf_err = e; }
        let mc = vol_cpu[i] & 0xFFFF;
        let mg = vol_gpu[i] & 0xFFFF;
        let mr_d = abs(gfork_gfx::clay_mat_r(mc) - gfork_gfx::clay_mat_r(mg));
        let mg_d = abs(gfork_gfx::clay_mat_g(mc) - gfork_gfx::clay_mat_g(mg));
        let mb_d = abs(gfork_gfx::clay_mat_b(mc) - gfork_gfx::clay_mat_b(mg));
        if mr_d > 0.04 || mg_d > 0.04 || mb_d > 0.04 { mat_mismatch += 1; }
    }
    assert(max_sdf_err < 0.002 && mat_mismatch == 0);
    var mip_interior: i64 = 0;
    for i in 0..mip_gpu.len {
        let dm = gfork_gfx::unpack_clay_sdf(mip_gpu[i]) as f64;
        assert(is_finite(dm));
        if dm < 0.0 { mip_interior += 1; }
    }
    assert(mip_interior > 10);

    gpu::free<u32>(d_vol2);
    gpu::free<u32>(d_l1);
    gpu::free<u32>(d_mip12_2);
    gpu::unload(k_stamp);
    gpu::unload(k_ml1);
    gpu::unload(k_mp12);

    // 5b: GPU SWE mass conservation + CFL/NaN guard (32x32 basin, 16 steps, src_rate=0)
    let sw: u32 = 32;
    let sh: u32 = 32;
    let sn: i64 = 1024;
    var h_ter: f32[>..] = []; h_ter.resize(sn, 0.0);
    var h_wat: f32[>..] = []; h_wat.resize(sn, 0.0);
    var h_zero: f32[>..] = []; h_zero.resize(sn, 0.0);
    var mass0: f64 = 0.0;
    for y in 0..32 {
        for x in 0..32 {
            let idx = y * 32 + x;
            let dx = (x as f64) - 15.5;
            let dy = (y as f64) - 15.5;
            h_ter[idx] = ((dx * dx + dy * dy) * 0.005) as! f32;
            if dx * dx + dy * dy <= 25.0 {
                h_wat[idx] = 1.5;
                mass0 += 1.5;
            }
        }
    }
    let d_ter = gpu::alloc<f32>(ctx, sn);
    let d_wa = gpu::alloc<f32>(ctx, sn);
    let d_wb = gpu::alloc<f32>(ctx, sn);
    let d_fL = gpu::alloc<f32>(ctx, sn);
    let d_fR = gpu::alloc<f32>(ctx, sn);
    let d_fT = gpu::alloc<f32>(ctx, sn);
    let d_fB = gpu::alloc<f32>(ctx, sn);
    let d_waux = gpu::alloc<u32>(ctx, sn);
    gpu::upload_slice<f32>(ctx, d_ter, h_ter[..]);
    gpu::upload_slice<f32>(ctx, d_wa, h_wat[..]);
    gpu::upload_slice<f32>(ctx, d_wb, h_zero[..]);
    gpu::upload_slice<f32>(ctx, d_fL, h_zero[..]);
    gpu::upload_slice<f32>(ctx, d_fR, h_zero[..]);
    gpu::upload_slice<f32>(ctx, d_fT, h_zero[..]);
    gpu::upload_slice<f32>(ctx, d_fB, h_zero[..]);

    let k_flux, ok_fl = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_swe_flux), "k_swe_flux");
    let k_step, ok_sp = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_swe_step), "k_swe_step");
    assert(ok_fl && ok_sp);

    var p_swe = gpu::begin_compute(ctx);
    for it in 0..16 {
        let src_p = if (it & 1) == 0 { gpu::buf_ptr<f32>(d_wa) } else { gpu::buf_ptr<f32>(d_wb) };
        let dst_p = if (it & 1) == 0 { gpu::buf_ptr<f32>(d_wb) } else { gpu::buf_ptr<f32>(d_wa) };
        gfork_gfx::enqueue_swe_step(p_swe, k_flux, k_step, d_ter, src_p, dst_p,
                                    d_fL, d_fR, d_fT, d_fB, d_waux, sw, sh, 0.04, 2.4, 0.96, 0.0);
    }
    // Direct GPU kernel dispatches (bypassing host guard!) to exercise shader-side NaN & CFL > 0.5 guards!
    let sn_u: u32 = sw * sh;
    let swe_grp: u32 = (sn_u + 255) / 256;
    let af_nan: u64[17] = [
        gpu::buf_ptr<f32>(d_ter), gpu::arg_u32(sn_u), gpu::buf_ptr<f32>(d_wa), gpu::arg_u32(sn_u),
        gpu::buf_ptr<f32>(d_fL), gpu::arg_u32(sn_u), gpu::buf_ptr<f32>(d_fR), gpu::arg_u32(sn_u),
        gpu::buf_ptr<f32>(d_fT), gpu::arg_u32(sn_u), gpu::buf_ptr<f32>(d_fB), gpu::arg_u32(sn_u),
        gpu::arg_u32(sw), gpu::arg_u32(sh), gpu::arg_f32(f32_nan()), gpu::arg_f32(2.4), gpu::arg_f32(0.96),
    ];
    let ast_cfl: u64[20] = [
        gpu::buf_ptr<f32>(d_ter), gpu::arg_u32(sn_u), gpu::buf_ptr<f32>(d_wb), gpu::arg_u32(sn_u),
        gpu::buf_ptr<f32>(d_fL), gpu::arg_u32(sn_u), gpu::buf_ptr<f32>(d_fR), gpu::arg_u32(sn_u),
        gpu::buf_ptr<f32>(d_fT), gpu::arg_u32(sn_u), gpu::buf_ptr<f32>(d_fB), gpu::arg_u32(sn_u),
        gpu::buf_ptr<f32>(d_wa), gpu::arg_u32(sn_u), gpu::buf_ptr<u32>(d_waux), gpu::arg_u32(sn_u),
        gpu::arg_u32(sw), gpu::arg_u32(sh), gpu::arg_f32(5.0), gpu::arg_f32(0.0),
    ];
    gpu::dispatch(p_swe, k_flux, swe_grp, 1, 1, 256, 1, 1, 0, af_nan[..]);
    gpu::dispatch(p_swe, k_step, swe_grp, 1, 1, 256, 1, 1, 0, ast_cfl[..]);
    let _, _ = gpu::end_compute(p_swe);

    var wat_out: f32[>..] = []; wat_out.resize(sn, 0.0);
    var aux_out: u32[>..] = []; aux_out.resize(sn, 0);
    let d_wa2, _ = gpu::await_download_f32(gpu::download_async<f32>(ctx, d_wa), wat_out[..]);
    let d_waux2, _ = gpu::await_download_u32(gpu::download_async<u32>(ctx, d_waux), aux_out[..]);

    var mass1: f64 = 0.0;
    var nz_caus: i64 = 0;
    for i in 0..sn {
        let wv = wat_out[i] as f64;
        assert(is_finite(wv) && wv >= 0.0);
        mass1 += wv;
        if ((aux_out[i] >> 16) & 255) > 0 { nz_caus += 1; }
    }
    let drift = abs(mass1 - mass0) / mass0;
    assert(drift < 1.0e-4);
    assert(wat_out[15 * 32 + 21] > 0.01);
    assert(nz_caus > 30);

    // 5b2: GPU `k_rc25d_trace` + `k_rc25d_merge` with an injected NaN terrain cell (proves P0 #1 fail-closed!)
    h_ter[15 * 32 + 15] = f32_nan();
    gpu::upload_slice<f32>(ctx, d_ter, h_ter[..]);
    let d_rc0 = gpu::alloc<u32>(ctx, gfork_gfx::RC_N);
    let d_rc1 = gpu::alloc<u32>(ctx, gfork_gfx::RC_N);
    let d_rc2 = gpu::alloc<u32>(ctx, gfork_gfx::RC_N);
    let d_rc3 = gpu::alloc<u32>(ctx, gfork_gfx::RC_N);
    let d_gi = gpu::alloc<u32>(ctx, gfork_gfx::RC_N);
    let k_rct, ok_rct = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_rc25d_trace), "k_rc25d_trace");
    let k_rcm, ok_rcm = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_rc25d_merge), "k_rc25d_merge");
    assert(ok_rct && ok_rcm);
    var p_rc = gpu::begin_compute(ctx);
    gfork_gfx::enqueue_rc25d_update(p_rc, k_rct, k_rcm, d_ter, d_waux2, d_rc0, d_rc1, d_rc2, d_rc3, d_gi, sw, sh, 0, 4, 0.4, 0.8, 0.4);
    let _, _ = gpu::end_compute(p_rc);
    var gi_out: u32[>..] = []; gi_out.resize(gfork_gfx::RC_N as i64, 0);
    let d_gi2, _ = gpu::await_download_u32(gpu::download_async<u32>(ctx, d_gi), gi_out[..]);
    var nz_gi: i64 = 0;
    for i in 0..gi_out.len { if gi_out[i] != 0 { nz_gi += 1; } }
    assert(nz_gi > 16000);
    gpu::free<u32>(d_rc0);
    gpu::free<u32>(d_rc1);
    gpu::free<u32>(d_rc2);
    gpu::free<u32>(d_rc3);
    gpu::free<u32>(d_gi2);
    gpu::unload(k_rct);
    gpu::unload(k_rcm);

    gpu::free<f32>(d_ter);
    gpu::free<f32>(d_wa2);
    gpu::free<f32>(d_wb);
    gpu::free<f32>(d_fL);
    gpu::free<f32>(d_fR);
    gpu::free<f32>(d_fT);
    gpu::free<f32>(d_fB);
    gpu::free<u32>(d_waux2);
    gpu::unload(k_flux);
    gpu::unload(k_step);

    // 5c: Wave-2 Shinkai pipeline (`k_bilat_neck_60x34` + `k_lut9_tetra_grade`)
    let gw: i64 = 64;
    let gh: i64 = 36;
    let gn: i64 = gw * gh;
    var h_rgb: u32[>..] = []; h_rgb.resize(gn, 0);
    var h_aux: u32[>..] = []; h_aux.resize(gn, 0);
    for y in 0..gh {
        for x in 0..gw {
            let idx = y * gw + x;
            if y < 12 {
                h_rgb[idx] = gfork_gfx::pack_bgra_f32(0.32, 0.58, 0.90);
                h_aux[idx] = gfork_gfx::pack_gbuf_anime(160.0, 0.0, 1.0, 0.0, 0);
            } else if y < 24 {
                h_rgb[idx] = gfork_gfx::pack_bgra_f32(0.18, 0.55, 0.72);
                h_aux[idx] = gfork_gfx::pack_gbuf_anime(18.0, 0.0, 1.0, 0.0, 0);
            } else {
                h_rgb[idx] = gfork_gfx::pack_bgra_f32(0.24, 0.62, 0.28);
                h_aux[idx] = gfork_gfx::pack_gbuf_anime(10.0, 0.0, 1.0, 0.0, 4);
            }
        }
    }
    let d_in_rgb = gpu::alloc<u32>(ctx, gn);
    let d_in_aux = gpu::alloc<u32>(ctx, gn);
    let d_neck = gpu::alloc<u32>(ctx, gfork_gfx::W2_NECK_LEN);
    let d_lut9 = gpu::alloc<u32>(ctx, gfork_gfx::W2_LUT_TOTAL);
    let d_ntc64 = gpu::alloc<u32>(ctx, gfork_gfx::W2_NTC_TOTAL);
    let d_out_rgb = gpu::alloc<u32>(ctx, gn);
    gpu::upload_slice<u32>(ctx, d_in_rgb, h_rgb[..]);
    gpu::upload_slice<u32>(ctx, d_in_aux, h_aux[..]);
    gpu::upload_slice<u32>(ctx, d_lut9, gfork_gfx::SHINKAI_LUT9_U32[..]);
    gpu::upload_slice<u32>(ctx, d_ntc64, gfork_gfx::SHINKAI_NTC64_U32[..]);

    let k_neck, ok_nk = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_bilat_neck_60x34), "k_bilat_neck_60x34");
    let k_lut, ok_lt = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_lut9_tetra_grade), "k_lut9_tetra_grade");
    assert(ok_nk && ok_lt);

    // Zero-strength identity check
    let _ = gfork_gfx::dispatch_w2_shinkai_grade(ctx, k_neck, k_lut, d_in_rgb, d_in_aux, d_neck, d_lut9, d_ntc64, d_out_rgb, gw, gh, 0.0, 0.0);
    var out0: u32[>..] = []; out0.resize(gn, 0);
    let d_out_rgb2, _ = gpu::await_download_u32(gpu::download_async<u32>(ctx, d_out_rgb), out0[..]);
    for i in 0..gn { assert(out0[i] == h_rgb[i]); }

    // Active Shinkai grading check
    let _ = gfork_gfx::dispatch_w2_shinkai_grade(ctx, k_neck, k_lut, d_in_rgb, d_in_aux, d_neck, d_lut9, d_ntc64, d_out_rgb2, gw, gh, 1.0, 0.08);
    var out1: u32[>..] = []; out1.resize(gn, 0);
    let d_out_rgb3, _ = gpu::await_download_u32(gpu::download_async<u32>(ctx, d_out_rgb2), out1[..]);
    var changed: i64 = 0;
    for i in 0..gn {
        assert((out1[i] >> 24) == 0xFF);
        if out1[i] != h_rgb[i] { changed += 1; }
    }
    assert(changed > gn / 2);

    gpu::free<u32>(d_in_rgb);
    gpu::free<u32>(d_in_aux);
    gpu::free<u32>(d_neck);
    gpu::free<u32>(d_lut9);
    gpu::free<u32>(d_ntc64);
    gpu::free<u32>(d_out_rgb3);
    gpu::unload(k_neck);
    gpu::unload(k_lut);

    print("T5 PASS: live GPU parity (clay_err=", max_sdf_err, ", swe_drift=", drift, ", w2_changed=", changed, ")");
}

fn main() {
    var cpu_only = false;
    let argv = args();
    for i in 0..argv.len {
        if argv[i] == "--cpu-only" { cpu_only = true; }
    }
    assert(gfork_gfx::PACKAGE_VERSION == "0.1.0");
    test_t1_math_sdf_and_oklab();
    test_t2_sculpt_clay_lipschitz_and_oob();
    test_t3_water_cpu_and_shinkai_assets();
    test_t4_all_16_kernels_spirv_and_ptx();
    if cpu_only {
        print("T5 SKIP: --cpu-only");
    } else {
        test_t5_live_gpu_parity();
    }
    print("PHASE54B_GFORK_GFX_OK");
}
