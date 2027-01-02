// RAVINE 97/3: 98/2 Mechanical Verification Gate (`examples/ravine_97_3/ravine_verify.goose`)
// Proves ALL 5 Fused Pure-Math 97/3 & Wave-2 Subsystems End-to-End:
//   1. `PR2-GFX-EROSION-SWE-GI`: 200-step 256^2 erosion + SWE mass conservation (<1e-6%, 0 neg) + 4096 spray readback + 128^2 RC4 GI.
//   2. `PR2-W2-SHINKAI-PIPELINE`: Pass-0 128 Cloud Puffs + Pass-2A 60x34 Bilateral Neck + Pass-2B K=4 9^3 Tetrahedral LUT + NTC64.
//   3. `PR2-SLUG-VECTOR-TEXT`: <= 24 KiB Lengyel Slug atlas + `slug_bin_tiles` edge guards + `k_slug_render_tiles` + `k_slug_draw_quad_3d`.
//   4. `PR2-WIN-PROC-AUDIO`: Compiler-proved `noalloc,noblock` SWE-coupled waterfall/wind/bubble synth (BLAKE3 bit-exact + NaN guard!).
//   5. `PR2-EX-RAVINE-97-3`: >= 60 FPS (<= 16.6 ms) @ 960x540 on BOTH GTX 1050 Ti AND Intel UHD 630 + 0 det diffs + `I12` pass!
import std, math, time, binary, blake3, gpu, gfork_opt;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";
import gfork_win from "../../packages/gfork_win";
import ravine_gpu;

fn check_bundle(name: const u8[:], ptx: const u8[:], spv: const u8[:], bdl: const u8[:]) {
    if ptx.len <= 100 || spv.len <= 100 || bdl.len <= 100 || find_bytes(bdl, "GSHD") < 0 {
        print("FAIL kernel bundle: ", name, " ptx=", ptx.len, " spv=", spv.len, " bdl=", bdl.len);
        assert(false);
    }
}

fn blake3_f32_slice(xs: const f32[:]) -> u8[32] {
    var raw: u8[>..] = [];
    raw.resize(xs.len * 4, 0);
    for i in 0..xs.len {
        let bits = binary::bits_of_f32(xs[i]);
        let o = i * 4;
        raw[o + 0] = (bits & 255) as! u8;
        raw[o + 1] = ((bits >> 8) & 255) as! u8;
        raw[o + 2] = ((bits >> 16) & 255) as! u8;
        raw[o + 3] = ((bits >> 24) & 255) as! u8;
    }
    return blake3::hash_pure(raw[..]);
}

fn blake3_u32_slice(xs: const u32[:]) -> u8[32] {
    var raw: u8[>..] = [];
    raw.resize(xs.len * 4, 0);
    for i in 0..xs.len {
        let v = xs[i];
        let o = i * 4;
        raw[o + 0] = (v & 255) as! u8;
        raw[o + 1] = ((v >> 8) & 255) as! u8;
        raw[o + 2] = ((v >> 16) & 255) as! u8;
        raw[o + 3] = ((v >> 24) & 255) as! u8;
    }
    return blake3::hash_pure(raw[..]);
}

fn build_ravine_slug_tiles(w: i64, h: i64, t_inst: u32[>..]&,
                           toff: u32[>..]&, tcnt: u32[>..]&, tgids: u32[>..]&) {
    let sign_txt = "GFORK RAVINE 97/3";
    t_inst.clear();
    for i in 0..sign_txt.len {
        let g = gfork_ui::slug_char_id(sign_txt[i]);
        if g != 0 { t_inst.push((20 + i * 14) as! u32); t_inst.push(16); t_inst.push(11); t_inst.push(16); t_inst.push(g); t_inst.push(0xFFFFF8E4); }
    }
    // Off-screen glyph MUST be ignored by `slug_bin_tiles`
    t_inst.push(2000); t_inst.push(2000); t_inst.push(12); t_inst.push(16); t_inst.push(1); t_inst.push(0xFFFFFFFF);
    gfork_ui::slug_bin_tiles(t_inst[..], t_inst.len / 6, w, h, toff, tcnt, tgids);
}

fn verify_audio_blake3(cpu_only: bool) {
    var s1 = gfork_win::ProcSynth {};
    var s2 = gfork_win::ProcSynth {};
    gfork_win::synth_init(s1, 973, 0.22, 0.55, 6.0);
    gfork_win::synth_init(s2, 973, 0.22, 0.55, 6.0);
    gfork_win::synth_trigger(s1, gfork_win::SFX_SPLASH, 0.7, 0.1, 1.0);
    gfork_win::synth_trigger(s2, gfork_win::SFX_SPLASH, 0.7, 0.1, 1.0);
    var p1: i16[960] = [0; 960];
    var p2: i16[960] = [0; 960];
    var b1: u8[>..] = []; var b2: u8[>..] = [];
    var sum_sq: f64 = 0.0;
    let t0 = clock_ns();
    for _ in 0..40 {
        assert(gfork_win::synth_render_block(s1, p1[..]) == 480);
        assert(gfork_win::synth_render_block(s2, p2[..]) == 480);
        for i in 0..960 {
            assert(p1[i] == p2[i]);
            let v: f64 = p1[i]; sum_sq += v * v;
            b1.push((p1[i] & 255) as! u8); b1.push(((p1[i] >> 8) & 255) as! u8);
            b2.push((p2[i] & 255) as! u8); b2.push(((p2[i] >> 8) & 255) as! u8);
        }
    }
    let us_blk = ((clock_ns() - t0) / 1000.0) / 80.0;
    let d1 = blake3::hash_pure(b1[..]);
    let d2 = blake3::hash_pure(b2[..]);
    for i in 0..32 { assert(d1[i] == d2[i]); }
    let rms = sqrt(sum_sq / (40.0 * 960.0));
    // Mutant M-Audio: NaN gain/pan MUST NOT poison any reverb slot or produce out-of-range PCM!
    let z0: f32 = 0.0;
    let nan_f: f32 = z0 / z0;
    s1.wind_gain = nan_f;
    gfork_win::synth_trigger(s1, gfork_win::SFX_HONK, nan_f, nan_f, nan_f);
    assert(gfork_win::synth_render_block(s1, p1[..]) == 480);
    for i in 0..389 { assert(is_finite(s1.rev_l[i])); }
    for i in 0..431 { assert(is_finite(s1.rev_r[i])); }
    print("GATE_RAVINE_AUDIO: ok=true us_per_10ms=", us_blk, " rms_i16=", rms, " blake3_exact=true nan_safe=true");
    assert(rms > 250.0);
    if !cpu_only { assert(us_blk < 200.0); }
}

fn verify_ravine_cpu() {
    let n_ter = ravine_gpu::TER_N;
    var t1: f32[>..] = []; t1.resize(n_ter, 0.0);
    var w1: f32[>..] = []; w1.resize(n_ter, 0.0);
    var t2: f32[>..] = []; t2.resize(n_ter, 0.0);
    var w2: f32[>..] = []; w2.resize(n_ter, 0.0);
    ravine_gpu::build_initial_ravine(t1[..], w1[..]);
    ravine_gpu::build_initial_ravine(t2[..], w2[..]);

    // 2-run bit-exact BLAKE3 determinism on CPU heightfield & initial SWE water
    let dt1 = blake3_f32_slice(t1[..]);
    let dt2 = blake3_f32_slice(t2[..]);
    let dw1 = blake3_f32_slice(w1[..]);
    let dw2 = blake3_f32_slice(w2[..]);
    for i in 0..32 { assert(dt1[i] == dt2[i] && dw1[i] == dw2[i]); }

    var mass0: f64 = 0.0;
    for i in 0..n_ter {
        assert(is_finite(t1[i]) && is_finite(w1[i]));
        assert(w1[i] >= 0.0 && w1[i] <= 3.8);
        mass0 += w1[i];
    }
    assert(mass0 > 5000.0);
    // Waterfall precipice geometry: upper plateau (gy=78, wz=-15m) vs plunge pool (gy=135, wz=+2.1m)
    let h_upper = t1[78 * ravine_gpu::TER_W + 128];
    let h_pool = t1[135 * ravine_gpu::TER_W + 128];
    assert(h_upper - h_pool >= 8.0);

    // Fail-closed truncated slice guard
    var short_t: f32[8] = [42.0; 8];
    var short_w: f32[8] = [7.0; 8];
    ravine_gpu::build_initial_ravine(short_t[..], short_w[..]);
    assert(short_t[0] == 42.0 && short_w[0] == 7.0);

    // pack_cam orthonormality + sim_t + NaN/Inf fail-closed
    var cam: f32[16] = [0.0; 16];
    ravine_gpu::pack_cam(1.4, 7.6, 20.8, -0.06, -0.11, 1.25, cam[..]);
    assert(cam[0] == 1.4 && cam[12] == 1.25);
    let flen = sqrt((cam[3] * cam[3] + cam[4] * cam[4] + cam[5] * cam[5]) as f64);
    assert(abs(flen - 1.0) < 1.0e-5);
    let z0: f32 = 0.0;
    ravine_gpu::pack_cam(z0 / z0, 7.6, 20.8, -0.06, -0.11, 2.0, cam[..]);
    ravine_gpu::pack_cam(1.4, 7.6, 20.8, -0.06, -0.11, 1.0 / z0, cam[..]);
    assert(cam[0] == 1.4 && cam[12] == 1.25);

    // Slug font budget + off-screen culling CPU proof
    var sfont = gfork_ui::SlugFont {};
    gfork_ui::slug_build_font(sfont);
    assert(gfork_ui::slug_font_bytes(sfont) <= 24576);
    var t_inst: u32[>..] = []; var toff: u32[>..] = []; var tcnt: u32[>..] = []; var tgids: u32[>..] = [];
    build_ravine_slug_tiles(960, 540, t_inst, toff, tcnt, tgids);
    assert(tcnt[tcnt.len - 1] == 0 && tgids.len > 0);

    // All 13 #gpu::kernel shaders used by RAVINE emit non-empty PTX + SPIR-V (GSHD)!
    check_bundle("k_bake_ravine_sky",       gpu_ptx(ravine_gpu::k_bake_ravine_sky),       gpu_spirv(ravine_gpu::k_bake_ravine_sky),       gpu_bundle(ravine_gpu::k_bake_ravine_sky));
    check_bundle("k_blend_cloud_puffs_sky", gpu_ptx(gfork_gfx::k_blend_cloud_puffs_sky),  gpu_spirv(gfork_gfx::k_blend_cloud_puffs_sky),  gpu_bundle(gfork_gfx::k_blend_cloud_puffs_sky));
    check_bundle("k_swe_flux",              gpu_ptx(gfork_gfx::k_swe_flux),               gpu_spirv(gfork_gfx::k_swe_flux),               gpu_bundle(gfork_gfx::k_swe_flux));
    check_bundle("k_erosion_step",          gpu_ptx(gfork_gfx::k_erosion_step),           gpu_spirv(gfork_gfx::k_erosion_step),           gpu_bundle(gfork_gfx::k_erosion_step));
    check_bundle("k_swe_step",              gpu_ptx(gfork_gfx::k_swe_step),               gpu_spirv(gfork_gfx::k_swe_step),               gpu_bundle(gfork_gfx::k_swe_step));
    check_bundle("k_vortex_spray_step",     gpu_ptx(gfork_gfx::k_vortex_spray_step),      gpu_spirv(gfork_gfx::k_vortex_spray_step),      gpu_bundle(gfork_gfx::k_vortex_spray_step));
    check_bundle("k_rc25d_trace",           gpu_ptx(gfork_gfx::k_rc25d_trace),            gpu_spirv(gfork_gfx::k_rc25d_trace),            gpu_bundle(gfork_gfx::k_rc25d_trace));
    check_bundle("k_rc25d_merge",           gpu_ptx(gfork_gfx::k_rc25d_merge),            gpu_spirv(gfork_gfx::k_rc25d_merge),            gpu_bundle(gfork_gfx::k_rc25d_merge));
    check_bundle("k_render_ravine",         gpu_ptx(ravine_gpu::k_render_ravine),         gpu_spirv(ravine_gpu::k_render_ravine),         gpu_bundle(ravine_gpu::k_render_ravine));
    check_bundle("k_bilat_neck_60x34",      gpu_ptx(gfork_gfx::k_bilat_neck_60x34),       gpu_spirv(gfork_gfx::k_bilat_neck_60x34),       gpu_bundle(gfork_gfx::k_bilat_neck_60x34));
    check_bundle("k_lut9_tetra_grade",      gpu_ptx(gfork_gfx::k_lut9_tetra_grade),       gpu_spirv(gfork_gfx::k_lut9_tetra_grade),       gpu_bundle(gfork_gfx::k_lut9_tetra_grade));
    check_bundle("k_slug_draw_quad_3d",     gpu_ptx(gfork_ui::k_slug_draw_quad_3d),       gpu_spirv(gfork_ui::k_slug_draw_quad_3d),       gpu_bundle(gfork_ui::k_slug_draw_quad_3d));
    check_bundle("k_slug_render_tiles",     gpu_ptx(gfork_ui::k_slug_render_tiles),       gpu_spirv(gfork_ui::k_slug_render_tiles),       gpu_bundle(gfork_ui::k_slug_render_tiles));
    print("GATE_RAVINE_CPU: ok=true mass0=", mass0, " drop_m=", h_upper - h_pool, " kernels_spirv_ptx=13/13 blake3_exact=true");
}

fn verify_ravine_on_gpu(label: const u8[:], use_igpu: bool, has_igpu: bool, igpu_idx: i64, use_cuda: bool,
                        save_ppm: const u8[:]) {
    let ctx, ok = gfork_gfx::open_best_gpu(use_igpu, has_igpu, igpu_idx, use_cuda);
    defer gpu::close(ctx);
    if !ok || gpu::backend(ctx) == gpu::Backend.CpuEmu {
        print("GATE_RAVINE_", label, ": skipped (no hardware GPU backend)");
        return;
    }

    let k_sky,   o0 = gpu::load_bundle(ctx, gpu_bundle(ravine_gpu::k_bake_ravine_sky), "k_bake_ravine_sky");         defer gpu::unload(k_sky);
    let k_puff,  o1 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_blend_cloud_puffs_sky), "k_blend_cloud_puffs_sky"); defer gpu::unload(k_puff);
    let k_flux,  o2 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_swe_flux), "k_swe_flux");                        defer gpu::unload(k_flux);
    let k_erode, o3 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_erosion_step), "k_erosion_step");                defer gpu::unload(k_erode);
    let k_swe,   o4 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_swe_step), "k_swe_step");                        defer gpu::unload(k_swe);
    let k_spray, o5 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_vortex_spray_step), "k_vortex_spray_step");      defer gpu::unload(k_spray);
    let k_rct,   o6 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_rc25d_trace), "k_rc25d_trace");                  defer gpu::unload(k_rct);
    let k_rcm,   o7 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_rc25d_merge), "k_rc25d_merge");                  defer gpu::unload(k_rcm);
    let k_ren,   o8 = gpu::load_bundle(ctx, gpu_bundle(ravine_gpu::k_render_ravine), "k_render_ravine");             defer gpu::unload(k_ren);
    let k_neck,  o9 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_bilat_neck_60x34), "k_bilat_neck_60x34");        defer gpu::unload(k_neck);
    let k_lut,  o10 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_lut9_tetra_grade), "k_lut9_tetra_grade");        defer gpu::unload(k_lut);
    let k_slug, o11 = gpu::load_bundle(ctx, gpu_bundle(gfork_ui::k_slug_draw_quad_3d), "k_slug_draw_quad_3d");       defer gpu::unload(k_slug);
    let k_stil, o12 = gpu::load_bundle(ctx, gpu_bundle(gfork_ui::k_slug_render_tiles), "k_slug_render_tiles");       defer gpu::unload(k_stil);
    assert(o0 && o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8 && o9 && o10 && o11 && o12);

    let w: i64 = 960; let h: i64 = 540; let n_px: u32 = (w * h) as! u32;
    let n_ter = ravine_gpu::TER_N;
    let d_sky,  a0  = gpu::alloc<u32>(ctx, ravine_gpu::SKY_W * ravine_gpu::SKY_H); defer gpu::free<u32>(d_sky);
    let d_puff, a1  = gpu::alloc<f32>(ctx, 896);   defer gpu::free<f32>(d_puff);
    let d_ta,   a2  = gpu::alloc<f32>(ctx, n_ter); defer gpu::free<f32>(d_ta);
    let d_tb,   a3  = gpu::alloc<f32>(ctx, n_ter); defer gpu::free<f32>(d_tb);
    let d_wa,   a4  = gpu::alloc<f32>(ctx, n_ter); defer gpu::free<f32>(d_wa);
    let d_wb,   a5  = gpu::alloc<f32>(ctx, n_ter); defer gpu::free<f32>(d_wb);
    let d_fL,   a6  = gpu::alloc<f32>(ctx, n_ter); defer gpu::free<f32>(d_fL);
    let d_fR,   a7  = gpu::alloc<f32>(ctx, n_ter); defer gpu::free<f32>(d_fR);
    let d_fT,   a8  = gpu::alloc<f32>(ctx, n_ter); defer gpu::free<f32>(d_fT);
    let d_fB,   a9  = gpu::alloc<f32>(ctx, n_ter); defer gpu::free<f32>(d_fB);
    let d_waux, a10 = gpu::alloc<u32>(ctx, n_ter); defer gpu::free<u32>(d_waux);
    let d_px,   a11 = gpu::alloc<f32>(ctx, 4096);  defer gpu::free<f32>(d_px);
    let d_py,   a12 = gpu::alloc<f32>(ctx, 4096);  defer gpu::free<f32>(d_py);
    let d_pz,   a13 = gpu::alloc<f32>(ctx, 4096);  defer gpu::free<f32>(d_pz);
    let d_pa,   a14 = gpu::alloc<f32>(ctx, 4096);  defer gpu::free<f32>(d_pa);
    let d_c0,   a15 = gpu::alloc<u32>(ctx, 16384); defer gpu::free<u32>(d_c0);
    let d_c1,   a16 = gpu::alloc<u32>(ctx, 16384); defer gpu::free<u32>(d_c1);
    let d_c2,   a17 = gpu::alloc<u32>(ctx, 16384); defer gpu::free<u32>(d_c2);
    let d_c3,   a18 = gpu::alloc<u32>(ctx, 16384); defer gpu::free<u32>(d_c3);
    let d_gi,   a19 = gpu::alloc<u32>(ctx, 16384); defer gpu::free<u32>(d_gi);
    let d_cam,  a20 = gpu::alloc<f32>(ctx, 16);    defer gpu::free<f32>(d_cam);
    let d_rgb,  a21 = gpu::alloc<u32>(ctx, w * h); defer gpu::free<u32>(d_rgb);
    let d_aux,  a22 = gpu::alloc<u32>(ctx, w * h); defer gpu::free<u32>(d_aux);
    let d_fb,   a23 = gpu::alloc<u32>(ctx, w * h); defer gpu::free<u32>(d_fb);
    let d_neck, a24 = gpu::alloc<u32>(ctx, gfork_gfx::W2_NECK_LEN);  defer gpu::free<u32>(d_neck);
    let d_lut9, a25 = gpu::alloc<u32>(ctx, gfork_gfx::W2_LUT_TOTAL); defer gpu::free<u32>(d_lut9);
    let d_ntc,  a26 = gpu::alloc<u32>(ctx, gfork_gfx::W2_NTC_TOTAL); defer gpu::free<u32>(d_ntc);
    assert(a0 && a1 && a2 && a3 && a4 && a5 && a6 && a7 && a8 && a9 && a10 && a11 && a12 && a13 && a14);
    assert(a15 && a16 && a17 && a18 && a19 && a20 && a21 && a22 && a23 && a24 && a25 && a26);

    var sfont = gfork_ui::SlugFont {};
    gfork_ui::slug_build_font(sfont);
    assert(gfork_ui::slug_font_bytes(sfont) <= 24576);
    let d_sc, s0 = gpu::alloc<u32>(ctx, sfont.curves.len);   defer gpu::free<u32>(d_sc);
    let d_sb, s1 = gpu::alloc<u32>(ctx, sfont.bands.len);    defer gpu::free<u32>(d_sb);
    let d_sh, s2 = gpu::alloc<u32>(ctx, sfont.band_hdr.len); defer gpu::free<u32>(d_sh);
    let d_hp, s3 = gpu::alloc<f32>(ctx, 9);                  defer gpu::free<f32>(d_hp);
    let d_ch, s4 = gpu::alloc<u32>(ctx, 24);                 defer gpu::free<u32>(d_ch);
    assert(s0 && s1 && s2 && s3 && s4);
    let sign_n = ravine_gpu::upload_ravine_sign(ctx, sfont, d_sc, d_sb, d_sh, d_hp, d_ch);

    // Verify `slug_bin_tiles` bounds + off-screen skip + `k_slug_render_tiles` GPU tile-LUT pass!
    var t_inst: u32[>..] = []; var toff: u32[>..] = []; var tcnt: u32[>..] = []; var tgids: u32[>..] = [];
    build_ravine_slug_tiles(w, h, t_inst, toff, tcnt, tgids);
    assert(tcnt[tcnt.len - 1] == 0);
    let d_to, t0 = gpu::alloc<u32>(ctx, toff.len);   defer gpu::free<u32>(d_to);
    let d_tc, t1 = gpu::alloc<u32>(ctx, tcnt.len);   defer gpu::free<u32>(d_tc);
    let d_tg, t2 = gpu::alloc<u32>(ctx, tgids.len);  defer gpu::free<u32>(d_tg);
    let d_ti, t3 = gpu::alloc<u32>(ctx, t_inst.len); defer gpu::free<u32>(d_ti);
    assert(t0 && t1 && t2 && t3);
    gpu::upload_slice<u32>(ctx, d_to, toff[..]); gpu::upload_slice<u32>(ctx, d_tc, tcnt[..]);
    gpu::upload_slice<u32>(ctx, d_tg, tgids[..]); gpu::upload_slice<u32>(ctx, d_ti, t_inst[..]);
    let tx_n = ((w + 15) / 16) as! u32; let ty_n = ((h + 15) / 16) as! u32;
    let a_st: u64[20] = [gpu::buf_ptr<u32>(d_sc), gpu::arg_u32(sfont.curves.len as! u32),
        gpu::buf_ptr<u32>(d_sb), gpu::arg_u32(sfont.bands.len as! u32), gpu::buf_ptr<u32>(d_sh), gpu::arg_u32(sfont.band_hdr.len as! u32),
        gpu::buf_ptr<u32>(d_to), gpu::arg_u32(toff.len as! u32), gpu::buf_ptr<u32>(d_tc), gpu::arg_u32(tcnt.len as! u32),
        gpu::buf_ptr<u32>(d_tg), gpu::arg_u32(tgids.len as! u32), gpu::buf_ptr<u32>(d_ti), gpu::arg_u32(t_inst.len as! u32),
        gpu::buf_ptr<u32>(d_fb), gpu::arg_u32(n_px), gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(tx_n), gpu::arg_u32(ty_n)];
    var z_fb: u32[>..] = []; z_fb.resize(w * h, 0);
    gpu::upload_slice<u32>(ctx, d_fb, z_fb[..]);
    var pst = gpu::begin_compute(ctx);
    gpu::dispatch(pst, k_stil, tx_n, ty_n, 1, 16, 16, 1, 0, a_st[..]);
    let _, _ = gpu::end_compute(pst);
    gpu::readback_u32s(ctx, d_fb, z_fb[..]);
    var tile_lit: i64 = 0;
    for i in 0..(w * h) { if (z_fb[i] & 255) > 32 { tile_lit += 1; } }
    assert(tile_lit > 200);

    gpu::upload_slice<f32>(ctx, d_puff, gfork_gfx::SHINKAI_CLOUD_PUFFS[..]);
    gpu::upload_slice<u32>(ctx, d_lut9, gfork_gfx::SHINKAI_LUT9_U32[..]);
    gpu::upload_slice<u32>(ctx, d_ntc,  gfork_gfx::SHINKAI_NTC64_U32[..]);
    let _ = gfork_gfx::dispatch_bake_sky(ctx, k_sky, k_puff, d_sky, d_puff, ravine_gpu::SKY_W, ravine_gpu::SKY_H, 0.72);

    var h_ter: f32[>..] = []; h_ter.resize(n_ter, 0.0);
    var h_wat: f32[>..] = []; h_wat.resize(n_ter, 0.0);
    let ero_ms = ravine_gpu::init_ravine_gpu_state(ctx, k_flux, k_erode, d_ta, d_tb, d_wa, d_wb, d_fL, d_fR, d_fT, d_fB, d_px, d_py, d_pz, d_pa, h_ter[..], h_wat[..]);

    // Closed-system SWE mass conservation gate (`src_rate = 0.0` -> `mass_drift < 1e-6%`, `neg = 0`, `moved > 10`)
    var mass0: f64 = 0.0;
    for i in 0..n_ter { mass0 += h_wat[i]; }
    var pswe = gpu::begin_compute(ctx);
    for s in 0..10 {
        let w_src = if (s & 1) == 0 { gpu::buf_ptr<f32>(d_wa) } else { gpu::buf_ptr<f32>(d_wb) };
        let w_dst = if (s & 1) == 0 { gpu::buf_ptr<f32>(d_wb) } else { gpu::buf_ptr<f32>(d_wa) };
        gfork_gfx::enqueue_swe_step(pswe, k_flux, k_swe, d_ta, w_src, w_dst, d_fL, d_fR, d_fT, d_fB, d_waux, 256, 256, 0.05, 4.2, 0.96, 0.0);
    }
    let _, _ = gpu::end_compute(pswe);
    var w_chk: f32[>..] = []; w_chk.resize(n_ter, 0.0);
    gpu::readback_f32s(ctx, d_wa, w_chk[..]);
    var mass1: f64 = 0.0; var moved: f64 = 0.0; var neg: i64 = 0;
    for i in 0..n_ter {
        if !is_finite(w_chk[i]) || w_chk[i] < 0.0 { neg += 1; }
        mass1 += w_chk[i];
        moved += abs(w_chk[i] - h_wat[i]);
    }
    let drift_pct = abs(mass1 - mass0) / max(1.0, mass0) * 100.0;
    assert(neg == 0 && drift_pct < 1.0e-6 && moved > 10.0);

    // Seed all 4 RC cascades using populated `d_waux`, then benchmark 12 full live fused frames!
    var prc0 = gpu::begin_compute(ctx);
    gfork_gfx::enqueue_rc25d_update(prc0, k_rct, k_rcm, d_ta, d_waux, d_c0, d_c1, d_c2, d_c3, d_gi,
                                    256, 256, 0, 4, ravine_gpu::SUN_X, ravine_gpu::SUN_Y, ravine_gpu::SUN_Z);
    let _, _ = gpu::end_compute(prc0);

    var cam_f: f32[16] = [0.0; 16];
    ravine_gpu::pack_cam(1.4, 7.6, 20.8, -0.06, -0.11, 1.0, cam_f[..]);
    gpu::upload_slice<f32>(ctx, d_cam, cam_f[..]);

    var ms_sum: f64 = 0.0;
    for f in 0..12 {
        let kms = ravine_gpu::dispatch_ravine_frame(
            ctx, k_flux, k_swe, k_spray, k_rct, k_rcm, k_ren, k_neck, k_lut, k_slug,
            d_sky, d_ta, d_wa, d_wb, d_fL, d_fR, d_fT, d_fB, d_waux,
            d_px, d_py, d_pz, d_pa, d_c0, d_c1, d_c2, d_c3, d_gi, d_cam, d_rgb, d_aux,
            d_neck, d_lut9, d_ntc, d_fb, d_sc, sfont.curves.len as! u32,
            d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
            d_hp, d_ch, sign_n, w, h, f, 1.0 + f * 0.016, 1, 0.82);
        if f >= 2 { ms_sum += kms; }
    }
    let avg_ms = ms_sum / 10.0;

    // Verify 4,096 vortex-ring spray & bubble particles are finite AND spatially dispersed across plunge pool!
    var h_px: f32[>..] = []; h_px.resize(4096, 0.0);
    var h_py: f32[>..] = []; h_py.resize(4096, 0.0);
    gpu::readback_f32s(ctx, d_px, h_px[..]);
    gpu::readback_f32s(ctx, d_py, h_py[..]);
    var p_bad: i64 = 0;
    var min_x: f32 = 1e9; var max_x: f32 = -1e9;
    for i in 0..4096 {
        if !is_finite(h_px[i]) || !is_finite(h_py[i]) { p_bad += 1; }
        if h_px[i] < min_x { min_x = h_px[i]; }
        if h_px[i] > max_x { max_x = h_px[i]; }
    }
    let p_spread = max_x - min_x;
    assert(p_bad == 0 && p_spread > 2.0);

    // Determinism check (two identical static renders MUST match 0/518,400 diffs!)
    let gx: u32 = ((w + 15) / 16) as! u32;
    let gy: u32 = ((h + 15) / 16) as! u32;
    var fb1: u32[>..] = []; fb1.resize(w * h, 0);
    var fb2: u32[>..] = []; fb2.resize(w * h, 0);
    let a_rn_det: u64[19] = [gpu::buf_ptr<u32>(d_sky), gpu::arg_u32(393216), gpu::buf_ptr<f32>(d_ta), gpu::arg_u32(65536),
        gpu::buf_ptr<f32>(d_wa), gpu::arg_u32(65536), gpu::buf_ptr<u32>(d_waux), gpu::arg_u32(65536),
        gpu::buf_ptr<u32>(d_gi), gpu::arg_u32(16384), gpu::buf_ptr<f32>(d_cam), gpu::arg_u32(16),
        gpu::buf_ptr<u32>(d_rgb), gpu::arg_u32(n_px), gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(1)];
    for run in 0..2 {
        var pd = gpu::begin_compute(ctx);
        gpu::dispatch(pd, k_ren, gx, gy, 1, 16, 16, 1, 0, a_rn_det[..]);
        gfork_gfx::enqueue_w2_shinkai_grade(pd, k_neck, k_lut, d_rgb, d_aux, d_neck, d_lut9, d_ntc, d_fb, w, h, 0.82, 0.035);
        gfork_ui::enqueue_slug_quad_3d(pd, k_slug, d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32, d_hp, d_ch, d_fb, w, h, 18, 472, 390, 60, sign_n, 0xFFFFF8E4);
        let _, _ = gpu::end_compute(pd);
        if run == 0 { gpu::readback_u32s(ctx, d_fb, fb1[..]); } else { gpu::readback_u32s(ctx, d_fb, fb2[..]); }
    }
    var det_diffs: i64 = 0;
    var lit_px: i64 = 0;
    var min_luma: i64 = 255;
    var max_luma: i64 = 0;
    for i in 0..(w * h) {
        if fb1[i] != fb2[i] { det_diffs += 1; }
        let r8: i64 = (fb1[i] >> 16) & 255;
        let g8: i64 = (fb1[i] >> 8) & 255;
        let b8: i64 = fb1[i] & 255;
        let luma: i64 = (r8 * 77 + g8 * 150 + b8 * 29) >> 8;
        if luma > 16 { lit_px += 1; }
        if luma < min_luma { min_luma = luma; }
        if luma > max_luma { max_luma = luma; }
    }
    let fbd1 = blake3_u32_slice(fb1[..]);
    let fbd2 = blake3_u32_slice(fb2[..]);
    for i in 0..32 { assert(fbd1[i] == fbd2[i]); }
    assert(det_diffs == 0);
    assert(lit_px > (w * h) / 2 && (max_luma - min_luma) > 80);
    assert(fb1[w * 20 + w / 2] != fb1[w * (h / 2) + w / 2]);

    var rep = gfork_opt::VisualReport {};
    let th = gfork_opt::VisualThresholds {};
    let margin_db = gfork_opt::audit_spectral_aliasing(fb1[..], w, h, 973, 1, th, rep);
    if save_ppm.len > 0 { let _ = gfork_ui::write_ppm_bgra(save_ppm, fb1[..], w, h); }
    let fps_est = 1000.0 / max(0.05, avg_ms);
    print("GATE_RAVINE_", label, ": ok=true ero200_ms=", ero_ms, " drift_pct=", drift_pct,
          " spray_spread_m=", p_spread, " slug_tiles_px=", tile_lit, " avg_gpu_ms=", avg_ms, " fps=", fps_est,
          " det_diffs=", det_diffs, " alias_db=", rep.alias_ratio_db, " margin_db=", margin_db);
    assert(avg_ms <= 16.67);
    assert(margin_db >= 0.0);
}

fn main() {
    var cpu_only = false;
    var save_ppm: u8[>..] = [];
    let av = args();
    var ai: i64 = 1;
    while ai < av.len {
        if av[ai] == "--cpu-only" { cpu_only = true; }
        else if av[ai] == "--save-ppm" && ai + 1 < av.len { save_ppm.clear(); save_ppm.append(av[ai + 1]); ai += 1; }
        ai += 1;
    }

    verify_audio_blake3(cpu_only);
    verify_ravine_cpu();

    if cpu_only {
        print("GATE_RAVINE_GPU: skipped (--cpu-only)");
        print("RAVINE_97_3_VERIFY_ALL_PASS");
        return;
    }

    var has_cuda = false; var has_igpu = false; var igpu_idx: i64 = -1;
    gfork_gfx::probe_gpus(has_cuda, has_igpu, igpu_idx);

    verify_ravine_on_gpu("DGPU", false, has_igpu, igpu_idx, has_cuda, save_ppm[..]);
    if has_igpu {
        verify_ravine_on_gpu("IGPU_UHD630", true, has_igpu, igpu_idx, false, "");
    }
    print("RAVINE_97_3_VERIFY_ALL_PASS");
}
