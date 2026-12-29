// RAVINE 97/3: Pure-Math Zero-Asset 60+ FPS Waterfall Ravine Showcase (`examples/ravine_97_3/main.goose`)
// (`PR2-EX-RAVINE-97-3`: < 450G, 0 B external assets, >= 60 FPS @ 960x540 on GTX 1050 Ti AND Intel UHD 630!)
// Controls: Click=Capture Mouse | WASD=Fly | Space/Shift=Up/Down | [T]=Toggle GI | [C]=Toggle Wave-2 LUT9 | ESC=Quit
import std, math, time, fs, gpu;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";
import gfork_win from "../../packages/gfork_win";
import ravine_gpu;

fn main() {
    let w: i64 = 960;
    let h: i64 = 540;
    var headless = false;
    var n_frames: i64 = 60;
    var use_igpu = false;
    var use_cuda = false;
    var rec_dir: u8[>..] = [];

    let av = args();
    var ai: i64 = 1;
    while ai < av.len {
        if av[ai] == "--headless" { headless = true; }
        else if av[ai] == "--igpu" { use_igpu = true; }
        else if av[ai] == "--cuda" { use_cuda = true; }
        else if av[ai] == "--frames" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 1 && v <= 600 { n_frames = v; }
            ai += 1;
        } else if av[ai] == "--record-dir" && ai + 1 < av.len {
            rec_dir.clear(); rec_dir.append(av[ai + 1]);
            ai += 1;
        }
        ai += 1;
    }

    var has_cuda = false; var has_igpu = false; var igpu_idx: i64 = -1;
    gfork_gfx::probe_gpus(has_cuda, has_igpu, igpu_idx);
    let ctx, ok_gpu = gfork_gfx::open_best_gpu(use_igpu, has_igpu, igpu_idx, use_cuda);
    defer gpu::close(ctx);
    if !ok_gpu { print("FATAL: GPU open failed"); return; }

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
    assert(o0 && o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8 && o9 && o10 && o11);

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
    let d_sc, s0 = gpu::alloc<u32>(ctx, sfont.curves.len);   defer gpu::free<u32>(d_sc);
    let d_sb, s1 = gpu::alloc<u32>(ctx, sfont.bands.len);    defer gpu::free<u32>(d_sb);
    let d_sh, s2 = gpu::alloc<u32>(ctx, sfont.band_hdr.len); defer gpu::free<u32>(d_sh);
    let d_hp, s3 = gpu::alloc<f32>(ctx, 9);                  defer gpu::free<f32>(d_hp);
    let d_ch, s4 = gpu::alloc<u32>(ctx, 24);                 defer gpu::free<u32>(d_ch);
    assert(s0 && s1 && s2 && s3 && s4);
    gpu::upload_slice<u32>(ctx, d_sc, sfont.curves[..]);
    gpu::upload_slice<u32>(ctx, d_sb, sfont.bands[..]);
    gpu::upload_slice<u32>(ctx, d_sh, sfont.band_hdr[..]);
    let sign_txt = "GFORK RAVINE 97/3";
    var sign_ch: u32[24] = [0; 24];
    for i in 0..sign_txt.len { sign_ch[i] = gfork_ui::slug_char_id(sign_txt[i]); }
    gpu::upload_slice<u32>(ctx, d_ch, sign_ch[..]);
    let sign_hinv: f32[9] = [1.0 / 340.0, 0.00018, -(28.0 / 340.0 + 0.00018 * 486.0),
                             0.00008, 1.0 / 38.0, -(486.0 / 38.0 + 0.00008 * 28.0), 0.00014, 0.0, 0.96];
    gpu::upload_slice<f32>(ctx, d_hp, sign_hinv[..]);

    // Pass 0 Startup: Sky + 128 Cloud Puffs + Zero-Init Spray/Water + 200-step Hydraulic Erosion + Seed SWE/RC4 GI!
    gpu::upload_slice<f32>(ctx, d_puff, gfork_gfx::SHINKAI_CLOUD_PUFFS[..]);
    gpu::upload_slice<u32>(ctx, d_lut9, gfork_gfx::SHINKAI_LUT9_U32[..]);
    gpu::upload_slice<u32>(ctx, d_ntc,  gfork_gfx::SHINKAI_NTC64_U32[..]);
    let a_sky: u64[4] = [gpu::buf_ptr<u32>(d_sky), gpu::arg_u32((ravine_gpu::SKY_W * ravine_gpu::SKY_H) as! u32),
                         gpu::arg_u32(ravine_gpu::SKY_W as! u32), gpu::arg_u32(ravine_gpu::SKY_H as! u32)];
    var psky = gpu::begin_compute(ctx);
    gpu::dispatch(psky, k_sky, 64, 24, 1, 16, 16, 1, 0, a_sky[..]);
    let _, sky_ms = gpu::end_compute(psky);
    let puff_ms = gfork_gfx::dispatch_blend_cloud_puffs(ctx, k_puff, d_sky, d_puff, ravine_gpu::SKY_W, ravine_gpu::SKY_H, 0.72);

    var h_ter: f32[>..] = []; h_ter.resize(n_ter, 0.0);
    var h_wat: f32[>..] = []; h_wat.resize(n_ter, 0.0);
    var zeros: f32[>..] = []; zeros.resize(n_ter, 0.0);
    ravine_gpu::build_initial_ravine(h_ter[..], h_wat[..]);
    gpu::upload_slice<f32>(ctx, d_ta, h_ter[..]); gpu::upload_slice<f32>(ctx, d_wa, h_wat[..]);
    gpu::upload_slice<f32>(ctx, d_fL, zeros[..]); gpu::upload_slice<f32>(ctx, d_fR, zeros[..]);
    gpu::upload_slice<f32>(ctx, d_fT, zeros[..]); gpu::upload_slice<f32>(ctx, d_fB, zeros[..]);
    gpu::upload_slice<f32>(ctx, d_px, zeros[0..4096]); gpu::upload_slice<f32>(ctx, d_py, zeros[0..4096]);
    gpu::upload_slice<f32>(ctx, d_pz, zeros[0..4096]); gpu::upload_slice<f32>(ctx, d_pa, zeros[0..4096]);
    let ero_ms = gfork_gfx::run_erosion_chunked(ctx, k_flux, k_erode, d_ta, d_tb, d_wa, d_wb, d_fL, d_fR, d_fT, d_fB, 256, 256, 200, 0.08, 0.35, 0.012);
    gpu::upload_slice<f32>(ctx, d_wa, h_wat[..]);
    gpu::upload_slice<f32>(ctx, d_fL, zeros[..]); gpu::upload_slice<f32>(ctx, d_fR, zeros[..]);
    gpu::upload_slice<f32>(ctx, d_fT, zeros[..]); gpu::upload_slice<f32>(ctx, d_fB, zeros[..]);

    // Run 1 initial SWE step first so `d_waux` is populated before seeding all 4 RC GI cascades!
    var pseed = gpu::begin_compute(ctx);
    gfork_gfx::enqueue_swe_step(pseed, k_flux, k_swe, d_ta, gpu::buf_ptr<f32>(d_wa), gpu::buf_ptr<f32>(d_wb),
                                d_fL, d_fR, d_fT, d_fB, d_waux, 256, 256, 0.05, 4.2, 0.96, 1.4);
    gfork_gfx::enqueue_swe_step(pseed, k_flux, k_swe, d_ta, gpu::buf_ptr<f32>(d_wb), gpu::buf_ptr<f32>(d_wa),
                                d_fL, d_fR, d_fT, d_fB, d_waux, 256, 256, 0.05, 4.2, 0.96, 1.4);
    gfork_gfx::enqueue_rc25d_update(pseed, k_rct, k_rcm, d_ta, d_waux, d_c0, d_c1, d_c2, d_c3, d_gi,
                                    256, 256, 0, 4, ravine_gpu::SUN_X, ravine_gpu::SUN_Y, ravine_gpu::SUN_Z);
    let _, _ = gpu::end_compute(pseed);
    print("RAVINE_INIT: backend=", gpu::backend(ctx), " sky_ms=", sky_ms + puff_ms, " ero200_ms=", ero_ms, " slug_B=", gfork_ui::slug_font_bytes(sfont));

    var cam_f: f32[16] = [0.0; 16];
    var host_fb: u32[>..] = []; host_fb.resize(w * h, 0);
    var cam_x: f32 = 1.4; var cam_y: f32 = 7.6; var cam_z: f32 = 20.8;
    var yaw: f32 = -0.06; var pitch: f32 = -0.11;
    var sim_t: f32 = 0.0;
    var gi_on: u32 = 1;
    var lut_on = true;

    if headless {
        if rec_dir.len > 0 { let _ = make_dir(rec_dir[..]); }
        var gpu_ms_sum: f64 = 0.0;
        for f in 0..n_frames {
            sim_t = f * 0.016667;
            let ox: f32 = sin(sim_t * 0.45) * 4.2;
            let oy: f32 = 7.6 + sin(sim_t * 0.35) * 1.4;
            let oz: f32 = 20.8 - cos(sim_t * 0.45) * 2.5;
            ravine_gpu::pack_cam(ox, oy, oz, -ox * 0.04, -0.11, sim_t, cam_f[..]);
            gpu::upload_slice<f32>(ctx, d_cam, cam_f[..]);
            let kms = ravine_gpu::dispatch_ravine_frame(
                ctx, k_flux, k_swe, k_spray, k_rct, k_rcm, k_ren, k_neck, k_lut, k_slug,
                d_sky, d_ta, d_wa, d_wb, d_fL, d_fR, d_fT, d_fB, d_waux,
                d_px, d_py, d_pz, d_pa, d_c0, d_c1, d_c2, d_c3, d_gi, d_cam, d_rgb, d_aux,
                d_neck, d_lut9, d_ntc, d_fb, d_sc, sfont.curves.len as! u32,
                d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
                d_hp, d_ch, sign_txt.len as! u32, w, h, f, sim_t, gi_on, 0.82);
            if f >= 2 { gpu_ms_sum += kms; }
            if rec_dir.len > 0 && (f == 0 || f == n_frames / 2 || f == n_frames - 1) {
                gpu::readback_u32s(ctx, d_fb, host_fb[..]);
                let _ = gfork_ui::write_ppm_bgra(str(rec_dir[..], "/ravine_", f, ".ppm")[..], host_fb[..], w, h);
            }
        }
        let avg_ms = gpu_ms_sum / max(1, n_frames - 2);
        print("RAVINE_BENCH ", w, "x", h, " frames=", n_frames, " avg_gpu_ms=", avg_ms, " fps_est=", 1000.0 / max(0.1, avg_ms));
        return;
    }

    // Interactive Win32 Fly-Camera + Live SWE-Coupled Waterfall & Canyon Wind Audio!
    let win = gfork_win::open("RAVINE 97/3 // Click=Look | WASD+Space/Shift=Fly | [T]=GI [C]=LUT9 | ESC=Quit", w as! i32, h as! i32);
    if win == 0 { return; }
    defer gfork_win::close(win);
    let ah = gfork_win::audio_open(gfork_win::AUDIO_SR);
    defer if ah != 0 { gfork_win::audio_close(ah); };
    var synth = gfork_win::ProcSynth {};
    gfork_win::synth_init(synth, 973, 0.22, 0.48, 5.5);
    var aud_pcm: i16[960] = [0; 960];
    var wi = gfork_win::WinInput {};
    var prev_ns = clock_ns();
    var smooth_fps: f64 = 60.0;
    var fidx: i64 = 0;
    var is_captured = false;

    while gfork_win::poll_input(win, w, h, wi) {
        let was_captured = is_captured;
        is_captured = wi.captured;
        if (wi.nav & gfork_win::NAV_ESC) != 0 {
            if was_captured { gfork_win::set_capture(win, 0); is_captured = false; }
            else { break; }
        }
        if (wi.mbtns_edge & gfork_win::MBTN_LEFT) != 0 && !is_captured {
            gfork_win::set_capture(win, 1); is_captured = true;
        }
        if (wi.mbtns_edge & gfork_win::MBTN_RIGHT) != 0 && is_captured {
            gfork_win::set_capture(win, 0); is_captured = false;
        }

        let now = clock_ns();
        let dt: f32 = clamp((now - prev_ns) / 1000000000.0, 0.001, 0.05) as! f32;
        prev_ns = now;
        smooth_fps = smooth_fps * 0.90 + (1.0 / dt) * 0.10;
        sim_t += dt;

        if (wi.hotkeys & gfork_win::HK_TOGGLE_P3) != 0 { gi_on = 1 - gi_on; }
        if (wi.hotkeys & gfork_win::HK_NEXT_AD) != 0 { lut_on = !lut_on; }
        if is_captured {
            yaw += wi.mdx * 0.0025;
            pitch = gfork_gfx::f_clamp(pitch - wi.mdy * 0.0022, -1.2, 1.1);
        }
        let spd: f32 = 8.5 * dt;
        let fwd_v: f32 = (if (wi.keys & gfork_win::KEY_W) != 0 { 1.0 } else { 0.0 }) - (if (wi.keys & gfork_win::KEY_S) != 0 { 1.0 } else { 0.0 });
        let str_v: f32 = (if (wi.keys & gfork_win::KEY_D) != 0 { 1.0 } else { 0.0 }) - (if (wi.keys & gfork_win::KEY_A) != 0 { 1.0 } else { 0.0 });
        let up_v:  f32 = (if (wi.keys & gfork_win::KEY_JUMP) != 0 { 1.0 } else { 0.0 }) - (if (wi.keys & gfork_win::KEY_SHIFT) != 0 { 1.0 } else { 0.0 });
        cam_x = gfork_gfx::f_clamp(cam_x + (sin(yaw) * fwd_v + cos(yaw) * str_v) * spd, -30.0, 30.0);
        cam_z = gfork_gfx::f_clamp(cam_z + (-cos(yaw) * fwd_v + sin(yaw) * str_v) * spd, -30.0, 30.0);
        cam_y = gfork_gfx::f_clamp(cam_y + up_v * spd, 2.5, 28.0);
        ravine_gpu::pack_cam(cam_x, cam_y, cam_z, yaw, pitch, sim_t, cam_f[..]);
        gpu::upload_slice<f32>(ctx, d_cam, cam_f[..]);

        let dist_wf: f32 = sqrt(cam_x * cam_x + (cam_z - 1.5) * (cam_z - 1.5));
        synth.waterfall_gain = gfork_gfx::f_clamp(1.2 / (1.0 + dist_wf * 0.085), 0.08, 0.85);
        synth.bubble_rate = synth.waterfall_gain * 10.0;
        gfork_win::audio_pump(ah, synth, aud_pcm[..]);

        let _ = ravine_gpu::dispatch_ravine_frame(
            ctx, k_flux, k_swe, k_spray, k_rct, k_rcm, k_ren, k_neck, k_lut, k_slug,
            d_sky, d_ta, d_wa, d_wb, d_fL, d_fR, d_fT, d_fB, d_waux,
            d_px, d_py, d_pz, d_pa, d_c0, d_c1, d_c2, d_c3, d_gi, d_cam, d_rgb, d_aux,
            d_neck, d_lut9, d_ntc, d_fb, d_sc, sfont.curves.len as! u32,
            d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
            d_hp, d_ch, sign_txt.len as! u32, w, h, fidx, sim_t, gi_on, if lut_on { 0.82 } else { 0.0 });
        gpu::readback_u32s(ctx, d_fb, host_fb[..]);
        let hud = str("RAVINE 97/3  |  SWE + RC4 GI:", if gi_on != 0 { "ON[T]" } else { "OFF[T]" },
                      "  |  W2 LUT9:", if lut_on { "ON[C]" } else { "OFF[C]" }, "  |  ", smooth_fps as! i64, " FPS");
        gfork_ui::fill_rect_alpha(host_fb[..], w, h, gfork_ui::UiRect { x: 0, y: 0, w: w, h: 20 }, 10, 32, 48, 148);
        gfork_ui::draw_text_bgra(host_fb[..], w, h, 10, 6, 1, hud[..], 0xFFFFF8E4);
        let _ = gfork_win::present_bgra(win, host_fb[..], w as! i32, h as! i32);
        fidx += 1;
    }
}
