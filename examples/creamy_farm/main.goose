// CREAMY FARM: Gelato Barnyard — Playable 3rd Pilot Game (`examples/creamy_farm/main.goose`)
// Pure Gfork (`0` C++, `0` external assets, `>= 60 FPS` @ `960x540` on BOTH GTX 1050 Ti & Intel UHD 630!)
// Controls: Click=Look | WASD=Move | Space=Jump/Flutter | LMB=Fire | RMB/E=Special | 1-4=Hero | V=Cam | R=Reset | ESC=Quit
import std, math, time, fs, gpu;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";
import gfork_win from "../../packages/gfork_win";
import farm_world, farm_sim, farm_gpu;

fn draw_farm_hud(fb: u32[:], w: i64, h: i64, st: const farm_sim::FarmSim&, fps: i64) {
    let p = st.actors[0];
    // Top warm buttercream HUD bar
    gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: 0, y: 0, w: w, h: 24 }, 255, 245, 228, 215);
    let top_s = str("CREAMY FARM  |  ", farm_sim::hero_name(p.species),
                    "  |  HP ", (p.hp as! i64), "/", (p.max_hp as! i64),
                    "  |  KOs ", st.player_kos, "/", farm_sim::MATCH_TARGET,
                    "  |  CLAY ", st.craters_made, "C/", st.mounds_made, "M  |  ", fps, " FPS");
    gfork_ui::draw_text_bgra(fb, w, h, 10, 7, 1, top_s[..], 0xFF4A2538);

    // Bottom pastel 4-animal selector strip (`[1] GOOSE  [2] ROOSTER  [3] PIG  [4] SHEEP`)
    gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: 180, y: h - 26, w: 600, h: 22 }, 255, 244, 232, 210);
    let bar = str("[1] GOOSE  [2] ROOSTER  [3] PIG  [4] SHEEP   |  LMB:FIRE  RMB/E:SPEC  [V]:CAM  [R]:RESET");
    gfork_ui::draw_text_bgra(fb, w, h, 190, h - 20, 1, bar[..], 0xFF5A2E44);

    // Subtle pastel crosshair in 1st-person mode & match-over banner!
    if !st.third_person {
        let cx = w / 2; let cy = h / 2;
        gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: cx - 7, y: cy - 1, w: 14, h: 2 }, 255, 90, 120, 210);
        gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: cx - 1, y: cy - 7, w: 2, h: 14 }, 255, 90, 120, 210);
    }
    if st.match_over {
        let msg = if st.player_kos >= farm_sim::MATCH_TARGET { "BARNYARD CHAMPION! PRESS [R] TO PLAY AGAIN" }
                  else { "RIVALS WON THE BARNYARD! PRESS [R] FOR REMATCH" };
        gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: 240, y: 42, w: 480, h: 28 }, 255, 240, 224, 232);
        gfork_ui::draw_text_bgra(fb, w, h, 260, 50, 1, msg, 0xFF5A2E44);
    }
}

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

    let k_sky,   o0 = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_bake_pastel_sky), "k_bake_pastel_sky");         defer gpu::unload(k_sky);
    let k_puff,  o1 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_blend_cloud_puffs_sky), "k_blend_cloud_puffs_sky"); defer gpu::unload(k_puff);
    let k_stamp, o2 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_stamp), "k_clay_stamp");                  defer gpu::unload(k_stamp);
    let k_cone,  o3 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_cone_prepass), "k_clay_cone_prepass");    defer gpu::unload(k_cone);
    let k_ren,   o4 = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_render_creamy_farm), "k_render_creamy_farm");   defer gpu::unload(k_ren);
    let k_slug,  o5 = gpu::load_bundle(ctx, gpu_bundle(gfork_ui::k_slug_draw_quad_3d), "k_slug_draw_quad_3d");     defer gpu::unload(k_slug);
    assert(o0 && o1 && o2 && o3 && o4 && o5);

    let tx_n = (w + 7) / 8; let ty_n = (h + 7) / 8;
    let d_vol,   a0 = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_N);            defer gpu::free<u32>(d_vol);
    let d_sky,   a1 = gpu::alloc<u32>(ctx, farm_gpu::SKY_W * farm_gpu::SKY_H); defer gpu::free<u32>(d_sky);
    let d_puff,  a2 = gpu::alloc<f32>(ctx, 896);                           defer gpu::free<f32>(d_puff);
    let d_t0,    a3 = gpu::alloc<f32>(ctx, tx_n * ty_n);                   defer gpu::free<f32>(d_t0);
    let d_tmask, a4 = gpu::alloc<u32>(ctx, tx_n * ty_n);                   defer gpu::free<u32>(d_tmask);
    let d_cam,   a5 = gpu::alloc<f32>(ctx, 16);                            defer gpu::free<f32>(d_cam);
    let d_act4,  a6 = gpu::alloc<f32>(ctx, 64);                            defer gpu::free<f32>(d_act4);
    let d_ent8,  a7 = gpu::alloc<f32>(ctx, 128);                           defer gpu::free<f32>(d_ent8);
    let d_fb,    a8 = gpu::alloc<u32>(ctx, w * h);                         defer gpu::free<u32>(d_fb);
    assert(a0 && a1 && a2 && a3 && a4 && a5 && a6 && a7 && a8);

    // Build Slug 3D barn plaque (`"CREAMY FARM"`)
    var sfont = gfork_ui::SlugFont {};
    gfork_ui::slug_build_font(sfont);
    let d_sc, s0 = gpu::alloc<u32>(ctx, sfont.curves.len);   defer gpu::free<u32>(d_sc);
    let d_sb, s1 = gpu::alloc<u32>(ctx, sfont.bands.len);    defer gpu::free<u32>(d_sb);
    let d_sh, s2 = gpu::alloc<u32>(ctx, sfont.band_hdr.len); defer gpu::free<u32>(d_sh);
    let d_hp, s3 = gpu::alloc<f32>(ctx, 9);                  defer gpu::free<f32>(d_hp);
    let d_ch, s4 = gpu::alloc<u32>(ctx, 24);                 defer gpu::free<u32>(d_ch);
    assert(s0 && s1 && s2 && s3 && s4);
    let sign_len = farm_gpu::upload_farm_sign(ctx, sfont, d_sc, d_sb, d_sh, d_hp, d_ch);
    let sky_ms   = farm_gpu::bake_farm_sky(ctx, k_sky, k_puff, d_sky, d_puff);

    var vol: u32[>..] = []; vol.resize(gfork_gfx::CLAY_N as i64, 0);
    var st = farm_sim::FarmSim {};
    farm_sim::sim_init(st, vol[..], 54321);
    gpu::upload_slice<u32>(ctx, d_vol, vol[..]);
    print("CREAMY_FARM_INIT: backend=", gpu::backend(ctx), " sky_ms=", sky_ms,
          " banach=", st.brain.banach_norm, " clay_KiB=", (gfork_gfx::CLAY_N * 4) / 1024);

    var cam_f: f32[16]  = [0.0; 16];
    var act4:  f32[64]  = [0.0; 64];
    var ent8:  f32[128] = [0.0; 128];
    var host_fb: u32[>..] = []; host_fb.resize(w * h, 0);

    if headless {
        if rec_dir.len > 0 { let _ = make_dir(rec_dir[..]); }
        var gpu_ms_sum: f64 = 0.0;
        for f in 0..n_frames {
            for _ in 0..2 {
                let inp = farm_sim::demo_input(st);
                farm_sim::sim_step(st, vol[..], inp);
            }
            let p = st.actors[0];
            let cam_x: f32 = p.x - sin(p.yaw) * 4.8;
            let cam_y: f32 = p.y + 3.0;
            let cam_z: f32 = p.z + cos(p.yaw) * 4.8;
            let ne = farm_gpu::pack_farm_scene(st, cam_x, cam_y, cam_z, p.yaw, -0.22, false, cam_f[..], act4[..], ent8[..]);
            gpu::upload_slice<f32>(ctx, d_cam, cam_f[..]);
            gpu::upload_slice<f32>(ctx, d_act4, act4[..]);
            gpu::upload_slice<f32>(ctx, d_ent8, ent8[..]);
            let kms = farm_gpu::dispatch_farm_frame(
                ctx, k_stamp, k_cone, k_ren, k_slug, d_vol, d_sky, d_t0, d_tmask, d_cam, d_act4, d_ent8, d_fb,
                d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
                d_hp, d_ch, sign_len, vol[..], st, w, h, ne);
            if f >= 2 { gpu_ms_sum += kms; }
            if rec_dir.len > 0 && (f == 0 || f == n_frames / 2 || f == n_frames - 1) {
                gpu::readback_u32s(ctx, d_fb, host_fb[..]);
                draw_farm_hud(host_fb[..], w, h, st, 60);
                let _ = gfork_ui::write_ppm_bgra(str(rec_dir[..], "/farm_", f, ".ppm")[..], host_fb[..], w, h);
            }
        }
        let avg_ms = gpu_ms_sum / max(1, n_frames - 2);
        print("CREAMY_FARM_BENCH ", w, "x", h, " frames=", n_frames, " avg_gpu_ms=", avg_ms,
              " fps_est=", 1000.0 / max(0.1, avg_ms), " craters=", st.craters_made, " mounds=", st.mounds_made);
        return;
    }

    // Interactive Win32 Gelato Barnyard + Live Farmyard Procedural Synth!
    let win = gfork_win::open("CREAMY FARM // Gelato Barnyard (1-4 Hero | LMB Fire | RMB/E Special | R Reset)", w as! i32, h as! i32);
    if win == 0 { return; }
    defer gfork_win::close(win);
    let ah = gfork_win::audio_open(gfork_win::AUDIO_SR);
    defer if ah != 0 { gfork_win::audio_close(ah); };
    var synth = gfork_win::ProcSynth {};
    gfork_win::synth_init(synth, 54321, 0.12, 0.04, 0.8);
    var aud_pcm: i16[960] = [0; 960];
    var ch_buf: i32[32] = [0; 32];
    var wi = gfork_win::WinInput {};
    var prev_ns = clock_ns();
    var smooth_fps: f64 = 60.0;
    var acc_sec: f32 = 0.0;
    var pend_yaw: f32 = 0.0;
    var pend_pitch: f32 = 0.0;
    var pend_swap: i32 = -1;
    var prev_sfx_seq: i64 = 0;
    var is_captured = false;

    while gfork_win::poll_input(win, w, h, wi) {
        let was_cap = is_captured;
        is_captured = wi.captured;
        if (wi.nav & gfork_win::NAV_ESC) != 0 {
            if was_cap { gfork_win::set_capture(win, 0); is_captured = false; } else { break; }
        }
        if (wi.mbtns_edge & gfork_win::MBTN_LEFT) != 0 && !is_captured {
            gfork_win::set_capture(win, 1); is_captured = true;
        }
        let now = clock_ns();
        let dt: f32 = clamp((now - prev_ns) / 1000000000.0, 0.001, 0.05) as! f32;
        prev_ns = now;
        smooth_fps = smooth_fps * 0.90 + (1.0 / dt) * 0.10;

        var inp = farm_sim::FarmInput {};
        let nch = gfork_win::poll_chars(win, ch_buf[..]);
        for ci in 0..nch {
            let c = ch_buf[ci];
            if c == '1' { pend_swap = farm_sim::HERO_GOOSE; }
            else if c == '2' { pend_swap = farm_sim::HERO_ROOSTER; }
            else if c == '3' { pend_swap = farm_sim::HERO_PIG; }
            else if c == '4' { pend_swap = farm_sim::HERO_SHEEP; }
        }
        // Edge-triggered Win32 hotkeys (`V`/`R`) & held `E` avoid WM_CHAR key-repeat flicker!
        if (wi.hotkeys & gfork_win::HK_CCTV_CAM) != 0 { st.third_person = !st.third_person; }
        if (wi.hotkeys & gfork_win::HK_RESET_ARENA) != 0 {
            farm_sim::sim_init(st, vol[..], 54321);
            gpu::upload_slice<u32>(ctx, d_vol, vol[..]);
            prev_sfx_seq = 0; pend_yaw = 0.0; pend_pitch = 0.0; pend_swap = -1;
        }
        if (wi.keys & gfork_win::KEY_E) != 0 { inp.special = true; }
        inp.fwd = (if (wi.keys & gfork_win::KEY_W) != 0 { 1.0 } else { 0.0 }) - (if (wi.keys & gfork_win::KEY_S) != 0 { 1.0 } else { 0.0 });
        inp.strafe = (if (wi.keys & gfork_win::KEY_D) != 0 { 1.0 } else { 0.0 }) - (if (wi.keys & gfork_win::KEY_A) != 0 { 1.0 } else { 0.0 });
        inp.jump = (wi.keys & gfork_win::KEY_JUMP) != 0;
        if is_captured {
            pend_yaw += wi.mdx * 0.0024;
            pend_pitch += -wi.mdy * 0.0020;
            inp.fire = (wi.mbtns & gfork_win::MBTN_LEFT) != 0;
            if (wi.mbtns & gfork_win::MBTN_RIGHT) != 0 { inp.special = true; }
        }
        // Fixed 120 Hz accumulator; latched mouse deltas & `[1-4]` swaps survive sub-DT high-FPS frames!
        acc_sec = gfork_gfx::f_min(acc_sec + dt, farm_sim::DT * 6.0);
        var sub: i64 = 0;
        while acc_sec >= farm_sim::DT && sub < 6 {
            inp.yaw_d = pend_yaw; inp.pitch_d = pend_pitch; inp.swap_hero = pend_swap;
            pend_yaw = 0.0; pend_pitch = 0.0; pend_swap = -1;
            farm_sim::sim_step(st, vol[..], inp);
            acc_sec -= farm_sim::DT;
            sub += 1;
        }

        if st.sfx_seq != prev_sfx_seq {
            prev_sfx_seq = st.sfx_seq;
            gfork_win::synth_trigger(synth, st.sfx_last, 0.72, 0.0, 1.0);
        }
        gfork_win::audio_pump(ah, synth, aud_pcm[..]);

        let p = st.actors[0];
        var cam_x: f32 = p.x; var cam_y: f32 = p.y + 1.35; var cam_z: f32 = p.z;
        var cpitch: f32 = p.pitch;
        var hide_p = !st.third_person;
        if st.third_person {
            // Pull 3rd-person camera boom inward if backing against barn walls or hills; fallback to 1st-person if cornered!
            var boom: f32 = 4.6;
            var cam_ok = false;
            for _ in 0..4 {
                let tx = p.x - sin(p.yaw) * boom;
                let tz = p.z + cos(p.yaw) * boom;
                let ty = gfork_gfx::f_max(p.y + 2.85, gfork_gfx::clay_ground_y_cpu(vol[..], tx, tz, p.y) + 0.55);
                if gfork_gfx::clay_sample_sdf_cpu(vol[..], tx, ty, tz) >= 0.35 {
                    cam_x = tx; cam_y = ty; cam_z = tz; cam_ok = true; break;
                }
                boom *= 0.65;
            }
            if !cam_ok { hide_p = true; }
            cpitch = gfork_gfx::f_clamp(p.pitch - 0.18, -0.75, 0.45);
        }
        let ne = farm_gpu::pack_farm_scene(st, cam_x, cam_y, cam_z, p.yaw, cpitch, hide_p, cam_f[..], act4[..], ent8[..]);
        gpu::upload_slice<f32>(ctx, d_cam, cam_f[..]);
        gpu::upload_slice<f32>(ctx, d_act4, act4[..]);
        gpu::upload_slice<f32>(ctx, d_ent8, ent8[..]);
        let _ = farm_gpu::dispatch_farm_frame(
            ctx, k_stamp, k_cone, k_ren, k_slug, d_vol, d_sky, d_t0, d_tmask, d_cam, d_act4, d_ent8, d_fb,
            d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
            d_hp, d_ch, sign_len, vol[..], st, w, h, ne);
        gpu::readback_u32s(ctx, d_fb, host_fb[..]);
        draw_farm_hud(host_fb[..], w, h, st, smooth_fps as! i64);
        let _ = gfork_win::present_bgra(win, host_fb[..], w as! i32, h as! i32);
    }
}
