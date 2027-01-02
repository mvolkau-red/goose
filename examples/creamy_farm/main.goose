// CREAMY FARM: Gelato Barnyard — Playable 3rd Pilot Game (`examples/creamy_farm/main.goose`)
// Pure Gfork (`0` C++, `0` external assets, `>= 60 FPS` @ `960x540` on BOTH GTX 1050 Ti & Intel UHD 630!)
// Controls: Click=Look | WASD=Move | Space=Jump/Flutter | LMB=Fire | RMB/E=Special | 1-4=Hero
//           V=1st/3rd Cam | C=Toggle Muon Gelato LUT9 | F5=Record .grec | R=Reset | ESC=Release/Quit
// Replay Player: `--replay <match.grec>` (Space=Pause | Left/Right=Scrub | V=Cam | C=LUT9)
import std, math, time, fs, gpu;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";
import gfork_win from "../../packages/gfork_win";
import farm_sim, farm_gpu, farm_lut9;

fn draw_farm_hud(fb: u32[:], w: i64, h: i64, st: const farm_sim::FarmSim&, gt: const gfork_ui::GhostTrack&, fps: i64,
                 lut_on: bool, rec_on: bool, replay_mode: bool, rep_cur: i64, rep_tot: i64, rep_paused: bool) {
    let p = st.actors[0];
    // Top warm buttercream HUD bar
    gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: 0, y: 0, w: w, h: 24 }, 255, 245, 228, 220);
    let rec_tag = if replay_mode { str("REPLAY ", rep_cur, "/", rep_tot, if rep_paused { " [PAUSED]" } else { "" }) }
                  else if rec_on { str("[REC F5]") }
                  else { str("LUT9:", if lut_on { "ON[C]" } else { "OFF[C]" }) };
    let ko_d, _ = gfork_ui::ghost_split_delta(gt, st.tick, st.player_kos);
    let gh_tag = if gt.active && !replay_mode { str(" | PB:", if ko_d >= 0 { "+" } else { "" }, ko_d) } else { str("") };
    let cb_tag = if st.feel.combo >= 2 { str(" | x", st.feel.combo) } else { str("") };
    let top_s = str("CREAMY FARM  |  ", farm_sim::hero_name(p.species),
                    "  |  HP ", (p.hp as! i64), "/", (p.max_hp as! i64),
                    "  |  KOs ", st.player_kos, "/", farm_sim::MATCH_TARGET,
                    cb_tag[..], gh_tag[..],
                    "  |  CLAY ", st.craters_made, "C/", st.mounds_made, "M  |  ",
                    rec_tag[..], "  |  ", fps, " FPS");
    gfork_ui::draw_text_bgra(fb, w, h, 10, 7, 1, top_s[..], 0xFF4A2538);

    // Bottom pastel 4-animal selector / replay scrubber strip
    gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: 140, y: h - 26, w: 680, h: 22 }, 255, 244, 232, 215);
    let bar = if replay_mode {
        "REPLAY PLAYER: [SPACE] PAUSE/PLAY  [LEFT/RIGHT] SCRUB  [V] CAM  [C] MUON LUT9  [ESC] QUIT"
    } else {
        "[1] GOOSE [2] ROOSTER [3] PIG [4] SHEEP | LMB:FIRE RMB/E:SPEC [V]:CAM [C]:LUT9 [F5]:REC [R]:RESET"
    };
    gfork_ui::draw_text_bgra(fb, w, h, 150, h - 20, 1, bar, 0xFF5A2E44);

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
    var rec_stride: i64 = 1;
    var use_igpu = false;
    var use_cuda = false;
    var lut_on = true;
    var rec_dir: u8[>..] = [];
    var save_tape: u8[>..] = [];
    var replay_path: u8[>..] = [];

    let av = args();
    var ai: i64 = 1;
    while ai < av.len {
        if av[ai] == "--headless" { headless = true; }
        else if av[ai] == "--igpu" { use_igpu = true; }
        else if av[ai] == "--cuda" { use_cuda = true; }
        else if av[ai] == "--lut" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok { lut_on = v != 0; }
            ai += 1;
        } else if av[ai] == "--frames" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 1 && v <= 1200 { n_frames = v; }
            ai += 1;
        } else if av[ai] == "--stride" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 1 && v <= 60 { rec_stride = v; }
            ai += 1;
        } else if av[ai] == "--record-dir" && ai + 1 < av.len {
            rec_dir.clear(); rec_dir.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--save-tape" && ai + 1 < av.len {
            save_tape.clear(); save_tape.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--replay" && ai + 1 < av.len {
            replay_path.clear(); replay_path.append(av[ai + 1]);
            ai += 1;
        }
        ai += 1;
    }

    var has_cuda = false; var has_igpu = false; var igpu_idx: i64 = -1;
    gfork_gfx::probe_gpus(has_cuda, has_igpu, igpu_idx);
    let ctx, ok_gpu = gfork_gfx::open_best_gpu(use_igpu, has_igpu, igpu_idx, use_cuda);
    defer gpu::close(ctx);
    if !ok_gpu || gpu::backend(ctx) == gpu::Backend.CpuEmu {
        print("FATAL: hardware GPU (Vulkan/CUDA) required; backend=", gpu::backend(ctx));
        return;
    }

    let k_sky,   o0  = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_bake_pastel_sky), "k_bake_pastel_sky");         defer gpu::unload(k_sky);
    let k_puff,  o1  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_blend_cloud_puffs_sky), "k_blend_cloud_puffs_sky"); defer gpu::unload(k_puff);
    let k_stamp, o2  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_stamp), "k_clay_stamp");                  defer gpu::unload(k_stamp);
    let k_ml1,   o3  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_mip_l1), "k_clay_mip_l1");                defer gpu::unload(k_ml1);
    let k_mpk,   o4  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_mip_pack12), "k_clay_mip_pack12");        defer gpu::unload(k_mpk);
    let k_cone,  o5  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_clay_cone_prepass), "k_clay_cone_prepass");    defer gpu::unload(k_cone);
    let k_gbuf,  o6  = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_farm_gbuf), "k_farm_gbuf");                     defer gpu::unload(k_gbuf);
    let k_hsh,   o7  = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_farm_half_shgi), "k_farm_half_shgi");           defer gpu::unload(k_hsh);
    let k_atr,   o8  = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_atrous_half), "k_atrous_half");                defer gpu::unload(k_atr);
    let k_ups,   o9  = gpu::load_bundle(ctx, gpu_bundle(farm_gpu::k_farm_upsample_shade), "k_farm_upsample_shade"); defer gpu::unload(k_ups);
    let k_neck,  o10 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_bilat_neck_60x34), "k_bilat_neck_60x34");      defer gpu::unload(k_neck);
    let k_lut,   o11 = gpu::load_bundle(ctx, gpu_bundle(gfork_gfx::k_lut9_tetra_grade), "k_lut9_tetra_grade");      defer gpu::unload(k_lut);
    let k_slug,  o12 = gpu::load_bundle(ctx, gpu_bundle(gfork_ui::k_slug_draw_quad_3d), "k_slug_draw_quad_3d");     defer gpu::unload(k_slug);
    assert(o0 && o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8 && o9 && o10 && o11 && o12);

    let tx_n = (w + 7) / 8; let ty_n = (h + 7) / 8;
    let n_hpx = (w / 2) * (h / 2);
    let d_vol,   a0  = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_N);            defer gpu::free<u32>(d_vol);
    let d_l1t,   a1  = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_L1_N);         defer gpu::free<u32>(d_l1t);
    let d_mip12, a2  = gpu::alloc<u32>(ctx, gfork_gfx::CLAY_MIP12_N);      defer gpu::free<u32>(d_mip12);
    let d_sky,   a3  = gpu::alloc<u32>(ctx, farm_gpu::SKY_W * farm_gpu::SKY_H); defer gpu::free<u32>(d_sky);
    let d_puff,  a4  = gpu::alloc<f32>(ctx, 896);                          defer gpu::free<f32>(d_puff);
    let d_tpack, a5  = gpu::alloc<u32>(ctx, tx_n * ty_n);                  defer gpu::free<u32>(d_tpack);
    let d_scene, a6  = gpu::alloc<f32>(ctx, 144);                          defer gpu::free<f32>(d_scene);
    let d_alb,   a7  = gpu::alloc<u32>(ctx, w * h);                        defer gpu::free<u32>(d_alb);
    let d_aux,   a8  = gpu::alloc<u32>(ctx, w * h);                        defer gpu::free<u32>(d_aux);
    let d_sh_a,  a9  = gpu::alloc<u32>(ctx, n_hpx);                        defer gpu::free<u32>(d_sh_a);
    let d_sh_b,  a10 = gpu::alloc<u32>(ctx, n_hpx);                        defer gpu::free<u32>(d_sh_b);
    let d_rgb,   a11 = gpu::alloc<u32>(ctx, w * h);                        defer gpu::free<u32>(d_rgb);
    let d_neck,  a12 = gpu::alloc<u32>(ctx, gfork_gfx::W2_NECK_LEN);       defer gpu::free<u32>(d_neck);
    let d_lut9,  a13 = gpu::alloc<u32>(ctx, gfork_gfx::W2_LUT_TOTAL);      defer gpu::free<u32>(d_lut9);
    let d_ntc,   a14 = gpu::alloc<u32>(ctx, gfork_gfx::W2_NTC_TOTAL);      defer gpu::free<u32>(d_ntc);
    let d_fb,    a15 = gpu::alloc<u32>(ctx, w * h);                        defer gpu::free<u32>(d_fb);
    assert(a0 && a1 && a2 && a3 && a4 && a5 && a6 && a7 && a8 && a9 && a10 && a11 && a12 && a13 && a14 && a15);
    gpu::upload_slice<u32>(ctx, d_lut9, farm_lut9::GELATO_LUT9_U32[..]);
    gpu::upload_slice<u32>(ctx, d_ntc,  gfork_gfx::SHINKAI_NTC64_U32[..]);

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
    var base_vol: u32[>..] = []; base_vol.resize(gfork_gfx::CLAY_N as i64, 0);
    farm_sim::build_farm_clay(base_vol[..]);
    var st = farm_sim::FarmSim {};
    var tape = gfork_ui::ReplayTape {};
    var ghost = gfork_ui::GhostTrack {};
    var replay_mode = false;
    var rep_tick: i64 = 0;
    var rep_paused = false;
    if replay_path.len > 0 {
        if gfork_ui::tape_load(replay_path[..], farm_sim::FARM_TAPE_M0, farm_sim::FARM_TAPE_M1,
                               farm_sim::FARM_TAPE_M2, farm_sim::FARM_TAPE_M3, tape) {
            replay_mode = true;
            rep_tick = farm_sim::farm_seek_to(tape, base_vol[..], 0, vol[..], st);
            print("CREAMY_FARM_REPLAY_LOADED: path=", replay_path[..], " ticks=", tape.ticks.len);
        } else {
            print("WARN: failed to load replay tape ", replay_path[..], "; starting live match");
            farm_sim::sim_init_from_base(st, vol[..], base_vol[..], 54321);
        }
    } else {
        farm_sim::sim_init_from_base(st, vol[..], base_vol[..], 54321);
        farm_sim::farm_tape_begin(tape, 54321, st.actors[0].species);
    }
    gpu::upload_slice<u32>(ctx, d_vol, vol[..]);
    st.vol_dirty_full = false;
    print("CREAMY_FARM_INIT: backend=", gpu::backend(ctx), " sky_ms=", sky_ms,
          " banach=", st.brain.banach_norm, " clay_KiB=", (gfork_gfx::CLAY_N * 4) / 1024, " lut9=", lut_on);

    var scene_f: f32[144] = [0.0; 144];
    var host_fb: u32[>..] = []; host_fb.resize(w * h, 0);

    if headless {
        let do_save_tape = save_tape.len > 0 && !replay_mode;
        if rec_dir.len > 0 { let _ = make_dir(rec_dir[..]); }
        if do_save_tape { farm_sim::farm_tape_begin(tape, 54321, st.actors[0].species); }
        var gpu_ms_sum: f64 = 0.0;
        var saved: i64 = 0;
        for f in 0..n_frames {
            for _ in 0..4 {
                if replay_mode {
                    if rep_tick < tape.ticks.len {
                        let rinp = farm_sim::farm_unpack_tick(tape.ticks[rep_tick]);
                        farm_sim::sim_step(st, vol[..], rinp);
                        rep_tick += 1;
                    }
                } else {
                    let raw_inp = farm_sim::demo_input(st);
                    let inp = if do_save_tape { farm_sim::farm_record_input(tape, raw_inp) } else { raw_inp };
                    farm_sim::sim_step(st, vol[..], inp);
                }
            }
            // Sweeping storybook showcase orbit camera framing all 4 animals, live craters/mounds, barn & duck pond!
            let ang: f32 = sin(st.sim_time * 0.42) * 0.48;
            let cam_x: f32 = sin(ang) * 9.8;
            let cam_y: f32 = 4.1 + sin(st.sim_time * 0.55) * 0.45;
            let cam_z: f32 = cos(ang) * 9.8;
            let cam_yaw: f32 = -ang * 0.92;
            let ne = farm_gpu::pack_farm_scene(st, cam_x, cam_y, cam_z, cam_yaw, -0.24, false, scene_f[..]);
            gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
            let kms = farm_gpu::dispatch_farm_frame(
                ctx, k_stamp, k_ml1, k_mpk, k_cone, k_gbuf, k_hsh, k_atr, k_ups, k_neck, k_lut, k_slug,
                d_vol, d_l1t, d_mip12, d_sky, d_tpack, d_scene, d_alb, d_aux, d_sh_a, d_sh_b, d_rgb,
                d_neck, d_lut9, d_ntc, d_fb,
                d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
                d_hp, d_ch, sign_len, vol[..], st, w, h, ne, if lut_on { 0.72 } else { 0.0 });
            if f >= 2 || n_frames <= 2 { gpu_ms_sum += kms; }
            if rec_dir.len > 0 && (f % rec_stride) == 0 {
                gpu::readback_u32s(ctx, d_fb, host_fb[..]);
                let fps_est = if kms > 0.1 { (1000.0 / kms) as! i64 } else { 60 };
                draw_farm_hud(host_fb[..], w, h, st, ghost, fps_est, lut_on, do_save_tape, replay_mode, rep_tick, tape.ticks.len, false);
                let _ = gfork_ui::write_ppm_bgra(str(rec_dir[..], "/f_", 10000 + saved, ".ppm")[..], host_fb[..], w, h);
                saved += 1;
            }
        }
        if do_save_tape {
            let ok_t = gfork_ui::tape_save(save_tape[..], tape);
            print("CREAMY_FARM_TAPE_SAVED: ok=", ok_t, " ticks=", tape.ticks.len, " bytes=", 36 + tape.ticks.len * 20);
        }
        let denom = if n_frames > 2 { n_frames - 2 } else { max(1, n_frames) };
        let avg_ms = gpu_ms_sum / denom;
        print("CREAMY_FARM_BENCH ", w, "x", h, " frames=", n_frames, " saved=", saved, " avg_gpu_ms=", avg_ms,
              " fps_est=", 1000.0 / max(0.1, avg_ms), " craters=", st.craters_made, " mounds=", st.mounds_made);
        return;
    }

    // Interactive Win32 Gelato Barnyard + Live Farmyard Procedural Synth + [F5] .grec Recorder & Replay Player!
    let win = gfork_win::open("CREAMY FARM // Gelato Barnyard (1-4 Hero | LMB Fire | RMB/E Spec | C LUT9 | F5 Rec)", w as! i32, h as! i32);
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
    var is_captured = false;
    var rec_on = false;
    var pb_baked_run = false;
    let rec_out = if save_tape.len > 0 { save_tape[..] } else { "creamy_farm_match.grec" };

    while gfork_win::poll_input(win, w, h, wi) {
        let was_cap = is_captured;
        is_captured = wi.captured;
        if (wi.nav & gfork_win::NAV_ESC) != 0 {
            if was_cap { gfork_win::set_capture(win, 0); is_captured = false; } else { break; }
        }
        if !replay_mode && (wi.mbtns_edge & gfork_win::MBTN_LEFT) != 0 && !is_captured {
            gfork_win::set_capture(win, 1); is_captured = true;
        }
        let now = clock_ns();
        let dt: f32 = clamp((now - prev_ns) / 1000000000.0, 0.001, 0.05) as! f32;
        prev_ns = now;
        smooth_fps = smooth_fps * 0.90 + (1.0 / dt) * 0.10;

        if (wi.hotkeys & gfork_win::HK_CCTV_CAM) != 0 { st.third_person = !st.third_person; }
        if (wi.hotkeys & gfork_win::HK_NEXT_AD) != 0 { lut_on = !lut_on; }

        if replay_mode {
            if (wi.nav & gfork_win::NAV_SPACE) != 0 { rep_paused = !rep_paused; acc_sec = 0.0; }
            if (wi.nav & gfork_win::NAV_LEFT) != 0 {
                rep_tick = farm_sim::farm_seek_to(tape, base_vol[..], max(0, rep_tick - 120), vol[..], st);
                acc_sec = 0.0;
            }
            if (wi.nav & gfork_win::NAV_RIGHT) != 0 {
                rep_tick = farm_sim::farm_seek_to(tape, base_vol[..], min(tape.ticks.len, rep_tick + 120), vol[..], st);
                acc_sec = 0.0;
            }
            if rep_paused {
                acc_sec = 0.0;
            } else {
                acc_sec = gfork_gfx::f_min(acc_sec + dt, farm_sim::DT * 6.0);
                var sub: i64 = 0;
                while acc_sec >= farm_sim::DT && sub < 6 {
                    if rep_tick < tape.ticks.len {
                        let rinp = farm_sim::farm_unpack_tick(tape.ticks[rep_tick]);
                        farm_sim::sim_step(st, vol[..], rinp);
                        rep_tick += 1;
                    } else {
                        rep_tick = farm_sim::farm_seek_to(tape, base_vol[..], 0, vol[..], st);
                    }
                    acc_sec -= farm_sim::DT;
                    sub += 1;
                }
            }
        } else {
            var inp = farm_sim::FarmInput {};
            let nch = gfork_win::poll_chars(win, ch_buf[..]);
            for ci in 0..nch {
                let c = ch_buf[ci];
                if c == '1' { pend_swap = farm_sim::HERO_GOOSE; }
                else if c == '2' { pend_swap = farm_sim::HERO_ROOSTER; }
                else if c == '3' { pend_swap = farm_sim::HERO_PIG; }
                else if c == '4' { pend_swap = farm_sim::HERO_SHEEP; }
            }
            if (wi.hotkeys & gfork_win::HK_RECORD) != 0 {
                if !rec_on {
                    farm_sim::sim_init_from_base(st, vol[..], base_vol[..], 54321);
                    farm_sim::farm_tape_begin(tape, 54321, st.actors[0].species);
                    rec_on = true; pb_baked_run = false; pend_yaw = 0.0; pend_pitch = 0.0; pend_swap = -1;
                    acc_sec = 0.0; st.vol_dirty_full = true;
                } else {
                    rec_on = false;
                    let _ = gfork_ui::tape_save(rec_out, tape);
                    if !pb_baked_run && gfork_ui::ghost_is_pb(ghost, tape.ticks.len, st.player_kos, st.tick) {
                        farm_sim::farm_bake_ghost(tape, base_vol[..], ghost);
                    }
                }
            }
            if (wi.hotkeys & gfork_win::HK_RESET_ARENA) != 0 {
                if !pb_baked_run && gfork_ui::ghost_is_pb(ghost, tape.ticks.len, st.player_kos, st.tick) {
                    farm_sim::farm_bake_ghost(tape, base_vol[..], ghost);
                }
                farm_sim::sim_init_from_base(st, vol[..], base_vol[..], 54321);
                farm_sim::farm_tape_begin(tape, 54321, st.actors[0].species);
                pb_baked_run = false; pend_yaw = 0.0; pend_pitch = 0.0; pend_swap = -1;
                acc_sec = 0.0; st.vol_dirty_full = true;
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
            acc_sec = gfork_gfx::f_min(acc_sec + dt, farm_sim::DT * 6.0);
            var sub: i64 = 0;
            while acc_sec >= farm_sim::DT && sub < 6 {
                inp.yaw_d = pend_yaw; inp.pitch_d = pend_pitch; inp.swap_hero = pend_swap;
                pend_yaw = 0.0; pend_pitch = 0.0; pend_swap = -1;
                let step_inp = if tape.ticks.len < gfork_ui::TAPE_MAX_TICKS { farm_sim::farm_record_input(tape, inp) } else { inp };
                farm_sim::sim_step(st, vol[..], step_inp);
                acc_sec -= farm_sim::DT;
                sub += 1;
            }
            if (st.match_over && !pb_baked_run) || (rec_on && tape.ticks.len >= gfork_ui::TAPE_MAX_TICKS) {
                pb_baked_run = true;
                if rec_on { rec_on = false; let _ = gfork_ui::tape_save(rec_out, tape); }
                if gfork_ui::ghost_is_pb(ghost, tape.ticks.len, st.player_kos, st.tick) {
                    farm_sim::farm_bake_ghost(tape, base_vol[..], ghost);
                }
            }
        }

        // Drain 4-slot spatial/pentatonic SFX ring + tension-coupled wind ducking (#3/#9/#18)!
        for si in 0..(st.feel.sfx_n as i64) {
            let ev = st.feel.sfx_q[si];
            gfork_win::synth_trigger(synth, ev.kind, ev.gain, ev.pan, ev.pitch);
        }
        st.feel.sfx_n = 0;
        synth.wind_gain = 0.14 - st.feel.tension * 0.07;
        gfork_win::audio_pump(ah, synth, aud_pcm[..]);

        let p = st.actors[0];
        var cam_x: f32 = p.x; var cam_y: f32 = p.y + 1.35 + st.cam_bounce_y; var cam_z: f32 = p.z;
        var cpitch: f32 = p.pitch;
        var hide_p = !st.third_person;
        if st.third_person {
            var boom: f32 = 4.6;
            var cam_ok = false;
            for _ in 0..4 {
                let tx = p.x - sin(p.yaw) * boom;
                let tz = p.z + cos(p.yaw) * boom;
                let ty = gfork_gfx::f_max(p.y + 2.85 + st.cam_bounce_y, gfork_gfx::clay_ground_y_cpu(vol[..], tx, tz, p.y) + 0.55);
                if gfork_gfx::clay_sample_sdf_cpu(vol[..], tx, ty, tz) >= 0.35 {
                    cam_x = tx; cam_y = ty; cam_z = tz; cam_ok = true; break;
                }
                boom *= 0.65;
            }
            if !cam_ok { hide_p = true; }
            cpitch = gfork_gfx::f_clamp(p.pitch - 0.18, -0.75, 0.45);
        }
        let ne = farm_gpu::pack_farm_scene_ghost(st, ghost, cam_x, cam_y, cam_z, p.yaw, cpitch, hide_p, scene_f[..]);
        gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
        let _ = farm_gpu::dispatch_farm_frame(
            ctx, k_stamp, k_ml1, k_mpk, k_cone, k_gbuf, k_hsh, k_atr, k_ups, k_neck, k_lut, k_slug,
            d_vol, d_l1t, d_mip12, d_sky, d_tpack, d_scene, d_alb, d_aux, d_sh_a, d_sh_b, d_rgb,
            d_neck, d_lut9, d_ntc, d_fb,
            d_sc, sfont.curves.len as! u32, d_sb, sfont.bands.len as! u32, d_sh, sfont.band_hdr.len as! u32,
            d_hp, d_ch, sign_len, vol[..], st, w, h, ne, if lut_on { 0.72 } else { 0.0 });
        gpu::readback_u32s(ctx, d_fb, host_fb[..]);
        draw_farm_hud(host_fb[..], w, h, st, ghost, smooth_fps as! i64, lut_on, rec_on, replay_mode, rep_tick, tape.ticks.len, rep_paused);
        let _ = gfork_win::present_bgra(win, host_fb[..], w as! i32, h as! i32);
    }
    if rec_on && tape.ticks.len > 0 { let _ = gfork_ui::tape_save(rec_out, tape); }
}
