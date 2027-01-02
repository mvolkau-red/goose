// SECTOR-09: THE CUBE ATRIUM — Playable 3D Arena + Match Recorder & Replay Player + Black-Box P3 Ad Hood
// (`examples/games_pilot/main.goose`)
// Interactive Controls:
//   Live Play: WASD+Space=Move/Jump | Mouse=Look | LMB=Rocket | R=Reload Drum | F5=Toggle Record (.s09rec)
//              T=Ad Embed Hood (ON/OFF) | Tab=Split Raw|P3 | M=ML Matte | C=Cycle Ad | V=CCTV | ESC=Menu
//   Replay:    Space/Click=Play/Pause | Click Timeline / Left-Right=Seek | F1/Click=Speed | R=Restart
//              T/Click AD HOOD=Toggle Stream Ads ON/OFF live over recording! | Tab=Split | C=Ad | ESC=Menu
import std, time, os, fs, gpu;
import gfork_ui from "../../packages/gfork_ui";
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_win from "../../packages/gfork_win";
import world;
import gsim;
import render_gpu;
import p3_ml;
import percept;
import ui_futamura;

const DEFAULT_REPLAY_PATH: const u8[:] = "sector09_last.s09rec";

fn build_spec_from_menu(m: const ui_futamura::MenuState&) -> p3_ml::AdCreativeSpec {
    var s = p3_ml::AdCreativeSpec {
        preset:        m.ad_preset,
        custom_h1_len: m.custom_h1_len,
        custom_h2_len: m.custom_h2_len,
    };
    for i in 0..24 { s.custom_h1[i] = m.custom_h1[i]; }
    for i in 0..28 { s.custom_h2[i] = m.custom_h2[i]; }
    return s;
}

fn blend_for_mood(mood: i64, base_blend: const p3_ml::AdBlendConfig&) -> p3_ml::AdBlendConfig {
    if mood == 1 { return p3_ml::blend_profile_preset("subtle"); }
    if mood == 2 { return p3_ml::blend_profile_preset("clarity"); }
    if mood == 3 { return p3_ml::blend_profile_preset("vivid"); }
    return base_blend;
}

// Applies shared live Stream Ad-Embed Hood hotkeys (`T`, `Tab`, `M`, `C`, `V`) for BOTH Gameplay & Replay Player!
fn apply_embed_hotkeys(hk: i32, menu: ui_futamura::MenuState&, pov_cctv: bool&) {
    if (hk & gfork_win::HK_TOGGLE_P3) != 0 {
        menu.embed_mode = if menu.embed_mode == ui_futamura::EMBED_OFF { ui_futamura::EMBED_LIVE } else { ui_futamura::EMBED_OFF };
    }
    if (hk & gfork_win::HK_SPLIT_VIEW) != 0 {
        menu.embed_mode = if menu.embed_mode == ui_futamura::EMBED_SPLIT { ui_futamura::EMBED_LIVE } else { ui_futamura::EMBED_SPLIT };
    }
    if (hk & gfork_win::HK_MATTE_INSET) != 0 {
        menu.embed_mode = if menu.embed_mode == ui_futamura::EMBED_MATTE { ui_futamura::EMBED_LIVE } else { ui_futamura::EMBED_MATTE };
    }
    if (hk & gfork_win::HK_NEXT_AD) != 0 {
        menu.ad_preset = (menu.ad_preset + 1) % 6;
        menu.ad_dirty = true;
    }
    if (hk & gfork_win::HK_CCTV_CAM) != 0 { pov_cctv = !pov_cctv; }
}

fn flush_recording(rec_path: const u8[:], rec_log: const gfork_ui::ReplayTape&,
                   is_recording: bool&, menu: ui_futamura::MenuState&, play_replay_path: u8[>..]&) {
    if is_recording && rec_log.ticks.len > 0 {
        if ui_futamura::save_replay(rec_path, rec_log) {
            menu.has_replay = true;
            menu.replay_sec = rec_log.ticks.len / 120;
            play_replay_path.clear();
            print("REPLAY_SAVED path=", rec_path, " ticks=", rec_log.ticks.len, " sec=", menu.replay_sec);
        }
    }
    is_recording = false;
}

fn main() {
    var w: i64 = 960;
    var h: i64 = 540;
    var headless = false;
    var n_frames: i64 = 72;
    var use_cuda = false;
    var use_igpu = false;
    var enable_p3 = true;
    var scene_id:           i32     = 0;
    var sim_lag:            i64     = 0;
    var blend_prof:         u8[>..] = [];
    var blend_cfg_path:     u8[>..] = [];
    var rec_dir:            u8[>..] = [];
    var rec_menu_path:      u8[>..] = [];
    var rec_replay_ui_path: u8[>..] = [];
    var rec_replay_path:    u8[>..] = []; rec_replay_path.append(DEFAULT_REPLAY_PATH);
    var play_replay_path:   u8[>..] = [];
    var save_headless_rec = false;
    var ad_preset_cli: i64     = 0;
    var custom_h1_cli: u8[>..] = [];
    var custom_h2_cli: u8[>..] = [];
    var rec_stride:    i64     = 1;
    let av = args();
    var ai: i64 = 1;
    while ai < av.len {
        if av[ai] == "--headless" { headless = true; }
        else if av[ai] == "--720p" { w = 1280; h = 720; }
        else if av[ai] == "--540p" { w = 960; h = 540; }
        else if av[ai] == "--cuda" { use_cuda = true; }
        else if av[ai] == "--vulkan" { use_cuda = false; }
        else if av[ai] == "--igpu" { use_igpu = true; }
        else if av[ai] == "--no-p3" { enable_p3 = false; }
        else if av[ai] == "--scene" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 0 && v <= 3 { scene_id = v as! i32; }
            ai += 1;
        } else if av[ai] == "--frames" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v > 0 && v <= 1200 { n_frames = v; }
            ai += 1;
        } else if av[ai] == "--sim-lag" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 0 && v <= 4 { sim_lag = v; }
            ai += 1;
        } else if av[ai] == "--blend-profile" && ai + 1 < av.len {
            blend_prof.clear(); blend_prof.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--blend-cfg" && ai + 1 < av.len {
            blend_cfg_path.clear(); blend_cfg_path.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--ad-preset" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 0 && v <= 5 { ad_preset_cli = v; }
            ai += 1;
        } else if av[ai] == "--custom-h1" && ai + 1 < av.len {
            custom_h1_cli.clear(); custom_h1_cli.append(av[ai + 1]);
            ad_preset_cli = 5;
            ai += 1;
        } else if av[ai] == "--custom-h2" && ai + 1 < av.len {
            custom_h2_cli.clear(); custom_h2_cli.append(av[ai + 1]);
            ad_preset_cli = 5;
            ai += 1;
        } else if av[ai] == "--record-replay" && ai + 1 < av.len {
            rec_replay_path.clear(); rec_replay_path.append(av[ai + 1]);
            save_headless_rec = true;
            ai += 1;
        } else if av[ai] == "--play-replay" && ai + 1 < av.len {
            play_replay_path.clear(); play_replay_path.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--record-menu" && ai + 1 < av.len {
            rec_menu_path.clear(); rec_menu_path.append(av[ai + 1]);
            headless = true;
            ai += 1;
        } else if av[ai] == "--record-replay-ui" && ai + 1 < av.len {
            rec_replay_ui_path.clear(); rec_replay_ui_path.append(av[ai + 1]);
            headless = true;
            ai += 1;
        } else if av[ai] == "--stride" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 1 && v <= 16 { rec_stride = v; }
            ai += 1;
        } else if (av[ai] == "--record" || av[ai] == "--record-stacked") && ai + 1 < av.len {
            rec_dir.clear(); rec_dir.append(av[ai + 1]);
            headless = true;
            ai += 1;
        }
        ai += 1;
    }
    if rec_dir.len > 0 { let _ = make_dir(rec_dir[..]); }

    var has_cuda = false; var has_igpu = false; var igpu_idx: i64 = -1;
    gfork_gfx::probe_gpus(has_cuda, has_igpu, igpu_idx);
    print("GPUS: cuda=", has_cuda, " vk_igpu=", has_igpu, " igpu_idx=", igpu_idx);

    let ctx, ok_gpu = gfork_gfx::open_best_gpu(use_igpu, has_igpu, igpu_idx, use_cuda);
    defer gpu::close(ctx);
    assert(ok_gpu && gpu::backend(ctx) != gpu::Backend.CpuEmu);
    let bdl = gpu_bundle(render_gpu::k_render_arena);
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_render_arena");
    defer gpu::unload(kern);
    assert(kok);
    print("ACTIVE_GPU: backend=", gpu::backend(ctx), " tier=", gpu::memory_tier(ctx), " res=", w, "x", h);

    var aw = world::ArenaWorld {};
    world::build_sector09(aw);
    var st = gsim::ArenaSim {};
    gsim::sim_init_scene(st, 909, scene_id);

    var menu = ui_futamura::MenuState {};
    ui_futamura::menu_init_defaults(menu);
    menu.ad_preset = ad_preset_cli;
    if !enable_p3 { menu.embed_mode = ui_futamura::EMBED_OFF; }
    if custom_h1_cli.len > 0 {
        menu.custom_h1_len = min(custom_h1_cli.len, 16);
        for i in 0..menu.custom_h1_len { menu.custom_h1[i] = ui_futamura::to_upper_ascii(custom_h1_cli[i]); }
    }
    if custom_h2_cli.len > 0 {
        menu.custom_h2_len = min(custom_h2_cli.len, 22);
        for i in 0..menu.custom_h2_len { menu.custom_h2[i] = ui_futamura::to_upper_ascii(custom_h2_cli[i]); }
    }

    // Probe existing recording so Start Menu's `PLAY RECORDING` button lights up immediately!
    var play_log = gfork_ui::ReplayTape {};
    if play_replay_path.len > 0 {
        if ui_futamura::load_replay(play_replay_path[..], play_log) {
            menu.has_replay = true;
            menu.replay_sec = play_log.ticks.len / 120;
        }
    } else if ui_futamura::load_replay(rec_replay_path[..], play_log) {
        menu.has_replay = true;
        menu.replay_sec = play_log.ticks.len / 120;
    }

    let spec0 = build_spec_from_menu(menu);
    var ad_bank, ok_bank = p3_ml::build_ad_bank_custom(spec0);
    assert(ok_bank);
    var p3_st = p3_ml::P3StreamEngine {};
    p3_ml::engine_init(p3_st, w, h);
    if blend_cfg_path.len > 0 {
        let _ = p3_ml::load_blend_cfg(blend_cfg_path[..], p3_st.blend);
    } else {
        let _ = p3_ml::load_default_blend_cfg(p3_st.blend);
    }
    let base_blend = p3_st.blend;
    if blend_prof.len > 0 {
        p3_st.blend = p3_ml::blend_profile_preset(blend_prof[..]);
        if blend_prof[..] == "subtle" { menu.blend_mood = 1; }
        else if blend_prof[..] == "clarity" { menu.blend_mood = 2; }
        else if blend_prof[..] == "vivid" { menu.blend_mood = 3; }
    }

    let d_macro, o1 = gpu::alloc<u32>(ctx, world::MACRO_N);
    let d_bricks, o2 = gpu::alloc<u32>(ctx, world::MAX_BRICKS * world::BRICK_U32S);
    let d_scene, o3 = gpu::alloc<f32>(ctx, render_gpu::SCENE_F_LEN);
    let d_cctv, o4 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_cctv_g, o5 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_fb, o6 = gpu::alloc<u32>(ctx, w * h);
    let d_gbuf, o7 = gpu::alloc<u32>(ctx, w * h);
    assert(o1 && o2 && o3 && o4 && o5 && o6 && o7);
    defer gpu::free<u32>(d_macro);
    defer gpu::free<u32>(d_bricks);
    defer gpu::free<f32>(d_scene);
    defer gpu::free<u32>(d_cctv);
    defer gpu::free<u32>(d_cctv_g);
    defer gpu::free<u32>(d_fb);
    defer gpu::free<u32>(d_gbuf);

    var scene_f:    f32[>..] = []; scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var host_fb:    u32[>..] = []; host_fb.resize(w * h, 0);
    var host_gbuf:  u32[>..] = []; host_gbuf.resize(w * h, 0);
    var p3_fb:      u32[>..] = []; p3_fb.resize(w * h, 0);
    var p3_matte:   u8[>..]  = []; p3_matte.resize(w * h, 0);
    var disp_fb:    u32[>..] = []; disp_fb.resize(w * h, 0);
    var stacked_fb: u32[>..] = []; if rec_dir.len > 0 { stacked_fb.resize(w * (h * 2 + 4), 0); }

    render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);

    if headless {
        let use_replay = play_replay_path.len > 0 && play_log.ticks.len > 0;
        var rec_log = gfork_ui::ReplayTape {};
        var rep_cursor: i64 = 0;
        if use_replay {
            let _ = ui_futamura::seek_to(play_log, 0, aw, st);
            render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);
            n_frames = min(n_frames, max(1, play_log.ticks.len / 4));
        } else if save_headless_rec {
            ui_futamura::log_begin(rec_log, 909, 1, 4, false, scene_id);
        }

        var total_kms:   f64 = 0.0; var total_gpu_e2e: f64 = 0.0; var total_p3_ms: f64 = 0.0;
        var total_drift: f64 = 0.0; var total_jump: f64 = 0.0;
        var acc = p3_ml::P3EvalAccum {};
        var rec_i:      i64      = 0;
        var lag_ring:   u32[>..] = []; if sim_lag > 0 { lag_ring.resize((sim_lag + 1) * w * h, 0); }
        var lag_p3_tmp: u32[>..] = []; if sim_lag > 0 { lag_p3_tmp.resize(w * h, 0); }
        var last_audit = percept::FramePerceptAudit {};

        for fi in 0..n_frames {
            for _ in 0..4 {
                if use_replay {
                    if rep_cursor < play_log.ticks.len {
                        let inp = ui_futamura::unpack_tick(play_log.ticks[rep_cursor]);
                        gsim::sim_step(st, aw, inp);
                        rep_cursor += 1;
                    }
                } else {
                    var inp = gsim::demo_director_input(st);
                    if save_headless_rec { inp = ui_futamura::log_record_input(rec_log, inp); }
                    gsim::sim_step(st, aw, inp);
                }
            }
            render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);
            let t0 = clock();
            let kms = render_gpu::dispatch_arena_pair(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g,
                                                      d_fb, d_gbuf, st, aw, w, h, false, scene_f[..], host_fb[..], host_gbuf[..], true);
            let gpu_e2e = (clock() - t0) * 1000.0;
            total_kms += kms; total_gpu_e2e += gpu_e2e;

            var tel = p3_ml::P3FrameTelemetry {};
            if enable_p3 {
                if sim_lag == 0 {
                    tel = p3_ml::p3_translate_stream_frame(host_fb[..], w, h, fi, ad_bank, p3_st, p3_fb[..], p3_matte[..]);
                } else {
                    let slot_cur = (fi % (sim_lag + 1)) * (w * h);
                    copy_from<u32>(lag_ring[slot_cur..(slot_cur + w * h)], host_fb[0..(w * h)]);
                    let src_fi = max(0, fi - sim_lag);
                    let slot_old = (src_fi % (sim_lag + 1)) * (w * h);
                    tel = p3_ml::p3_translate_stream_frame(lag_ring[slot_old..(slot_old + w * h)], w, h, src_fi, ad_bank, p3_st, lag_p3_tmp[..], p3_matte[..]);
                    tel.sim_lag_frames = sim_lag;
                    copy_from<u32>(p3_fb[0..(w * h)], host_fb[0..(w * h)]);
                    for pi in 0..(w * h) {
                        let mv = p3_matte[pi];
                        if mv == 1 || mv == 2 { p3_fb[pi] = lag_p3_tmp[pi]; }
                    }
                }
                total_p3_ms += tel.pipe_ms; total_drift += tel.uv_drift_px; total_jump += tel.uv_jump;
                if fi == n_frames / 2 {
                    last_audit = percept::audit_frame_perception(p3_fb[..], host_gbuf[..], p3_matte[..], w, h);
                }
                p3_ml::eval_gbuf_frame(host_gbuf[..], p3_matte[..], w * h, acc);
            }
            if rec_dir.len > 0 && (fi % rec_stride == 0) {
                let fnum = if rec_i < 10 { str("00", rec_i) } else if rec_i < 100 { str("0", rec_i) } else { str(rec_i) };
                if enable_p3 {
                    p3_ml::compose_stacked_frame(host_fb[..], p3_fb[..], p3_matte[..], w, h, fi, gpu_e2e, tel, stacked_fb[..]);
                    assert(gfork_ui::write_ppm_bgra(str(rec_dir[..], "/stacked_", fnum[..], ".ppm")[..], stacked_fb[..], w, h * 2 + 4));
                } else {
                    assert(gfork_ui::write_ppm_bgra(str(rec_dir[..], "/raw_", fnum[..], ".ppm")[..], host_fb[..], w, h));
                }
                rec_i += 1;
            }
            if rec_menu_path.len > 0 && fi == min(12, n_frames - 1) {
                p3_ml::compose_embed_hood(host_fb[..], p3_fb[..], p3_matte[..], w, h, if enable_p3 { 0 } else { 3 }, disp_fb[..]);
                ui_futamura::render_menu_overlay(disp_fb[..], w, h, menu, st.player.frags, st.player_deaths, st.target_frags, st.match_won);
                assert(gfork_ui::write_ppm_bgra(rec_menu_path[..], disp_fb[..], w, h));
            }
            if rec_replay_ui_path.len > 0 && fi == min(12, n_frames - 1) {
                p3_ml::compose_embed_hood(host_fb[..], p3_fb[..], p3_matte[..], w, h, menu.embed_mode, disp_fb[..]);
                let tot_t = if use_replay { play_log.ticks.len } else { n_frames * 4 };
                let cur_t = if use_replay { rep_cursor } else { (fi + 1) * 4 };
                ui_futamura::render_replay_hud_bar(disp_fb[..], w, h, menu, cur_t, tot_t);
                assert(gfork_ui::write_ppm_bgra(rec_replay_ui_path[..], disp_fb[..], w, h));
            }
        }
        if save_headless_rec && !use_replay {
            assert(ui_futamura::save_replay(rec_replay_path[..], rec_log));
            print("HEADLESS_REPLAY_SAVED path=", rec_replay_path[..], " ticks=", rec_log.ticks.len);
        }
        let stat_rec = (acc.hit_static as f64) * 100.0 / max(1, acc.gt_static);
        let bot_rec = (acc.hit_bot as f64) * 100.0 / max(1, acc.gt_bot);
        let bleed_pct = (acc.bleed_fg as f64) * 100.0 / max(1, acc.gt_fg);
        print("SECTOR09_BENCH sc=", scene_id, " ", w, "x", h, " frames=", n_frames,
              " gpu_kern_ms=", total_kms / n_frames, " gpu_e2e_ms=", total_gpu_e2e / n_frames,
              " p3_cpu_ms=", total_p3_ms / n_frames, " rockets=", st.total_rockets, " craters=", st.total_craters,
              " carved_vox=", aw.carved_vox, " banner_holes=", aw.banner_holes_punched,
              " rj_count=", st.rj_count, " max_y=", st.max_player_y);
        if enable_p3 {
            print("BLACKBOX_P3_EVAL static_rec=", stat_rec, "% bot_back_rec=", bot_rec,
                  "% fg_bleed=", bleed_pct, "% uv_drift_px=", total_drift / n_frames,
                  " uv_jump=", total_jump / n_frames, " sim_lag=", sim_lag,
                  " gt_static_px=", acc.gt_static, " gt_bot_px=", acc.gt_bot,
                  " sla_breaches=", p3_st.total_breach, " dgpu_vram_MiB=0");
            print("PERCEPT_AUDIT bot_apca=", last_audit.bot_fg_apca_lc,
                  " hud_apca=", last_audit.hud_apca_lc, " ad_apca=", last_audit.ad_apca_lc,
                  " bot_cvd_de=", last_audit.bot_cvd_de, " bg_clutter=", last_audit.bg_clutter,
                  " biome_chroma=", last_audit.biome_harmony, " pass=", last_audit.pass_all);
        }
    } else {
        // Interactive Playable Win32 Mode: Futamura Menu + Live Match Recorder + Procedural Audio!
        let wh = gfork_win::open("SECTOR-09: ARENA & REPLAY PLAYER | [T] Ad Hood  [Tab] Split  [F5] Record  [ESC] Menu", w as! i32, h as! i32);
        assert(wh != 0);
        defer gfork_win::close(wh);
        let ah = gfork_win::audio_open(gfork_win::AUDIO_SR);
        defer if ah != 0 { gfork_win::audio_close(ah); };
        var synth = gfork_win::ProcSynth {};
        gfork_win::synth_init(synth, 909, 0.14, 0.0, 0.0);
        var aud_pcm:      i16[960] = [0; 960];
        var prev_rockets: i64      = st.total_rockets;
        var prev_craters: i64      = st.total_craters;
        gfork_win::set_capture(wh, 0);
        gsim::sim_init_scene(st, 909, 1);

        var rec_log = gfork_ui::ReplayTape {};
        var is_recording = false;
        var rep_cursor: i64 = 0;

        // If launched with `--play-replay <file.s09rec>`, jump straight into Interactive Replay Player!
        if play_replay_path.len > 0 && play_log.ticks.len > 0 {
            rep_cursor = ui_futamura::seek_to(play_log, 0, aw, st);
            p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
            menu.screen = ui_futamura::SCREEN_REPLAY;
            menu.replay_active = true;
            menu.replay_paused = false;
        }

        var wi = gfork_win::WinInput {};
        var ch_buf: i32[64] = [0; 64];
        var pov_cctv = false;
        var slowmo = false;
        var pending_reload = false;
        var prev_t = clock();
        var acc_t:   f64 = 0.0;
        var acc_mdx: i32 = 0;
        var acc_mdy: i32 = 0;
        var prev_embed_off = menu.embed_mode == ui_futamura::EMBED_OFF;
        var fcount: i64 = 0;

        while gfork_win::poll_input(wh, w, h, wi) {
            let now = clock();
            var dt_frame = now - prev_t;
            prev_t = now;
            if !(dt_frame >= 0.0) { dt_frame = 0.0; } else if dt_frame > 0.05 { dt_frame = 0.05; }

            let keys = wi.keys;
            let mdx = wi.mdx;
            let mdy = wi.mdy;
            let mbtns = wi.mbtns;
            let hk = wi.hotkeys;
            let mx_fb = clamp(wi.mx, 0, w - 1);
            let my_fb = clamp(wi.my, 0, h - 1);
            let click_l = (wi.mbtns_edge & gfork_win::MBTN_LEFT) != 0;
            let captured = wi.captured;
            let nav = wi.nav;
            let n_chars = gfork_win::poll_chars(wh, ch_buf[..]) as i64;

            if menu.screen == ui_futamura::SCREEN_REPLAY {
                // Interactive Replay Player Mode (cursor free so user can click Play/Timeline/Speed/Ad-Embed Hood!)
                if (nav & gfork_win::NAV_ESC) != 0 {
                    menu.screen = ui_futamura::SCREEN_PAUSE;
                    menu.replay_active = true;
                    menu.editing_field = 0;
                } else {
                    apply_embed_hotkeys(hk, menu, pov_cctv);
                    if (hk & gfork_win::HK_SLOWMO) != 0 { menu.replay_speed = (menu.replay_speed + 1) % 3; }
                    if (hk & gfork_win::HK_RESET_ARENA) != 0 {
                        rep_cursor = ui_futamura::seek_to(play_log, 0, aw, st);
                        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                        menu.replay_paused = false;
                        acc_t = 0.0;
                    }
                    let was_paused = menu.replay_paused;
                    ui_futamura::replay_handle_input(menu, w, h, mx_fb, my_fb, click_l, nav);
                    if menu.replay_seek_frac >= 0.0 {
                        let tgt = (menu.replay_seek_frac * play_log.ticks.len) as! i64;
                        rep_cursor = ui_futamura::seek_to(play_log, tgt, aw, st);
                        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                        acc_t = 0.0;
                    } else if menu.replay_seek_dt != 0 {
                        rep_cursor = ui_futamura::seek_to(play_log, rep_cursor + menu.replay_seek_dt, aw, st);
                        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                        acc_t = 0.0;
                    } else if was_paused && !menu.replay_paused && rep_cursor >= play_log.ticks.len && play_log.ticks.len > 0 {
                        rep_cursor = ui_futamura::seek_to(play_log, 0, aw, st);
                        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                        acc_t = 0.0;
                    }
                    if !menu.replay_paused && play_log.ticks.len > 0 {
                        let sp_mul: f64 = if menu.replay_speed == 0 { 0.5 } else if menu.replay_speed == 2 { 2.0 } else { 1.0 };
                        acc_t += dt_frame * sp_mul;
                        while acc_t >= gsim::DT {
                            if rep_cursor >= play_log.ticks.len {
                                menu.replay_paused = true;
                                acc_t = 0.0;
                                break;
                            }
                            let inp = ui_futamura::unpack_tick(play_log.ticks[rep_cursor]);
                            gsim::sim_step(st, aw, inp);
                            rep_cursor += 1;
                            acc_t -= gsim::DT;
                        }
                    }
                }
            } else if menu.screen != ui_futamura::SCREEN_PLAY {
                ui_futamura::menu_handle_input(menu, w, h, mx_fb, my_fb, click_l, nav, ch_buf[..], n_chars);
                if menu.want_quit {
                    flush_recording(rec_replay_path[..], rec_log, is_recording, menu, play_replay_path);
                    break;
                }
                if menu.want_exit_replay {
                    menu.replay_active = false;
                    menu.screen = ui_futamura::SCREEN_START;
                    menu.focus_row = 0;
                    world::build_sector09(aw);
                    gsim::sim_init_scene(st, 909, 1);
                    p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                } else if menu.want_play_replay {
                    flush_recording(rec_replay_path[..], rec_log, is_recording, menu, play_replay_path);
                    let rp = if play_replay_path.len > 0 { play_replay_path[..] } else { rec_replay_path[..] };
                    if ui_futamura::load_replay(rp, play_log) {
                        menu.has_replay = true;
                        menu.replay_sec = play_log.ticks.len / 120;
                        rep_cursor = ui_futamura::seek_to(play_log, 0, aw, st);
                        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                        menu.replay_active = true;
                        menu.replay_paused = false;
                        menu.screen = ui_futamura::SCREEN_REPLAY;
                        acc_t = 0.0;
                        gfork_win::set_capture(wh, 0);
                    }
                } else if menu.want_start || menu.want_restart || (menu.screen == ui_futamura::SCREEN_END && (hk & gfork_win::HK_RESET_ARENA) != 0) {
                    if menu.replay_active && menu.want_restart {
                        rep_cursor = ui_futamura::seek_to(play_log, 0, aw, st);
                        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                        menu.replay_paused = false;
                        menu.screen = ui_futamura::SCREEN_REPLAY;
                        acc_t = 0.0;
                        gfork_win::set_capture(wh, 0);
                    } else {
                        flush_recording(rec_replay_path[..], rec_log, is_recording, menu, play_replay_path);
                        menu.replay_active = false;
                        world::build_sector09(aw);
                        gsim::sim_init_match(st, 909, menu.difficulty as! i32, menu.bot_count);
                        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                        if menu.record_enabled {
                            ui_futamura::log_begin(rec_log, 909, menu.difficulty as! i32, menu.bot_count as! i32, true, 1);
                            is_recording = true;
                        }
                        menu.screen = ui_futamura::SCREEN_PLAY;
                        acc_t = 0.0; acc_mdx = 0; acc_mdy = 0; pending_reload = false;
                        gfork_win::set_capture(wh, 1);
                    }
                } else if menu.want_resume {
                    if menu.replay_active {
                        menu.screen = ui_futamura::SCREEN_REPLAY;
                        acc_t = 0.0;
                        gfork_win::set_capture(wh, 0);
                    } else {
                        if is_recording && (!menu.record_enabled || (menu.difficulty as! i32) != st.difficulty || menu.bot_count != st.active_bots) {
                            flush_recording(rec_replay_path[..], rec_log, is_recording, menu, play_replay_path);
                        }
                        st.difficulty = menu.difficulty as! i32;
                        st.active_bots = menu.bot_count;
                        menu.screen = ui_futamura::SCREEN_PLAY;
                        acc_t = 0.0; acc_mdx = 0; acc_mdy = 0; pending_reload = false;
                        gfork_win::set_capture(wh, 1);
                    }
                } else if menu.screen == ui_futamura::SCREEN_START {
                    st.player.yaw += (0.14 * dt_frame) as! f32;
                    st.time_s += dt_frame as! f32;
                }
            } else {
                // Active Live Match Gameplay (with live [F5] Match Recording + live [T] Ad-Embed Hood!)
                if (nav & gfork_win::NAV_ESC) != 0 || !captured {
                    menu.screen = ui_futamura::SCREEN_PAUSE;
                    menu.editing_field = 0;
                    acc_mdx = 0; acc_mdy = 0; pending_reload = false;
                    gfork_win::set_capture(wh, 0);
                } else {
                    apply_embed_hotkeys(hk, menu, pov_cctv);
                    if (hk & gfork_win::HK_SLOWMO) != 0 { slowmo = !slowmo; }
                    if (hk & gfork_win::HK_RESET_ARENA) != 0 { pending_reload = true; }
                    if (hk & gfork_win::HK_RECORD) != 0 {
                        if is_recording {
                            flush_recording(rec_replay_path[..], rec_log, is_recording, menu, play_replay_path);
                        } else {
                            // Start a clean full-match recording from tick 0 so playback is 100% deterministic!
                            world::build_sector09(aw);
                            gsim::sim_init_match(st, 909, menu.difficulty as! i32, menu.bot_count);
                            ui_futamura::log_begin(rec_log, 909, menu.difficulty as! i32, menu.bot_count as! i32, true, 1);
                            p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                            is_recording = true;
                            menu.record_enabled = true;
                            acc_t = 0.0; acc_mdx = 0; acc_mdy = 0; pending_reload = false;
                        }
                    }

                    acc_t += if slowmo { dt_frame * 0.35 } else { dt_frame };
                    acc_mdx += mdx;
                    acc_mdy += mdy;
                    var pinp = gsim::PlayerInput {
                        fwd:     (if (keys & gfork_win::KEY_W) != 0 { 1.0 } else { 0.0 }) - (if (keys & gfork_win::KEY_S) != 0 { 1.0 } else { 0.0 }),
                        strafe:  (if (keys & gfork_win::KEY_D) != 0 { 1.0 } else { 0.0 }) - (if (keys & gfork_win::KEY_A) != 0 { 1.0 } else { 0.0 }),
                        yaw_d:   acc_mdx * 0.0026,
                        pitch_d: -acc_mdy * 0.0026,
                        jump:    (keys & gfork_win::KEY_JUMP) != 0,
                        fire:    (mbtns & gfork_win::MBTN_LEFT) != 0,
                        reload:  pending_reload,
                    };
                    var stepped = false;
                    while acc_t >= gsim::DT {
                        let step_inp = if is_recording { ui_futamura::log_record_input(rec_log, pinp) } else { pinp };
                        gsim::sim_step(st, aw, step_inp);
                        pinp.yaw_d = 0.0; pinp.pitch_d = 0.0; pinp.reload = false;
                        acc_mdx = 0; acc_mdy = 0; pending_reload = false;
                        acc_t -= gsim::DT;
                        stepped = true;
                    }
                    if !stepped && !is_recording && (acc_mdx != 0 || acc_mdy != 0) {
                        st.player.yaw += pinp.yaw_d;
                        st.player.pitch = gsim::clamp_f32(st.player.pitch + pinp.pitch_d, -1.42, 1.42);
                        acc_mdx = 0; acc_mdy = 0;
                    }
                    if is_recording && rec_log.ticks.len >= ui_futamura::REC_MAX_TICKS {
                        flush_recording(rec_replay_path[..], rec_log, is_recording, menu, play_replay_path);
                    }
                    if st.match_over {
                        flush_recording(rec_replay_path[..], rec_log, is_recording, menu, play_replay_path);
                        menu.screen = ui_futamura::SCREEN_END;
                        gfork_win::set_capture(wh, 0);
                    }
                }
            }

            if menu.ad_dirty {
                shared_release<u8>(ad_bank);
                let spec_u = build_spec_from_menu(menu);
                let nb, ok_nb = p3_ml::build_ad_bank_custom(spec_u);
                assert(ok_nb);
                ad_bank = nb;
                p3_st.blend = blend_for_mood(menu.blend_mood, base_blend);
                menu.ad_dirty = false;
            }

            render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);
            let _ = render_gpu::dispatch_arena_pair(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g,
                                                    d_fb, d_gbuf, st, aw, w, h, pov_cctv, scene_f[..], host_fb[..], host_gbuf[..], false);

            let cur_embed_off = menu.embed_mode == ui_futamura::EMBED_OFF;
            if !cur_embed_off {
                if prev_embed_off { p3_ml::engine_reset_cfg(p3_st, p3_st.cfg); }
                let _ = p3_ml::p3_translate_stream_frame(host_fb[..], w, h, fcount, ad_bank, p3_st, p3_fb[..], p3_matte[..]);
            }
            prev_embed_off = cur_embed_off;
            p3_ml::compose_embed_hood(host_fb[..], p3_fb[..], p3_matte[..], w, h, menu.embed_mode, disp_fb[..]);

            if menu.screen == ui_futamura::SCREEN_PLAY {
                ui_futamura::render_play_hud_bar(disp_fb[..], w, h, menu, st.player.frags, st.player_deaths,
                                                 st.target_frags, st.player.hp, st.player.armor, st.player.ammo,
                                                 st.player.clip, st.player.alive, st.player.respawn_t,
                                                 is_recording, rec_log.ticks.len / 120);
            } else if menu.screen == ui_futamura::SCREEN_REPLAY {
                ui_futamura::render_replay_hud_bar(disp_fb[..], w, h, menu, rep_cursor, play_log.ticks.len);
            } else {
                ui_futamura::render_menu_overlay(disp_fb[..], w, h, menu, st.player.frags, st.player_deaths,
                                                 st.target_frags, st.match_won);
            }
            if st.total_rockets > prev_rockets { gfork_win::synth_trigger(synth, gfork_win::SFX_ROCKET_BOOM, 0.65, 0.15, 1.25); }
            prev_rockets = st.total_rockets;
            if st.total_craters > prev_craters { gfork_win::synth_trigger(synth, gfork_win::SFX_ROCKET_BOOM, 0.95, 0.0, 0.85); }
            prev_craters = st.total_craters;
            gfork_win::audio_pump(ah, synth, aud_pcm[..]);
            let _ = gfork_win::present_bgra(wh, disp_fb[..], w as! i32, h as! i32);
            fcount += 1;
        }
        flush_recording(rec_replay_path[..], rec_log, is_recording, menu, play_replay_path);
        print("INTERACTIVE_DONE frames=", fcount);
    }
    shared_release<u8>(ad_bank);
}
