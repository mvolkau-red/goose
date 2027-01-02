// FORKY-GOOSE: Celestial Summer Anime Goose-vs-Goose Big-Fork Shooter (`examples/forky_goose/main.goose`)
// Controls:
//   WASD=Run/Waddle | Space x2=Double-Wing Flutter Jump | Mouse=Look | LMB=Hurl Big Silver Fork
//   E / RMB=HONK (deflects enemy forks + spots hidden Gfork clues!) | R=Scoop Forks
//   V=Toggle 1st-Person Fork / 3rd-Person Running White Goose | T=Toggle Cobalt Ink Outlines | ESC=Menu
import std, time, os, fs, gpu;
import gfork_ui from "../../packages/gfork_ui";
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_win from "../../packages/gfork_win";
import sim;
import render_gpu;
import ui_menu;

fn draw_hud_labels(fb: u32[:], w: i64, h: i64, st: const sim::ForkySim&, gt: const gfork_ui::GhostTrack&, fps: i64, rec_on: bool) {
    let sc: i64 = if w >= 1200 { 2 } else { 1 };
    let clues_n = ((st.clues_found & 1) + ((st.clues_found >> 1) & 1) + ((st.clues_found >> 2) & 1)) as! i64;
    let nn_tag = if st.nn_mode == 0 { "NN:OFF[C]" }
                 else if st.nn_mode == 2 { "NN:H16R2[C]" }
                 else if st.nn_mode == 3 { "W2:LUT9[C]" }
                 else { "NN:H16R1[C]" };
    let combo_s = if st.feel.combo >= 2 { str("  |  x", st.feel.combo) } else { str("") };
    let kd, _ = gfork_ui::ghost_split_delta(gt, st.tick, st.frags);
    let pb_s = if gt.active { str("  |  PB:", if kd >= 0 { "+" } else { "" }, kd) } else { str("") };
    let rec_s = if rec_on { "  |  [REC F5]" } else { "" };
    let bar = str("FORKY-GOOSE  |  FRAGS ", st.frags, "/", sim::MATCH_TARGET,
                  "  |  FORKS ", st.ammo, "/8  |  CLUES ", clues_n, "/3", combo_s[..], pb_s[..], rec_s,
                  "  |  ", if st.third_person { "3RD[V]" } else { "1ST[V]" },
                  "  |  ", nn_tag, "  |  ", fps, " FPS");
    gfork_ui::fill_rect_alpha(fb, w, h, gfork_ui::UiRect { x: 0, y: 0, w: w, h: 12 * sc + 8 }, 12, 34, 72, 148);
    gfork_ui::draw_text_bgra(fb, w, h, 10, 4, sc, bar[..], 0xFFFFF8E4);
}

// Tier-2 Offline Teacher Export: writes `(pair_k_raw.ppm, pair_k_gbuf.bin)` for offline Looped-DiT distillation!
fn dump_teacher_pair(dir: const u8[:], k: i64, raw_col: const u32[:], gbuf: const u32[:], w: i64, h: i64) {
    let p_ppm = str(dir, "/pair_", k, "_raw.ppm");
    let _ = gfork_ui::write_ppm_bgra(p_ppm[..], raw_col, w, h);
    var gbytes: u8[>..] = [];
    gbytes.resize(w * h * 4, 0);
    for i in 0..(w * h) {
        let v = gbuf[i];
        let o = i * 4;
        gbytes[o]     = (v & 255) as! u8;
        gbytes[o + 1] = ((v >> 8) & 255) as! u8;
        gbytes[o + 2] = ((v >> 16) & 255) as! u8;
        gbytes[o + 3] = ((v >> 24) & 255) as! u8;
    }
    let p_gb = str(dir, "/pair_", k, "_gbuf.bin");
    let _ = write_file(p_gb[..], gbytes[..]);
}

fn main() {
    var w: i64 = 960;
    var h: i64 = 540;
    var headless = false;
    var n_frames: i64 = 90;
    var scene_id: i32 = 0;
    var use_cuda = false;
    var use_igpu = false;
    var rec_dir: u8[>..] = [];
    var rec_stride: i64 = 1;
    var start_menu_png: u8[>..] = [];
    var dump_pairs_dir: u8[>..] = [];
    var nn_mode_cli: i32 = 1;
    var nn_scale_div: i64 = 2; // Half-res (`480x270`) w/ 4-tap edge-aware upsample by default!

    let av = args();
    var ai: i64 = 1;
    while ai < av.len {
        if av[ai] == "--headless" { headless = true; }
        else if av[ai] == "--720p" { w = 1280; h = 720; }
        else if av[ai] == "--540p" { w = 960; h = 540; }
        else if av[ai] == "--cuda" { use_cuda = true; }
        else if av[ai] == "--igpu" { use_igpu = true; }
        else if av[ai] == "--scene" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 0 && v <= 3 { scene_id = v as! i32; }
            ai += 1;
        } else if av[ai] == "--frames" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 1 && v <= 1200 { n_frames = v; }
            ai += 1;
        } else if av[ai] == "--stride" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 1 && v <= 120 { rec_stride = v; }
            ai += 1;
        } else if av[ai] == "--record-dir" && ai + 1 < av.len {
            rec_dir.clear(); rec_dir.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--record-menu" && ai + 1 < av.len {
            start_menu_png.clear(); start_menu_png.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--dump-pairs" && ai + 1 < av.len {
            dump_pairs_dir.clear(); dump_pairs_dir.append(av[ai + 1]);
            ai += 1;
        } else if av[ai] == "--nn" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 0 && v <= 3 { nn_mode_cli = v as! i32; }
            ai += 1;
        } else if av[ai] == "--nn-fullres" {
            nn_scale_div = 1;
        }
        ai += 1;
    }

    var has_cuda = false;
    var has_igpu = false;
    var igpu_idx: i64 = -1;
    gfork_gfx::probe_gpus(has_cuda, has_igpu, igpu_idx);
    print("FORKY_GPUS: cuda=", has_cuda, " vk_igpu=", has_igpu, " igpu_idx=", igpu_idx);

    let ctx, ok_gpu = gfork_gfx::open_best_gpu(use_igpu, has_igpu, igpu_idx, use_cuda);
    defer gpu::close(ctx);
    if !ok_gpu || gpu::backend(ctx) == gpu::Backend.CpuEmu {
        print("FATAL: failed to open hardware GPU (Vulkan/CUDA required)");
        return;
    }

    let b_sky   = gpu_bundle(render_gpu::k_bake_shinkai_sky);
    let b_puffs = gpu_bundle(gfork_gfx::k_blend_cloud_puffs_sky);
    let b_scene = gpu_bundle(render_gpu::k_render_forky_scene);
    let b_nn1   = gpu_bundle(gfork_gfx::k_tinymlp_oklab);
    let b_nn2   = gpu_bundle(gfork_gfx::k_tinymlp_oklab_r2);
    let b_neck  = gpu_bundle(gfork_gfx::k_bilat_neck_60x34);
    let b_lut9  = gpu_bundle(gfork_gfx::k_lut9_tetra_grade);
    let b_post  = gpu_bundle(render_gpu::k_post_anime);
    let k_sky,   ok0  = gpu::load_bundle(ctx, b_sky,   "k_bake_shinkai_sky");     defer gpu::unload(k_sky);
    let k_puffs, okp  = gpu::load_bundle(ctx, b_puffs, "k_blend_cloud_puffs_sky"); defer gpu::unload(k_puffs);
    let k_scene, ok1  = gpu::load_bundle(ctx, b_scene, "k_render_forky_scene");   defer gpu::unload(k_scene);
    let k_nn1,   okn1 = gpu::load_bundle(ctx, b_nn1,   "k_tinymlp_oklab");        defer gpu::unload(k_nn1);
    let k_nn2,   okn2 = gpu::load_bundle(ctx, b_nn2,   "k_tinymlp_oklab_r2");     defer gpu::unload(k_nn2);
    let k_neck,  oknk = gpu::load_bundle(ctx, b_neck,  "k_bilat_neck_60x34");     defer gpu::unload(k_neck);
    let k_lut9,  oklt = gpu::load_bundle(ctx, b_lut9,  "k_lut9_tetra_grade");     defer gpu::unload(k_lut9);
    let k_post,  ok2  = gpu::load_bundle(ctx, b_post,  "k_post_anime");           defer gpu::unload(k_post);
    if !ok0 || !okp || !ok1 || !okn1 || !okn2 || !oknk || !oklt || !ok2 { print("FATAL: kernel load failed"); return; }
    print("ACTIVE_GPU: backend=", gpu::backend(ctx), " tier=", gpu::memory_tier(ctx), " res=", w, "x", h);

    let d_sky,   a0 = gpu::alloc<u32>(ctx, render_gpu::SKY_W * render_gpu::SKY_H); defer gpu::free<u32>(d_sky);
    let d_puffs, ap = gpu::alloc<f32>(ctx, 896);                                   defer gpu::free<f32>(d_puffs);
    let d_scene, a1 = gpu::alloc<f32>(ctx, render_gpu::SCENE_F_LEN);               defer gpu::free<f32>(d_scene);
    let d_col,   a2 = gpu::alloc<u32>(ctx, w * h);                                 defer gpu::free<u32>(d_col);
    let d_gbuf,  a3 = gpu::alloc<u32>(ctx, w * h);                                 defer gpu::free<u32>(d_gbuf);
    let d_wts,   aw = gpu::alloc<f32>(ctx, gfork_gfx::TINYMLP_BUF_LEN);            defer gpu::free<f32>(d_wts);
    let d_neck,  an = gpu::alloc<u32>(ctx, gfork_gfx::W2_NECK_LEN);        defer gpu::free<u32>(d_neck);
    let d_lut9,  al = gpu::alloc<u32>(ctx, gfork_gfx::W2_LUT_TOTAL);       defer gpu::free<u32>(d_lut9);
    let d_ntc64, at = gpu::alloc<u32>(ctx, gfork_gfx::W2_NTC_TOTAL);       defer gpu::free<u32>(d_ntc64);
    let d_delta, ad = gpu::alloc<u32>(ctx, w * h);                                 defer gpu::free<u32>(d_delta);
    let d_fb,    a4 = gpu::alloc<u32>(ctx, w * h);                                 defer gpu::free<u32>(d_fb);
    if !a0 || !ap || !a1 || !a2 || !a3 || !aw || !an || !al || !at || !ad || !a4 { print("FATAL: GPU alloc failed"); return; }
    gpu::upload_slice<f32>(ctx, d_wts, render_gpu::SHINKAI_TINYMLP_WTS[..]);
    gpu::upload_slice<f32>(ctx, d_puffs, gfork_gfx::SHINKAI_CLOUD_PUFFS[..]);
    gpu::upload_slice<u32>(ctx, d_lut9, gfork_gfx::SHINKAI_LUT9_U32[..]);
    gpu::upload_slice<u32>(ctx, d_ntc64, gfork_gfx::SHINKAI_NTC64_U32[..]);

    // Pass 0: Bake Volumetric Makoto Shinkai Celestial Summer Sky Dome + 128 Subtle Cloud Puffs ONCE (`0.00 ms/frame`!)
    let sky_ms = gfork_gfx::dispatch_bake_sky(ctx, k_sky, k_puffs, d_sky, d_puffs, render_gpu::SKY_W, render_gpu::SKY_H, 0.22);
    print("SKY_BAKE_MS=", sky_ms);

    var st = sim::ForkySim {};
    var menu = ui_menu::MenuState {};
    sim::sim_init(st, 7077, scene_id, menu.difficulty as! i32, menu.bot_count as! i32);
    st.nn_mode = nn_mode_cli;
    menu.third_person = st.third_person;
    menu.outlines_on  = st.outlines_on;
    menu.nn_mode      = st.nn_mode;

    var scene_f: f32[>..] = []; scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var host_fb: u32[>..] = []; host_fb.resize(w * h, 0);
    var host_col: u32[>..] = [];
    var host_gbuf: u32[>..] = [];

    if headless {
        if rec_dir.len > 0 { let _ = make_dir(rec_dir[..]); }
        if dump_pairs_dir.len > 0 {
            let _ = make_dir(dump_pairs_dir[..]);
            host_col.resize(w * h, 0);
            host_gbuf.resize(w * h, 0);
        }
        let menu_f = min(12, n_frames - 1);
        var tot_gpu_ms: f64 = 0.0;
        var tot_nn_ms: f64 = 0.0;
        var tot_e2e_ms: f64 = 0.0;
        var saved: i64 = 0;
        var dumped: i64 = 0;
        for f in 0..n_frames {
            let t0 = clock_ns();
            for sub in 0..2 {
                let inp = sim::demo_input(st);
                sim::sim_step(st, inp);
            }
            var kms: f32 = 0.0;
            var nn_ms: f32 = 0.0;
            if st.nn_mode == 3 {
                kms, nn_ms = render_gpu::dispatch_forky_frame_w2(
                    ctx, k_scene, k_neck, k_lut9, k_post, d_sky, d_scene, d_col, d_gbuf,
                    d_neck, d_lut9, d_ntc64, d_delta, d_fb, st, w, h, scene_f[..], host_fb[..]);
            } else {
                kms, nn_ms = render_gpu::dispatch_forky_frame(
                    ctx, k_scene, k_nn1, k_nn2, k_post, d_sky, d_scene, d_col, d_gbuf, d_wts, d_delta, d_fb,
                    st, w, h, nn_scale_div, scene_f[..], host_fb[..]);
            }
            let e2e = (clock_ns() - t0) / 1000000.0;
            tot_gpu_ms += kms;
            tot_nn_ms  += nn_ms;
            tot_e2e_ms += e2e;
            if dump_pairs_dir.len > 0 && (f % rec_stride) == 0 {
                gpu::readback_u32s(ctx, d_col, host_col[..]);
                gpu::readback_u32s(ctx, d_gbuf, host_gbuf[..]);
                dump_teacher_pair(dump_pairs_dir[..], dumped, host_col[..], host_gbuf[..], w, h);
                dumped += 1;
            }
            let fps_est = if e2e > 0.1 { (1000.0 / e2e) as! i64 } else { 60 };
            let no_gt = gfork_ui::GhostTrack {};
            draw_hud_labels(host_fb[..], w, h, st, no_gt, fps_est, false);

            if f == menu_f && start_menu_png.len > 0 {
                var mfb: u32[>..] = []; mfb.resize(w * h, 0);
                for i in 0..(w * h) { mfb[i] = host_fb[i]; }
                ui_menu::render_overlay(mfb[..], w, h, menu, st.frags, st.deaths, sim::MATCH_TARGET, st.clues_found);
                if !gfork_ui::write_ppm_bgra(start_menu_png[..], mfb[..], w, h) {
                    print("WARN: failed to write ", start_menu_png[..]);
                }
            }
            if rec_dir.len > 0 && (f % rec_stride) == 0 {
                let fnm = str(rec_dir[..], "/f_", 10000 + saved, ".ppm");
                if !gfork_ui::write_ppm_bgra(fnm[..], host_fb[..], w, h) {
                    print("WARN: failed to write ", fnm[..]);
                }
                saved += 1;
            }
        }
        let avg_k = tot_gpu_ms / n_frames;
        let avg_n = tot_nn_ms / n_frames;
        let avg_e = tot_e2e_ms / n_frames;
        print("FORKY_BENCH sc=", scene_id, " ", w, "x", h, " frames=", n_frames,
              " nn=", st.nn_mode, " sdiv=", nn_scale_div,
              " gpu_ms=", avg_k, " nn_ms=", avg_n, " e2e_ms=", avg_e,
              " trm_dec=", st.brain.decisions, " titans_upd=", st.brain.fast_w.updates,
              " forks_fired=", st.forks_fired, " forks_stuck=", st.forks_stuck,
              " honks=", st.honks_cast, " frags=", st.frags,
              " clues=", st.clues_found, " max_y=", st.max_y);
        return;
    }

    // Interactive Win32 Summer Goose Arena Window + Live Procedural Audio!
    let win = gfork_win::open("FORKY-GOOSE // GFORK COVE (Pure Gfork Anime Shooter)", w as! i32, h as! i32);
    if win == 0 { print("FATAL: failed to open Win32 window"); return; }
    defer gfork_win::close(win);
    let ah = gfork_win::audio_open(gfork_win::AUDIO_SR);
    defer if ah != 0 { gfork_win::audio_close(ah); };
    var synth = gfork_win::ProcSynth {};
    gfork_win::synth_init(synth, 7077, 0.16, 0.08, 1.2);
    var aud_pcm: i16[960] = [0; 960];
    var tape = gfork_ui::ReplayTape {};
    var ghost = gfork_ui::GhostTrack {};
    var rec_on = false;
    var tape_ok = true;
    sim::forky_tape_begin(tape, 7077, 0, menu.difficulty as! i32, menu.bot_count as! i32);

    var wi = gfork_win::WinInput {};
    var prev_ns = clock_ns();
    var acc_sec: f64 = 0.0;
    var smooth_fps: f64 = 60.0;
    var is_captured = false;

    while gfork_win::poll_input(win, w, h, wi) {
        let now = clock_ns();
        let dt = clamp((now - prev_ns) / 1000000000.0, 0.001, 0.05);
        prev_ns = now;
        smooth_fps = smooth_fps * 0.90 + (1.0 / dt) * 0.10;

        let click_l = (wi.mbtns_edge & gfork_win::MBTN_LEFT) != 0;

        if menu.screen == ui_menu::SCREEN_PLAY {
            // Pause on ESC edge or external focus loss (gwin releases capture on VK_ESCAPE/WM_KILLFOCUS)
            if (wi.nav & gfork_win::NAV_ESC) != 0 || (is_captured && !wi.captured) {
                menu.screen = ui_menu::SCREEN_PAUSE;
                if is_captured { gfork_win::set_capture(win, 0); is_captured = false; }
            } else {
                if !is_captured { gfork_win::set_capture(win, 1); is_captured = true; }
                if (wi.hotkeys & gfork_win::HK_CCTV_CAM) != 0 {
                    st.third_person = !st.third_person;
                    menu.third_person = st.third_person;
                }
                if (wi.hotkeys & gfork_win::HK_TOGGLE_P3) != 0 {
                    st.outlines_on = !st.outlines_on;
                    menu.outlines_on = st.outlines_on;
                }
                if (wi.hotkeys & gfork_win::HK_NEXT_AD) != 0 {
                    st.nn_mode = (st.nn_mode + 1) % 4;
                    menu.nn_mode = st.nn_mode;
                }
                if (wi.hotkeys & gfork_win::HK_RECORD) != 0 {
                    if !rec_on {
                        sim::sim_init(st, 7077, 0, menu.difficulty as! i32, menu.bot_count as! i32);
                        st.third_person = menu.third_person;
                        st.outlines_on  = menu.outlines_on;
                        st.nn_mode      = clamp(menu.nn_mode as! i32, 0, 3);
                        sim::forky_tape_begin(tape, 7077, 0, menu.difficulty as! i32, menu.bot_count as! i32);
                        rec_on = true; tape_ok = true; acc_sec = 0.0;
                    } else {
                        rec_on = false;
                        let _ = gfork_ui::tape_save("forky_goose_match.grec", tape);
                        if gfork_ui::ghost_is_pb(ghost, tape.ticks.len, st.frags, st.tick) {
                            sim::forky_bake_ghost(tape, ghost);
                        }
                    }
                }
                var inp = sim::PlayerInput {
                    fwd:     (if (wi.keys & gfork_win::KEY_W) != 0 { 1.0 } else { 0.0 })
                           - (if (wi.keys & gfork_win::KEY_S) != 0 { 1.0 } else { 0.0 }),
                    strafe:  (if (wi.keys & gfork_win::KEY_D) != 0 { 1.0 } else { 0.0 })
                           - (if (wi.keys & gfork_win::KEY_A) != 0 { 1.0 } else { 0.0 }),
                    yaw_d:   wi.mdx * 0.0026,
                    pitch_d: -wi.mdy * 0.0024,
                    jump:    (wi.keys & gfork_win::KEY_JUMP) != 0,
                    fire:    (wi.mbtns & gfork_win::MBTN_LEFT) != 0,
                    honk:    ((wi.keys & gfork_win::KEY_E) != 0) || ((wi.mbtns & gfork_win::MBTN_RIGHT) != 0),
                    reload:  (wi.hotkeys & gfork_win::HK_RESET_ARENA) != 0,
                };
                acc_sec = min(acc_sec + dt, sim::DT * 6.0);
                var sub: i64 = 0;
                while acc_sec >= sim::DT && sub < 6 {
                    let step_in = if tape_ok && tape.ticks.len < gfork_ui::TAPE_MAX_TICKS { sim::forky_record_input(tape, inp) } else { inp };
                    sim::sim_step(st, step_in);
                    inp.yaw_d = 0.0; inp.pitch_d = 0.0; inp.reload = false;
                    acc_sec -= sim::DT;
                    sub += 1;
                }
                if rec_on && tape.ticks.len >= gfork_ui::TAPE_MAX_TICKS {
                    rec_on = false;
                    let _ = gfork_ui::tape_save("forky_goose_match.grec", tape);
                }
                if st.match_over {
                    if rec_on { rec_on = false; let _ = gfork_ui::tape_save("forky_goose_match.grec", tape); }
                    if gfork_ui::ghost_is_pb(ghost, tape.ticks.len, st.frags, st.tick) {
                        sim::forky_bake_ghost(tape, ghost);
                    }
                    menu.screen = ui_menu::SCREEN_END;
                    if is_captured { gfork_win::set_capture(win, 0); is_captured = false; }
                }
            }
        } else {
            if is_captured { gfork_win::set_capture(win, 0); is_captured = false; }
            ui_menu::handle_input(menu, w, h, wi.mx, wi.my, click_l, wi.nav);
            if menu.want_quit { break; }
            if menu.screen == ui_menu::SCREEN_END && (wi.hotkeys & gfork_win::HK_RESET_ARENA) != 0 {
                menu.want_restart = true;
            }
            if menu.want_start || menu.want_restart {
                if rec_on && tape.ticks.len > 0 { let _ = gfork_ui::tape_save("forky_goose_match.grec", tape); }
                if gfork_ui::ghost_is_pb(ghost, tape.ticks.len, st.frags, st.tick) {
                    sim::forky_bake_ghost(tape, ghost);
                }
                sim::sim_init(st, 7077, 0, menu.difficulty as! i32, menu.bot_count as! i32);
                sim::forky_tape_begin(tape, 7077, 0, menu.difficulty as! i32, menu.bot_count as! i32);
                rec_on = false;
                tape_ok = true;
                st.third_person = menu.third_person;
                st.outlines_on  = menu.outlines_on;
                st.nn_mode      = clamp(menu.nn_mode as! i32, 0, 3);
                acc_sec = 0.0;
                menu.screen = ui_menu::SCREEN_PLAY;
                gfork_win::set_capture(win, 1); is_captured = true;
            } else if menu.want_resume {
                let prev_bc = st.bot_count;
                let prev_df = st.difficulty;
                st.difficulty   = clamp(menu.difficulty as! i32, 0, 2);
                st.bot_count    = clamp(menu.bot_count as! i32, 1, sim::MAX_BOTS as! i32);
                if st.difficulty != prev_df || st.bot_count != prev_bc {
                    if rec_on && tape.ticks.len > 0 { let _ = gfork_ui::tape_save("forky_goose_match.grec", tape); }
                    rec_on = false;
                    tape_ok = false;
                    tape.ticks.clear();
                }
                for bi in prev_bc..st.bot_count { if !st.bots[bi].alive { sim::spawn_bot(st, bi); } }
                for bi in st.bot_count..sim::MAX_BOTS { st.bots[bi].alive = false; }
                st.third_person = menu.third_person;
                st.outlines_on  = menu.outlines_on;
                st.nn_mode      = clamp(menu.nn_mode as! i32, 0, 3);
                acc_sec = 0.0;
                menu.screen = ui_menu::SCREEN_PLAY;
                gfork_win::set_capture(win, 1); is_captured = true;
            }
        }

        if st.nn_mode == 3 {
            let _, _ = render_gpu::dispatch_forky_frame_w2(
                ctx, k_scene, k_neck, k_lut9, k_post, d_sky, d_scene, d_col, d_gbuf,
                d_neck, d_lut9, d_ntc64, d_delta, d_fb, st, w, h, scene_f[..], host_fb[..]);
        } else {
            let _, _ = render_gpu::dispatch_forky_frame(
                ctx, k_scene, k_nn1, k_nn2, k_post, d_sky, d_scene, d_col, d_gbuf, d_wts, d_delta, d_fb,
                st, w, h, nn_scale_div, scene_f[..], host_fb[..]);
        }
        draw_hud_labels(host_fb[..], w, h, st, ghost, smooth_fps as! i64, rec_on);
        if menu.screen != ui_menu::SCREEN_PLAY {
            ui_menu::render_overlay(host_fb[..], w, h, menu, st.frags, st.deaths, sim::MATCH_TARGET, st.clues_found);
        }
        for si in 0..(st.feel.sfx_n as i64) {
            let ev = st.feel.sfx_q[si];
            gfork_win::synth_trigger(synth, ev.kind, ev.gain, ev.pan, ev.pitch);
        }
        st.feel.sfx_n = 0;
        synth.wind_gain = 0.14 - st.feel.tension * 0.06;
        gfork_win::audio_pump(ah, synth, aud_pcm[..]);
        let _ = gfork_win::present_bgra(win, host_fb[..], w as! i32, h as! i32);
    }
    if rec_on && tape.ticks.len > 0 { let _ = gfork_ui::tape_save("forky_goose_match.grec", tape); }
}
