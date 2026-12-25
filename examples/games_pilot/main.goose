// SECTOR-09: THE CUBE ATRIUM — Playable Win32 + Headless Multi-GPU + Black-Box P3 Livestream Ad Runner
// (`examples/games_pilot/main.goose`)
// Controls (Interactive Win32):
//   WASD = Move | Space = Jump (Q3 strafe-jump) | Mouse = Look | LMB = Fire Rocket Launcher | R = Reload Drum
//   T = Emulate Stream Ads (ON/OFF) | Tab = Split Raw|P3 | M = ML Matte | C = Cycle Ad Creative | ESC = Menu
import std, time, os, fs, gpu;
import gfork_win from "../../packages/gfork_win";
import world;
import gsim;
import render_gpu;
import p3_ml;
import percept;
import ui_futamura;

fn build_spec_from_menu(m: const ui_futamura::MenuState&) -> p3_ml::AdCreativeSpec {
    var s = p3_ml::AdCreativeSpec {
        preset: m.ad_preset,
        custom_h1_len: m.custom_h1_len,
        custom_h2_len: m.custom_h2_len,
    };
    for i in 0..24 { s.custom_h1[i] = m.custom_h1[i]; }
    for i in 0..28 { s.custom_h2[i] = m.custom_h2[i]; }
    return s;
}

fn blend_for_mood(mood: i64) -> p3_ml::AdBlendConfig {
    if mood == 1 { return p3_ml::blend_profile_preset("subtle"); }
    if mood == 2 { return p3_ml::blend_profile_preset("clarity"); }
    if mood == 3 { return p3_ml::blend_profile_preset("vivid"); }
    return p3_ml::blend_profile_preset("cinema");
}

// Writes canonical Win32 XRGB8888/BGRA `u32[:]` framebuffer to lossless binary PPM (`P6`).
fn write_ppm_bgra(path: const u8[:], fb: const u32[:], w: i64, h: i64) -> bool {
    var out = str("P6\n", w, " ", h, "\n255\n");
    let n = w * h;
    let base = out.len;
    out.resize(base + n * 3, 0);
    for i in 0..n {
        let p = fb[i];
        let o = base + i * 3;
        out[o]     = ((p >> 16) & 255) as! u8;
        out[o + 1] = ((p >> 8) & 255) as! u8;
        out[o + 2] = (p & 255) as! u8;
    }
    return write_file(path, out[..]);
}

// Dispatches Pass 1 (Live CCTV Drone `240x135`) + Pass 2 (Main Player View `W x H`) on GPU!
// Defaults to Vulkan dGPU (`~130 FPS` @ 540p E2E), with `--cuda` (PTX) & `--igpu` (Intel UHD 630 UMA) parity!
fn render_frame_gpu(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                    d_macro: const gpu::GpuBuf<u32>&, d_bricks: const gpu::GpuBuf<u32>&,
                    d_scene: const gpu::GpuBuf<f32>&, d_cctv: const gpu::GpuBuf<u32>&,
                    d_cctv_g: const gpu::GpuBuf<u32>&,
                    d_fb: linear gpu::GpuBuf<u32>, d_gbuf: linear gpu::GpuBuf<u32>,
                    st: const gsim::ArenaSim&, w_world: const world::ArenaWorld&,
                    w: i64, h: i64, pov_cctv: bool,
                    scene_f: f32[:], host_fb: u32[:], host_gbuf: u32[:],
                    need_gbuf: bool) -> linear gpu::GpuBuf<u32>, linear gpu::GpuBuf<u32>, f32 {
    render_gpu::pack_scene_uniforms(st, w_world, true, scene_f);
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
    let args1: u64[14] = [
        gpu::arg_u32(render_gpu::CCTV_W as! u32),
        gpu::arg_u32(render_gpu::CCTV_H as! u32),
        gpu::buf_ptr<u32>(d_macro),  gpu::arg_u32(world::MACRO_N as! u32),
        gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
        gpu::buf_ptr<f32>(d_scene),  gpu::arg_u32(render_gpu::SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_cctv),   gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_cctv),   gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_cctv_g), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
    ];
    let gx1 = ((render_gpu::CCTV_W + 15) / 16) as! u32;
    let gy1 = ((render_gpu::CCTV_H + 15) / 16) as! u32;
    var p1 = gpu::begin_compute(ctx);
    gpu::dispatch(p1, k, gx1, gy1, 1, 16, 16, 1, 0, args1[..]);
    let _, ms1 = gpu::end_compute(p1);

    render_gpu::pack_scene_uniforms(st, w_world, pov_cctv, scene_f);
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
    let args2: u64[14] = [
        gpu::arg_u32(w as! u32),
        gpu::arg_u32(h as! u32),
        gpu::buf_ptr<u32>(d_macro),  gpu::arg_u32(world::MACRO_N as! u32),
        gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
        gpu::buf_ptr<f32>(d_scene),  gpu::arg_u32(render_gpu::SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_cctv),   gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_fb),     gpu::arg_u32((w * h) as! u32),
        gpu::buf_ptr<u32>(d_gbuf),   gpu::arg_u32((w * h) as! u32),
    ];
    let gx2 = ((w + 15) / 16) as! u32;
    let gy2 = ((h + 15) / 16) as! u32;
    var p2 = gpu::begin_compute(ctx);
    gpu::dispatch(p2, k, gx2, gy2, 1, 16, 16, 1, 0, args2[..]);
    let _, ms2 = gpu::end_compute(p2);

    gpu::readback_u32s(ctx, d_fb, host_fb[..]);
    if need_gbuf { gpu::readback_u32s(ctx, d_gbuf, host_gbuf[..]); }
    return d_fb, d_gbuf, ms1 + ms2;
}

fn open_selected_gpu(use_igpu: bool, has_igpu: bool, igpu_idx: i64, use_cuda: bool) -> linear gpu::DeviceContext, bool {
    if use_igpu && has_igpu { return gpu::open_backend(igpu_idx as! i32, gpu::Backend.Vulkan); }
    if use_cuda { return gpu::open_backend(0, gpu::Backend.Cuda); }
    // Default to Vulkan dGPU (measured 4.0x faster E2E on Win11: 7.7 ms vs 30.8 ms CUDA readback!)
    let vk, ok_vk = gpu::open_backend(0, gpu::Backend.Vulkan);
    if ok_vk { return vk, true; }
    gpu::close(vk);
    return gpu::open_best();
}

fn main() {
    var w: i64 = 960;
    var h: i64 = 540;
    var headless = false;
    var n_frames: i64 = 72;
    var use_cuda = false;
    var use_igpu = false;
    var enable_p3 = true;
    var scene_id: i32 = 0;
    var sim_lag: i64 = 0;
    var blend_prof: u8[>..] = [];
    var blend_cfg_path: u8[>..] = [];
    var rec_dir: u8[>..] = [];
    var rec_menu_path: u8[>..] = [];
    var ad_preset_cli: i64 = 0;
    var custom_h1_cli: u8[>..] = [];
    var custom_h2_cli: u8[>..] = [];
    var rec_stride: i64 = 1;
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
        } else if av[ai] == "--record-menu" && ai + 1 < av.len {
            rec_menu_path.clear(); rec_menu_path.append(av[ai + 1]);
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
    render_gpu::probe_gpus(has_cuda, has_igpu, igpu_idx);
    print("GPUS: cuda=", has_cuda, " vk_igpu=", has_igpu, " igpu_idx=", igpu_idx);

    let ctx, ok_gpu = open_selected_gpu(use_igpu, has_igpu, igpu_idx, use_cuda);
    defer gpu::close(ctx);
    assert(ok_gpu);
    let bdl = gpu_bundle(render_gpu::k_render_arena);
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_render_arena");
    defer gpu::unload(kern);
    assert(kok);
    print("ACTIVE_GPU: backend=", gpu::backend(ctx), " tier=", gpu::memory_tier(ctx), " res=", w, "x", h);

    // Initialize World + 120 Hz Q3 Arena Sim + Futamura Menu State + Black-Box P3 Livestream Ad Engine!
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

    let init_spec = build_spec_from_menu(menu);
    var ad_bank, ok_bank = p3_ml::build_ad_bank_custom(init_spec);
    assert(ok_bank);
    var p3_st = p3_ml::P3StreamEngine {};
    p3_ml::engine_init(p3_st, w, h);
    if blend_cfg_path.len > 0 {
        let _ = p3_ml::load_blend_cfg(blend_cfg_path[..], p3_st.blend);
    } else {
        let _ = p3_ml::load_blend_cfg("examples/games_pilot/ad_blend.cfg", p3_st.blend);
    }
    let base_blend = p3_st.blend;
    if blend_prof.len > 0 {
        p3_st.blend = p3_ml::blend_profile_preset(blend_prof[..]);
        if blend_prof[..] == "subtle" { menu.blend_mood = 1; }
        else if blend_prof[..] == "clarity" { menu.blend_mood = 2; }
        else if blend_prof[..] == "vivid" { menu.blend_mood = 3; }
    }

    // Allocate VRAM buffers ONCE (0 heap/VRAM allocs in frame loop!)
    let d_macro,  o1 = gpu::alloc<u32>(ctx, world::MACRO_N);
    let d_bricks, o2 = gpu::alloc<u32>(ctx, world::MAX_BRICKS * world::BRICK_U32S);
    let d_scene,  o3 = gpu::alloc<f32>(ctx, render_gpu::SCENE_F_LEN);
    let d_cctv,   o4 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_cctv_g, o5 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    var d_fb,     o6 = gpu::alloc<u32>(ctx, w * h);
    var d_gbuf,   o7 = gpu::alloc<u32>(ctx, w * h);
    assert(o1 && o2 && o3 && o4 && o5 && o6 && o7);
    defer gpu::free<u32>(d_macro);
    defer gpu::free<u32>(d_bricks);
    defer gpu::free<f32>(d_scene);
    defer gpu::free<u32>(d_cctv);
    defer gpu::free<u32>(d_cctv_g);

    var scene_f: f32[>..]    = []; scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var host_fb: u32[>..]    = []; host_fb.resize(w * h, 0);
    var host_gbuf: u32[>..]  = []; host_gbuf.resize(w * h, 0);
    var p3_fb: u32[>..]      = []; p3_fb.resize(w * h, 0);
    var p3_matte: u8[>..]    = []; p3_matte.resize(w * h, 0);
    var disp_fb: u32[>..]    = []; disp_fb.resize(w * h, 0);
    var stacked_fb: u32[>..] = []; if rec_dir.len > 0 { stacked_fb.resize(w * (h * 2 + 4), 0); }

    gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
    gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
    aw.dirty_gpu = false;

    if headless {
        var total_kms: f64 = 0.0;
        var total_gpu_e2e: f64 = 0.0;
        var total_p3_ms: f64 = 0.0;
        var total_drift: f64 = 0.0;
        var total_jump: f64 = 0.0;
        var gt_static_px: i64 = 0; var hit_static_px: i64 = 0;
        var gt_bot_px: i64 = 0;    var hit_bot_px: i64 = 0;
        var gt_fg_px: i64 = 0;     var bleed_fg_px: i64 = 0;
        var rec_i: i64 = 0;
        var lag_ring: u32[>..] = [];
        if sim_lag > 0 { lag_ring.resize((sim_lag + 1) * w * h, 0); }
        var lag_p3_tmp: u32[>..] = [];
        if sim_lag > 0 { lag_p3_tmp.resize(w * h, 0); }

        var last_audit = percept::FramePerceptAudit {};
        for fi in 0..n_frames {
            for _ in 0..4 {
                let inp = gsim::demo_director_input(st);
                gsim::sim_step(st, aw, inp);
            }
            if aw.dirty_gpu {
                gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
                gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
                aw.dirty_gpu = false;
            }
            let t0 = clock();
            let d_fb_n, d_gbuf_n, kms = render_frame_gpu(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g,
                                                         d_fb, d_gbuf, st, aw, w, h, false, scene_f[..], host_fb[..], host_gbuf[..], true);
            d_fb = d_fb_n; d_gbuf = d_gbuf_n;
            let gpu_e2e = (clock() - t0) * 1000.0;
            total_kms += kms;
            total_gpu_e2e += gpu_e2e;

            // STRICTLY BLACK-BOX P3 CALL: ONLY receives raw `host_fb[..]` (NEVER `aw`, `st`, or `host_gbuf`!)
            var tel = p3_ml::P3FrameTelemetry {};
            if enable_p3 {
                if sim_lag == 0 {
                    tel = p3_ml::p3_translate_stream_frame(host_fb[..], w, h, fi, ad_bank, p3_st, p3_fb[..], p3_matte[..]);
                } else {
                    // Optional `--sim-lag N`: feed frame `fi - N` to P3 and paste its replaced ad pixels onto current frame `fi`
                    // to visually contrast Gfork's 0-frame lockstep vs an N-frame async cloud/GPU overlay!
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
                total_p3_ms += tel.pipe_ms;
                total_drift += tel.uv_drift_px;
                total_jump += tel.uv_jump;
                if fi == n_frames / 2 {
                    last_audit = percept::audit_frame_perception(p3_fb[..], host_gbuf[..], p3_matte[..], w, h);
                }
                // Post-hoc blind evaluation against held-out `host_gbuf`!
                for i in 0..(w * h) {
                    let gb = host_gbuf[i];
                    let sid = gb & 15;
                    let is_fg = (gb >> 4) & 1;
                    let mv = p3_matte[i];
                    if sid >= 1 && sid <= 4 {
                        gt_static_px += 1;
                        if mv == 1 { hit_static_px += 1; }
                    } else if sid >= 6 && sid <= 9 {
                        gt_bot_px += 1;
                        if mv == 2 { hit_bot_px += 1; }
                    }
                    if is_fg != 0 {
                        gt_fg_px += 1;
                        if mv == 1 || mv == 2 { bleed_fg_px += 1; }
                    }
                }
            }
            if rec_dir.len > 0 && (fi % rec_stride == 0) {
                let fnum = if rec_i < 10 { str("00", rec_i) } else if rec_i < 100 { str("0", rec_i) } else { str(rec_i) };
                if enable_p3 {
                    p3_ml::compose_stacked_frame(host_fb[..], p3_fb[..], p3_matte[..], w, h, fi, gpu_e2e, tel, stacked_fb[..]);
                    let spath = str(rec_dir[..], "/stacked_", fnum[..], ".ppm");
                    assert(write_ppm_bgra(spath[..], stacked_fb[..], w, h * 2 + 4));
                } else {
                    let rpath = str(rec_dir[..], "/raw_", fnum[..], ".ppm");
                    assert(write_ppm_bgra(rpath[..], host_fb[..], w, h));
                }
                rec_i += 1;
            }
            if rec_menu_path.len > 0 && fi == min(12, n_frames - 1) {
                if enable_p3 { copy_from<u32>(disp_fb[0..(w * h)], p3_fb[0..(w * h)]); }
                else { copy_from<u32>(disp_fb[0..(w * h)], host_fb[0..(w * h)]); }
                ui_futamura::render_menu_overlay(disp_fb[..], w, h, menu, st.player.frags, st.player_deaths, st.target_frags, st.match_won);
                assert(write_ppm_bgra(rec_menu_path[..], disp_fb[..], w, h));
            }
        }
        let avg_k = total_kms / n_frames;
        let avg_ge = total_gpu_e2e / n_frames;
        let avg_p3 = total_p3_ms / n_frames;
        let stat_rec = (hit_static_px as f64) * 100.0 / max(1, gt_static_px);
        let bot_rec = (hit_bot_px as f64) * 100.0 / max(1, gt_bot_px);
        let bleed_pct = (bleed_fg_px as f64) * 100.0 / max(1, gt_fg_px);
        print("SECTOR09_BENCH sc=", scene_id, " ", w, "x", h, " frames=", n_frames,
              " gpu_kern_ms=", avg_k, " gpu_e2e_ms=", avg_ge, " p3_cpu_ms=", avg_p3,
              " rockets=", st.total_rockets, " craters=", st.total_craters, " carved_vox=", aw.carved_vox,
              " banner_holes=", aw.banner_holes_punched, " rj_count=", st.rj_count, " max_y=", st.max_player_y);
        if enable_p3 {
            print("BLACKBOX_P3_EVAL static_rec=", stat_rec, "% bot_back_rec=", bot_rec,
                  "% fg_bleed=", bleed_pct, "% uv_drift_px=", total_drift / n_frames,
                  " uv_jump=", total_jump / n_frames, " sim_lag=", sim_lag,
                  " gt_static_px=", gt_static_px, " gt_bot_px=", gt_bot_px,
                  " sla_breaches=", p3_st.total_breach, " dgpu_vram_MiB=0");
            print("PERCEPT_AUDIT bot_apca=", last_audit.bot_fg_apca_lc,
                  " hud_apca=", last_audit.hud_apca_lc, " ad_apca=", last_audit.ad_apca_lc,
                  " bot_cvd_de=", last_audit.bot_cvd_de, " bg_clutter=", last_audit.bg_clutter,
                  " biome_chroma=", last_audit.biome_harmony, " pass=", last_audit.pass_all);
        }
    } else {
        // Interactive Playable Win32 Window Mode: Futamura Start/Pause Menu + Complete Match Loop + Live Stream Ad Emulation!
        let wh = gfork_win::open("SECTOR-09: THE CUBE ATRIUM | [T] Emulate Stream Ads  [Tab] Split  [C] Ad  [R] Reload  [ESC] Menu", w as! i32, h as! i32);
        assert(wh != 0);
        defer gfork_win::close(wh);
        gfork_win::set_capture(wh, 0);
        gsim::sim_init_scene(st, 909, 1);

        var in_st: i32[16] = [0; 16];
        var ch_buf: i32[64] = [0; 64];
        var pov_cctv = false;
        var slowmo = false;
        var pending_reload = false;
        var prev_t = clock();
        var acc_t: f64 = 0.0;
        var fcount: i64 = 0;

        while gfork_win::poll(wh, in_st[..]) != 0 {
            let now = clock();
            var dt_frame = now - prev_t;
            prev_t = now;
            if dt_frame > 0.05 { dt_frame = 0.05; }
            if slowmo { dt_frame *= 0.35; }

            let keys = in_st[0];
            let mdx = in_st[1];
            let mdy = in_st[2];
            let mbtns = in_st[3];
            let hk = in_st[4];
            let win_w = max(1, in_st[6] as i64);
            let win_h = max(1, in_st[7] as i64);
            let mx_fb = clamp((in_st[8] * w) / win_w, 0, w - 1);
            let my_fb = clamp((in_st[9] * h) / win_h, 0, h - 1);
            let click_l = (in_st[10] & gfork_win::MBTN_LEFT) != 0;
            let captured = in_st[11] != 0;
            let nav = in_st[12];
            let n_chars = gfork_win::poll_chars(wh, ch_buf[..]) as i64;

            if menu.screen != ui_futamura::SCREEN_PLAY {
                ui_futamura::menu_handle_input(menu, w, h, mx_fb, my_fb, click_l, nav, ch_buf[..], n_chars);
                if menu.want_quit { break; }
                if menu.want_start || menu.want_restart {
                    world::build_sector09(aw);
                    aw.dirty_gpu = true;
                    gsim::sim_init_match(st, 909, menu.difficulty as! i32, menu.bot_count);
                    p3_ml::engine_init(p3_st, w, h);
                    p3_st.blend = if menu.blend_mood == 0 { base_blend } else { blend_for_mood(menu.blend_mood) };
                    menu.screen = ui_futamura::SCREEN_PLAY;
                    acc_t = 0.0;
                    pending_reload = false;
                    gfork_win::set_capture(wh, 1);
                } else if menu.want_resume {
                    st.difficulty = menu.difficulty as! i32;
                    st.active_bots = menu.bot_count;
                    menu.screen = ui_futamura::SCREEN_PLAY;
                    acc_t = 0.0;
                    pending_reload = false;
                    gfork_win::set_capture(wh, 1);
                } else if menu.screen == ui_futamura::SCREEN_START {
                    // Calm live atrium sweep behind Start Menu so Ad Preset / Custom Text updates visibly in real time!
                    st.player.yaw += (0.14 * dt_frame) as! f32;
                    st.time_s += dt_frame as! f32;
                }
            } else {
                // Active Match Gameplay
                if (nav & gfork_win::NAV_ESC) != 0 || !captured {
                    menu.screen = ui_futamura::SCREEN_PAUSE;
                    menu.editing_field = 0;
                    pending_reload = false;
                    gfork_win::set_capture(wh, 0);
                } else {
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
                    if (hk & gfork_win::HK_SLOWMO) != 0 { slowmo = !slowmo; }
                    if (hk & gfork_win::HK_RESET_ARENA) != 0 { pending_reload = true; }

                    acc_t += dt_frame;
                    var pinp = gsim::PlayerInput {
                        fwd:     (if (keys & gfork_win::KEY_W) != 0 { 1.0 } else { 0.0 }) - (if (keys & gfork_win::KEY_S) != 0 { 1.0 } else { 0.0 }),
                        strafe:  (if (keys & gfork_win::KEY_D) != 0 { 1.0 } else { 0.0 }) - (if (keys & gfork_win::KEY_A) != 0 { 1.0 } else { 0.0 }),
                        yaw_d:   mdx * 0.0026,
                        pitch_d: -mdy * 0.0026,
                        jump:    (keys & gfork_win::KEY_JUMP) != 0,
                        fire:    (mbtns & gfork_win::MBTN_LEFT) != 0,
                        reload:  pending_reload,
                    };
                    var stepped = false;
                    while acc_t >= gsim::DT {
                        gsim::sim_step(st, aw, pinp);
                        pinp.yaw_d = 0.0; pinp.pitch_d = 0.0; pinp.reload = false;
                        pending_reload = false;
                        acc_t -= gsim::DT;
                        stepped = true;
                    }
                    if !stepped && (mdx != 0 || mdy != 0) {
                        st.player.yaw += pinp.yaw_d;
                        st.player.pitch = gsim::clamp_f32(st.player.pitch + pinp.pitch_d, -1.42, 1.42);
                    }
                    if st.match_over {
                        menu.screen = ui_futamura::SCREEN_END;
                        gfork_win::set_capture(wh, 0);
                    }
                }
            }

            if menu.ad_dirty {
                shared_release<u8>(ad_bank);
                let nspec = build_spec_from_menu(menu);
                let nb, ok_nb = p3_ml::build_ad_bank_custom(nspec);
                assert(ok_nb);
                ad_bank = nb;
                p3_st.blend = if menu.blend_mood == 0 { base_blend } else { blend_for_mood(menu.blend_mood) };
                menu.ad_dirty = false;
            }

            if aw.dirty_gpu {
                gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
                gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
                aw.dirty_gpu = false;
            }
            let d_fb_n, d_gbuf_n, _ = render_frame_gpu(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g,
                                                       d_fb, d_gbuf, st, aw, w, h, pov_cctv, scene_f[..], host_fb[..], host_gbuf[..], false);
            d_fb = d_fb_n; d_gbuf = d_gbuf_n;

            if menu.embed_mode != ui_futamura::EMBED_OFF {
                let _ = p3_ml::p3_translate_stream_frame(host_fb[..], w, h, fcount, ad_bank, p3_st, p3_fb[..], p3_matte[..]);
                if menu.embed_mode == ui_futamura::EMBED_MATTE {
                    for i in 0..(w * h) {
                        let m = p3_matte[i];
                        disp_fb[i] = if m == 1 { 0xFF30E8FF } else if m == 2 { 0xFFFF65E0 } else if m == 3 { 0xFF45FF78 } else { p3_fb[i] };
                    }
                } else if menu.embed_mode == ui_futamura::EMBED_SPLIT {
                    let mid = w / 2;
                    for y in 0..h {
                        let r = y * w;
                        for x in 0..w {
                            disp_fb[r + x] = if x == mid { 0xFFC8A464 } else if x < mid { host_fb[r + x] } else { p3_fb[r + x] };
                        }
                    }
                } else {
                    copy_from<u32>(disp_fb[0..(w * h)], p3_fb[0..(w * h)]);
                }
            } else {
                copy_from<u32>(disp_fb[0..(w * h)], host_fb[0..(w * h)]);
            }

            if menu.screen == ui_futamura::SCREEN_PLAY {
                ui_futamura::render_play_hud_bar(disp_fb[..], w, h, menu, st.player.frags, st.player_deaths,
                                                 st.target_frags, st.player.hp, st.player.armor, st.player.ammo,
                                                 st.player.clip, st.player.alive, st.player.respawn_t);
            } else {
                ui_futamura::render_menu_overlay(disp_fb[..], w, h, menu, st.player.frags, st.player_deaths,
                                                 st.target_frags, st.match_won);
            }
            let _ = gfork_win::present_bgra(wh, disp_fb[..], w as! i32, h as! i32);
            fcount += 1;
        }
        print("INTERACTIVE_DONE frames=", fcount);
    }
    shared_release<u8>(ad_bank);
    gpu::free<u32>(d_fb);
    gpu::free<u32>(d_gbuf);
}
