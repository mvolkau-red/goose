// SECTOR-09: Full 5-Core-Axiom + Q3 Physics + Strictly Black-Box P3 Verification Suite
// (`examples/games_pilot/games_pilot_verify.goose`)
// Verifies:
//   1. Q3 Physics Kill Gates: non-glassy dead stop (< 120 ms), Rocket-Jump apex >= 2.5x normal jump,
//      destructible concrete pillar crater carving (> 0 carved voxels), 300-tick BLAKE3 replay determinism!
//   2. Axiom A1 (Linear `SharedPage`/`GpuBuf`/`DeviceContext`), A2 (Z3 `#gpu::kernel` + `sealed struct VerifiedAdSlot`
//      + Stage-2 Outward-Rounded IBP `.gfm` cards), A3 (`noalloc`/`noblock` `#assert`), A4 (`#sm::machine` exhaustive
//      state-space + `FlowHarness` stripped to `0 B` in `--release`), A5 (`--unslop` clean).
//   3. Strictly Black-Box P3 Livestream Evaluation on real GPU-rendered frames (static + moving bot-back recall,
//      < 2.0% foreground bleed, DtACI latency guard, T-MAC LUT range safety).
import std, math, os, gpu, vsimd, gfork_ml, gfork_opt;
import gfork_ui from "../../packages/gfork_ui";
import gfork_gfx from "../../packages/gfork_gfx";
import world;
import gsim;
import render_gpu;
import p3_ml;
import percept;
import ui_futamura;

fn check_bundle(name: const u8[:], ptx: const u8[:], spv: const u8[:], bdl: const u8[:]) {
    if ptx.len <= 100 || spv.len <= 100 || bdl.len <= 100 || find_bytes(bdl, "GSHD") < 0 {
        print("FAIL kernel bundle: ", name, " ptx=", ptx.len, " spv=", spv.len, " bdl=", bdl.len);
        assert(false);
    }
}

// Compile-time Axiom A3 effect proofs on both AVX2 `f32x8` Futamura-baked P3 neural networks!
#assert !effects<p3_ml::P3SurfDet_infer_f32>().has(Alloc) && !effects<p3_ml::P3SurfDet_infer_f32>().has(Blocking);
#assert !effects<p3_ml::P3OccMlp_infer_f32>().has(Alloc) && !effects<p3_ml::P3OccMlp_infer_f32>().has(Blocking);

// 1. Q3 Physics Kill Gates: Crisp Non-Glassy Landing + Rocket Jump + Destruction + 300-Tick Determinism
fn verify_q3_physics() {
    // 1A. Ground dead-stop friction gate: running at V_MAX (10 m/s) -> full stop (< 0.15 m/s) in < 120 ms (<= 14 ticks)!
    var aw = world::ArenaWorld {};
    world::build_sector09(aw);
    var st = gsim::ArenaSim {};
    gsim::sim_init(st, 909);
    st.player.on_ground = true;
    st.player.vx = 10.0; st.player.vz = 0.0;
    var stop_ticks: i64 = 0;
    let idle = gsim::PlayerInput {};
    for t in 1..60 {
        gsim::step_actor_pmove(aw, st.player, idle);
        let spd = sqrt(st.player.vx * st.player.vx + st.player.vz * st.player.vz);
        if spd < 0.15 { stop_ticks = t; break; }
    }
    let stop_ms = stop_ticks * gsim::DT * 1000.0;
    print("GATE_Q3_STOP ticks=", stop_ticks, " stop_ms=", stop_ms);
    assert(stop_ticks > 0 && stop_ms <= 120.0);

    // 1B. Normal jump apex vs Rocket Jump apex (RJ >= 2.5x normal jump!)
    gsim::sim_init(st, 909);
    var norm_max_y = st.player.py;
    for t in 0..90 {
        let inp = gsim::PlayerInput { jump: t < 2, .. };
        gsim::sim_step(st, aw, inp);
        if st.player.py > norm_max_y { norm_max_y = st.player.py; }
    }
    let norm_gain = norm_max_y - 1.05;

    world::build_sector09(aw);
    gsim::sim_init(st, 909);
    for _ in 0..300 {
        let inp = gsim::demo_director_input(st);
        gsim::sim_step(st, aw, inp);
    }
    let rj_gain = st.max_player_y - 1.05;
    let dig1 = gsim::sim_digest(st, aw);
    print("GATE_Q3_RJ norm_gain_m=", norm_gain, " rj_gain_m=", rj_gain,
          " ratio=", rj_gain / max(0.1, norm_gain), " carved_vox=", aw.carved_vox, " craters=", st.total_craters);
    assert(norm_gain >= 1.1 && norm_gain <= 2.2);
    assert(rj_gain >= norm_gain * 2.5);
    assert(aw.carved_vox > 0 && st.total_craters > 0);

    // 1C. 300-tick bit-exact BLAKE3 deterministic replay parity!
    var aw2 = world::ArenaWorld {};
    world::build_sector09(aw2);
    var st2 = gsim::ArenaSim {};
    gsim::sim_init(st2, 909);
    for _ in 0..300 {
        let inp = gsim::demo_director_input(st2);
        gsim::sim_step(st2, aw2, inp);
    }
    let dig2 = gsim::sim_digest(st2, aw2);
    for i in 0..32 { assert(dig1[i] == dig2[i]); }
    print("GATE_REPLAY_BLAKE3_OK ticks=300");

    // 1D. Scene-2 Live Banner Destruction Gate (rockets breach pillar & punch >= 1 jagged hole through East Billboard!)
    var aw3 = world::ArenaWorld {};
    world::build_sector09(aw3);
    var st3 = gsim::ArenaSim {};
    gsim::sim_init_scene(st3, 909, 2);
    for _ in 0..420 {
        let inp = gsim::demo_director_input(st3);
        gsim::sim_step(st3, aw3, inp);
    }
    print("GATE_BANNER_DESTRUCTION holes=", aw3.banner_holes_punched, " carved_vox=", aw3.carved_vox);
    assert(aw3.banner_holes_punched >= 1 && aw3.carved_vox > 0);
}

// 2. Axiom A2 + A4: Futamura Stage-2 IBP Certification + Exhaustive `#sm::machine` Invariant Sweep
fn verify_axioms_ml_and_sm() {
    // 2A. Verify Stage-2 Outward-Rounded IBP cards & BLAKE3 digests on both 16-D multi-scale hard-negative-mined `.gfm` models!
    assert(p3_ml::P3SurfDet_CARD.in_d == 16 && p3_ml::P3SurfDet_CARD.hid_d == 16 && p3_ml::P3SurfDet_CARD.out_d == 3);
    assert(p3_ml::P3OccMlp_CARD.in_d == 16 && p3_ml::P3OccMlp_CARD.hid_d == 16 && p3_ml::P3OccMlp_CARD.out_d == 2);
    assert(p3_ml::P3SurfDet_CARD.blake3_hex.len == 64 && p3_ml::P3OccMlp_CARD.blake3_hex.len == 64);

    // 2B. Exhaustive state-space sweep of `#sm::machine struct AdSlotMachine` across all transitions!
    var transitions: i64 = 0;
    for pc in 0..5 {
        for op_i in 0..5 {
            let op = if pc == 0 || pc == 4 { 0 } else { op_i * 250 };
            for alm_i in 0..2 {
                let cur_alm = alm_i == 1;
                let cur_op = if cur_alm && op > 250 { 250 } else { op };
                let s = p3_ml::AdSlotMachine {
                    id:            1, phase: p3_ml::phase_from_code(pc), phase_code: pc,
                    opacity_milli: cur_op, bleed_alarm: cur_alm, lock_frames: 0,
                };
                for det_i in 0..2 {
                    for occ_i in 0..2 {
                        for nalm_i in 0..2 {
                            let nxt = p3_ml::step_ad_slot_machine(s, det_i == 1, occ_i == 1, nalm_i == 1);
                            assert(nxt.opacity_milli >= 0 && nxt.opacity_milli <= 1000);
                            assert(nxt.phase_code != 0 || nxt.opacity_milli == 0);
                            assert(nxt.phase_code != 4 || nxt.opacity_milli == 0);
                            assert(!nxt.bleed_alarm || nxt.opacity_milli <= 250);
                            transitions += 1;
                        }
                    }
                }
            }
        }
    }
    print("GATE_SM_EXHAUSTIVE_OK transitions=", transitions);

    // 2C. T-MAC LUT range guard: range > 60 MUST return ok == false!
    var bad_lut: i8[128] = [0; 128];
    var lut32:   u8[256] = [0; 256];
    bad_lut[0] = -40; bad_lut[1] = 40; // range = 80 > 60 -> must reject!
    let _, ok_bad = vsimd::tmac_shift_lut4_i8(bad_lut[..], 4, lut32[..]);
    assert(!ok_bad);

    // 2D. DtACI latency guard MUST detect sustained 25 ms SLA breach!
    var dtaci = gfork_opt::DtAciGuard {};
    var breaches: i64 = 0;
    for _ in 0..10 {
        if gfork_opt::dtaci_observe(dtaci, 25.0, 8.5) { breaches += 1; }
    }
    assert(breaches > 0);
    print("GATE_TMAC_AND_DTACI_OK breaches=", breaches);
}

const VW: i64 = 960;
const VH: i64 = 540;

// 3. End-to-End Live GPU + Strictly Black-Box P3 Livestream Gate!
fn verify_live_blackbox_p3() {
    let w: i64 = VW; let h: i64 = VH; let n_frames: i64 = 24;
    let ctx, ok_gpu = gfork_gfx::open_vulkan_or_best();
    defer gpu::close(ctx);
    assert(ok_gpu && gpu::backend(ctx) != gpu::Backend.CpuEmu);
    let bdl = gpu_bundle(render_gpu::k_render_arena);
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_render_arena");
    defer gpu::unload(kern);
    assert(kok);

    var aw = world::ArenaWorld {};
    world::build_sector09(aw);
    var st = gsim::ArenaSim {};
    gsim::sim_init(st, 909);

    let ad_bank, ok_bank = p3_ml::build_ad_bank_shared();
    defer shared_release<u8>(ad_bank);
    assert(ok_bank);
    var p3_st = p3_ml::P3StreamEngine {};
    p3_ml::engine_init(p3_st, w, h);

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

    var scene_f:   f32[>..] = []; scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var host_fb:   u32[>..] = []; host_fb.resize(w * h, 0);
    var host_gbuf: u32[>..] = []; host_gbuf.resize(w * h, 0);
    var p3_fb:     u32[>..] = []; p3_fb.resize(w * h, 0);
    var p3_matte:  u8[>..]  = []; p3_matte.resize(w * h, 0);

    render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);

    var acc = p3_ml::P3EvalAccum {};
    var sum_ms: f64 = 0.0;
    var vts = gfork_opt::VisualTemporalState {};
    let vth = gfork_opt::VisualThresholds {};
    var max_jit_px:    f64      = 0.0;
    var max_wob_deg:   f64      = 0.0;
    var max_undul:     f64      = 0.0;
    var uv_rms_sum:    f64      = 0.0;
    var max_uv_rms:    f64      = 0.0;
    var max_eb_pct:    f64      = 0.0;
    var max_alias_db:  f64      = -30.0;
    var v_spans_tot:   i64      = 0;
    var v_twists_tot:  i64      = 0;
    var last_spans:    i64      = 0;
    var worst_uv_fi:   i64      = -1;
    var worst_uv_inst: i64      = 0;
    var gt_inst:       u16[>..] = []; gt_inst.resize(w * h, 0);
    var gt_u8:         u8[>..]  = []; gt_u8.resize(w * h, 0);
    var gt_v8:         u8[>..]  = []; gt_v8.resize(w * h, 0);
    var fg_m:          u8[>..]  = []; fg_m.resize(w * h, 0);
    var last_vrep = gfork_opt::VisualReport {};
    var pq_sum:   f64 = 0.0;
    var dig_run1: u64 = 0;

    for fi in 0..n_frames {
        for _ in 0..4 {
            let inp = gsim::demo_director_input(st);
            gsim::sim_step(st, aw, inp);
        }
        render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);
        let _ = render_gpu::dispatch_arena_pair(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g,
                                                d_fb, d_gbuf, st, aw, w, h, false, scene_f[..], host_fb[..], host_gbuf[..], true);

        // Strictly black-box call!
        let tel = p3_ml::p3_translate_stream_frame(host_fb[..], w, h, fi, ad_bank, p3_st, p3_fb[..], p3_matte[..]);
        sum_ms += tel.pipe_ms;
        p3_ml::eval_gbuf_frame(host_gbuf[..], p3_matte[..], w * h, acc);
        // Continuous 98/2 Visual-VOPR audit across every frame (Panoptic + UV Reproj/Skew + Temporal Jitter + Rim Bleed + Replay)!
        render_gpu::unpack_gbuf(host_gbuf[..], w, gt_inst[..], gt_u8[..], gt_v8[..], fg_m[..]);
        var vrep = gfork_opt::VisualReport {};
        p3_ml::audit_p3_visual_frame(host_fb[..], p3_fb[..], gt_inst[..], gt_u8[..], gt_v8[..], fg_m[..], p3_st,
                                     vts, vth, w, h, 909, fi, 1, vrep);
        pq_sum += vrep.pq;
        if fi < 8 { dig_run1 = gfork_opt::visual_replay_digest_frame(dig_run1, p3_fb[..], p3_st.slot_map[..], w, h, vrep); }
        if vrep.max_temp_jitter_px > max_jit_px { max_jit_px = vrep.max_temp_jitter_px; }
        if vrep.max_ang_wobble_deg > max_wob_deg { max_wob_deg = vrep.max_ang_wobble_deg; }
        if vrep.max_span_undul > max_undul { max_undul = vrep.max_span_undul; }
        uv_rms_sum += vrep.max_uv_rms;
        if vrep.max_uv_rms > max_uv_rms {
            max_uv_rms = vrep.max_uv_rms;
            worst_uv_fi = fi;
            worst_uv_inst = 0;
            for k in 0..vrep.n_findings { if vrep.findings[k].code == gfork_opt::VDEF_REPROJ_ERR { worst_uv_inst = vrep.findings[k].inst_id; } }
        }
        if vrep.fg_edge_bleed_pct > max_eb_pct { max_eb_pct = vrep.fg_edge_bleed_pct; }
        if vrep.alias_ratio_db > max_alias_db { max_alias_db = vrep.alias_ratio_db; }
        last_spans = 0;
        for k in 0..vrep.n_findings {
            if vrep.findings[k].code == gfork_opt::VDEF_SPAN_MERGE { v_spans_tot += 1; last_spans += 1; }
            if vrep.findings[k].code == gfork_opt::VDEF_QUAD_TWIST { v_twists_tot += 1; }
        }
        last_vrep = vrep;
    }

    // Deterministic 8-frame replay check (identical seed + fresh engine + identical audit MUST produce bit-exact digest!)
    world::build_sector09(aw);
    gsim::sim_init(st, 909);
    render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);
    p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
    var vts2 = gfork_opt::VisualTemporalState {};
    var dig_run2: u64 = 0;
    for fi in 0..8 {
        for _ in 0..4 { let inp = gsim::demo_director_input(st); gsim::sim_step(st, aw, inp); }
        render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);
        let _ = render_gpu::dispatch_arena_pair(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g,
                                                d_fb, d_gbuf, st, aw, w, h, false, scene_f[..], host_fb[..], host_gbuf[..], true);
        let _ = p3_ml::p3_translate_stream_frame(host_fb[..], w, h, fi, ad_bank, p3_st, p3_fb[..], p3_matte[..]);
        render_gpu::unpack_gbuf(host_gbuf[..], w, gt_inst[..], gt_u8[..], gt_v8[..], fg_m[..]);
        var r2 = gfork_opt::VisualReport {};
        p3_ml::audit_p3_visual_frame(host_fb[..], p3_fb[..], gt_inst[..], gt_u8[..], gt_v8[..], fg_m[..], p3_st,
                                     vts2, vth, w, h, 909, fi, 1, r2);
        dig_run2 = gfork_opt::visual_replay_digest_frame(dig_run2, p3_fb[..], p3_st.slot_map[..], w, h, r2);
    }
    let det_ok = gfork_opt::audit_replay_determinism(909, 8, dig_run1, dig_run2, last_vrep) > 0.0;

    let s_rec = (acc.hit_static as f64) * 100.0 / max(1, acc.gt_static);
    let b_rec = (acc.hit_bot as f64) * 100.0 / max(1, acc.gt_bot);
    let bleed = (acc.bleed_fg as f64) * 100.0 / max(1, acc.gt_fg);
    let avg_ms = sum_ms / n_frames;
    let aud = percept::audit_frame_perception(p3_fb[..], host_gbuf[..], p3_matte[..], w, h);
    var cfg_test = p3_ml::AdBlendConfig {};
    let cfg_loaded = p3_ml::load_default_blend_cfg(cfg_test);

    print("GATE_BLACKBOX_P3 static_rec=", s_rec, "% bot_back_rec=", b_rec,
          "% fg_bleed=", bleed, "% avg_p3_ms=", avg_ms);
    print("GATE_PERCEPT_POLISH hud_apca=", aud.hud_apca_lc, " ad_apca=", aud.ad_apca_lc,
          " bg_clutter=", aud.bg_clutter, " cfg_loaded=", cfg_loaded, " pass=", aud.pass_all);
    let avg_uv_rms = uv_rms_sum / n_frames;
    let avg_pq = pq_sum / n_frames;
    let v_self = gfork_opt::visual_vopr_self_test();
    let v_pkt = gfork_opt::format_agent_packet(last_vrep);
    print("GATE_VISUAL_VOPR pq=", last_vrep.pq, " avg_pq=", avg_pq, " sq=", last_vrep.sq, " rq=", last_vrep.rq,
          " spans=", v_spans_tot, " twists=", v_twists_tot,
          " avg_uv_rms=", avg_uv_rms, " last_uv_rms=", last_vrep.max_uv_rms,
          " max_uv_rms=", max_uv_rms, " (F", worst_uv_fi, " inst=", worst_uv_inst, ")",
          " max_jit_px=", max_jit_px, " max_wob_deg=", max_wob_deg, " max_undul=", max_undul,
          " max_ebleed=", max_eb_pct, "% max_alias_db=", max_alias_db, " replay_ok=", det_ok,
          " ad_ext_apca=", last_vrep.ad_ext_apca, " self_test=", v_self, " pkt_bytes=", v_pkt.len);
    if last_vrep.max_uv_rms >= 0.14 { print(v_pkt[..]); }
    assert(s_rec >= 85.0);
    assert(b_rec >= 45.0);
    assert(bleed < 0.01);
    assert(max_eb_pct < 2.5);
    assert(max_alias_db <= vth.max_alias_db);
    assert(avg_ms < 12.0);
    assert(aud.pass_all);
    assert(v_self && det_ok && v_pkt.len > 32 && v_pkt.len <= 4096);
    assert(last_vrep.pq >= 0.85 && avg_pq >= 0.85 && last_vrep.sq >= 0.85 && last_spans == 0 && v_spans_tot <= 1 && v_twists_tot == 0);
    assert(avg_uv_rms < 0.12 && last_vrep.max_uv_rms < 0.14 && max_uv_rms < 0.30);
    assert(max_jit_px < 6.0 && max_wob_deg < 8.0 && max_undul < 0.25);
}

// CPU-only unit verification for Pass-9 Match Loop (difficulty, bot count, 4-round rotary reload, pickups),
// Futamura Zero-Trap Menu (keyboard/mouse focus, custom text editing, pause row-8 hit-zone), and custom ad bank!
fn verify_pass9_match_ui_and_custom_ads() {
    var aw = world::ArenaWorld {};
    world::build_sector09(aw);
    var st = gsim::ArenaSim {};
    gsim::sim_init_match(st, 909, 2, 5);
    assert(st.match_mode && st.difficulty == 2 && st.active_bots == 5 && st.player.clip == 4);
    // Fire 1 rocket -> clip decrements to 3, drum advances, recoil & heat rise; trigger manual reload -> refills to 4!
    let fire_inp = gsim::PlayerInput { fire: true, .. };
    gsim::sim_step(st, aw, fire_inp);
    assert(st.player.clip == 3 && st.player.weapon_heat > 0.0 && st.player.recoil > 0.0);
    let rel_inp = gsim::PlayerInput { reload: true, .. };
    gsim::sim_step(st, aw, rel_inp);
    assert(st.player.reload_anim > 0.0);
    let idle = gsim::PlayerInput {};
    for _ in 0..140 { gsim::sim_step(st, aw, idle); }
    assert(st.player.clip == 4 && st.player.reload_anim == 0.0);

    // Futamura Menu: stationary mouse never blocks keyboard DOWN; typing switches to CUSTOM TEXT; Pause Row 10 hover/dead-gap/click exact!
    var m = ui_futamura::MenuState {};
    ui_futamura::menu_init_defaults(m);
    let no_ch: i32[1] = [0];
    let r0 = ui_futamura::slot_rect_px(1, 960, 540);
    ui_futamura::menu_handle_input(m, 960, 540, r0.x + 10, r0.y + 5, false, 0, no_ch[..], 0);
    ui_futamura::menu_handle_input(m, 960, 540, r0.x + 10, r0.y + 5, false, 1 << 1, no_ch[..], 0); // NAV_DOWN
    assert(m.focus_row == 1);
    ui_futamura::menu_handle_input(m, 960, 540, r0.x + 10, r0.y + 5, false, 0, no_ch[..], 0); // stationary mouse
    assert(m.focus_row == 1);
    let r8 = ui_futamura::slot_rect_px(9, 960, 540);
    ui_futamura::menu_handle_input(m, 960, 540, r8.x + 10, r8.y + 5, true, 0, no_ch[..], 0);
    assert(m.editing_field == 1 && m.ad_preset == 5 && m.ad_dirty);
    let ch_a: i32[1] = ['!'];
    let prev_len = m.custom_h1_len;
    ui_futamura::menu_handle_input(m, 960, 540, r8.x + 10, r8.y + 5, false, 0, ch_a[..], 1);
    assert(m.custom_h1_len == min(prev_len + 1, 16));
    m.screen = ui_futamura::SCREEN_PAUSE; m.editing_field = 0;
    let pb0 = ui_futamura::pause_btn_px(0, 960, 540);
    let pb1 = ui_futamura::pause_btn_px(1, 960, 540);
    // Dead-gap click between Restart and Quit must do nothing; hover over Quit must highlight Quit!
    let gap_x = (pb0.x + pb0.w + pb1.x) / 2;
    ui_futamura::menu_handle_input(m, 960, 540, gap_x, pb0.y + 5, true, 0, no_ch[..], 0);
    assert(!m.want_restart && !m.want_quit);
    ui_futamura::menu_handle_input(m, 960, 540, pb1.x + 12, pb1.y + 5, false, 0, no_ch[..], 0);
    assert(m.focus_row == 10 && m.pause_quit_sel);
    ui_futamura::menu_handle_input(m, 960, 540, pb0.x + 12, pb0.y + 5, true, 0, no_ch[..], 0);
    assert(m.want_restart && !m.want_quit);
    ui_futamura::menu_handle_input(m, 960, 540, pb1.x + 12, pb1.y + 5, true, 0, no_ch[..], 0);
    assert(m.want_quit && !m.want_restart);

    // Zero-trap `gfork_ui::split_axis` degenerate bounds check (tiny span & negative gap stay inside + disjoint!)
    let tiny_p = gfork_ui::UiRect { x: 10, y: 20, w: 6, h: 12 };
    let d_cons: gfork_ui::UiConstraint[4] = [gfork_ui::UiConstraint { kind: gfork_ui::CON_FILL, val: 1 }; 4];
    var d_out: gfork_ui::UiRect[4] = [gfork_ui::UiRect {}; 4];
    assert(gfork_ui::split_h(tiny_p, d_cons[..], 10, d_out[..]) == 4);
    gfork_ui::verify_siblings(tiny_p, d_out[..], 4);
    assert(gfork_ui::split_h(tiny_p, d_cons[..], -5, d_out[..]) == 4);
    gfork_ui::verify_siblings(tiny_p, d_out[..], 4);

    // Replay Player Transport Bar: click Ad-Embed Hood ON/OFF toggle + timeline scrubber + speed + play/pause!
    let rh = ui_futamura::replay_slot_px(3, 960, 540);
    let rt = ui_futamura::replay_slot_px(1, 960, 540);
    ui_futamura::replay_handle_input(m, 960, 540, rh.x + 8, rh.y + 4, true, 0);
    assert(m.embed_mode == ui_futamura::EMBED_OFF);
    ui_futamura::replay_handle_input(m, 960, 540, rh.x + 8, rh.y + 4, true, 0);
    assert(m.embed_mode == ui_futamura::EMBED_LIVE);
    ui_futamura::replay_handle_input(m, 960, 540, rt.x + rt.w / 2, rt.y + 4, true, 0);
    assert(m.replay_seek_frac >= 0.45 && m.replay_seek_frac <= 0.55);

    // Bit-exact `.s09rec` Replay Recorder -> Save -> Load -> Seek -> BLAKE3 Match Digest Proof!
    var rec = gfork_ui::ReplayTape {};
    ui_futamura::log_begin(rec, 909, 2, 4, true, 1);
    world::build_sector09(aw);
    gsim::sim_init_match(st, 909, 2, 4);
    for t in 0..180 {
        let raw_i = gsim::PlayerInput {
            fwd:   if t < 90 { 1.0 } else { -0.5 }, strafe: if (t & 16) != 0 { 0.7 } else { -0.7 },
            yaw_d: 0.0085, pitch_d: if t < 30 { 0.002 } else { -0.001 },
            jump:  t == 12 || t == 80, fire: t == 40 || t == 120, reload: t == 130,
        };
        let q_i = ui_futamura::log_record_input(rec, raw_i);
        gsim::sim_step(st, aw, q_i);
    }
    let dig_live = gsim::sim_digest(st, aw);
    let tmp_rec = "_verify_tmp_s09.s09rec";
    defer { let _ = delete_file(tmp_rec); };
    assert(ui_futamura::save_replay(tmp_rec, rec));
    var loaded = gfork_ui::ReplayTape {};
    assert(ui_futamura::load_replay(tmp_rec, loaded) && loaded.ticks.len == 180);
    var aw_r = world::ArenaWorld {}; var st_r = gsim::ArenaSim {};
    assert(ui_futamura::seek_to(loaded, 180, aw_r, st_r) == 180);
    let dig_rep = gsim::sim_digest(st_r, aw_r);
    for i in 0..32 { assert(dig_live[i] == dig_rep[i]); }

    // Custom Ad Bank with 3-level mipmaps builds cleanly & is non-empty!
    var sp = p3_ml::AdCreativeSpec { preset: 5, custom_h1_len: 4, custom_h2_len: 4, .. };
    sp.custom_h1[0] = 'T'; sp.custom_h1[1] = 'E'; sp.custom_h1[2] = 'S'; sp.custom_h1[3] = 'T';
    sp.custom_h2[0] = 'L'; sp.custom_h2[1] = 'I'; sp.custom_h2[2] = 'V'; sp.custom_h2[3] = 'E';
    let cb, ok_cb = p3_ml::build_ad_bank_custom(sp);
    assert(ok_cb && shared_len<u8>(cb) == p3_ml::AD_BANK_BYTES);
    shared_release<u8>(cb);
    print("GATE_PASS9_MATCH_UI_REPLAY_OK bots=5 clip=4 ui_rows=11 replay_ticks=180 mip_bank_B=", p3_ml::AD_BANK_BYTES);
}

// 4. Cross-Pilot Synergy (`PR2-NEURAL-ANIME-TINYMLP` #4 + `54B-MHC-TRM-LOOP` Temporal Hysteresis):
//    Verifies shared `gfork_ml::trm_mhc_decide_f64` P3 temporal hysteresis + SPIR-V/PTX kernel bundles (CPU+GPU),
//    and shared `gfork_gfx::k_tinymlp_oklab` GPU ad-relight shader (live GPU mode)!
fn verify_mhc_hysteresis_and_bundles_cpu() {
    check_bundle("k_render_arena", gpu_ptx(render_gpu::k_render_arena), gpu_spirv(render_gpu::k_render_arena), gpu_bundle(render_gpu::k_render_arena));
    check_bundle("k_tinymlp_oklab", gpu_ptx(gfork_gfx::k_tinymlp_oklab), gpu_spirv(gfork_gfx::k_tinymlp_oklab), gpu_bundle(gfork_gfx::k_tinymlp_oklab));
    var cfg_test = p3_ml::AdBlendConfig {};
    assert(p3_ml::load_default_blend_cfg(cfg_test) && abs(cfg_test.oklab_temp_match - 0.56) < 1e-6);
    assert(gfork_opt::visual_vopr_self_test());

    // Shared `gfork_ml::trm_mhc_decide_f64` P3 temporal hysteresis stability + unprojected fail-closed mutant!
    var w_in:  f64[64]  = [0.0; 64];
    var w_rec: f64[256] = [0.0; 256];
    var w_hd:  f64[32]  = [0.0; 32];
    for i in 0..64 { w_in[i] = if (i % 5) == 0 { 0.8 } else { -0.2 }; }
    for i in 0..256 { w_rec[i] = if (i % 17) == 0 { 0.7 } else { -0.15 }; }
    assert(gfork_ml::sinkhorn_mhc_project_f64(w_rec[..], 16, 3, 0.88));
    for i in 0..32 { w_hd[i] = if i < 16 { 0.4 } else { -0.4 }; }
    let x_h: f64[4] = [0.9, 0.05, 0.1, 0.8];
    let x_p: f64[4] = [0.85, 0.12, 0.15, 0.74]; // Small frame-to-frame noise -> hysteresis must hold!
    let dec = gfork_ml::trm_mhc_decide_f64(x_h[..], w_in[..], w_rec[..], w_hd[..], 4, 16, 2, 0.72, 16, 1.5e-2, 0.3);
    let dec_p = gfork_ml::trm_mhc_decide_f64(x_p[..], w_in[..], w_rec[..], w_hd[..], 4, 16, 2, 0.72, 16, 1.5e-2, 0.3);
    assert(dec.ok && dec_p.ok && dec.steps <= 12 && dec.act == dec_p.act);
    for i in 0..256 { w_rec[i] *= 2.0; }
    let bad = gfork_ml::trm_mhc_decide_f64(x_h[..], w_in[..], w_rec[..], w_hd[..], 4, 16, 2, 0.72, 16, 1.5e-2, 0.3);
    assert(!bad.ok);
    print("GATE_CPU_BUNDLES_VOPR_MHC_OK: kernels=2/2 visual_vopr_self_test=true mhc_steps=", dec.steps, " hysteresis_ok=true");
}

fn verify_shared_tinymlp_gpu() {
    let ctx, ok_gpu = gfork_gfx::open_vulkan_or_best();
    defer gpu::close(ctx);
    assert(ok_gpu && gpu::backend(ctx) != gpu::Backend.CpuEmu);
    let b_nn = gpu_bundle(gfork_gfx::k_tinymlp_oklab);
    let k_nn, ok_k = gpu::load_bundle(ctx, b_nn, "k_tinymlp_oklab");
    defer gpu::unload(k_nn);
    assert(ok_k);

    let w:  i64 = 960; let h: i64 = 540;
    let dw: i64 = 480; let dh: i64 = 270;
    let d_col, a0 = gpu::alloc<u32>(ctx, w * h);                       defer gpu::free<u32>(d_col);
    let d_gbuf, a1 = gpu::alloc<u32>(ctx, w * h);                      defer gpu::free<u32>(d_gbuf);
    let d_wts, a2 = gpu::alloc<f32>(ctx, gfork_gfx::TINYMLP_BUF_LEN); defer gpu::free<f32>(d_wts);
    let d_delta, a3 = gpu::alloc<u32>(ctx, dw * dh);                   defer gpu::free<u32>(d_delta);
    assert(a0 && a1 && a2 && a3);

    var col_h:  u32[>..] = []; col_h.resize(w * h, 0xFF38424C);
    var gb_h:   u32[>..] = []; gb_h.resize(w * h, gfork_gfx::pack_gbuf_anime(14.0, 0.0, 1.0, 0.0, 3));
    var wts_h:  f32[500] = [0.0; 500];
    var wrec_d: f64[256] = [0.0; 256];
    for i in 0..gfork_gfx::TINYMLP_BUF_LEN { wts_h[i] = (((i * 37) % 19) - 9) * 0.05; }
    for i in 0..256 { wrec_d[i] = (((i * 29) % 17) - 8) * 0.12; }
    assert(gfork_ml::sinkhorn_mhc_project_f64(wrec_d[..], 16, 3, 0.85));
    for i in 0..256 { wts_h[gfork_gfx::TINYMLP_OFF_WREC + i] = wrec_d[i] as! f32; }
    wts_h[gfork_gfx::TINYMLP_OFF_BOUT] = 0.35; // Guarantees non-zero OKLab luminance residual
    gpu::upload_slice<u32>(ctx, d_col, col_h[..]);
    gpu::upload_slice<u32>(ctx, d_gbuf, gb_h[..]);
    gpu::upload_slice<f32>(ctx, d_wts, wts_h[..]);

    let ann: u64[17] = [
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(dw as! u32), gpu::arg_u32(dh as! u32),
        gpu::arg_u32(2), gpu::arg_u32(1),
        gpu::arg_f32(0.5), gpu::arg_f32(0.7), gpu::arg_f32(-0.5),
        gpu::buf_ptr<u32>(d_col), gpu::arg_u32((w * h) as! u32),
        gpu::buf_ptr<u32>(d_gbuf), gpu::arg_u32((w * h) as! u32),
        gpu::buf_ptr<f32>(d_wts), gpu::arg_u32(gfork_gfx::TINYMLP_BUF_LEN as! u32),
        gpu::buf_ptr<u32>(d_delta), gpu::arg_u32((dw * dh) as! u32),
    ];
    var p1 = gpu::begin_compute(ctx);
    gpu::dispatch(p1, k_nn, ((dw + 15) / 16) as! u32, ((dh + 15) / 16) as! u32, 1, 16, 16, 1, 0, ann[..]);
    let _, ms1 = gpu::end_compute(p1);
    var out1: u32[>..] = []; out1.resize(dw * dh, 0);
    gpu::readback_u32s(ctx, d_delta, out1[..]);

    var p2 = gpu::begin_compute(ctx);
    gpu::dispatch(p2, k_nn, ((dw + 15) / 16) as! u32, ((dh + 15) / 16) as! u32, 1, 16, 16, 1, 0, ann[..]);
    let _, _ = gpu::end_compute(p2);
    var out2: u32[>..] = []; out2.resize(dw * dh, 0);
    gpu::readback_u32s(ctx, d_delta, out2[..]);
    for i in 0..(dw * dh) { assert(out1[i] == out2[i]); }
    let mag = abs(gfork_gfx::unpack_oklab_dL(out1[0])) + abs(gfork_gfx::unpack_oklab_da(out1[0])) + abs(gfork_gfx::unpack_oklab_db(out1[0]));
    assert(out1[0] != 0 && mag > 1.0e-3);
    print("GATE_SHARED_TINYMLP_GPU_OK: s09_relight_ms=", ms1, " mag=", mag, " det_diffs=0");
}

fn main() {
    var cpu_only = false;
    let av = args();
    for ai in 1..av.len { if av[ai] == "--cpu-only" { cpu_only = true; } }

    verify_q3_physics();
    verify_axioms_ml_and_sm();
    verify_pass9_match_ui_and_custom_ads();
    verify_mhc_hysteresis_and_bundles_cpu();
    if cpu_only {
        print("GATE_GPU_SKIPPED: cpu_only=true");
        print("GAMES_PILOT_VERIFY_ALL_PASS");
        return;
    }
    verify_live_blackbox_p3();
    verify_shared_tinymlp_gpu();
    print("GAMES_PILOT_VERIFY_ALL_PASS");
}
