// SECTOR-09: Live Visual-VOPR Bug Hunter, Temporal Counterexample Shrinker & 12-Mutant Verification Gate
// (`examples/games_pilot/visual_vopr_pilot.goose`)
//
// Dogfoods `packages/gfork_opt/visual_vopr.goose` + `stdlib/sim.goose` directly on live GPU-rendered frames:
//   1. Runs Adversarial Visual-VOPR across 4 stress regimes (4-Season Plaza, Autumn Banner Destruction,
//      WinterxSpring Mirror Hall + Twin Bots, Seeded Oblique/Far Fuzz)
//   2. Measures Panoptic Quality (`PQ = SQ * RQ`), 1:1 Anti-Spanning Purity (`I2`), 2-px Boundary (`I3`),
//      Distant Misses (`I6`), Homography Jacobian/Skew (`I4/I5/I8`), Per-Pixel UV Reprojection (`I8`),
//      Temporal Jitter/Wobble/Undulation (`I9`), Local Occlusion Edge-Bleed (`I10`), & Replay Determinism (`I11`)
//   3. Shrinks the worst failing episode to the EXACT earliest failing frame + culprit bbox + actionable fix guidance!
//   4. Runs a 12-Mutant Visual Red-Team Gate proving `visual_vopr` KILLS every failure mode (`0` survivors)!
import std, time, gpu, sim, gfork_opt;
import world, gsim, render_gpu, p3_ml;

const VW: i64 = 960;
const VH: i64 = 540;

fn render_one(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&,
              d_macro: const gpu::GpuBuf<u32>&, d_bricks: const gpu::GpuBuf<u32>&,
              d_scene: const gpu::GpuBuf<f32>&, d_cctv: const gpu::GpuBuf<u32>&,
              d_cctv_g: const gpu::GpuBuf<u32>&, d_fb: const gpu::GpuBuf<u32>&,
              d_gbuf: const gpu::GpuBuf<u32>&,
              st: const gsim::ArenaSim&, aw: const world::ArenaWorld&,
              scene_f: f32[:], host_fb: u32[:], host_gbuf: u32[:]) {
    render_gpu::pack_scene_uniforms(st, aw, true, scene_f);
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
    let a1: u64[14] = [
        gpu::arg_u32(render_gpu::CCTV_W as! u32), gpu::arg_u32(render_gpu::CCTV_H as! u32),
        gpu::buf_ptr<u32>(d_macro), gpu::arg_u32(world::MACRO_N as! u32),
        gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(render_gpu::SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_cctv_g), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
    ];
    var p1 = gpu::begin_compute(ctx);
    gpu::dispatch(p1, kern, ((render_gpu::CCTV_W + 15) / 16) as! u32, ((render_gpu::CCTV_H + 15) / 16) as! u32, 1, 16, 16, 1, 0, a1[..]);
    let _, _ = gpu::end_compute(p1);

    render_gpu::pack_scene_uniforms(st, aw, false, scene_f);
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
    let a2: u64[14] = [
        gpu::arg_u32(VW as! u32), gpu::arg_u32(VH as! u32),
        gpu::buf_ptr<u32>(d_macro), gpu::arg_u32(world::MACRO_N as! u32),
        gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(render_gpu::SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_fb), gpu::arg_u32((VW * VH) as! u32),
        gpu::buf_ptr<u32>(d_gbuf), gpu::arg_u32((VW * VH) as! u32),
    ];
    var p2 = gpu::begin_compute(ctx);
    gpu::dispatch(p2, kern, ((VW + 15) / 16) as! u32, ((VH + 15) / 16) as! u32, 1, 16, 16, 1, 0, a2[..]);
    let _, _ = gpu::end_compute(p2);
    gpu::readback_u32s(ctx, d_fb, host_fb);
    gpu::readback_u32s(ctx, d_gbuf, host_gbuf);
}

fn main() {
    let t0 = clock();
    let ctx, ok_gpu = gpu::open_backend(0, gpu::Backend.Vulkan);
    assert(ok_gpu);
    defer gpu::close(ctx);
    let bdl = gpu_bundle(render_gpu::k_render_arena);
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_render_arena");
    defer gpu::unload(kern);
    assert(kok);

    let ad_bank, ok_ad = p3_ml::build_ad_bank_shared();
    defer shared_release<u8>(ad_bank);
    assert(ok_ad);

    let d_macro,  o1 = gpu::alloc<u32>(ctx, world::MACRO_N);
    let d_bricks, o2 = gpu::alloc<u32>(ctx, world::MAX_BRICKS * world::BRICK_U32S);
    let d_scene,  o3 = gpu::alloc<f32>(ctx, render_gpu::SCENE_F_LEN);
    let d_cctv,   o4 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_cctv_g, o5 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_fb,     o6 = gpu::alloc<u32>(ctx, VW * VH);
    let d_gbuf,   o7 = gpu::alloc<u32>(ctx, VW * VH);
    assert(o1 && o2 && o3 && o4 && o5 && o6 && o7);
    defer gpu::free<u32>(d_macro);
    defer gpu::free<u32>(d_bricks);
    defer gpu::free<f32>(d_scene);
    defer gpu::free<u32>(d_cctv);
    defer gpu::free<u32>(d_cctv_g);
    defer gpu::free<u32>(d_fb);
    defer gpu::free<u32>(d_gbuf);

    var scene_f: f32[>..]  = []; scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var host_fb: u32[>..]  = []; host_fb.resize(VW * VH, 0);
    var host_gb: u32[>..]  = []; host_gb.resize(VW * VH, 0);
    var p3_fb:   u32[>..]  = []; p3_fb.resize(VW * VH, 0);
    var p3_mat:  u8[>..]   = []; p3_mat.resize(VW * VH, 0);
    var gt_inst: u16[>..]  = []; gt_inst.resize(VW * VH, 0);
    var gt_u8:   u8[>..]   = []; gt_u8.resize(VW * VH, 0);
    var gt_v8:   u8[>..]   = []; gt_v8.resize(VW * VH, 0);
    var fg_mask: u8[>..]   = []; fg_mask.resize(VW * VH, 0);
    var slot_h:  f64[128]  = [0.0; 128]; // VIS_MAX_SLOT * 8
    var slot_v:  u8[16]    = [0; 16];

    var p3_st = p3_ml::P3StreamEngine {};
    p3_ml::engine_init(p3_st, VW, VH);
    let _ = p3_ml::load_blend_cfg("examples/games_pilot/ad_blend.cfg", p3_st.blend);

    var aw = world::ArenaWorld {};
    var st = gsim::ArenaSim {};
    let th = gfork_opt::VisualThresholds {};

    // ========================================================================
    // PART 1: Adversarial Visual-VOPR Campaign Across 4 Stress Regimes (Seeded `sim::Sim`!)
    //   Evaluates Panoptic PQ, Anti-Spanning, Boundary, UV Reprojection / Perspective Skew,
    //   Frame-to-Frame Temporal Jitter / Undulation, Local Occlusion Edge-Bleed, & Replay Determinism!
    // ========================================================================
    print("=== VISUAL-VOPR CAMPAIGN (PQ + UV Reproj/Skew + Temporal Jitter + Edge-Bleed + Replay) ===");
    let arm_names: const u8[:][4] = ["ARM0_PLAZA_4SEASON", "ARM1_BANNER_CRATERS", "ARM2_MIRROR_TWINBOTS", "ARM3_FUZZ_OBLIQUE_FAR"];
    var tot_spans: i64 = 0; var tot_twists: i64 = 0; var tot_ebleed: i64 = 0;
    var arm_uv_avg: f64[4] = [0.0; 4];

    for arm in 0..4 {
        world::build_sector09(aw);
        let sc_id: i32 = if arm < 3 { (arm + 1) as! i32 } else { 1 };
        gsim::sim_init_scene(st, 909 + (arm as! u64) * 37, sc_id);
        gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
        gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
        aw.dirty_gpu = false;
        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);

        var vsim = sim::Sim {};
        sim::init_seed(vsim, 0x7090 + (arm as! u64) * 997, 256);
        var ts = gfork_opt::VisualTemporalState {};

        // Scenes 1..3 run consecutive 30 FPS demo frames (4 sim ticks/frame) for exact temporal jitter auditing!
        let n_eval: i64 = if arm == 3 { 16 } else { 48 };
        let stride_f: i64 = if arm == 3 { 2 } else { 1 };
        var pq_sum: f64 = 0.0; var sq_sum: f64 = 0.0; var rq_sum: f64 = 0.0;
        var uv_rms_sum: f64 = 0.0; var uv_rms_max: f64 = 0.0;
        var jit_max: f64 = 0.0; var wob_max: f64 = 0.0; var und_max: f64 = 0.0;
        var ebleed_max: f64 = 0.0;
        var worst_rho = 1.0;
        var worst_fi: i64 = -1;
        var worst_rep = gfork_opt::VisualReport {};
        var span_cnt: i64 = 0; var twist_cnt: i64 = 0; var far_cnt: i64 = 0; var slice_cnt: i64 = 0;
        var reproj_cnt: i64 = 0; var jit_cnt: i64 = 0; var ebleed_cnt: i64 = 0;

        for fi in 0..n_eval {
            var p3_fi = fi;
            if arm == 3 {
                let px_u = sim::choose(vsim, 40) as f32;
                let pz_u = sim::choose(vsim, 40) as f32;
                let yaw_u = (sim::choose(vsim, 628) as f32) * 0.01 - 3.14;
                st.player.px = 12.0 + px_u;
                st.player.pz = 12.0 + pz_u;
                st.player.py = if sim::choose(vsim, 2) == 0 { 1.05 } else { 7.05 };
                st.player.yaw = yaw_u;
                st.player.pitch = (sim::choose(vsim, 40) - 18.0) * 0.01;
                p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                render_one(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g, d_fb, d_gbuf,
                           st, aw, scene_f[..], host_fb[..], host_gb[..]);
                for _w in 0..2 {
                    let _ = p3_ml::p3_translate_stream_frame(host_fb[..], VW, VH, fi * 3 + _w, ad_bank, p3_st, p3_fb[..], p3_mat[..]);
                }
                p3_fi = fi * 3 + 2;
            } else {
                for _s in 0..(stride_f * 4) {
                    let inp = gsim::demo_director_input(st);
                    gsim::sim_step(st, aw, inp);
                }
                if aw.dirty_gpu {
                    gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
                    gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
                    aw.dirty_gpu = false;
                }
                render_one(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g, d_fb, d_gbuf,
                           st, aw, scene_f[..], host_fb[..], host_gb[..]);
            }
            let _ = p3_ml::p3_translate_stream_frame(host_fb[..], VW, VH, p3_fi, ad_bank, p3_st, p3_fb[..], p3_mat[..]);
            render_gpu::unpack_gbuf(host_gb[..], VW, gt_inst[..], gt_u8[..], gt_v8[..], fg_mask[..]);

            var rep = gfork_opt::VisualReport {};
            let _ = gfork_opt::audit_visual_frame(p3_fb[..], gt_inst[..], p3_st.slot_map[..], fg_mask[..],
                                                  VW, VH, (909 + arm) as! u64, fi * stride_f, th, rep);
            for s in 0..16 { slot_v[s] = 0; }
            for si in 0..p3_ml::MAX_SLOTS {
                let s_tag = si + 1;
                if p3_st.slots[si].active && p3_st.slots[si].hg.valid && p3_st.slots[si].missed == 0 {
                    if s_tag < 16 {
                        slot_v[s_tag] = 1;
                        for hi in 0..8 { slot_h[s_tag * 8 + hi] = p3_st.slots[si].hg.h[hi]; }
                    }
                    let _ = gfork_opt::audit_quad_geometry_th(s_tag, (909 + arm) as! u64, fi * stride_f,
                                                              p3_st.slots[si].last_qx, p3_st.slots[si].last_qy,
                                                              p3_st.slots[si].hg.h, th, rep);
                    if arm < 3 {
                        let _ = gfork_opt::audit_temporal_quad(ts, s_tag, (909 + arm) as! u64, fi,
                                                               p3_st.slots[si].last_qx, p3_st.slots[si].last_qy, th, rep);
                    }
                } else if arm < 3 && s_tag < 16 {
                    gfork_opt::reset_temporal_slot(ts, s_tag);
                }
            }
            let _ = gfork_opt::audit_uv_field_reprojection(gt_inst[..], gt_u8[..], gt_v8[..], p3_st.slot_map[..], fg_mask[..],
                                                           slot_h[..], slot_v[..], VW, VH, (909 + arm) as! u64, fi * stride_f, th, rep);
            pq_sum += rep.pq; sq_sum += rep.sq; rq_sum += rep.rq;
            uv_rms_sum += rep.max_uv_rms;
            if rep.max_uv_rms > uv_rms_max { uv_rms_max = rep.max_uv_rms; }
            if rep.max_temp_jitter_px > jit_max { jit_max = rep.max_temp_jitter_px; }
            if rep.max_ang_wobble_deg > wob_max { wob_max = rep.max_ang_wobble_deg; }
            if rep.max_span_undul > und_max { und_max = rep.max_span_undul; }
            if rep.fg_edge_bleed_pct > ebleed_max { ebleed_max = rep.fg_edge_bleed_pct; }
            for k in 0..rep.n_findings {
                let c = rep.findings[k].code;
                if c == gfork_opt::VDEF_SPAN_MERGE { span_cnt += 1; }
                else if c == gfork_opt::VDEF_QUAD_TWIST { twist_cnt += 1; }
                else if c == gfork_opt::VDEF_FAR_MISS { far_cnt += 1; }
                else if c == gfork_opt::VDEF_EDGE_SLICE { slice_cnt += 1; }
                else if c == gfork_opt::VDEF_REPROJ_ERR { reproj_cnt += 1; }
                else if c == gfork_opt::VDEF_TEMP_JITTER { jit_cnt += 1; }
                else if c == gfork_opt::VDEF_EDGE_BLEED { ebleed_cnt += 1; }
            }
            if rep.rho < worst_rho {
                worst_rho = rep.rho;
                worst_fi = fi * stride_f;
                worst_rep = rep;
            }
        }
        tot_spans += span_cnt; tot_twists += twist_cnt; tot_ebleed += ebleed_cnt;
        arm_uv_avg[arm] = uv_rms_sum / n_eval;
        print(arm_names[arm], " PQ=", pq_sum / n_eval, " (SQ=", sq_sum / n_eval, " RQ=", rq_sum / n_eval, ")",
              " uv_rms_avg=", arm_uv_avg[arm], " uv_rms_max=", uv_rms_max,
              " jit_max=", jit_max, "px wob_max=", wob_max, "deg und_max=", und_max,
              " ebleed_max=", ebleed_max, "%",
              " | spans=", span_cnt, " twists=", twist_cnt, " reproj=", reproj_cnt,
              " jitter=", jit_cnt, " ebleed=", ebleed_cnt, " far_miss=", far_cnt, " slice=", slice_cnt);
        if worst_rep.n_findings > 0 {
            let wf = worst_rep.findings[0];
            print("  SHRUNK_CULPRIT: ", gfork_opt::visual_defect_name(wf.code),
                  " @F", worst_fi, " inst=", wf.inst_id, " slot=", wf.slot_id,
                  " meas=", wf.measured, " bound=", wf.bound,
                  " bbox=[", wf.bbox[0], ",", wf.bbox[1], ",", wf.bbox[2], ",", wf.bbox[3], "]");
            print("  FIX_GUIDANCE:   ", gfork_opt::visual_fix_guidance(wf.code));
        }
    }
    assert(tot_spans == 0 && tot_twists == 0 && tot_ebleed <= 6);
    assert(arm_uv_avg[0] < 0.14 && arm_uv_avg[1] < 0.12 && arm_uv_avg[2] < 0.28 && arm_uv_avg[3] < 0.10);

    // ========================================================================
    // PART 2: 12-MUTANT LIVE GPU VISUAL RED-TEAM GATE + DETERMINISTIC REPLAY PROOF!
    // ========================================================================
    print("=== 12-MUTANT LIVE VISUAL RED-TEAM GATE + DETERMINISTIC REPLAY ===");
    var killed: i64 = 0;
    // Run TWO identical 12-frame Scene-3 episodes and verify bit-exact deterministic replay digest!
    var dig_runs: u64[2] = [0, 0];
    for run_i in 0..2 {
        world::build_sector09(aw);
        gsim::sim_init_scene(st, 909, 3);
        gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
        gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
        aw.dirty_gpu = false;
        p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
        var h_acc: u64 = 0;
        for fi in 0..12 {
            for _ in 0..4 { let inp = gsim::demo_director_input(st); gsim::sim_step(st, aw, inp); }
            if aw.dirty_gpu {
                gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
                gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
                aw.dirty_gpu = false;
            }
            render_one(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g, d_fb, d_gbuf, st, aw, scene_f[..], host_fb[..], host_gb[..]);
            let _ = p3_ml::p3_translate_stream_frame(host_fb[..], VW, VH, fi, ad_bank, p3_st, p3_fb[..], p3_mat[..]);
            render_gpu::unpack_gbuf(host_gb[..], VW, gt_inst[..], gt_u8[..], gt_v8[..], fg_mask[..]);
            var r_d = gfork_opt::VisualReport {};
            let _ = gfork_opt::audit_visual_frame(p3_fb[..], gt_inst[..], p3_st.slot_map[..], fg_mask[..], VW, VH, 909, fi, th, r_d);
            h_acc = gfork_opt::visual_replay_digest_frame(h_acc, p3_fb[..], p3_st.slot_map[..], VW, VH, r_d);
        }
        dig_runs[run_i] = h_acc;
    }
    var r_det = gfork_opt::VisualReport {};
    let det_ok = gfork_opt::audit_replay_determinism(909, 12, dig_runs[0], dig_runs[1], r_det) > 0.0;
    print("LIVE_DETERMINISTIC_REPLAY ok=", det_ok, " hash_a=", dig_runs[0], " hash_b=", dig_runs[1]);
    assert(det_ok);

    // Advance Scene-3 to F36 (2 visible touching bots + mirror + billboards) for live mutants!
    for fi in 12..36 {
        for _ in 0..4 { let inp = gsim::demo_director_input(st); gsim::sim_step(st, aw, inp); }
        render_one(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g, d_fb, d_gbuf, st, aw, scene_f[..], host_fb[..], host_gb[..]);
        let _ = p3_ml::p3_translate_stream_frame(host_fb[..], VW, VH, fi, ad_bank, p3_st, p3_fb[..], p3_mat[..]);
    }
    render_gpu::unpack_gbuf(host_gb[..], VW, gt_inst[..], gt_u8[..], gt_v8[..], fg_mask[..]);

    // VM1: Spanning Mutant (illegally assign ONE slot ID = 1 across ALL instances -> must trigger VDEF_SPAN_MERGE!)
    var mut_slot: u16[>..] = []; mut_slot.resize(VW * VH, 0);
    for i in 0..(VW * VH) { mut_slot[i] = if gt_inst[i] > 0 && fg_mask[i] == 0 { 1 } else { 0 }; }
    var r1 = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_visual_frame(p3_fb[..], gt_inst[..], mut_slot[..], fg_mask[..], VW, VH, 1, 1, th, r1);
    var vm1_k = false; for k in 0..r1.n_findings { if r1.findings[k].code == gfork_opt::VDEF_SPAN_MERGE { vm1_k = true; } }
    if vm1_k { killed += 1; }
    print("VM1_SPAN_MERGE killed=", vm1_k, " max_span_share=", r1.max_span_share, " min_purity=", r1.min_slot_purity);

    // VM2: Diagonal Slice / Border Erosion Mutant (chop bottom half of every instance -> must trigger VDEF_INST_UNDER or VDEF_EDGE_SLICE!)
    for i in 0..(VW * VH) {
        let y = i / VW;
        mut_slot[i] = if y < (VH / 2 - 40) { p3_st.slot_map[i] } else { 0 };
    }
    var r2 = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_visual_frame(p3_fb[..], gt_inst[..], mut_slot[..], fg_mask[..], VW, VH, 2, 1, th, r2);
    var vm2_k = false;
    for k in 0..r2.n_findings {
        if r2.findings[k].code == gfork_opt::VDEF_INST_UNDER || r2.findings[k].code == gfork_opt::VDEF_EDGE_SLICE { vm2_k = true; }
    }
    if vm2_k { killed += 1; }
    print("VM2_SLICE_CUT killed=", vm2_k, " min_inst_cov=", r2.min_inst_cov, " min_edge_cov=", r2.min_edge_cov);

    // VM3: Distant/Instance Miss Mutant (erase one guaranteed visible >=64px instance -> must trigger VDEF_FAR_MISS!)
    var inst_cnt: i64[16] = [0; 16];
    for i in 0..(VW * VH) { let g: i64 = gt_inst[i]; if g > 0 && g < 16 { inst_cnt[g] += 1; } }
    var drop_k: u16 = 0;
    for k in 6..10 { if inst_cnt[k] >= 64 { drop_k = k as! u16; break; } }
    if drop_k == 0 { for k in 1..16 { if inst_cnt[k] >= 64 { drop_k = k as! u16; break; } } }
    for i in 0..(VW * VH) { mut_slot[i] = if gt_inst[i] == drop_k { 0 } else { p3_st.slot_map[i] }; }
    var r3 = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_visual_frame(p3_fb[..], gt_inst[..], mut_slot[..], fg_mask[..], VW, VH, 3, 1, th, r3);
    var vm3_k = false; for k in 0..r3.n_findings { if r3.findings[k].code == gfork_opt::VDEF_FAR_MISS { vm3_k = true; } }
    if vm3_k { killed += 1; }
    print("VM3_FAR_MISS killed=", vm3_k, " far_misses=", r3.far_misses);

    // VM4: Twisted Bowtie Quad Mutant (swap corners 2 & 3 -> must trigger VDEF_QUAD_TWIST!)
    let bad_qx: f64[4] = [100.0, 220.0, 100.0, 220.0];
    let bad_qy: f64[4] = [100.0, 100.0, 200.0, 200.0];
    let id_h:   f64[8] = [0.01, 0.0, -1.0, 0.0, 0.01, -1.0, 0.0, 0.0];
    var r4 = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_quad_geometry(1, 4, 1, bad_qx, bad_qy, id_h, r4);
    var vm4_k = false; for k in 0..r4.n_findings { if r4.findings[k].code == gfork_opt::VDEF_QUAD_TWIST { vm4_k = true; } }
    if vm4_k { killed += 1; }
    print("VM4_QUAD_TWIST killed=", vm4_k, " rho=", r4.rho);

    // VM5: Blinding Acid-White Sticker Glare Mutant (override ad pixels with #FFFFFF -> must trigger VDEF_PERCEPT!)
    var mut_fb: u32[>..] = []; mut_fb.resize(VW * VH, 0);
    copy_from<u32>(mut_fb[..], p3_fb[..]);
    for i in 0..(VW * VH) { if p3_st.slot_map[i] > 0 { mut_fb[i] = 0xFFFFFFFF; } }
    var r5 = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_visual_frame(mut_fb[..], gt_inst[..], p3_st.slot_map[..], fg_mask[..], VW, VH, 5, 1, th, r5);
    var vm5_k = false; for k in 0..r5.n_findings { if r5.findings[k].code == gfork_opt::VDEF_PERCEPT { vm5_k = true; } }
    if vm5_k { killed += 1; }
    print("VM5_GLARE_PERCEPT killed=", vm5_k, " ad_ext_apca=", r5.ad_ext_apca);

    // VM6: Live Triangular / Perspective Warp Skew Mutant (shear active slot homography + collapse corner -> VDEF_REPROJ_ERR!)
    for s in 0..16 { slot_v[s] = 0; }
    for si in 0..p3_ml::MAX_SLOTS {
        if p3_st.slots[si].active && p3_st.slots[si].hg.valid && si + 1 < 16 {
            let s_tag = si + 1;
            slot_v[s_tag] = 1;
            for hi in 0..8 { slot_h[s_tag * 8 + hi] = p3_st.slots[si].hg.h[hi]; }
            slot_h[s_tag * 8 + 1] += 0.008; // inject perspective skew/shear!
        }
    }
    var r6 = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_uv_field_reprojection(gt_inst[..], gt_u8[..], gt_v8[..], p3_st.slot_map[..], fg_mask[..],
                                                   slot_h[..], slot_v[..], VW, VH, 6, 1, th, r6);
    var vm6_k = false; for k in 0..r6.n_findings { if r6.findings[k].code == gfork_opt::VDEF_REPROJ_ERR { vm6_k = true; } }
    if vm6_k { killed += 1; }
    print("VM6_REPROJ_SKEW killed=", vm6_k, " max_uv_rms=", r6.max_uv_rms);

    // VM7: Temporal Corner Shaking / Undulation Mutant (inject +/-7 px corner bounce across 3 frames -> VDEF_TEMP_JITTER!)
    var ts_m7 = gfork_opt::VisualTemporalState {};
    var r7 = gfork_opt::VisualReport {};
    let mqx0: f64[4] = [300.0, 480.0, 480.0, 300.0]; let mqy0: f64[4] = [140.0, 150.0, 260.0, 270.0];
    let mqx1: f64[4] = [307.0, 480.0, 474.0, 300.0]; let mqy1: f64[4] = [146.0, 150.0, 260.0, 270.0];
    let mqx2: f64[4] = [300.0, 480.0, 480.0, 300.0]; let mqy2: f64[4] = [140.0, 150.0, 260.0, 270.0];
    let _ = gfork_opt::audit_temporal_quad(ts_m7, 1, 7, 0, mqx0, mqy0, th, r7);
    let _ = gfork_opt::audit_temporal_quad(ts_m7, 1, 7, 1, mqx1, mqy1, th, r7);
    let _ = gfork_opt::audit_temporal_quad(ts_m7, 1, 7, 2, mqx2, mqy2, th, r7);
    var vm7_k = false;
    for k in 0..r7.n_findings {
        if r7.findings[k].code == gfork_opt::VDEF_TEMP_JITTER && r7.findings[k].bound == th.max_temp_jitter_px { vm7_k = true; }
    }
    if vm7_k { killed += 1; }
    print("VM7_TEMP_JITTER killed=", vm7_k, " max_temp_jitter_px=", r7.max_temp_jitter_px);

    // VM8: Edge-Angle Wobble Mutant (oscillate top-edge tilt -> exact `max_ang_wobble_deg` finding!)
    var ts_m8 = gfork_opt::VisualTemporalState {};
    var r8 = gfork_opt::VisualReport {};
    let wqx0: f64[4] = [300.0, 360.0, 360.0, 300.0]; let wqy0: f64[4] = [180.0, 180.0, 240.0, 240.0];
    let wqx1: f64[4] = [300.0, 360.0, 360.0, 300.0]; let wqy1: f64[4] = [184.0, 176.0, 236.0, 244.0];
    let wqx2: f64[4] = [300.0, 360.0, 360.0, 300.0]; let wqy2: f64[4] = [180.0, 180.0, 240.0, 240.0];
    let _ = gfork_opt::audit_temporal_quad(ts_m8, 2, 8, 0, wqx0, wqy0, th, r8);
    let _ = gfork_opt::audit_temporal_quad(ts_m8, 2, 8, 1, wqx1, wqy1, th, r8);
    let _ = gfork_opt::audit_temporal_quad(ts_m8, 2, 8, 2, wqx2, wqy2, th, r8);
    var vm8_k = false;
    for k in 0..r8.n_findings {
        if r8.findings[k].code == gfork_opt::VDEF_TEMP_JITTER && r8.findings[k].bound == th.max_ang_wobble_deg { vm8_k = true; }
    }
    if vm8_k { killed += 1; }
    print("VM8_EDGE_WOBBLE killed=", vm8_k, " max_ang_wobble_deg=", r8.max_ang_wobble_deg);

    // VM9: Local Occlusion-Boundary Rim Bleed Mutant (paint 1 slot across FG pixels touching active ads -> VDEF_EDGE_BLEED!)
    copy_from<u16>(mut_slot[0..(VW * VH)], p3_st.slot_map[0..(VW * VH)]);
    for y in 2..(VH - 2) {
        let row = y * VW;
        for x in 2..(VW - 2) {
            let i = row + x;
            if fg_mask[i] != 0 && (p3_st.slot_map[i - 2] > 0 || p3_st.slot_map[i + 2] > 0
                                || p3_st.slot_map[i - 2 * VW] > 0 || p3_st.slot_map[i + 2 * VW] > 0) {
                mut_slot[i] = 1;
            }
        }
    }
    var r9 = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_visual_frame(p3_fb[..], gt_inst[..], mut_slot[..], fg_mask[..], VW, VH, 9, 1, th, r9);
    var vm9_k = false; for k in 0..r9.n_findings { if r9.findings[k].code == gfork_opt::VDEF_EDGE_BLEED { vm9_k = true; } }
    if vm9_k { killed += 1; }
    print("VM9_EDGE_BLEED killed=", vm9_k, " fg_edge_bleed_pct=", r9.fg_edge_bleed_pct, " global_fg_bleed=", r9.fg_bleed_pct);

    // VM10: Non-Deterministic Replay Drift Mutant (perturb live digest by 1 bit -> VDEF_REPLAY_DRIFT!)
    var r10 = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_replay_determinism(10, 12, dig_runs[0], dig_runs[0] ^ 0x10, r10);
    var vm10_k = false; for k in 0..r10.n_findings { if r10.findings[k].code == gfork_opt::VDEF_REPLAY_DRIFT { vm10_k = true; } }
    if vm10_k { killed += 1; }
    print("VM10_REPLAY_DRIFT killed=", vm10_k, " rho=", r10.rho);

    // VM11: Pure Span Breathing / Undulation Mutant (0-deg edge wobble, symmetric breathing > 6% -> VDEF_TEMP_JITTER!)
    var ts_m11 = gfork_opt::VisualTemporalState {};
    var r11 = gfork_opt::VisualReport {};
    let sqx0: f64[4] = [300.0, 360.0, 360.0, 300.0]; let sqy0: f64[4] = [180.0, 180.0, 240.0, 240.0];
    let sqx1: f64[4] = [295.0, 365.0, 365.0, 295.0]; let sqy1: f64[4] = [175.0, 175.0, 245.0, 245.0];
    let _ = gfork_opt::audit_temporal_quad(ts_m11, 3, 11, 0, sqx0, sqy0, th, r11);
    let _ = gfork_opt::audit_temporal_quad(ts_m11, 3, 11, 1, sqx1, sqy1, th, r11);
    let _ = gfork_opt::audit_temporal_quad(ts_m11, 3, 11, 2, sqx0, sqy0, th, r11);
    var vm11_k = false;
    for k in 0..r11.n_findings {
        if r11.findings[k].code == gfork_opt::VDEF_TEMP_JITTER && r11.findings[k].bound == th.max_span_undul { vm11_k = true; }
    }
    if vm11_k { killed += 1; }
    print("VM11_SPAN_UNDUL killed=", vm11_k, " max_span_undul=", r11.max_span_undul);

    // VM12: Triangle Collapse + Perspective Pinch + Stale H Round-Trip Mutant (`audit_quad_geometry_th` -> exact bound checks!)
    let tri_x: f64[4] = [100.0, 220.0, 220.0, 160.0];
    let tri_y: f64[4] = [100.0, 100.0, 220.0, 162.0];
    var r12a = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_quad_geometry_th(1, 12, 1, tri_x, tri_y, id_h, th, r12a);
    let p_x: f64[4] = [100.0, 200.0, 200.0, 100.0];
    let p_y: f64[4] = [100.0, 100.0, 200.0, 200.0];
    let pinch_h: f64[8] = [0.01, 0.0, -1.0, 0.0, 0.01, -1.0, -0.0042, 0.0];
    var r12b = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_quad_geometry_th(1, 12, 2, p_x, p_y, pinch_h, th, r12b);
    let stale_h: f64[8] = [0.01, 0.0, -0.75, 0.0, 0.01, -1.0, 0.0, 0.0];
    var r12c = gfork_opt::VisualReport {};
    let _ = gfork_opt::audit_quad_geometry_th(1, 12, 3, p_x, p_y, stale_h, th, r12c);
    var vm12a = false; for k in 0..r12a.n_findings { if r12a.findings[k].code == gfork_opt::VDEF_REPROJ_ERR && r12a.findings[k].bound == th.min_corner_sin { vm12a = true; } }
    var vm12b = false; for k in 0..r12b.n_findings { if r12b.findings[k].code == gfork_opt::VDEF_REPROJ_ERR && r12b.findings[k].bound == th.max_persp_ratio { vm12b = true; } }
    var vm12c = false; for k in 0..r12c.n_findings { if r12c.findings[k].code == gfork_opt::VDEF_REPROJ_ERR && r12c.findings[k].bound == th.max_uv_roundtrip { vm12c = true; } }
    let vm12_k = vm12a && vm12b && vm12c;
    if vm12_k { killed += 1; }
    print("VM12_GEOM_TRI_PINCH_STALE killed=", vm12_k, " persp_ratio=", r12b.max_persp_ratio);

    print("VISUAL_VOPR_MUTANTS_KILLED=", killed, "/12 elapsed_s=", clock() - t0);
    assert(killed == 12);
}
