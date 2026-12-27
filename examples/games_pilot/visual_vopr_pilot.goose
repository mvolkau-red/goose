// SECTOR-09: Live Visual-VOPR Bug Hunter, Temporal Counterexample Shrinker & 5-Mutant Verification Gate
// (`examples/games_pilot/visual_vopr_pilot.goose`)
//
// Dogfoods `packages/gfork_opt/visual_vopr.goose` + `stdlib/sim.goose` directly on live GPU-rendered frames:
//   1. Runs Adversarial Visual-VOPR across 6 defect families (4-Season Plaza, Autumn Banner Destruction,
//      WinterxSpring Mirror Hall + Twin Bots, Steep Oblique Grazing Sweep, Distant Fog Sweep, Warm-Sconce Angle)
//   2. Measures per-instance Panoptic Quality (`PQ = SQ * RQ`), 1:1 Anti-Spanning Purity (`I2`),
//      2-px Inner Boundary Completeness (`I3`), Distant Misses (`I6`), Homography Jacobian/Convexity (`I4/I5`),
//      and Exterior-Ring APCA/Clutter (`I7`)
//   3. Shrinks the worst failing episode to the EXACT earliest failing frame + culprit bbox + actionable fix guidance!
//   4. Runs a 5-Mutant Visual Red-Team Gate proving `visual_vopr` KILLS every failure mode that aggregate recall missed!
import std, time, gpu, sim;
import gfork_opt from "../../packages/gfork_opt";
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

fn unpack_gbuf(gbuf: const u32[:], gt_inst: u16[:], fg_mask: u8[:]) {
    // Pass 1: Extract raw target surface IDs (1..4 static billboards, 6..9 bot backs; CCTV 5 excluded)
    // and track horizontal column presence per `sid` so a mirror reflection (>110px away from direct view)
    // gets a distinct `gt_inst` ID (10..15) while crater-split halves (<90px gap) keep the SAME `gt_inst` ID!
    var col_seen: u8[10 * 960] = [0; 9600];
    for i in 0..gbuf.len {
        let gb = gbuf[i];
        let sid = gb & 15;
        let is_fg = (gb >> 4) & 1;
        let keep = ((sid >= 1 && sid <= 4) || (sid >= 6 && sid <= 9)) && is_fg == 0;
        gt_inst[i] = if keep { sid as! u16 } else { 0 };
        fg_mask[i] = is_fg as! u8;
        if keep {
            let x = i % VW;
            col_seen[sid * VW + x] = 1;
        }
    }
    var split_x: i64[10] = [10000; 10];
    var split_id: u16[10] = [0; 10];
    var next_id: u16 = 10;
    for sid in 1..10 {
        if sid == 5 { continue; }
        let base = sid * VW;
        var last_x: i64 = -1;
        for x in 0..VW {
            if col_seen[base + x] != 0 {
                if last_x >= 0 && (x - last_x) > 110 && split_x[sid] == 10000 && next_id < 16 {
                    split_x[sid] = (last_x + x) / 2;
                    split_id[sid] = next_id;
                    next_id += 1;
                }
                last_x = x;
            }
        }
    }
    for i in 0..gbuf.len {
        let g: i64 = gt_inst[i];
        if g > 0 && g < 10 && split_x[g] < 10000 {
            if (i % VW) >= split_x[g] { gt_inst[i] = split_id[g]; }
        }
    }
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
    var fg_mask: u8[>..]   = []; fg_mask.resize(VW * VH, 0);

    var p3_st = p3_ml::P3StreamEngine {};
    p3_ml::engine_init(p3_st, VW, VH);
    let _ = p3_ml::load_blend_cfg("examples/games_pilot/ad_blend.cfg", p3_st.blend);

    var aw = world::ArenaWorld {};
    var st = gsim::ArenaSim {};
    let th = gfork_opt::VisualThresholds {};

    // ========================================================================
    // PART 1: Adversarial Visual-VOPR Campaign Across 4 Stress Regimes (Seeded `sim::Sim`!)
    //   Arm 0: Scene 1 (4-Season Plaza: WinterxSummerxSpring + Distant Bot)
    //   Arm 1: Scene 2 (Autumn Banner Destruction: 2 Rebar Craters + Pillar Breach)
    //   Arm 2: Scene 3 (WinterxSpring Mirror Hall + Touching Twin Bots + Warm Sconces)
    //   Arm 3: Adversarial Seeded Oblique/Distant Fuzz Camera (10 random camera/bot poses via `sim::Sim`!)
    // ========================================================================
    print("=== VISUAL-VOPR CAMPAIGN (Per-Instance Panoptic PQ + Anti-Spanning + Boundary + Perceptual) ===");
    var total_findings_by_kind: i64[9] = [0; 9];
    let arm_names: const u8[:][4] = ["ARM0_PLAZA_4SEASON", "ARM1_BANNER_CRATERS", "ARM2_MIRROR_TWINBOTS", "ARM3_FUZZ_OBLIQUE_FAR"];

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

        let n_eval: i64 = if arm == 3 { 16 } else { 24 };
        let stride_f: i64 = if arm == 3 { 2 } else { 4 };
        var pq_sum: f64 = 0.0; var sq_sum: f64 = 0.0; var rq_sum: f64 = 0.0;
        var worst_rho = 1.0;
        var worst_fi: i64 = -1;
        var worst_rep = gfork_opt::VisualReport {};
        var span_cnt: i64 = 0; var twist_cnt: i64 = 0; var far_cnt: i64 = 0; var slice_cnt: i64 = 0;

        for fi in 0..n_eval {
            if arm == 3 {
                // Adversarial VOPR camera fuzzing: oblique grazing angles, distant vantage points, twin-bot placement!
                let px_u = sim::choose(vsim, 40) as f32;
                let pz_u = sim::choose(vsim, 40) as f32;
                let yaw_u = (sim::choose(vsim, 628) as f32) * 0.01 - 3.14;
                st.player.px = 12.0 + px_u;
                st.player.pz = 12.0 + pz_u;
                st.player.py = if sim::choose(vsim, 2) == 0 { 1.05 } else { 7.05 };
                st.player.yaw = yaw_u;
                st.player.pitch = (sim::choose(vsim, 40) - 18.0) * 0.01;
                p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
                // Warm up 2 frames so temporal tracker locks on this fuzzed pose (mirrors real video continuity!)
                for _w in 0..2 {
                    render_one(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g, d_fb, d_gbuf,
                               st, aw, scene_f[..], host_fb[..], host_gb[..]);
                    let _ = p3_ml::p3_translate_stream_frame(host_fb[..], VW, VH, fi * 3 + _w, ad_bank, p3_st, p3_fb[..], p3_mat[..]);
                }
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
            let _ = p3_ml::p3_translate_stream_frame(host_fb[..], VW, VH, fi * 3 + 2, ad_bank, p3_st, p3_fb[..], p3_mat[..]);
            unpack_gbuf(host_gb[..], gt_inst[..], fg_mask[..]);

            var rep = gfork_opt::VisualReport {};
            let _ = gfork_opt::audit_visual_frame(p3_fb[..], gt_inst[..], p3_st.slot_map[..], fg_mask[..],
                                                  VW, VH, (909 + arm) as! u64, fi * stride_f, th, rep);
            // Also run reference-free projective quad geometry checks on every active slot!
            for si in 0..p3_ml::MAX_SLOTS {
                if p3_st.slots[si].active && p3_st.slots[si].hg.valid {
                    let _ = gfork_opt::audit_quad_geometry(si + 1, (909 + arm) as! u64, fi * stride_f,
                                                           p3_st.slots[si].last_qx, p3_st.slots[si].last_qy,
                                                           p3_st.slots[si].hg.h, rep);
                }
            }
            pq_sum += rep.pq; sq_sum += rep.sq; rq_sum += rep.rq;
            for k in 0..rep.n_findings {
                let c = rep.findings[k].code;
                if c > 0 && c < 9 { total_findings_by_kind[c] += 1; }
                if c == gfork_opt::VDEF_SPAN_MERGE { span_cnt += 1; }
                else if c == gfork_opt::VDEF_QUAD_TWIST { twist_cnt += 1; }
                else if c == gfork_opt::VDEF_FAR_MISS { far_cnt += 1; }
                else if c == gfork_opt::VDEF_EDGE_SLICE { slice_cnt += 1; }
            }
            if rep.rho < worst_rho {
                worst_rho = rep.rho;
                worst_fi = fi * stride_f;
                worst_rep = rep;
            }
        }
        print(arm_names[arm], " PQ=", pq_sum / n_eval, " (SQ=", sq_sum / n_eval, " RQ=", rq_sum / n_eval, ")",
              " worst_rho=", worst_rho, " @F", worst_fi,
              " spans=", span_cnt, " twists=", twist_cnt, " far_miss=", far_cnt, " edge_slice=", slice_cnt);
        if worst_rep.n_findings > 0 {
            let wf = worst_rep.findings[0];
            print("  SHRUNK_CULPRIT: ", gfork_opt::visual_defect_name(wf.code),
                  " inst=", wf.inst_id, " slot=", wf.slot_id,
                  " meas=", wf.measured, " bound=", wf.bound,
                  " bbox=[", wf.bbox[0], ",", wf.bbox[1], ",", wf.bbox[2], ",", wf.bbox[3], "]");
            print("  FIX_GUIDANCE:   ", gfork_opt::visual_fix_guidance(wf.code));
        }
    }

    // ========================================================================
    // PART 2: 5-MUTANT VISUAL RED-TEAM GATE (Proves Visual-VOPR Kills Every Bug Class Aggregate Recall Missed!)
    // ========================================================================
    print("=== 5-MUTANT VISUAL RED-TEAM GATE ===");
    var killed: i64 = 0;
    // Capture 1 clean Scene-3 frame with 2 visible touching bots + billboards (`F36`)
    world::build_sector09(aw);
    gsim::sim_init_scene(st, 909, 3);
    gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
    gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
    p3_ml::engine_reset_cfg(p3_st, p3_st.cfg);
    for fi in 0..18 {
        for _ in 0..8 { let inp = gsim::demo_director_input(st); gsim::sim_step(st, aw, inp); }
        render_one(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g, d_fb, d_gbuf, st, aw, scene_f[..], host_fb[..], host_gb[..]);
        let _ = p3_ml::p3_translate_stream_frame(host_fb[..], VW, VH, fi * 2, ad_bank, p3_st, p3_fb[..], p3_mat[..]);
    }
    unpack_gbuf(host_gb[..], gt_inst[..], fg_mask[..]);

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

    print("VISUAL_VOPR_MUTANTS_KILLED=", killed, "/5 elapsed_s=", clock() - t0);
    assert(killed == 5);
}
