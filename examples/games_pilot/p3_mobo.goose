// SECTOR-09: Multi-Fidelity Multi-Objective Bayesian Optimization (`MF-MOBO`)
// Dogfooding Gfork's OWN `packages/gfork_opt/` (`GpModel`, `TurboRegion`, `gp_propose_qlogei`,
// `nparego_scalarize`, `pareto_hv_2d`, `ProxyGate` Spearman >= 0.6, `sobol_point`)!
//
// Optimizes the REAL Pass-9 Visual-VOPR Stability & Native-Integration Frontier of Black-Box P3:
//   - Objective 0 (`J_stab_perc`, weight w_perc = 0.85 — Unified per-frame stitchless stability loss):
//       1.40 * (1 - PQ) + 1.80 * uv_rms + 0.08 * jit_px + 0.025 * wob_deg + 2.50 * undul
//       + 0.04 * ebleed_pct + 0.65 * (1 - side_ecov) + 0.015 * perim_spill_pct
//       + 0.15 * alias_ov + 1.50 * fg_bleed_pct + 0.25 * (spans + twists)
//   - Objective 1 (`J_budget`, weight w_budget = 0.15 — generous <= 12 ms / ~65+ E2E FPS budget):
//       p3_ms / 24.0 + 0.60 * max(0, (p3_ms - 12.0) / 6.0)^2
//
// Multi-Fidelity Protocol (CONSECUTIVE 30 FPS FRAMES, `step_stride = 1` for exact temporal jitter!):
//   1. Pre-render real GPU Vulkan frames ONCE across all 3 cinema scenes (Plaza/HUD, Banner Destruction, Mirror Bots):
//        - Low-Fidelity Bank (`f_lo`): 480x270 x 45 consecutive frames (15/scene)
//        - High-Fidelity Bank (`f_hi`): 960x540 x 90 consecutive frames (30/scene)
//   2. Sobol(12) + TuRBO qLogNParEGO(28) = 40 Low-Fidelity evaluations optimizing Visual-VOPR stability!
//   3. Mandatory `gfork_opt::ProxyGate` calibration (`Spearman rho >= 0.6`): promote top 12 diverse Pareto/knee
//      candidates to FULL 960x540 High-Fidelity evaluation; if ProxyGate trips, run direct High-Fidelity BO!
//   4. Report exact 2D Hypervolume (`pareto_hv_2d`) lift vs Pass-2 baseline and print the winning Stability-Knee config!
import std, time, gpu;
import gfork_opt;
import gfork_ui from "../../packages/gfork_ui";
import gfork_gfx from "../../packages/gfork_gfx";
import world, gsim, render_gpu, p3_ml;

const DIM: i64 = 8;

root struct FrameBank {
    w:       i64      = 0,
    h:       i64      = 0,
    nf:      i64      = 0,
    fbs:     u32[>..] = [],
    gbufs:   u32[>..] = [],
    gt_inst: u16[>..] = [],
    gt_u8:   u8[>..]  = [],
    gt_v8:   u8[>..]  = [],
    fg_m:    u8[>..]  = [],
}

struct EvalMetrics {
    j_perc:          f64    = 10.0,
    j_perf:          f64    = 10.0,
    pq:              f64    = 0.0,
    uv_rms:          f64    = 1.0,
    jit_px:          f64    = 99.0,
    wob_deg:         f64    = 99.0,
    undul:           f64    = 1.0,
    ebleed_pct:      f64    = 100.0,
    side_ecov:       f64    = 0.0,
    perim_spill_pct: f64    = 100.0,
    static_rec:      f64    = 0.0,
    bot_rec:         f64    = 0.0,
    fg_bleed:        f64    = 1.0,
    p3_ms:           f64    = 0.0,
    slice_losses:    f64[3] = [10.0, 10.0, 10.0],
}

pure fn clamp01(v: f64) -> f64 {
    return if v >= 0.0 && v <= 1.0 { v } else if v > 1.0 { 1.0 } else { 0.0 };
}

pure fn decode_cfg(x: const f64[:]) -> p3_ml::P3TuneConfig {
    let gs: i64 = if x.len > 0 && x[0] < 0.50 { 2 } else { 3 };
    let x1 = if x.len > 1 { clamp01(x[1]) } else { 0.5 };
    let x2 = if x.len > 2 { clamp01(x[2]) } else { 0.5 };
    let x3 = if x.len > 3 { clamp01(x[3]) } else { 0.5 };
    let x4 = if x.len > 4 { clamp01(x[4]) } else { 0.5 };
    let x5 = if x.len > 5 { clamp01(x[5]) } else { 0.5 };
    let x6 = if x.len > 6 { clamp01(x[6]) } else { 0.5 };
    let x7 = if x.len > 7 { clamp01(x[7]) } else { 0.5 };
    return p3_ml::P3TuneConfig {
        grid_stride:       gs,
        surf_thresh:       0.02 + x1 * 0.24,   // [0.02, 0.26]
        double_check_band: 0.25 + x2 * 1.15,   // [0.25, 1.40]
        occ_bias:          -0.12 + x3 * 0.44,  // [-0.12, +0.32]
        carrier_min:       (2.0 + x4 * 6.0 + 0.5) as! i64, // [2, 8]
        stat_cut:          10.0 + x5 * 8.0,    // [10.0, 18.0] -> coupled centroid/shape alpha
        stat_beta:         0.10 + x6 * 0.85,   // [0.10, 0.95] -> MAP edge-normal slope prior
        bot_cut:           14.0 + x7 * 8.0,    // [14.0, 22.0]
        crater_lock:       0.72,
    };
}

fn capture_bank(ctx: const gpu::DeviceContext&, kern: const gpu::Kernel&,
                w: i64, h: i64, frames_per_scene: i64, step_stride: i64, bank: FrameBank&) {
    let tot_f = frames_per_scene * 3;
    let npix = w * h;
    bank.w = w; bank.h = h; bank.nf = tot_f;
    bank.fbs.resize(tot_f * npix, 0);
    bank.gbufs.resize(tot_f * npix, 0);
    bank.gt_inst.resize(tot_f * npix, 0);
    bank.gt_u8.resize(tot_f * npix, 0);
    bank.gt_v8.resize(tot_f * npix, 0);
    bank.fg_m.resize(tot_f * npix, 0);

    let d_macro, o1 = gpu::alloc<u32>(ctx, world::MACRO_N);
    let d_bricks, o2 = gpu::alloc<u32>(ctx, world::MAX_BRICKS * world::BRICK_U32S);
    let d_scene, o3 = gpu::alloc<f32>(ctx, render_gpu::SCENE_F_LEN);
    let d_cctv, o4 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_cctv_g, o5 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_fb, o6 = gpu::alloc<u32>(ctx, npix);
    let d_gbuf, o7 = gpu::alloc<u32>(ctx, npix);
    assert(o1 && o2 && o3 && o4 && o5 && o6 && o7);
    defer gpu::free<u32>(d_macro);
    defer gpu::free<u32>(d_bricks);
    defer gpu::free<f32>(d_scene);
    defer gpu::free<u32>(d_cctv);
    defer gpu::free<u32>(d_cctv_g);
    defer gpu::free<u32>(d_fb);
    defer gpu::free<u32>(d_gbuf);

    var scene_f: f32[>..] = []; scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var host_fb: u32[>..] = []; host_fb.resize(npix, 0);
    var host_gb: u32[>..] = []; host_gb.resize(npix, 0);
    var aw = world::ArenaWorld {};
    var st = gsim::ArenaSim {};

    var out_fi: i64 = 0;
    for sc in 1..4 {
        world::build_sector09(aw);
        gsim::sim_init_scene(st, 909, sc as! i32);
        render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);

        // Warm up scene slightly so rockets/bots/banner craters are actively in motion
        let total_sim = frames_per_scene * step_stride;
        for f in 0..total_sim {
            for _ in 0..4 {
                let inp = gsim::demo_director_input(st);
                gsim::sim_step(st, aw, inp);
            }
            if (f % step_stride) != 0 { continue; }
            render_gpu::upload_world_if_dirty(ctx, d_macro, d_bricks, aw);
            let _ = render_gpu::dispatch_arena_pair(ctx, kern, d_macro, d_bricks, d_scene, d_cctv, d_cctv_g,
                                                    d_fb, d_gbuf, st, aw, w, h, false,
                                                    scene_f[..], host_fb[..], host_gb[..], true);
            let off = out_fi * npix;
            copy_from<u32>(bank.fbs[off..(off + npix)], host_fb[..]);
            copy_from<u32>(bank.gbufs[off..(off + npix)], host_gb[..]);
            render_gpu::unpack_gbuf(host_gb[..], w, bank.gt_inst[off..(off + npix)],
                                    bank.gt_u8[off..(off + npix)], bank.gt_v8[off..(off + npix)],
                                    bank.fg_m[off..(off + npix)]);
            out_fi += 1;
        }
    }
}

fn eval_cfg_on_bank(bank: const FrameBank&, cfg: const p3_ml::P3TuneConfig&,
                    ad_bank: const SharedPage<u8>&,
                    p3_st:   p3_ml::P3StreamEngine&,
                    out_fb:  distinct u32[:], matte: u8[:],
                    frame_losses: f64[:]) -> EvalMetrics {
    let npix = bank.w * bank.h;
    let fpsc = max(1, bank.nf / 3);
    var vts = gfork_opt::VisualTemporalState {};
    let th = gfork_opt::VisualThresholds {};

    var tot_ms:     f64    = 0.0;
    var j_perc_sum: f64    = 0.0;
    var pq_sum:     f64    = 0.0; var uv_sum: f64 = 0.0;
    var jit_sum:    f64    = 0.0; var wob_sum: f64 = 0.0; var und_sum: f64 = 0.0;
    var eb_sum:     f64    = 0.0;
    var side_sum:   f64    = 0.0; var spill_sum: f64 = 0.0;
    var slice_sum:  f64[3] = [0.0, 0.0, 0.0];
    var slice_cnt:  i64[3] = [0, 0, 0];
    var acc = p3_ml::P3EvalAccum {};

    for fi in 0..bank.nf {
        if (fi % fpsc) == 0 {
            p3_ml::engine_reset_cfg(p3_st, cfg);
            vts = gfork_opt::VisualTemporalState {};
        }
        let off = fi * npix;
        let tel = p3_ml::p3_translate_stream_frame(bank.fbs[off..(off + npix)], bank.w, bank.h, fi,
                                                   ad_bank, p3_st, out_fb, matte);
        tot_ms += tel.pipe_ms;
        var rep = gfork_opt::VisualReport {};
        p3_ml::audit_p3_visual_frame(bank.fbs[off..(off + npix)], out_fb,
                                     bank.gt_inst[off..(off + npix)], bank.gt_u8[off..(off + npix)],
                                     bank.gt_v8[off..(off + npix)], bank.fg_m[off..(off + npix)], p3_st,
                                     vts, th, bank.w, bank.h, 909, fi % fpsc, 0, rep);
        pq_sum += rep.pq; uv_sum += rep.max_uv_rms;
        jit_sum += rep.max_temp_jitter_px; wob_sum += rep.max_ang_wobble_deg;
        und_sum += rep.max_span_undul; eb_sum += rep.fg_edge_bleed_pct;
        side_sum += rep.min_side_edge_cov; spill_sum += rep.max_perim_spill_pct;
        let al_ov = max(0.0, rep.alias_ratio_db - th.max_alias_db);
        var f_st: i64 = 0;
        for k in 0..rep.n_findings {
            if rep.findings[k].code == gfork_opt::VDEF_SPAN_MERGE { f_st += 1; }
            if rep.findings[k].code == gfork_opt::VDEF_QUAD_TWIST { f_st += 1; }
        }
        // Single unified per-frame stability loss shared across BO, `DroHedge` slice weights, and `MagSaviTest`!
        let f_loss = 1.40 * (1.0 - rep.pq) + 1.80 * rep.max_uv_rms + 0.08 * rep.max_temp_jitter_px
                   + 0.025 * rep.max_ang_wobble_deg + 2.50 * rep.max_span_undul + 0.04 * rep.fg_edge_bleed_pct
                   + 0.65 * (1.0 - rep.min_side_edge_cov) + 0.015 * rep.max_perim_spill_pct
                   + 0.15 * al_ov + 1.50 * rep.fg_bleed_pct + 0.25 * f_st;
        j_perc_sum += f_loss;
        let sc_i = clamp(fi / fpsc, 0, 2);
        slice_sum[sc_i] += f_loss;
        slice_cnt[sc_i] += 1;
        if fi < frame_losses.len { frame_losses[fi] = f_loss; }
        p3_ml::eval_gbuf_frame(bank.gbufs[off..(off + npix)], matte, npix, acc);
    }
    let nf_f = max(1, bank.nf) as f64;
    let avg_ms = tot_ms / nf_f;
    let avg_pq = pq_sum / nf_f;
    let avg_uv = uv_sum / nf_f;
    let avg_jit = jit_sum / nf_f;
    let avg_wob = wob_sum / nf_f;
    let avg_und = und_sum / nf_f;
    let avg_eb = eb_sum / nf_f;
    let avg_side = side_sum / nf_f;
    let avg_spill = spill_sum / nf_f;
    let srec = (acc.hit_static as f64) / max(1, acc.gt_static);
    let brec = (acc.hit_bot as f64) / max(1, acc.gt_bot);
    let bleed = (acc.bleed_fg as f64) / max(1, acc.gt_fg);

    // Objective 0: Mean unified per-frame loss (identical across BO, DroHedge, & MagSaviTest!)
    let j_perc = j_perc_sum / nf_f;
    // Objective 1: Generous Stability-First Compute Budget (`<= 12 ms` -> ~65+ E2E FPS!)
    let over = max(0.0, (avg_ms - 12.0) / 6.0);
    let j_perf = (avg_ms / 24.0) + 0.60 * over * over;
    var sl_out: f64[3] = [0.0, 0.0, 0.0];
    for s in 0..3 { sl_out[s] = slice_sum[s] / max(1, slice_cnt[s]); }

    return EvalMetrics {
        j_perc:     j_perc, j_perf: j_perf,
        pq:         avg_pq, uv_rms: avg_uv, jit_px: avg_jit, wob_deg: avg_wob, undul: avg_und, ebleed_pct: avg_eb,
        side_ecov:  avg_side, perim_spill_pct: avg_spill,
        static_rec: srec * 100.0, bot_rec: brec * 100.0, fg_bleed: bleed * 100.0,
        p3_ms:      avg_ms, slice_losses: sl_out,
    };
}

fn print_cfg_row(tag: const u8[:], cfg: const p3_ml::P3TuneConfig&, m: const EvalMetrics&) {
    let denom = 7.8 + m.p3_ms;
    let e2e_fps = if denom >= 0.5 && denom <= 1.0e6 { 1000.0 / denom } else { 0.0 };
    print(tag, " J_stab=", m.j_perc, " J_bud=", m.j_perf,
          " | PQ=", m.pq, " uv=", m.uv_rms, " jit=", m.jit_px, "px wob=", m.wob_deg, "deg und=", m.undul,
          " side=", m.side_ecov, " spill=", m.perim_spill_pct, "% eb=", m.ebleed_pct, "% p3_ms=", m.p3_ms,
          " (~", (e2e_fps as! i64), " FPS) sl=[", m.slice_losses[0], ",", m.slice_losses[1], ",", m.slice_losses[2], "]",
          " | gs=", cfg.grid_stride, " sth=", cfg.surf_thresh, " dc=", cfg.double_check_band,
          " ob=", cfg.occ_bias, " cmin=", cfg.carrier_min, " scut=", cfg.stat_cut,
          " sbeta=", cfg.stat_beta, " bcut=", cfg.bot_cut);
}

fn main() {
    let t_start = clock();
    let ctx, ok_gpu = gfork_gfx::open_vulkan_or_best();
    assert(ok_gpu && gpu::backend(ctx) != gpu::Backend.CpuEmu);
    defer gpu::close(ctx);
    let bdl = gpu_bundle(render_gpu::k_render_arena);
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_render_arena");
    defer gpu::unload(kern);
    assert(kok);

    let ad_bank, ok_ad = p3_ml::build_ad_bank_shared();
    defer shared_release<u8>(ad_bank);
    assert(ok_ad);

    print("=== VISUAL-VOPR MF-MOBO STAGE 0: CAPTURING CONSECUTIVE 30-FPS GPU FRAMEBANKS (270p Lo + 540p Hi) ===");
    var bank_lo = FrameBank {};
    capture_bank(ctx, kern, 480, 270, 15, 1, bank_lo);
    var bank_hi = FrameBank {};
    capture_bank(ctx, kern, 960, 540, 30, 1, bank_hi);
    print("CAPTURED_BANKS lo=480x270x", bank_lo.nf, " hi=960x540x", bank_hi.nf, " in ", clock() - t_start, "s");

    var p3_lo = p3_ml::P3StreamEngine {}; p3_ml::engine_init(p3_lo, 480, 270);
    var p3_hi = p3_ml::P3StreamEngine {}; p3_ml::engine_init(p3_hi, 960, 540);
    var out_lo: u32[>..] = []; out_lo.resize(480 * 270, 0);
    var mat_lo: u8[>..]  = []; mat_lo.resize(480 * 270, 0);
    var out_hi: u32[>..] = []; out_hi.resize(960 * 540, 0);
    var mat_hi: u8[>..]  = []; mat_hi.resize(960 * 540, 0);

    // ---- BASELINE (Pass-2 Default) & INCUMBENT (Current Stitchless Default) on High-Fidelity ----
    var fl_inc: f64[>..] = []; fl_inc.resize(bank_hi.nf, 0.0);
    var fl_win: f64[>..] = []; fl_win.resize(bank_hi.nf, 0.0);
    let base_cfg = p3_ml::default_pass2_cfg();
    let base_hi = eval_cfg_on_bank(bank_hi, base_cfg, ad_bank, p3_hi, out_hi[..], mat_hi[..], fl_win[0..0]);
    let inc_cfg = p3_ml::P3TuneConfig {};
    let inc_hi = eval_cfg_on_bank(bank_hi, inc_cfg, ad_bank, p3_hi, out_hi[..], mat_hi[..], fl_inc[..]);
    print("=== BASELINE & INCUMBENT (960x540 Consecutive 30-FPS 3-Scene Hi-Fid) ===");
    print_cfg_row("BASELINE_HI", base_cfg, base_hi);
    print_cfg_row("INCUMBENT_HI", inc_cfg, inc_hi);

    // ---- MF-MOBO STAGE 1: Low-Fidelity Sobol(12) + TuRBO qLogNParEGO(28) = 40 Evals ----
    let n_init: i64 = 12;
    let n_bo:   i64 = 28;
    let n_lo:   i64 = n_init + n_bo;
    var xs_lo: f64[>..] = []; xs_lo.resize(n_lo * DIM, 0.0);
    var y0_lo: f64[>..] = []; y0_lo.resize(n_lo, 0.0);
    var y1_lo: f64[>..] = []; y1_lo.resize(n_lo, 0.0);
    var sc_lo: f64[>..] = []; sc_lo.resize(n_lo, 0.0);
    var tr = gfork_opt::TurboRegion {};
    gfork_opt::turbo_init(tr, DIM);
    var gp = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp, DIM, 0, 128);

    // Stability-priority scalarization: w_stab = 0.85, w_budget = 0.15 ("less FPS is fine!")
    let w_knee: f64[2] = [0.85, 0.15];
    var x_cur:   f64[8] = [0.0; 8];
    var ys_pair: f64[2] = [0.0, 0.0];
    var w_step:  f64[2] = [0.85, 0.15];

    print("=== MF-MOBO STAGE 1: LOW-FIDELITY SOBOL(12) + TuRBO qLogNParEGO(28) ===");
    for it in 0..n_lo {
        if it < n_init {
            gfork_opt::sobol_point((it + 1) as! u32, DIM, 0x90953, x_cur[..]);
        } else {
            // Perceptual-priority Dirichlet/Sobol weights concentrated in w_perc in [0.60, 0.88]!
            var u_w: f64[1] = [0.0];
            gfork_opt::sobol_point((it + 101) as! u32, 1, 0xBEEF, u_w[..]);
            w_step[0] = 0.60 + 0.28 * u_w[0];
            w_step[1] = 1.0 - w_step[0];
            // Re-scalarize observed Lo-Fid points under this step's qLogNParEGO weights & fit ARD Matern-5/2 GP!
            var best_s = 1e30;
            for j in 0..it {
                ys_pair[0] = y0_lo[j]; ys_pair[1] = y1_lo[j];
                let sj = gfork_opt::nparego_scalarize(ys_pair[..], w_step[..], 0.05);
                sc_lo[j] = sj;
                if sj < best_s { best_s = sj; }
            }
            let _ = gfork_opt::gp_fit(gp, xs_lo[0..(it * DIM)], sc_lo[0..it], it, 12);
            let _ = gfork_opt::gp_propose_qlogei(gp, tr, best_s, (it * 7919 + 17) as! u32, 192, x_cur[..]);
        }
        let cfg = decode_cfg(x_cur[..]);
        let m = eval_cfg_on_bank(bank_lo, cfg, ad_bank, p3_lo, out_lo[..], mat_lo[..], fl_win[0..0]);
        for d in 0..DIM { xs_lo[it * DIM + d] = x_cur[d]; }
        y0_lo[it] = m.j_perc;
        y1_lo[it] = m.j_perf;
        ys_pair[0] = m.j_perc; ys_pair[1] = m.j_perf;
        let s_knee = gfork_opt::nparego_scalarize(ys_pair[..], w_knee[..], 0.05);
        gfork_opt::turbo_update(tr, x_cur[..], s_knee);
    }
    let hv_lo = gfork_opt::pareto_hv_2d(y0_lo[..], y1_lo[..], 3.5, 2.0);
    print("LO_FID_DONE evals=", n_lo, " hv_2d=", hv_lo, " tr_restarts=", tr.restarts, " elapsed=", clock() - t_start, "s");

    // ---- MF-MOBO STAGE 2: Select Top 12 Diverse Pareto / Knee Candidates -> Promote to FULL 960x540 Hi-Fid! ----
    var chosen:   bool[40] = [false; 40];
    var prom_idx: i64[>..] = [];
    // Pick best across 12 perceptual-vs-FPS weight slices (covering Speed-First to Ultra-Perceptual!)
    let w_grid: f64[12] = [0.95, 0.90, 0.85, 0.80, 0.78, 0.75, 0.72, 0.68, 0.62, 0.50, 0.35, 0.20];
    for wi in 0..12 {
        w_step[0] = w_grid[wi]; w_step[1] = 1.0 - w_grid[wi];
        var best_i: i64 = -1; var best_v = 1e30;
        for j in 0..n_lo {
            if chosen[j] { continue; }
            ys_pair[0] = y0_lo[j]; ys_pair[1] = y1_lo[j];
            let v = gfork_opt::nparego_scalarize(ys_pair[..], w_step[..], 0.05);
            if v < best_v { best_v = v; best_i = j; }
        }
        if best_i >= 0 {
            chosen[best_i] = true;
            prom_idx.push(best_i);
        }
    }

    let n_prom = prom_idx.len;
    var lo_cal:     f64[>..]                 = [];
    var hi_cal:     f64[>..]                 = [];
    var y0_hi:      f64[>..]                 = [];
    var y1_hi:      f64[>..]                 = [];
    var hi_metrics: EvalMetrics[>..]         = [];
    var hi_cfgs:    p3_ml::P3TuneConfig[>..] = [];

    print("=== MF-MOBO STAGE 2: HIGH-FIDELITY (960x540) PROMOTION & ProxyGate CALIBRATION ===");
    for pi in 0..n_prom {
        let idx = prom_idx[pi];
        let cfg = decode_cfg(xs_lo[(idx * DIM)..((idx + 1) * DIM)]);
        let m = eval_cfg_on_bank(bank_hi, cfg, ad_bank, p3_hi, out_hi[..], mat_hi[..], fl_win[0..0]);
        hi_cfgs.push(cfg);
        hi_metrics.push(m);
        y0_hi.push(m.j_perc);
        y1_hi.push(m.j_perf);
        ys_pair[0] = y0_lo[idx]; ys_pair[1] = y1_lo[idx];
        lo_cal.push(gfork_opt::nparego_scalarize(ys_pair[..], w_knee[..], 0.05));
        ys_pair[0] = m.j_perc; ys_pair[1] = m.j_perf;
        hi_cal.push(gfork_opt::nparego_scalarize(ys_pair[..], w_knee[..], 0.05));
        print_cfg_row(str("HI_CAND_", pi)[..], cfg, m);
    }

    // Mandatory Spearman >= 0.6 Lying-Proxy Circuit Breaker (`gfork_opt::ProxyGate`)!
    var pg = gfork_opt::ProxyGate {};
    let pg_ok, rho, worst_err = gfork_opt::proxy_gate_check_calibration(pg, lo_cal[..], hi_cal[..], 0.60);
    print("PROXY_GATE_RESULT ok=", pg_ok, " spearman_rho=", rho, " worst_rel_err=", worst_err, " tripped=", pg.disabled);

    // If ProxyGate tripped (Spearman < 0.6), automatically run 6 direct Hi-Fid qLogNParEGO recovery evals!
    if !pg_ok {
        print("PROXY_GATE_TRIPPED -> Running 6 direct 960x540 Hi-Fid qLogNParEGO recovery evals!");
        var xs_hi_d: f64[>..] = [];
        var sc_hi_d: f64[>..] = [];
        var tr_hi = gfork_opt::TurboRegion {};
        gfork_opt::turbo_init(tr_hi, DIM);
        for pi in 0..n_prom {
            let idx = prom_idx[pi];
            for d in 0..DIM { xs_hi_d.push(xs_lo[idx * DIM + d]); }
            sc_hi_d.push(hi_cal[pi]);
            gfork_opt::turbo_update(tr_hi, xs_lo[(idx * DIM)..((idx + 1) * DIM)], hi_cal[pi]);
        }
        var gp_hi = gfork_opt::GpModel {};
        gfork_opt::gp_init(gp_hi, DIM, 0, 64);
        for ri in 0..6 {
            let cur_n = sc_hi_d.len;
            var best_s = 1e30;
            for k in 0..cur_n { if sc_hi_d[k] < best_s { best_s = sc_hi_d[k]; } }
            let _ = gfork_opt::gp_fit(gp_hi, xs_hi_d[..], sc_hi_d[..], cur_n, 14);
            let _ = gfork_opt::gp_propose_qlogei(gp_hi, tr_hi, best_s, (ri * 4211 + 99) as! u32, 192, x_cur[..]);
            let cfg = decode_cfg(x_cur[..]);
            let m = eval_cfg_on_bank(bank_hi, cfg, ad_bank, p3_hi, out_hi[..], mat_hi[..], fl_win[0..0]);
            for d in 0..DIM { xs_hi_d.push(x_cur[d]); }
            ys_pair[0] = m.j_perc; ys_pair[1] = m.j_perf;
            let sv = gfork_opt::nparego_scalarize(ys_pair[..], w_knee[..], 0.05);
            sc_hi_d.push(sv);
            gfork_opt::turbo_update(tr_hi, x_cur[..], sv);
            hi_cfgs.push(cfg);
            hi_metrics.push(m);
            y0_hi.push(m.j_perc);
            y1_hi.push(m.j_perf);
            print_cfg_row(str("HI_REC_", ri)[..], cfg, m);
        }
    }

    // ---- STAGE 2B: `54B-META-TUNER` (`MetaMoboTuner` + `DroHedge` + Antithetic `SepCmaEs` across 3 Scene Slices!) ----
    print("=== MF-MOBO STAGE 2B: 54B-META-TUNER (DroHedge 3-Scene Slices + Antithetic SepCmaEs) ===");
    var mt = gfork_opt::MetaMoboTuner {};
    var es = gfork_opt::SepCmaEs {};
    let meta_pop: i64 = 6;
    gfork_opt::meta_mobo_init(mt, es, DIM, 3, meta_pop, 0.85, 90954);
    var m_xs: f64[>..] = []; m_xs.resize(meta_pop * DIM, 0.5);
    var m_zs: f64[>..] = []; m_zs.resize(meta_pop * DIM, 0.0);
    var m_sl: f64[>..] = []; m_sl.resize(meta_pop * 3, 10.0);
    var m_cn: f64[>..] = []; m_cn.resize(meta_pop, 1.0);
    for gen in 0..2 {
        gfork_opt::meta_mobo_ask(es, m_xs[..], m_zs[..]);
        for ci in 0..meta_pop {
            let cfg = decode_cfg(m_xs[(ci * DIM)..((ci + 1) * DIM)]);
            let m = eval_cfg_on_bank(bank_hi, cfg, ad_bank, p3_hi, out_hi[..], mat_hi[..], fl_win[0..0]);
            for s in 0..3 { m_sl[ci * 3 + s] = m.slice_losses[s]; }
            m_cn[ci] = clamp(m.j_perf, 0.0, 1.0);
            hi_cfgs.push(cfg);
            hi_metrics.push(m);
            y0_hi.push(m.j_perc);
            y1_hi.push(m.j_perf);
            print_cfg_row(str("META_G", gen, "_", ci)[..], cfg, m);
        }
        let imp = gfork_opt::meta_mobo_tell(mt, es, m_xs[..], m_zs[..], m_sl[..], m_cn[..]);
        print("META_GEN_", gen, " improved=", imp, " dro_w=[", mt.dro.weights[0], ",", mt.dro.weights[1], ",", mt.dro.weights[2], "] best_y=", mt.best_y);
    }

    // ---- STAGE 3: Exact 2D Hypervolume (`pareto_hv_2d`) & Non-Dominated Pareto Front Summary ----
    let base_y0: f64[1] = [base_hi.j_perc];
    let base_y1: f64[1] = [base_hi.j_perf];
    let hv_base = gfork_opt::pareto_hv_2d(base_y0[..], base_y1[..], 3.5, 2.0);
    let hv_mobo = gfork_opt::pareto_hv_2d(y0_hi[..], y1_hi[..], 3.5, 2.0);
    let hv_lift_pct = (hv_mobo - hv_base) * 100.0 / max(1e-9, hv_base);
    print("=== VISUAL-VOPR MF-MOBO PARETO FRONTIER SUMMARY (Ref = (3.5, 2.0)) ===");
    print("HYPERVOLUME_2D baseline=", hv_base, " mf_mobo=", hv_mobo, " lift=", hv_lift_pct, "% total_sec=", clock() - t_start);

    // Find best Stability-Priority Knee (w_stab = 0.85, w_budget = 0.15) AND print all Non-Dominated Pareto Points!
    var best_k: i64 = 0; var best_kv = 1e30;
    let nh = hi_metrics.len;
    for i in 0..nh {
        var dom = false;
        for j in 0..nh {
            if j == i { continue; }
            if y0_hi[j] <= y0_hi[i] && y1_hi[j] <= y1_hi[i] && (y0_hi[j] < y0_hi[i] || y1_hi[j] < y1_hi[i]) {
                dom = true; break;
            }
        }
        if !dom {
            print_cfg_row(str("PARETO_ND_", i)[..], hi_cfgs[i], hi_metrics[i]);
        }
        ys_pair[0] = y0_hi[i]; ys_pair[1] = y1_hi[i];
        let kv = gfork_opt::nparego_scalarize(ys_pair[..], w_knee[..], 0.05);
        if kv < best_kv { best_kv = kv; best_k = i; }
    }
    print("=== RECOMMENDED STABILITY-KNEE WINNER (w_stab=0.85, w_budget=0.15) ===");
    print_cfg_row("WINNER_KNEE", hi_cfgs[best_k], hi_metrics[best_k]);

    // ---- STAGE 4: Mandatory `54B-META-TUNER` `MagSaviTest` Paired Certification Gate vs Incumbent! ----
    let win_m = eval_cfg_on_bank(bank_hi, hi_cfgs[best_k], ad_bank, p3_hi, out_hi[..], mat_hi[..], fl_win[..]);
    var savi = gfork_opt::mag_savi_init(0.05);
    for fi in 0..bank_hi.nf {
        let _ = gfork_opt::mag_savi_update(savi, fl_win[fi], fl_inc[fi], 2.0);
    }
    let no_slice_reg = win_m.slice_losses[0] <= inc_hi.slice_losses[0] + 0.04
                    && win_m.slice_losses[1] <= inc_hi.slice_losses[1] + 0.04
                    && win_m.slice_losses[2] <= inc_hi.slice_losses[2] + 0.04;
    let promote = savi.rejected && no_slice_reg;
    print("MAG_SAVI_CERT wealth=", gfork_opt::mag_savi_wealth(savi), " rejected=", savi.rejected,
          " no_slice_reg=", no_slice_reg, " PROMOTE=", promote);
}
