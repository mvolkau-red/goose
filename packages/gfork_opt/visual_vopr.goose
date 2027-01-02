// General-Purpose Visual-VOPR, Panoptic/Boundary/Geometric & Perceptual Invariant Engine
// (`packages/gfork_opt/visual_vopr.goose` — 0 C++, 0 stdlib bloat, 100% pure Goose).
//
// Fuses:
//   1. Perceptual Color Science (Polarity-Aware APCA-W3 `Lc`)
//   2. Topological & Boundary Segmentation Oracles (Panoptic Quality `PQ = SQ * RQ`, 1:1 Anti-Spanning Purity,
//      2-px Inner Boundary Completeness, Distant/Small-Instance Recall Floor, FG Occluder Bleed)
//   3. Reference-Free & GT-Backed Projective Geometry Checks (CW Convexity, All-4-Corner Homography Jacobian
//      & Perspective Skew Ratio, Corner/UV Reprojection Error, Triangle Collapse)
//   4. Frame-to-Frame Temporal Stability Tracker (Non-Rigid Corner Acceleration / Reversal Jitter,
//      Edge-Angle Rotational Wobble, & Diagonal Span Breathing/Undulation)
//   5. Local Occlusion-Boundary Rim Bleed + Deterministic Replay Digest (`VDEF_EDGE_BLEED`, `VDEF_REPLAY_DRIFT`)
//   6. Structured Root-Cause Blame & Actionable Fix-Guidance (`VisualFinding` + `visual_fix_guidance`)
//   7. Compact <= 4 KiB Agentic JSON Packet (`gfork.visual_vopr.v1`) & 20-Mutant Pure-CPU Self-Test
//
// Usable across 3D games, `#gpu::kernel` shaders, real-time CV/AR overlays, and 2D/Web/WASM UIs!
namespace gfork_opt;

import std, math;

// ============================================================================
// 1. Perceptual Color Science Core (OKLab/OKLCH, Polarity-Aware APCA-W3 Lc, Machado 2009 CVD)
// ============================================================================
struct VisOkLab {
    l: f64 = 0.0,
    a: f64 = 0.0,
    b: f64 = 0.0,
}

pure fn vis_srgb_to_lin(c: f64) -> f64 {
    let x = clamp(c, 0.0, 1.0);
    if x <= 0.04045 { return x / 12.92; }
    let t = (x + 0.055) / 1.055;
    return exp(log(max(t, 1e-12)) * 2.4);
}

pure fn vis_lin_to_srgb(c: f64) -> f64 {
    let x = clamp(c, 0.0, 1.0);
    if x <= 0.0031308 { return x * 12.92; }
    return clamp(1.055 * exp(log(max(x, 1e-9)) * 0.4166666667) - 0.055, 0.0, 1.0);
}

pure fn vis_cbrt(x: f64) -> f64 {
    if x <= 1e-12 { return 0.0; }
    return exp(log(x) * 0.3333333333333333);
}

pure fn vis_rgb_to_oklab(r: f64, g: f64, b: f64) -> VisOkLab {
    let lr = vis_srgb_to_lin(r);
    let lg = vis_srgb_to_lin(g);
    let lb = vis_srgb_to_lin(b);
    let l_ = vis_cbrt(0.4122214708 * lr + 0.5363325363 * lg + 0.0514459929 * lb);
    let m_ = vis_cbrt(0.2119034982 * lr + 0.6806995451 * lg + 0.1073969566 * lb);
    let s_ = vis_cbrt(0.0883024619 * lr + 0.2817188376 * lg + 0.6299787005 * lb);
    return VisOkLab {
        l: 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
        a: 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
        b: 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_,
    };
}

pure fn vis_apca_y(r: f64, g: f64, b: f64) -> f64 {
    let y = 0.2126729 * vis_srgb_to_lin(r) + 0.7151522 * vis_srgb_to_lin(g) + 0.0721750 * vis_srgb_to_lin(b);
    if y <= 0.022 { return y + exp(log(max(0.022 - y, 1e-12)) * 1.414); }
    return y;
}

pure fn vis_apca_lc(fg_r: f64, fg_g: f64, fg_b: f64, bg_r: f64, bg_g: f64, bg_b: f64) -> f64 {
    let yt = vis_apca_y(fg_r, fg_g, fg_b);
    let yb = vis_apca_y(bg_r, bg_g, bg_b);
    if abs(yb - yt) < 0.0005 { return 0.0; }
    if yb > yt {
        let sapc = (exp(log(max(yb, 1e-9)) * 0.56) - exp(log(max(yt, 1e-9)) * 0.57)) * 1.14;
        if sapc < 0.1 { return 0.0; }
        return (sapc - 0.027) * 100.0;
    } else {
        let sapc = (exp(log(max(yb, 1e-9)) * 0.65) - exp(log(max(yt, 1e-9)) * 0.62)) * 1.14;
        if sapc > -0.1 { return 0.0; }
        return (sapc + 0.027) * 100.0;
    }
}

pure fn vis_machado_deuteranopia_de(r1: f64, g1: f64, b1: f64, r2: f64, g2: f64, b2: f64) -> f64 {
    let lr1 = vis_srgb_to_lin(r1); let lg1 = vis_srgb_to_lin(g1); let lb1 = vis_srgb_to_lin(b1);
    let lr2 = vis_srgb_to_lin(r2); let lg2 = vis_srgb_to_lin(g2); let lb2 = vis_srgb_to_lin(b2);
    let o1 = vis_rgb_to_oklab(
        vis_lin_to_srgb(0.367322 * lr1 + 0.860646 * lg1 - 0.227968 * lb1),
        vis_lin_to_srgb(0.280085 * lr1 + 0.672501 * lg1 + 0.047413 * lb1),
        vis_lin_to_srgb(-0.011820 * lr1 + 0.042940 * lg1 + 0.968881 * lb1));
    let o2 = vis_rgb_to_oklab(
        vis_lin_to_srgb(0.367322 * lr2 + 0.860646 * lg2 - 0.227968 * lb2),
        vis_lin_to_srgb(0.280085 * lr2 + 0.672501 * lg2 + 0.047413 * lb2),
        vis_lin_to_srgb(-0.011820 * lr2 + 0.042940 * lg2 + 0.968881 * lb2));
    let dl = o1.l - o2.l; let da = o1.a - o2.a; let db = o1.b - o2.b;
    return sqrt(dl * dl + da * da + db * db);
}

// ============================================================================
// 2. Domain-Agnostic Visual Defect Taxonomy & Actionable Fix Guidance
// ============================================================================
const VDEF_NONE:         i64 = 0;
const VDEF_INST_UNDER:   i64 = 1;  // I1: Single visible instance under-covered / partially cut
const VDEF_SPAN_MERGE:   i64 = 2;  // I2: Single predicted slot spans across 2+ distinct instances!
const VDEF_FRAG_SPLIT:   i64 = 3;  // I2b: Single instance fractured across multiple slots
const VDEF_EDGE_SLICE:   i64 = 4;  // I3: Inner boundary/rim eroded or diagonally sliced
const VDEF_QUAD_TWIST:   i64 = 5;  // I4/I5: Non-convex/twisted quad or negative homography Jacobian
const VDEF_FAR_MISS:     i64 = 6;  // I6: Visible small/distant instance completely missed (<5% cov)
const VDEF_FG_BLEED:     i64 = 7;  // FG occluder pixels illegally overwritten by overlay
const VDEF_PERCEPT:      i64 = 8;  // I7: APCA contrast glare/collapse, CVD clash, or bg clutter
const VDEF_REPROJ_ERR:   i64 = 9;  // I8: Corner/UV reprojection error, triangle collapse, or perspective skew
const VDEF_TEMP_JITTER:  i64 = 10; // I9: Frame-to-frame corner shaking, edge wobble, or span undulation
const VDEF_EDGE_BLEED:   i64 = 11; // I10: Local occlusion-boundary rim bleed (FG pixels within 2px of ad edge)
const VDEF_REPLAY_DRIFT:  i64 = 12; // I11: Non-deterministic replay digest mismatch across identical runs
const VDEF_ALIAS_BAND:    i64 = 13; // I12: High-frequency Nyquist spectral aliasing inversion (`db[0] - db[1] > max_alias_db`)
const VDEF_CARRIER_SPILL: i64 = 14; // I13: Residual unreplaced carrier-chroma halo/sliver on 2-px ad perimeter

pure fn visual_defect_name(code: i64) -> const u8[:] {
    if code == VDEF_INST_UNDER    { return "INST_UNDERCOV(I1)"; }
    if code == VDEF_SPAN_MERGE    { return "SPAN_MERGE(I2)"; }
    if code == VDEF_FRAG_SPLIT    { return "FRAG_SPLIT(I2b)"; }
    if code == VDEF_EDGE_SLICE    { return "EDGE_SLICE(I3)"; }
    if code == VDEF_QUAD_TWIST    { return "QUAD_TWIST(I4/I5)"; }
    if code == VDEF_FAR_MISS      { return "FAR_MISS(I6)"; }
    if code == VDEF_FG_BLEED      { return "FG_BLEED"; }
    if code == VDEF_PERCEPT       { return "PERCEPT_POLISH(I7)"; }
    if code == VDEF_REPROJ_ERR    { return "REPROJ_SKEW(I8)"; }
    if code == VDEF_TEMP_JITTER   { return "TEMP_JITTER(I9)"; }
    if code == VDEF_EDGE_BLEED    { return "EDGE_BLEED(I10)"; }
    if code == VDEF_REPLAY_DRIFT  { return "REPLAY_DRIFT(I11)"; }
    if code == VDEF_ALIAS_BAND    { return "SPECTRAL_ALIAS(I12)"; }
    if code == VDEF_CARRIER_SPILL { return "CARRIER_SPILL(I13)"; }
    return "NONE";
}

pure fn visual_fix_guidance(code: i64) -> const u8[:] {
    if code == VDEF_INST_UNDER {
        return "Align lighting/fog pre-screen parity between coarse discovery and region growth; inspect oblique boundary corners or occlusion bias.";
    }
    if code == VDEF_SPAN_MERGE {
        return "Tighten gradient-barrier region-growth midpoint check; enforce valley splitter on adjacent targets; replace loose AABB merge with tight hull check.";
    }
    if code == VDEF_FRAG_SPLIT {
        return "Align region-growth bridge predicate with discovery acceptance (warm-light/fog parity) and anchor split fragments strictly inside tracked hull.";
    }
    if code == VDEF_EDGE_SLICE {
        return "Verify convex-hull winding (+y down -> cross2d>=0 pop), extend sub-pixel edge snap, and avoid indiscriminate FG dilation on crisp interior rims.";
    }
    if code == VDEF_QUAD_TWIST {
        return "Re-run polar-angle CW ordering + temporal corner matching against prev_q after every merge/snap; reject edge push if cross2d or det(J) flips sign.";
    }
    if code == VDEF_FAR_MISS {
        return "Lower distant min-area cutoff, raise slot capacity, align fog-invariant relative chromaticity pre-screen, and verify small/reflected ground-truth labels.";
    }
    if code == VDEF_FG_BLEED {
        return "Verify 0-frame lockstep (eliminate async lag), strengthen foreground exclusion/HNM on bleeding class, and preserve 1-px FG dilation on ambiguous borders.";
    }
    if code == VDEF_PERCEPT {
        return "Clamp worst-slot exterior-ring APCA contrast within polite ceiling, preserve figure-ground border separation, or damp bg clutter.";
    }
    if code == VDEF_REPROJ_ERR {
        return "Fit 4 supporting boundary lines (not inscribed hull vertex-dropping) to extrapolate occluded corners without triangular slicing or perspective warp skew.";
    }
    if code == VDEF_TEMP_JITTER {
        return "Replace discrete integer edge-push oscillation with sub-pixel boundary line fits and damped velocity-predicted corner filtering.";
    }
    if code == VDEF_EDGE_BLEED {
        return "Tighten 1-px occlusion-rim guard along FG/ad boundaries without diluting metrics over distant HUD/weapon pixels.";
    }
    if code == VDEF_REPLAY_DRIFT {
        return "Eliminate non-deterministic thread reduction order, uninitialized scratch state, or wall-clock-dependent decisions in the frame pipeline.";
    }
    if code == VDEF_ALIAS_BAND {
        return "Apply ray-cone pixel-footprint band-limiting and Toksvig normal-variance-to-roughness filtering to suppress Nyquist shimmer.";
    }
    if code == VDEF_CARRIER_SPILL {
        return "Eliminate glowing carrier-chroma rim halos/slivers via +0.5 pixel centers, carrier-gated UV pad, pure-carrier guard, and opponent chroma despill.";
    }
    return "All visual, topological, geometric, temporal, and perceptual invariants passed.";
}

struct VisualFinding {
    code:     i64    = 0,
    inst_id:  i64    = 0,
    slot_id:  i64    = 0,
    seed:     u64    = 0,
    frame:    i64    = 0,
    measured: f64    = 0.0,
    bound:    f64    = 0.0,
    bbox:     i64[4] = [0, 0, 0, 0], // x0, y0, x1, y1 of culprit region!
}

struct VisualThresholds {
    min_inst_cov:       f64 = 0.72,  // I1: per-instance coverage floor for visible instances (>= 120 px)
    min_small_cov:      f64 = 0.45,  // I6: distant/small instance coverage floor (24..119 px)
    min_purity:         f64 = 0.90,  // I2: single slot must belong >=90% to 1 instance (blocks spanning!)
    max_span_share:     f64 = 0.08,  // I2: secondary instance share inside 1 slot <= 8%
    min_cohesion:       f64 = 0.80,  // I2b: >=80% of an instance's hits must come from 1 slot
    min_edge_cov:        f64 = 0.58,  // I3: 2-px inner boundary completeness floor
    min_side_edge_cov:   f64 = 0.55,  // I3b: worst individual side (L/R/T/B) 1-px inner boundary completeness floor
    max_fg_bleed:        f64 = 0.05,  // % of global FG pixels overwritten (0.05%)
    max_fg_edge_bleed:   f64 = 2.50,  // I10: % of occlusion-boundary FG pixels (within 2px of ad) overwritten!
    max_ad_lc:           f64 = 72.0,  // I7: maximum polite ad contrast (dm-style cinema ceiling; no neon glare!)
    max_clutter:         f64 = 0.14,  // I7: background feature-congestion ceiling
    max_uv_roundtrip:    f64 = 0.015, // I8: max |H*q_k - uv_k| homography corner round-trip residual
    min_corner_sin:      f64 = 0.24,  // I8: sin(interior angle) >= 0.24 (~14..166 deg; catches triangle collapse!)
    max_persp_ratio:     f64 = 28.0,  // I8: max/min corner Jacobian det(J) ratio (catches extreme warp skew!)
    max_corner_err_px:   f64 = 8.0,   // I8: max corner reprojection error vs GT quad (px)
    max_uv_rms:          f64 = 0.085, // I8: max per-instance RMS UV reprojection error vs GT UV field
    max_temp_jitter_px:  f64 = 3.5,   // I9: max non-rigid 2nd-order corner acceleration / reversal jitter (px)
    max_ang_wobble_deg:  f64 = 5.5,   // I9: max 2nd-order edge-angle rotational wobble (deg)
    max_span_undul:      f64 = 0.06,  // I9: max 2nd-order diagonal-span breathing/undulation ratio
    max_alias_db:        f64 = 2.5,   // I12: max Nyquist octave-0 minus octave-1 spectral inversion (dB)
    max_perim_spill_pct: f64 = 8.0,   // I13: max % of 2-px ad perimeter pixels retaining raw carrier chroma spill
}

// Phase-invariant 4-octave dyadic Haar power + slope-band + 2x2 structure-tensor anisotropy spectrum (`0` FFT, `0` allocs!)
struct OctaveSpectrum {
    db:             f64[4] = [-90.0; 4], // Band 0 (2px) .. Band 3 (16px) total Haar detail energy in dB
    slope_db:       f64[4] = [-90.0; 4], // Band 0..3 directional slope-band energy (`lh^2 + hl^2`) in dB
    grain_coh:      f64    = 0.0,        // 2x2 structure-tensor anisotropy coherence `[0..1]` (0=isotropic, 1=aligned grain)
    alias_ratio_db: f64    = -30.0,      // `db[0] - db[1]` (> max_alias_db => Nyquist aliasing inversion!)
    tiles:          i64    = 0,
}

const VIS_MAX_INST: i64 = 16;
const VIS_MAX_SLOT: i64 = 16;
const VIS_MAX_FIND: i64 = 24;

struct VisualReport {
    // Panoptic Quality (`PQ = SQ * RQ`) + Per-Instance Topological Diagnostics
    pq:                  f64 = 0.0,
    sq:                  f64 = 0.0,
    rq:                  f64 = 0.0,
    tp_inst:             i64 = 0,
    fp_slot:             i64 = 0,
    fn_inst:             i64 = 0,
    vis_inst_cnt:        i64 = 0,
    min_inst_cov:        f64 = 1.0,
    min_slot_purity:     f64 = 1.0,
    max_span_share:      f64 = 0.0,
    min_edge_cov:        f64 = 1.0,
    min_side_edge_cov:   f64 = 1.0,
    far_misses:          i64 = 0,
    fg_bleed_pct:        f64 = 0.0,
    fg_edge_bleed_pct:   f64 = 0.0,
    max_perim_spill_pct: f64 = 0.0,
    // Projective Reprojection & Temporal Stability Diagnostics (`I8/I9`)
    max_corner_err_px:   f64 = 0.0,
    max_uv_rms:          f64 = 0.0,
    max_persp_ratio:     f64 = 1.0,
    max_temp_jitter_px:  f64 = 0.0,
    max_ang_wobble_deg:  f64 = 0.0,
    max_span_undul:      f64 = 0.0,
    // Deterministic Replay Digest (`I11`)
    replay_hash:         u64 = 0,
    // Exterior-Ring Perceptual Audit (APCA-W3, Clutter & Spectral Aliasing `I12`)
    ad_ext_apca:         f64 = 0.0,
    bg_clutter:          f64 = 0.0,
    alias_ratio_db:      f64 = -30.0,
    // Cached per-instance dominant slot & bbox from `audit_visual_frame` (fuses `audit_uv_field_reprojection` Pass 1!)
    inst_best_slot:      i64[VIS_MAX_INST] = [0; VIS_MAX_INST],
    inst_bbox:           i64[64]           = [0; 64],
    // Signed VOPR Robustness (`rho <= 0.0` => visual defect detected!)
    rho:                 f64 = 1.0,
    n_findings:          i64 = 0,
    findings:            VisualFinding[VIS_MAX_FIND] = [VisualFinding {}; VIS_MAX_FIND],
}

// Per-slot 3-frame `(t-2, t-1, t)` stack-only temporal history for jitter/undulation detection (0 heap allocs!).
struct VisualTemporalState {
    prev_qx:    f64[64] = [0.0; 64], // VIS_MAX_SLOT * 4
    prev_qy:    f64[64] = [0.0; 64],
    prev2_qx:   f64[64] = [0.0; 64],
    prev2_qy:   f64[64] = [0.0; 64],
    prev_ang:   f64[64] = [0.0; 64],
    prev2_ang:  f64[64] = [0.0; 64],
    prev_span:  f64[16] = [0.0; 16],
    prev2_span: f64[16] = [0.0; 16],
    last_frame: i64[16] = [-1000; 16],
    prev_gap:   i64[16] = [1; 16],
    streak:     i64[16] = [0; 16],
}

fn push_vis_finding(rep: VisualReport&, f: VisualFinding) {
    if rep.n_findings < VIS_MAX_FIND {
        rep.findings[rep.n_findings] = f;
        rep.n_findings += 1;
    }
}

pure fn vis_bgra_r(p: u32) -> f64 { return ((p >> 16) & 255) * (1.0 / 255.0); }
pure fn vis_bgra_g(p: u32) -> f64 { return ((p >> 8) & 255) * (1.0 / 255.0); }
pure fn vis_bgra_b(p: u32) -> f64 { return (p & 255) * (1.0 / 255.0); }

pure fn vis_homog_det_j(h: const f64[8]&, x: f64, y: f64) -> f64 {
    let wn = h[6] * x + h[7] * y + 1.0;
    if !is_finite(wn) || abs(wn) <= 1.0e-5 { return -1.0; }
    let num = (h[0] * h[4] - h[1] * h[3])
            + (h[1] * h[5] - h[2] * h[4]) * h[6]
            + (h[2] * h[3] - h[0] * h[5]) * h[7];
    let d = num / (wn * wn * wn);
    return if is_finite(d) { d } else { -1.0 };
}

pure fn vis_wrap_pi(a: f64) -> f64 {
    if !is_finite(a) { return 0.0; }
    let pi = 3.141592653589793;
    let tau = 6.283185307179586;
    return a - floor((a + pi) / tau) * tau;
}

pure fn vis_quad_bbox(qx: const f64[4]&, qy: const f64[4]&) -> i64[4] {
    for k in 0..4 {
        if !is_finite(qx[k]) || !is_finite(qy[k]) { return [0, 0, 0, 0]; }
    }
    var x0 = qx[0]; var x1 = qx[0]; var y0 = qy[0]; var y1 = qy[0];
    for k in 1..4 {
        if qx[k] < x0 { x0 = qx[k]; }
        if qx[k] > x1 { x1 = qx[k]; }
        if qy[k] < y0 { y0 = qy[k]; }
        if qy[k] > y1 { y1 = qy[k]; }
    }
    return [clamp(x0, -1e6, 1e6) as! i64, clamp(y0, -1e6, 1e6) as! i64,
            clamp(x1, -1e6, 1e6) as! i64, clamp(y1, -1e6, 1e6) as! i64];
}

// Reference-Free Projective Geometry & Skew Invariant Check (`I4/I5/I8`):
// Verifies strict CW convexity (`+y` down), interior angle floor (no triangle collapse!),
// homography corner UV round-trip, and all-4-corner Jacobian sign + perspective skew ratio!
fn audit_quad_geometry_th(slot_id: i64, seed: u64, frame: i64,
                          qx: const f64[4]&, qy: const f64[4]&,
                          h: const f64[8]&, th: const VisualThresholds&,
                          rep: VisualReport&) -> f64 {
    for i in 0..4 {
        if !is_finite(qx[i]) || !is_finite(qy[i]) {
            push_vis_finding(rep, VisualFinding {
                code: VDEF_QUAD_TWIST, slot_id: slot_id, seed: seed, frame: frame,
                measured: -1.0, bound: 0.0, bbox: [0, 0, 0, 0], ..
            });
            rep.rho = min(rep.rho, -0.5);
            return -0.5;
        }
    }
    for i in 0..8 {
        if !is_finite(h[i]) {
            push_vis_finding(rep, VisualFinding {
                code: VDEF_QUAD_TWIST, slot_id: slot_id, seed: seed, frame: frame,
                measured: -1.0, bound: 0.0, bbox: [0, 0, 0, 0], ..
            });
            rep.rho = min(rep.rho, -0.5);
            return -0.5;
        }
    }
    if !is_finite(th.min_corner_sin) || th.min_corner_sin < 0.0 ||
       !is_finite(th.max_persp_ratio) || th.max_persp_ratio < 1.0 ||
       !is_finite(th.max_uv_roundtrip) || th.max_uv_roundtrip < 0.0 {
        push_vis_finding(rep, VisualFinding {
            code: VDEF_REPROJ_ERR, slot_id: slot_id, seed: seed, frame: frame,
            measured: -1.0, bound: 0.0, bbox: [0, 0, 0, 0], ..
        });
        rep.rho = min(rep.rho, -1.0);
        return -1.0;
    }
    var min_r = 1.0;
    let bb = vis_quad_bbox(qx, qy);

    // 1. Strict CW convexity (`+y` down -> CW turn has cross2d > 0) + interior angle floor (catches triangle collapse!)
    var min_sin = 1.0;
    for i in 0..4 {
        let j = (i + 1) & 3;
        let k = (i + 2) & 3;
        let ux = qx[j] - qx[i]; let uy = qy[j] - qy[i];
        let vx = qx[k] - qx[j]; let vy = qy[k] - qy[j];
        let cr = ux * (qy[k] - qy[i]) - uy * (qx[k] - qx[i]);
        if !(cr > 1.0e-3) {
            min_r = min(min_r, -0.5);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_QUAD_TWIST, slot_id: slot_id, seed: seed, frame: frame,
                measured: if is_finite(cr) { cr } else { -1.0 }, bound: 0.0,
                bbox: bb, ..
            });
            break;
        }
        let lu = sqrt(ux * ux + uy * uy);
        let lv = sqrt(vx * vx + vy * vy);
        if lu > 1.0e-3 && lv > 1.0e-3 {
            let s_ang = cr / (lu * lv);
            if is_finite(s_ang) {
                if s_ang < min_sin { min_sin = s_ang; }
            } else {
                min_sin = 0.0;
            }
        } else {
            min_sin = 0.0;
        }
    }
    if min_r > 0.0 && min_sin < th.min_corner_sin {
        min_r = min(min_r, min_sin - th.min_corner_sin);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_REPROJ_ERR, slot_id: slot_id, seed: seed, frame: frame,
            measured: min_sin, bound: th.min_corner_sin, bbox: bb, ..
        });
    }

    // 2. All-4-Corner + Centroid Jacobian sign `det(J_uv) > 0` + perspective skew ratio `det_max / det_min`!
    let cx = 0.25 * (qx[0] + qx[1] + qx[2] + qx[3]);
    let cy = 0.25 * (qy[0] + qy[1] + qy[2] + qy[3]);
    let det_c = vis_homog_det_j(h, cx, cy);
    var det_min = det_c;
    var det_max = det_c;
    var bad_det = !(det_c > 0.0);
    for k in 0..4 {
        let dk = vis_homog_det_j(h, qx[k], qy[k]);
        if !(dk > 0.0) { bad_det = true; det_min = min(det_min, dk); }
        else {
            if dk < det_min { det_min = dk; }
            if dk > det_max { det_max = dk; }
        }
    }
    if bad_det {
        min_r = min(min_r, -0.5);
        let cxi = clamp(cx, -1e6, 1e6) as! i64;
        let cyi = clamp(cy, -1e6, 1e6) as! i64;
        push_vis_finding(rep, VisualFinding {
            code: VDEF_QUAD_TWIST, slot_id: slot_id, seed: seed, frame: frame,
            measured: if is_finite(det_min) { det_min } else { -1.0 }, bound: 0.0,
            bbox: [cxi - 8, cyi - 8, cxi + 8, cyi + 8], ..
        });
    } else if det_min > 0.0 {
        let raw_pr = det_max / det_min;
        let pratio = if is_finite(raw_pr) { min(1.0e6, raw_pr) } else { 1.0e6 };
        if pratio > rep.max_persp_ratio { rep.max_persp_ratio = pratio; }
        if pratio > th.max_persp_ratio {
            min_r = min(min_r, (th.max_persp_ratio - pratio) * 0.02);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_REPROJ_ERR, slot_id: slot_id, seed: seed, frame: frame,
                measured: pratio, bound: th.max_persp_ratio, bbox: bb, ..
            });
        }
    }

    // 3. Homography corner UV round-trip check (`H * q_k == (su[k], sv[k])`, catches stale/mismatched H!)
    let su: f64[4] = [0.0, 1.0, 1.0, 0.0];
    let sv: f64[4] = [0.0, 0.0, 1.0, 1.0];
    var max_rt: f64 = 0.0;
    for k in 0..4 {
        let wn = h[6] * qx[k] + h[7] * qy[k] + 1.0;
        if !is_finite(wn) || abs(wn) <= 1.0e-5 { max_rt = 1.0; break; }
        let u = (h[0] * qx[k] + h[1] * qy[k] + h[2]) / wn;
        let v = (h[3] * qx[k] + h[4] * qy[k] + h[5]) / wn;
        let e = sqrt((u - su[k]) * (u - su[k]) + (v - sv[k]) * (v - sv[k]));
        if !is_finite(e) { max_rt = 1.0; break; }
        if e > max_rt { max_rt = e; }
    }
    if max_rt > th.max_uv_roundtrip {
        min_r = min(min_r, th.max_uv_roundtrip - max_rt);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_REPROJ_ERR, slot_id: slot_id, seed: seed, frame: frame,
            measured: max_rt, bound: th.max_uv_roundtrip, bbox: bb, ..
        });
    }

    rep.rho = min(rep.rho, min_r);
    return min_r;
}

fn audit_quad_geometry(slot_id: i64, seed: u64, frame: i64,
                       qx: const f64[4]&, qy: const f64[4]&,
                       h: const f64[8]&, rep: VisualReport&) -> f64 {
    let th = VisualThresholds {};
    return audit_quad_geometry_th(slot_id, seed, frame, qx, qy, h, th, rep);
}

// GT-Backed 4-Corner Reprojection Error (`I8`): compares predicted quad `(qx, qy)` against ground-truth
// `(gt_qx, gt_qy)` (supporting direct and mirror-flipped horizontal correspondence, rejecting 90-deg flips/skew!).
fn audit_quad_reprojection(slot_id: i64, inst_id: i64, seed: u64, frame: i64,
                           qx: const f64[4]&, qy: const f64[4]&,
                           gt_qx: const f64[4]&, gt_qy: const f64[4]&,
                           allow_mirror_x: bool, th: const VisualThresholds&,
                           rep: VisualReport&) -> f64 {
    if !is_finite(th.max_corner_err_px) || th.max_corner_err_px < 0.0 {
        push_vis_finding(rep, VisualFinding {
            code: VDEF_REPROJ_ERR, inst_id: inst_id, slot_id: slot_id, seed: seed, frame: frame,
            measured: 999.0, bound: 0.0, bbox: [0, 0, 0, 0], ..
        });
        rep.rho = min(rep.rho, -1.0);
        return -1.0;
    }
    for k in 0..4 {
        if !is_finite(qx[k]) || !is_finite(qy[k]) || !is_finite(gt_qx[k]) || !is_finite(gt_qy[k]) {
            push_vis_finding(rep, VisualFinding {
                code: VDEF_REPROJ_ERR, inst_id: inst_id, slot_id: slot_id, seed: seed, frame: frame,
                measured: 999.0, bound: th.max_corner_err_px, bbox: [0, 0, 0, 0], ..
            });
            rep.rho = min(rep.rho, -1.0);
            return -1.0;
        }
    }
    var dir_max: f64 = 0.0;
    for k in 0..4 {
        let dx = qx[k] - gt_qx[k]; let dy = qy[k] - gt_qy[k];
        let d = sqrt(dx * dx + dy * dy);
        if d > dir_max { dir_max = d; }
    }
    var best_max = dir_max;
    if allow_mirror_x {
        let m_idx: i64[4] = [1, 0, 3, 2];
        var mir_max: f64 = 0.0;
        for k in 0..4 {
            let m = m_idx[k];
            let dx = qx[k] - gt_qx[m]; let dy = qy[k] - gt_qy[m];
            let d = sqrt(dx * dx + dy * dy);
            if d > mir_max { mir_max = d; }
        }
        if mir_max < best_max { best_max = mir_max; }
    }
    if best_max > rep.max_corner_err_px { rep.max_corner_err_px = best_max; }
    let margin = th.max_corner_err_px - best_max;
    if best_max > th.max_corner_err_px {
        rep.rho = min(rep.rho, margin * 0.05);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_REPROJ_ERR, inst_id: inst_id, slot_id: slot_id, seed: seed, frame: frame,
            measured: best_max, bound: th.max_corner_err_px, bbox: vis_quad_bbox(gt_qx, gt_qy), ..
        });
    }
    return margin;
}

// Per-Pixel Ground-Truth UV Field Homography Reprojection & Warp-Skew Audit (`I8`):
// Catches triangular slicing, corner collapse, 90-deg/vertical flips, & perspective warp skew directly on
// 3D G-buffer `(gt_u8, gt_v8)` across ALL visible pixels of each matched instance:
//   - On fully visible surfaces (`u_span >= 0.80 && v_span >= 0.78`), enforces exact direct/mirror-X UV match.
//   - On partially occluded surfaces (e.g., behind a pillar or mirror edge), fits axis-separable 1D maps
//     `u_pred = a_u * u_gt + b_u` (no `v_gt` shear!) & `v_pred = a_v * v_gt + b_v` (no `u_gt` shear, `a_v > 0`)
//     plus out-of-bounds slicing error — 0 false positives on solid-wall crops, 100% kill on warp skew/slicing!
fn audit_uv_field_reprojection(gt_inst: const u16[:], gt_u8: const u8[:], gt_v8: const u8[:],
                               pred_slot: const u16[:], fg_mask: const u8[:],
                               slot_h: const f64[:], slot_valid: const u8[:],
                               w: i64, h: i64, seed: u64, frame: i64,
                               th: const VisualThresholds&, rep: VisualReport&) -> f64 {
    if w < 8 || h < 8 || w > 65536 || h > 65536 ||
       !is_finite(th.max_uv_rms) || th.max_uv_rms < 0.0 ||
       gt_inst.len / w < h || gt_u8.len / w < h || gt_v8.len / w < h || pred_slot.len / w < h ||
       (fg_mask.len > 0 && fg_mask.len / w < h) ||
       slot_h.len < VIS_MAX_SLOT * 8 || slot_valid.len < VIS_MAX_SLOT {
        rep.rho = min(rep.rho, -1.0);
        return -1.0;
    }
    let has_fg = fg_mask.len / w >= h;

    // Reuse cached dominant slot & bbox from `audit_visual_frame` when available (skips redundant Pass-1 scan!);
    // fall back to Pass-1 `conf` scan only on standalone calls (`rep.vis_inst_cnt == 0`).
    var best_s: i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var ibx0: i64[VIS_MAX_INST] = [100000; VIS_MAX_INST];
    var iby0: i64[VIS_MAX_INST] = [100000; VIS_MAX_INST];
    var ibx1: i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var iby1: i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    if rep.vis_inst_cnt > 0 {
        for k in 1..VIS_MAX_INST {
            let bs = rep.inst_best_slot[k];
            if bs > 0 && bs < VIS_MAX_SLOT && slot_valid[bs] != 0 { best_s[k] = bs; }
            ibx0[k] = rep.inst_bbox[k * 4 + 0];
            iby0[k] = rep.inst_bbox[k * 4 + 1];
            ibx1[k] = rep.inst_bbox[k * 4 + 2];
            iby1[k] = rep.inst_bbox[k * 4 + 3];
        }
    } else {
        var conf: i64[256] = [0; 256];
        var gt_tot: i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
        var y1: i64 = 2;
        while y1 < h - 2 {
            let row = y1 * w;
            var x1: i64 = 2;
            while x1 < w - 2 {
                let i = row + x1;
                let fg: i64 = if has_fg { fg_mask[i] } else { 0 };
                if fg == 0 {
                    let raw_k: i64 = gt_inst[i];
                    if raw_k > 0 && raw_k < VIS_MAX_INST {
                        gt_tot[raw_k] += 1;
                        if x1 < ibx0[raw_k] { ibx0[raw_k] = x1; }
                        if y1 < iby0[raw_k] { iby0[raw_k] = y1; }
                        if x1 > ibx1[raw_k] { ibx1[raw_k] = x1; }
                        if y1 > iby1[raw_k] { iby1[raw_k] = y1; }
                        let raw_s: i64 = pred_slot[i];
                        if raw_s > 0 && raw_s < VIS_MAX_SLOT {
                            conf[raw_s * VIS_MAX_INST + raw_k] += 1;
                        }
                    }
                }
                x1 += 2;
            }
            y1 += 2;
        }
        for k in 1..VIS_MAX_INST {
            if gt_tot[k] * 4 < 120 { continue; }
            var bs: i64 = 0; var bi: i64 = 0;
            for s in 1..VIS_MAX_SLOT {
                let c = conf[s * VIS_MAX_INST + k];
                if c > bi { bi = c; bs = s; }
            }
            if bs > 0 && slot_valid[bs] != 0 { best_s[k] = bs; }
        }
    }

    // Single fused stride-2 pass: accumulate visible GT UV bounds + 1D separable regression moments + OOB slicing!
    var gu_min: f64[VIS_MAX_INST] = [2.0; VIS_MAX_INST];
    var gu_max: f64[VIS_MAX_INST] = [-1.0; VIS_MAX_INST];
    var gv_min: f64[VIS_MAX_INST] = [2.0; VIS_MAX_INST];
    var gv_max: f64[VIS_MAX_INST] = [-1.0; VIS_MAX_INST];
    let inv255 = 1.0 / 255.0;
    var s_gu:  f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_gu2: f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_pu:  f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_pu2: f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_gupu: f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_gv:  f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_gv2: f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_pv:  f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_pv2: f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var s_gvpv: f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var err_u_dir:  f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var err_u_mir:  f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var err_v_dir:  f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var bdr_u_sq:   f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var bdr_u_cnt:  i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var oob_sq:     f64[VIS_MAX_INST] = [0.0; VIS_MAX_INST];
    var cnt_k:      i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var y: i64 = 2;
    while y < h - 2 {
        let row = y * w;
        var x: i64 = 2;
        while x < w - 2 {
            let i = row + x;
            let fg: i64 = if has_fg { fg_mask[i] } else { 0 };
            if fg == 0 {
                let k: i64 = gt_inst[i];
                if k > 0 && k < VIS_MAX_INST && best_s[k] > 0 {
                    let s = best_s[k];
                    let hb = s * 8;
                    let xf: f64 = x; let yf: f64 = y;
                    let wn = slot_h[hb + 6] * xf + slot_h[hb + 7] * yf + 1.0;
                    let gu = gt_u8[i] * inv255;
                    let gv = gt_v8[i] * inv255;
                    if gu < gu_min[k] { gu_min[k] = gu; }
                    if gu > gu_max[k] { gu_max[k] = gu; }
                    if gv < gv_min[k] { gv_min[k] = gv; }
                    if gv > gv_max[k] { gv_max[k] = gv; }
                    var pu: f64 = 2.0; var pv: f64 = 2.0;
                    if abs(wn) > 1.0e-5 {
                        let iw = 1.0 / wn;
                        let up = (slot_h[hb + 0] * xf + slot_h[hb + 1] * yf + slot_h[hb + 2]) * iw;
                        let vp = (slot_h[hb + 3] * xf + slot_h[hb + 4] * yf + slot_h[hb + 5]) * iw;
                        if is_finite(up) && is_finite(vp) {
                            pu = clamp(up, -1.5, 2.5);
                            pv = clamp(vp, -1.5, 2.5);
                        }
                    }
                    s_gu[k] += gu; s_gu2[k] += gu * gu; s_pu[k] += pu; s_pu2[k] += pu * pu; s_gupu[k] += gu * pu;
                    s_gv[k] += gv; s_gv2[k] += gv * gv; s_pv[k] += pv; s_pv2[k] += pv * pv; s_gvpv[k] += gv * pv;
                    let du = pu - gu; let dum = pu - (1.0 - gu); let dv = pv - gv;
                    err_u_dir[k] += du * du;
                    err_u_mir[k] += dum * dum;
                    err_v_dir[k] += dv * dv;
                    // Visible-bezel UV anchor (`I8b`): catches pillar-occluded left/right edge lag even when `u_span < 0.80`!
                    if gu <= 0.06 || gu >= 0.94 {
                        let bd = min(abs(du), abs(dum));
                        bdr_u_sq[k] += bd * bd;
                        bdr_u_cnt[k] += 1;
                    }
                    let ou = if pu < -0.04 { -0.04 - pu } else if pu > 1.04 { pu - 1.04 } else { 0.0 };
                    let ov = if pv < -0.04 { -0.04 - pv } else if pv > 1.04 { pv - 1.04 } else { 0.0 };
                    oob_sq[k] += ou * ou + ov * ov;
                    cnt_k[k] += 1;
                }
            }
            x += 2;
        }
        y += 2;
    }

    var min_r = 1.0;
    for k in 1..VIS_MAX_INST {
        if cnt_k[k] < 30 { continue; }
        let nf: f64 = cnt_k[k];
        // Axis-separable 1D linear fit: residual catches ALL perspective shear/skew/triangle-warp!
        let d_u = nf * s_gu2[k] - s_gu[k] * s_gu[k];
        let d_v = nf * s_gv2[k] - s_gv[k] * s_gv[k];
        let a_u = if d_u > 1.0e-5 { (nf * s_gupu[k] - s_gu[k] * s_pu[k]) / d_u } else { 0.0 };
        let b_u = (s_pu[k] - a_u * s_gu[k]) / nf;
        let a_v = if d_v > 1.0e-5 { (nf * s_gvpv[k] - s_gv[k] * s_pv[k]) / d_v } else { 0.0 };
        let b_v = (s_pv[k] - a_v * s_gv[k]) / nf;
        let rss_u = max(0.0, s_pu2[k] + a_u * a_u * s_gu2[k] + nf * b_u * b_u
                           - 2.0 * a_u * s_gupu[k] - 2.0 * b_u * s_pu[k] + 2.0 * a_u * b_u * s_gu[k]);
        let rss_v = max(0.0, s_pv2[k] + a_v * a_v * s_gv2[k] + nf * b_v * b_v
                           - 2.0 * a_v * s_gvpv[k] - 2.0 * b_v * s_pv[k] + 2.0 * a_v * b_v * s_gv[k]);
        var rms = sqrt((rss_u + rss_v + oob_sq[k]) / (nf * 2.0));
        // Reject 90-degree rotation or vertical flip (`a_v <= 0.35` or `|a_u| <= 0.35`)
        if abs(a_u) < 0.35 || a_v < 0.35 { rms = max(rms, 0.50); }
        // `I8b` Decoupled U/V Direct Match + Visible-Bezel Anchor (2D-RMS scale-consistent; catches pillar-occluded lag!):
        let full_u = (gu_max[k] - gu_min[k]) >= 0.80;
        let full_v = (gv_max[k] - gv_min[k]) >= 0.78;
        if full_u && full_v {
            let full_rms = min(sqrt((err_u_dir[k] + err_v_dir[k]) / (nf * 2.0)),
                               sqrt((err_u_mir[k] + err_v_dir[k]) / (nf * 2.0)));
            rms = max(rms, max(0.0, full_rms - 0.04));
        } else {
            if full_v {
                rms = max(rms, max(0.0, sqrt(err_v_dir[k] / (nf * 2.0)) - 0.04));
            }
            if full_u {
                let u_full = min(sqrt(err_u_dir[k] / (nf * 2.0)), sqrt(err_u_mir[k] / (nf * 2.0)));
                rms = max(rms, max(0.0, u_full - 0.04));
            } else if bdr_u_cnt[k] >= 8 {
                // Even when a pillar occludes the opposite side, any visible bezel edge (`gu <= 0.06` or `>= 0.94`) must anchor!
                rms = max(rms, max(0.0, sqrt(bdr_u_sq[k] / bdr_u_cnt[k]) - 0.065));
            }
        }
        if rms > rep.max_uv_rms { rep.max_uv_rms = rms; }
        if rms > th.max_uv_rms {
            min_r = min(min_r, th.max_uv_rms - rms);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_REPROJ_ERR, inst_id: k, slot_id: best_s[k], seed: seed, frame: frame,
                measured: rms, bound: th.max_uv_rms,
                bbox: [ibx0[k], iby0[k], ibx1[k], iby1[k]], ..
            });
        }
    }
    rep.rho = min(rep.rho, min_r);
    return min_r;
}

fn reset_temporal_slot(ts: VisualTemporalState&, slot_id: i64) {
    if slot_id >= 0 && slot_id < VIS_MAX_SLOT {
        ts.streak[slot_id] = 0;
        ts.last_frame[slot_id] = -1000;
        ts.prev_gap[slot_id] = 1;
    }
}

// Frame-to-Frame Temporal Jitter / Undulation Oracle (`I9` — catches shaking, breathing & edge wobble across `t-2,t-1,t`!):
// Subtracts rigid centroid velocity & acceleration so legitimate camera motion / strafe-reversals pass while
// non-rigid corner wobble, direction-reversing shaking, edge-angle oscillation, and span pumping fail closed!
fn audit_temporal_quad(ts: VisualTemporalState&, slot_id: i64, seed: u64, frame: i64,
                       qx: const f64[4]&, qy: const f64[4]&,
                       th: const VisualThresholds&, rep: VisualReport&) -> f64 {
    if slot_id < 0 || slot_id >= VIS_MAX_SLOT ||
       !is_finite(th.max_temp_jitter_px) || th.max_temp_jitter_px < 0.0 ||
       !is_finite(th.max_ang_wobble_deg) || th.max_ang_wobble_deg < 0.0 ||
       !is_finite(th.max_span_undul) || th.max_span_undul < 0.0 {
        rep.rho = min(rep.rho, -1.0);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_TEMP_JITTER, slot_id: slot_id, seed: seed, frame: frame,
            measured: -1.0, bound: 0.0, bbox: [0, 0, 0, 0], ..
        });
        return -1.0;
    }
    for k in 0..4 {
        if !is_finite(qx[k]) || !is_finite(qy[k]) || abs(qx[k]) > 1.0e9 || abs(qy[k]) > 1.0e9 {
            rep.rho = min(rep.rho, -1.0);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_TEMP_JITTER, slot_id: slot_id, seed: seed, frame: frame,
                measured: 999.0, bound: th.max_temp_jitter_px, bbox: [0, 0, 0, 0], ..
            });
            return -1.0;
        }
    }
    let b = slot_id * 4;
    let d0 = sqrt((qx[2] - qx[0]) * (qx[2] - qx[0]) + (qy[2] - qy[0]) * (qy[2] - qy[0]));
    let d1 = sqrt((qx[3] - qx[1]) * (qx[3] - qx[1]) + (qy[3] - qy[1]) * (qy[3] - qy[1]));
    let span = 0.5 * (d0 + d1);
    if !is_finite(d0) || !is_finite(d1) || !is_finite(span) {
        rep.rho = min(rep.rho, -1.0);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_TEMP_JITTER, slot_id: slot_id, seed: seed, frame: frame,
            measured: 999.0, bound: th.max_temp_jitter_px, bbox: [0, 0, 0, 0], ..
        });
        return -1.0;
    }
    var cur_ang: f64[4] = [0.0; 4];
    for e in 0..4 {
        let j = (e + 1) & 3;
        cur_ang[e] = atan2(qy[j] - qy[e], qx[j] - qx[e]);
    }

    // Reset streak on frame jump/rewind or large camera teleport (> 90 px centroid jump)
    let fgap = frame - ts.last_frame[slot_id];
    var teleport = false;
    if ts.streak[slot_id] >= 1 {
        let pcx = 0.25 * (ts.prev_qx[b] + ts.prev_qx[b + 1] + ts.prev_qx[b + 2] + ts.prev_qx[b + 3]);
        let pcy = 0.25 * (ts.prev_qy[b] + ts.prev_qy[b + 1] + ts.prev_qy[b + 2] + ts.prev_qy[b + 3]);
        let ccx = 0.25 * (qx[0] + qx[1] + qx[2] + qx[3]);
        let ccy = 0.25 * (qy[0] + qy[1] + qy[2] + qy[3]);
        if sqrt((ccx - pcx) * (ccx - pcx) + (ccy - pcy) * (ccy - pcy)) > 90.0 { teleport = true; }
    }
    if fgap <= 0 || fgap > 6 || teleport {
        ts.streak[slot_id] = 0;
    }

    var min_r = 1.0;
    if ts.streak[slot_id] >= 2 {
        let dt1: f64 = max(1, fgap);
        let dt0: f64 = max(1, ts.prev_gap[slot_id]);
        // 1. Non-rigid 2nd-order corner acceleration + non-rigid velocity-reversal shaking amplitude!
        var vx1: f64[4] = [0.0; 4]; var vy1: f64[4] = [0.0; 4];
        var vx0: f64[4] = [0.0; 4]; var vy0: f64[4] = [0.0; 4];
        var vcx1: f64 = 0.0; var vcy1: f64 = 0.0;
        var vcx0: f64 = 0.0; var vcy0: f64 = 0.0;
        for k in 0..4 {
            vx1[k] = (qx[k] - ts.prev_qx[b + k]) / dt1;
            vy1[k] = (qy[k] - ts.prev_qy[b + k]) / dt1;
            vx0[k] = (ts.prev_qx[b + k] - ts.prev2_qx[b + k]) / dt0;
            vy0[k] = (ts.prev_qy[b + k] - ts.prev2_qy[b + k]) / dt0;
            vcx1 += vx1[k]; vcy1 += vy1[k];
            vcx0 += vx0[k]; vcy0 += vy0[k];
        }
        vcx1 *= 0.25; vcy1 *= 0.25;
        vcx0 *= 0.25; vcy0 *= 0.25;
        var shape_jit: f64 = 0.0;
        for k in 0..4 {
            let rvx1 = vx1[k] - vcx1; let rvy1 = vy1[k] - vcy1;
            let rvx0 = vx0[k] - vcx0; let rvy0 = vy0[k] - vcy0;
            let dx = rvx1 - rvx0; let dy = rvy1 - rvy0;
            let dj = sqrt(dx * dx + dy * dy);
            if dj > shape_jit { shape_jit = dj; }
        }
        let jitter_px = shape_jit;
        if jitter_px > rep.max_temp_jitter_px { rep.max_temp_jitter_px = jitter_px; }

        // 2. Edge-angle rotational wobble (2nd-order per-frame angular velocity delta in degrees; no re-wrap so +-pi reversals never alias to 0!)
        var max_wob_deg: f64 = 0.0;
        for e in 0..4 {
            let d1_a = vis_wrap_pi(cur_ang[e] - ts.prev_ang[b + e]) / dt1;
            let d0_a = vis_wrap_pi(ts.prev_ang[b + e] - ts.prev2_ang[b + e]) / dt0;
            let wob = abs(d1_a - d0_a) * 57.29577951308232;
            if wob > max_wob_deg { max_wob_deg = wob; }
        }
        if max_wob_deg > rep.max_ang_wobble_deg { rep.max_ang_wobble_deg = max_wob_deg; }

        // 3. Diagonal span breathing / pumping undulation (dt-normalized 2nd derivative)
        let vsp1 = (span - ts.prev_span[slot_id]) / dt1;
        let vsp0 = (ts.prev_span[slot_id] - ts.prev2_span[slot_id]) / dt0;
        let sp_acc = abs(vsp1 - vsp0);
        let sp_und = sp_acc / max(32.0, span);
        if !is_finite(jitter_px) || !is_finite(max_wob_deg) || !is_finite(sp_und) {
            rep.rho = min(rep.rho, -1.0);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_TEMP_JITTER, slot_id: slot_id, seed: seed, frame: frame,
                measured: 999.0, bound: th.max_temp_jitter_px, bbox: vis_quad_bbox(qx, qy), ..
            });
            return -1.0;
        }
        if sp_und > rep.max_span_undul { rep.max_span_undul = sp_und; }

        let bb = vis_quad_bbox(qx, qy);
        if jitter_px > th.max_temp_jitter_px {
            min_r = min(min_r, (th.max_temp_jitter_px - jitter_px) * 0.08);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_TEMP_JITTER, slot_id: slot_id, seed: seed, frame: frame,
                measured: jitter_px, bound: th.max_temp_jitter_px, bbox: bb, ..
            });
        }
        if max_wob_deg > th.max_ang_wobble_deg {
            min_r = min(min_r, (th.max_ang_wobble_deg - max_wob_deg) * 0.05);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_TEMP_JITTER, slot_id: slot_id, seed: seed, frame: frame,
                measured: max_wob_deg, bound: th.max_ang_wobble_deg, bbox: bb, ..
            });
        }
        if sp_und > th.max_span_undul {
            min_r = min(min_r, th.max_span_undul - sp_und);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_TEMP_JITTER, slot_id: slot_id, seed: seed, frame: frame,
                measured: sp_und, bound: th.max_span_undul, bbox: bb, ..
            });
        }
    }

    // Shift history `(prev -> prev2, cur -> prev)`
    if ts.streak[slot_id] >= 1 {
        for k in 0..4 {
            ts.prev2_qx[b + k] = ts.prev_qx[b + k];
            ts.prev2_qy[b + k] = ts.prev_qy[b + k];
            ts.prev2_ang[b + k] = ts.prev_ang[b + k];
        }
        ts.prev2_span[slot_id] = ts.prev_span[slot_id];
        ts.prev_gap[slot_id] = max(1, fgap);
    } else {
        ts.prev_gap[slot_id] = 1;
    }
    for k in 0..4 {
        ts.prev_qx[b + k] = qx[k];
        ts.prev_qy[b + k] = qy[k];
        ts.prev_ang[b + k] = cur_ang[k];
    }
    ts.prev_span[slot_id] = span;
    ts.last_frame[slot_id] = frame;
    ts.streak[slot_id] += 1;

    rep.rho = min(rep.rho, min_r);
    return min_r;
}

// Deterministic Replay Digest (`I11` — full-frame 64-bit FNV-1a over rendered frame, slot map, & report metrics, 0 extra imports!).
pure fn vis_fnv_mix_u64(h: u64, v: u64) -> u64 {
    return (h ^ v) * 1099511628211;
}

pure fn vis_fnv_mix_f64(h: u64, v: f64) -> u64 {
    let q: i64 = if is_finite(v) { clamp(v * 1000.0, -1e12, 1e12) as! i64 } else { -999999999 };
    return vis_fnv_mix_u64(h, q as! u64);
}

fn visual_replay_digest_frame(prev_hash: u64, rgba: const u32[:], pred_slot: const u16[:],
                              w: i64, h: i64, rep: const VisualReport&) -> u64 {
    var acc: u64 = if prev_hash == 0 { 14695981039346656037 } else { prev_hash };
    if w > 0 && h > 0 && w <= 65536 && h <= 65536 {
        acc = vis_fnv_mix_u64(acc, w as! u64);
        acc = vis_fnv_mix_u64(acc, h as! u64);
        let n = w * h;
        if rgba.len / w >= h {
            let has_p = pred_slot.len / w >= h;
            for i in 0..n {
                acc = vis_fnv_mix_u64(acc, rgba[i]);
                if has_p { acc = vis_fnv_mix_u64(acc, pred_slot[i]); }
            }
        }
    } else {
        acc = vis_fnv_mix_u64(acc, 0xBAD00BAD);
    }
    acc = vis_fnv_mix_f64(acc, rep.pq);
    acc = vis_fnv_mix_f64(acc, rep.fg_bleed_pct);
    acc = vis_fnv_mix_f64(acc, rep.fg_edge_bleed_pct);
    acc = vis_fnv_mix_f64(acc, rep.max_corner_err_px);
    acc = vis_fnv_mix_f64(acc, rep.max_persp_ratio);
    acc = vis_fnv_mix_f64(acc, rep.max_uv_rms);
    acc = vis_fnv_mix_f64(acc, rep.max_temp_jitter_px);
    acc = vis_fnv_mix_f64(acc, rep.max_ang_wobble_deg);
    acc = vis_fnv_mix_f64(acc, rep.max_span_undul);
    acc = vis_fnv_mix_f64(acc, rep.min_side_edge_cov);
    acc = vis_fnv_mix_f64(acc, rep.max_perim_spill_pct);
    return acc;
}

fn audit_replay_determinism(seed: u64, frame: i64, digest_a: u64, digest_b: u64, rep: VisualReport&) -> f64 {
    rep.replay_hash = digest_a;
    if digest_a != digest_b {
        rep.rho = min(rep.rho, -1.0);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_REPLAY_DRIFT, seed: seed, frame: frame,
            measured: 1.0, bound: 0.0, bbox: [0, 0, 0, 0], ..
        });
        return -1.0;
    }
    return 1.0;
}

// ============================================================================
// 3. Fast Stride-2 Per-Instance Panoptic, Boundary & Exterior-Ring Perceptual Audit (<0.4 ms!)
//    - `gt_inst[i]`:   0=background/none, 1..15=distinct target instance ID (e.g. billboard/bot/UI element)
//    - `pred_slot[i]`: 0=none, 1..15=predicted slot ID (tracks 1:1 purity & cross-instance spanning!)
//    - `fg_mask[i]`:   1=foreground occluder (must NEVER be overwritten by pred_slot > 0!)
// ============================================================================
fn audit_visual_frame(rgba: const u32[:], gt_inst: const u16[:], pred_slot: const u16[:],
                      fg_mask: const u8[:], w: i64, h: i64,
                      seed: u64, frame: i64, th: const VisualThresholds&,
                      rep: VisualReport&) -> f64 {
    rep = VisualReport {};
    if w < 8 || h < 8 || w > 65536 || h > 65536 || rgba.len / w < h ||
       (gt_inst.len > 0 && gt_inst.len / w < h) ||
       (pred_slot.len > 0 && pred_slot.len / w < h) ||
       (fg_mask.len > 0 && fg_mask.len / w < h) ||
       !is_finite(th.min_inst_cov) || !is_finite(th.min_small_cov) || !is_finite(th.min_purity) ||
       !is_finite(th.max_span_share) || th.max_span_share < 0.0 ||
       !is_finite(th.min_cohesion) || !is_finite(th.min_edge_cov) || !is_finite(th.min_side_edge_cov) ||
       !is_finite(th.max_fg_bleed) || th.max_fg_bleed < 0.0 ||
       !is_finite(th.max_fg_edge_bleed) || th.max_fg_edge_bleed < 0.0 ||
       !is_finite(th.max_ad_lc) || th.max_ad_lc < 0.0 ||
       !is_finite(th.max_clutter) || th.max_clutter < 0.0 {
        rep.rho = -1.0;
        return -1.0;
    }
    let has_gt = gt_inst.len / w >= h;
    let has_pred = pred_slot.len / w >= h;
    let has_fg = fg_mask.len / w >= h;

    var gt_tot:   i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var gt_hit:   i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var gt_edge:  i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var gt_ehit:  i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var ibx0:     i64[VIS_MAX_INST] = [100000; VIS_MAX_INST];
    var iby0:     i64[VIS_MAX_INST] = [100000; VIS_MAX_INST];
    var ibx1:     i64[VIS_MAX_INST] = [0; VIS_MAX_INST];
    var iby1:     i64[VIS_MAX_INST] = [0; VIS_MAX_INST];

    var sl_tot:   i64[VIS_MAX_SLOT] = [0; VIS_MAX_SLOT];
    var sl_bx0:   i64[VIS_MAX_SLOT] = [100000; VIS_MAX_SLOT];
    var sl_by0:   i64[VIS_MAX_SLOT] = [100000; VIS_MAX_SLOT];
    var sl_bx1:   i64[VIS_MAX_SLOT] = [0; VIS_MAX_SLOT];
    var sl_by1:   i64[VIS_MAX_SLOT] = [0; VIS_MAX_SLOT];
    // Confusion matrix `conf[slot * VIS_MAX_INST + inst]` (256 i64s on stack!)
    var conf:     i64[256]          = [0; 256];

    var fg_tot: i64 = 0; var fg_bleed: i64 = 0;
    var fg_edge_tot: i64 = 0; var fg_edge_bleed: i64 = 0;
    var fg_ebx0: i64 = 100000; var fg_eby0: i64 = 100000; var fg_ebx1: i64 = 0; var fg_eby1: i64 = 0;
    var clut_sum: f64 = 0.0; var clut_n: i64 = 0;

    // Single cache-friendly stride-2 pass (`480x270` @ 540p -> ~0.3 ms!)
    var y: i64 = 2;
    while y < h - 2 {
        let row = y * w;
        var x: i64 = 2;
        while x < w - 2 {
            let i = row + x;
            let raw_k: i64 = if has_gt { gt_inst[i] } else { 0 };
            let raw_s: i64 = if has_pred { pred_slot[i] } else { 0 };
            let k: i64 = if raw_k > 0 && raw_k < VIS_MAX_INST { raw_k } else { 0 };
            let s: i64 = if raw_s > 0 && raw_s < VIS_MAX_SLOT { raw_s } else { 0 };
            let fg: i64 = if has_fg { fg_mask[i] } else { 0 };

            if fg != 0 {
                fg_tot += 1;
                let near_ad = has_pred && (raw_s > 0 || pred_slot[i - 2] > 0 || pred_slot[i + 2] > 0
                                        || pred_slot[i - 2 * w] > 0 || pred_slot[i + 2 * w] > 0);
                if near_ad {
                    fg_edge_tot += 1;
                    if raw_s > 0 {
                        fg_edge_bleed += 1;
                        if x < fg_ebx0 { fg_ebx0 = x; }
                        if y < fg_eby0 { fg_eby0 = y; }
                        if x > fg_ebx1 { fg_ebx1 = x; }
                        if y > fg_eby1 { fg_eby1 = y; }
                    }
                }
                if raw_s > 0 { fg_bleed += 1; }
            } else if k > 0 {
                gt_tot[k] += 1;
                if x < ibx0[k] { ibx0[k] = x; }
                if y < iby0[k] { iby0[k] = y; }
                if x > ibx1[k] { ibx1[k] = x; }
                if y > iby1[k] { iby1[k] = y; }
                if s > 0 { gt_hit[k] += 1; }
                // 2-px inner boundary detector (`I3`): any 2-px neighbor has a different `gt_inst`!
                let is_bdr = (gt_inst[i - 2] != raw_k) || (gt_inst[i + 2] != raw_k)
                          || (gt_inst[i - 2 * w] != raw_k) || (gt_inst[i + 2 * w] != raw_k);
                if is_bdr {
                    gt_edge[k] += 1;
                    if s > 0 { gt_ehit[k] += 1; }
                }
            } else if (x & 3) == 2 && (y & 3) == 2 {
                // Background feature-congestion clutter check
                let p0 = rgba[i]; let px2 = rgba[i + 2]; let py2 = rgba[i + 2 * w];
                let y0 = 0.2126 * vis_bgra_r(p0) + 0.7152 * vis_bgra_g(p0) + 0.0722 * vis_bgra_b(p0);
                let yx = 0.2126 * vis_bgra_r(px2) + 0.7152 * vis_bgra_g(px2) + 0.0722 * vis_bgra_b(px2);
                let yy = 0.2126 * vis_bgra_r(py2) + 0.7152 * vis_bgra_g(py2) + 0.0722 * vis_bgra_b(py2);
                clut_sum += abs(y0 - yx) + abs(y0 - yy);
                clut_n += 1;
            }
            if s > 0 {
                sl_tot[s] += 1;
                if x < sl_bx0[s] { sl_bx0[s] = x; }
                if y < sl_by0[s] { sl_by0[s] = y; }
                if x > sl_bx1[s] { sl_bx1[s] = x; }
                if y > sl_by1[s] { sl_by1[s] = y; }
                if k > 0 && fg == 0 {
                    conf[s * VIS_MAX_INST + k] += 1;
                }
            }
            x += 2;
        }
        y += 2;
    }

    var rho = 1.0;

    // 1. FG Occluder Bleed Checks (Global + Local 2-px Occlusion-Boundary Rim Bleed `I10`!)
    rep.fg_bleed_pct = (fg_bleed * 100.0) / max(1, fg_tot);
    if rep.fg_bleed_pct > th.max_fg_bleed {
        let m = th.max_fg_bleed - rep.fg_bleed_pct;
        rho = min(rho, m);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_FG_BLEED, seed: seed, frame: frame,
            measured: rep.fg_bleed_pct, bound: th.max_fg_bleed, bbox: [0, 0, w - 1, h - 1], ..
        });
    }
    if fg_edge_tot >= 8 {
        rep.fg_edge_bleed_pct = (fg_edge_bleed * 100.0) / fg_edge_tot;
        if rep.fg_edge_bleed_pct > th.max_fg_edge_bleed {
            rho = min(rho, (th.max_fg_edge_bleed - rep.fg_edge_bleed_pct) * 0.05);
            let eb_bb: i64[4] = if fg_ebx0 <= fg_ebx1 { [fg_ebx0, fg_eby0, fg_ebx1, fg_eby1] } else { [0, 0, w - 1, h - 1] };
            push_vis_finding(rep, VisualFinding {
                code: VDEF_EDGE_BLEED, seed: seed, frame: frame,
                measured: rep.fg_edge_bleed_pct, bound: th.max_fg_edge_bleed, bbox: eb_bb, ..
            });
        }
    }

    // 2. Per-Instance Coverage (`I1`), Distant/Small Misses (`I6`), Boundary Completeness (`I3`) & Panoptic `PQ = SQ * RQ`
    var iou_sum: f64 = 0.0;
    var slot_matched: bool[VIS_MAX_SLOT] = [false; VIS_MAX_SLOT];
    for k in 1..VIS_MAX_INST {
        // Stride-2 counts -> multiply by 4 for full-pixel area
        let area_px = gt_tot[k] * 4;
        if area_px < 24 { continue; }
        rep.vis_inst_cnt += 1;
        let cov = (gt_hit[k] * 1.0) / max(1, gt_tot[k]);
        if cov < rep.min_inst_cov { rep.min_inst_cov = cov; }

        // Find best matching slot for instance `k` -> compute exact Mask IoU & cohesion (`I2b`)
        var best_s: i64 = 0; var best_inter: i64 = 0;
        for s in 1..VIS_MAX_SLOT {
            let inter = conf[s * VIS_MAX_INST + k];
            if inter > best_inter { best_inter = inter; best_s = s; }
        }
        rep.inst_best_slot[k] = best_s;
        rep.inst_bbox[k * 4 + 0] = ibx0[k];
        rep.inst_bbox[k * 4 + 1] = iby0[k];
        rep.inst_bbox[k * 4 + 2] = ibx1[k];
        rep.inst_bbox[k * 4 + 3] = iby1[k];
        if best_s > 0 {
            let uni = gt_tot[k] + sl_tot[best_s] - best_inter;
            let iou = (best_inter * 1.0) / max(1, uni);
            if iou > 0.50 {
                rep.tp_inst += 1;
                iou_sum += iou;
                slot_matched[best_s] = true;
            } else {
                rep.fn_inst += 1;
            }
            let coh = (best_inter * 1.0) / max(1, gt_hit[k]);
            if gt_hit[k] >= 12 && coh < th.min_cohesion {
                rho = min(rho, coh - th.min_cohesion);
                push_vis_finding(rep, VisualFinding {
                    code: VDEF_FRAG_SPLIT, inst_id: k, slot_id: best_s, seed: seed, frame: frame,
                    measured: coh, bound: th.min_cohesion,
                    bbox: [ibx0[k], iby0[k], ibx1[k], iby1[k]], ..
                });
            }
        } else {
            rep.fn_inst += 1;
        }

        // Distant / Small Instance Complete Miss (`I6`)
        if cov < 0.05 {
            rep.far_misses += 1;
            rho = min(rho, -0.40);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_FAR_MISS, inst_id: k, seed: seed, frame: frame,
                measured: cov, bound: th.min_small_cov,
                bbox: [ibx0[k], iby0[k], ibx1[k], iby1[k]], ..
            });
        } else {
            let need_cov = if area_px >= 120 { th.min_inst_cov } else { th.min_small_cov };
            if cov < need_cov {
                rho = min(rho, cov - need_cov);
                push_vis_finding(rep, VisualFinding {
                    code: VDEF_INST_UNDER, inst_id: k, slot_id: best_s, seed: seed, frame: frame,
                    measured: cov, bound: need_cov,
                    bbox: [ibx0[k], iby0[k], ibx1[k], iby1[k]], ..
                });
            }
        }

        // 2-px Inner Boundary Completeness (`I3`) for medium/large instances
        if gt_edge[k] >= 10 {
            let ecov = (gt_ehit[k] * 1.0) / gt_edge[k];
            if ecov < rep.min_edge_cov { rep.min_edge_cov = ecov; }
            if ecov < th.min_edge_cov {
                rho = min(rho, ecov - th.min_edge_cov);
                push_vis_finding(rep, VisualFinding {
                    code: VDEF_EDGE_SLICE, inst_id: k, slot_id: best_s, seed: seed, frame: frame,
                    measured: ecov, bound: th.min_edge_cov,
                    bbox: [ibx0[k], iby0[k], ibx1[k], iby1[k]], ..
                });
            }
        }

        // `I3b`: Bbox-Bounded Stride-1 Per-Side 4-Edge Completeness (`L/R/T/B` individually, `<0.1 ms`!)
        // Catches single-edge 1-px halos or 30-px left/right slivers hidden by 4-side aggregate averaging!
        if has_gt && has_pred && area_px >= 120 && ibx0[k] <= ibx1[k] {
            let ku = k as! u16;
            let sx0 = max(1, ibx0[k] - 2);
            let sx1 = min(w - 2, ibx1[k] + 2);
            let sy0 = max(1, iby0[k] - 2);
            let sy1 = min(h - 2, iby1[k] + 2);
            var side_tot: i64[4] = [0; 4];
            var side_hit: i64[4] = [0; 4];
            for yy in sy0..(sy1 + 1) {
                let rr = yy * w;
                for xx in sx0..(sx1 + 1) {
                    let idx = rr + xx;
                    if gt_inst[idx] != ku { continue; }
                    if has_fg && fg_mask[idx] != 0 { continue; }
                    let hit = pred_slot[idx] > 0;
                    if gt_inst[idx - 1] != ku { side_tot[0] += 1; if hit { side_hit[0] += 1; } }
                    if gt_inst[idx + 1] != ku { side_tot[1] += 1; if hit { side_hit[1] += 1; } }
                    if gt_inst[idx - w] != ku { side_tot[2] += 1; if hit { side_hit[2] += 1; } }
                    if gt_inst[idx + w] != ku { side_tot[3] += 1; if hit { side_hit[3] += 1; } }
                }
            }
            for sd in 0..4 {
                if side_tot[sd] < 12 { continue; }
                let scov = (side_hit[sd] * 1.0) / side_tot[sd];
                if scov < rep.min_side_edge_cov { rep.min_side_edge_cov = scov; }
                if scov < th.min_side_edge_cov {
                    rho = min(rho, scov - th.min_side_edge_cov);
                    push_vis_finding(rep, VisualFinding {
                        code: VDEF_EDGE_SLICE, inst_id: k, slot_id: best_s, seed: seed, frame: frame,
                        measured: scov, bound: th.min_side_edge_cov,
                        bbox: [ibx0[k], iby0[k], ibx1[k], iby1[k]], ..
                    });
                }
            }
        }
    }

    // 3. Per-Slot 1:1 Purity / Anti-Spanning Check (`I2`) + Worst-Slot Exterior-Ring Perceptual APCA (`I7`)!
    var ad_lc_max: f64 = 0.0; var ad_lc_n: i64 = 0; var ad_lc_slot: i64 = 0;
    var ad_lc_bb: i64[4] = [0, 0, w - 1, h - 1];
    for s in 1..VIS_MAX_SLOT {
        if sl_tot[s] < 4 { continue; }
        if !slot_matched[s] { rep.fp_slot += 1; }
        var tot_on_gt: i64 = 0;
        var top1: i64 = 0; var top2: i64 = 0;
        var top1_k: i64 = 0;
        for k in 1..VIS_MAX_INST {
            let c = conf[s * VIS_MAX_INST + k];
            tot_on_gt += c;
            if c > top1 { top2 = top1; top1 = c; top1_k = k; }
            else if c > top2 { top2 = c; }
        }
        if tot_on_gt >= 8 {
            let pur = (top1 * 1.0) / tot_on_gt;
            let span2 = (top2 * 1.0) / tot_on_gt;
            if pur < rep.min_slot_purity { rep.min_slot_purity = pur; }
            if span2 > rep.max_span_share { rep.max_span_share = span2; }
            if pur < th.min_purity || span2 > th.max_span_share {
                rho = min(rho, min(pur - th.min_purity, th.max_span_share - span2));
                push_vis_finding(rep, VisualFinding {
                    code: VDEF_SPAN_MERGE, inst_id: top1_k, slot_id: s, seed: seed, frame: frame,
                    measured: span2, bound: th.max_span_share,
                    bbox: [sl_bx0[s], sl_by0[s], sl_bx1[s], sl_by1[s]], ..
                });
            }
        }
        // Exterior-Ring Perceptual APCA (`I7`): compares slot interior color against 4-side EXTERIOR ring 6px outside bbox!
        // Fixes the `percept.goose` interior self-sampling blind spot on tall billboards!
        let cx = clamp((sl_bx0[s] + sl_bx1[s]) / 2, 2, w - 3);
        let cy = clamp((sl_by0[s] + sl_by1[s]) / 2, 2, h - 3);
        let pi = rgba[cy * w + cx];
        let pt = rgba[max(2, sl_by0[s] - 6) * w + cx];
        let pb = rgba[min(h - 3, sl_by1[s] + 6) * w + cx];
        let pl = rgba[cy * w + max(2, sl_bx0[s] - 6)];
        let pr = rgba[cy * w + min(w - 3, sl_bx1[s] + 6)];
        let er = 0.25 * (vis_bgra_r(pt) + vis_bgra_r(pb) + vis_bgra_r(pl) + vis_bgra_r(pr));
        let eg = 0.25 * (vis_bgra_g(pt) + vis_bgra_g(pb) + vis_bgra_g(pl) + vis_bgra_g(pr));
        let eb = 0.25 * (vis_bgra_b(pt) + vis_bgra_b(pb) + vis_bgra_b(pl) + vis_bgra_b(pr));
        let lc = abs(vis_apca_lc(vis_bgra_r(pi), vis_bgra_g(pi), vis_bgra_b(pi), er, eg, eb));
        if lc > ad_lc_max {
            ad_lc_max = lc; ad_lc_slot = s;
            ad_lc_bb = [sl_bx0[s], sl_by0[s], sl_bx1[s], sl_by1[s]];
        }
        ad_lc_n += 1;
    }

    // Finalize Panoptic Quality `PQ = SQ * RQ`
    let denom_rq = rep.tp_inst + 0.5 * (rep.fp_slot + rep.fn_inst);
    rep.sq = if rep.tp_inst > 0 { iou_sum / rep.tp_inst } else { 0.0 };
    rep.rq = if denom_rq > 0.0 { rep.tp_inst / denom_rq } else { 1.0 };
    rep.pq = rep.sq * rep.rq;

    if ad_lc_n > 0 {
        rep.ad_ext_apca = ad_lc_max;
        if rep.ad_ext_apca > th.max_ad_lc {
            rho = min(rho, (th.max_ad_lc - rep.ad_ext_apca) * 0.02);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_PERCEPT, slot_id: ad_lc_slot, seed: seed, frame: frame,
                measured: rep.ad_ext_apca, bound: th.max_ad_lc, bbox: ad_lc_bb, ..
            });
        }
    }
    if clut_n > 0 {
        rep.bg_clutter = clut_sum / clut_n;
        if rep.bg_clutter > th.max_clutter {
            rho = min(rho, th.max_clutter - rep.bg_clutter);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_PERCEPT, seed: seed, frame: frame,
                measured: rep.bg_clutter, bound: th.max_clutter, bbox: [0, 0, w - 1, h - 1], ..
            });
        }
    }
    rep.rho = rho;
    return rho;
}

// ============================================================================
// 3B. Phase-Invariant 4-Octave 16x16 Haar Pyramid Spectral Oracle (`I12`, 0 FFT, 0 Heap Allocs!)
//     Dual utility: (1) reference-free Nyquist aliasing detector (`alias_ratio_db`), and
//     (2) reference-backed octave dB distance (`vis_spectral_dist_db`) for `gfork_opt::mobo` shader/codec tuning!
// ============================================================================
pure fn vis_octave_spectrum(rgba: const u32[:], w: i64, h: i64,
                            x0: i64, y0: i64, x1: i64, y1: i64, stride: i64) -> OctaveSpectrum {
    var sp = OctaveSpectrum {};
    if w < 16 || h < 16 || w > 65536 || h > 65536 || rgba.len / w < h { return sp; }
    if stride <= 0 || stride > w / 16 || stride > h / 16 { return sp; }
    let st = stride;
    let step = 16 * st;
    if x0 < 0 || y0 < 0 || x1 > w || y1 > h || x1 - x0 < step || y1 - y0 < step { return sp; }
    let rx0 = x0;
    let ry0 = y0;
    let rx1 = x1;
    let ry1 = y1;
    var tile: f64[256] = [0.0; 256];
    var be: f64[4] = [0.0; 4];
    var se: f64[4] = [0.0; 4];
    var bn: i64[4] = [0; 4];
    var coh_sum: f64 = 0.0;
    var active_tiles: i64 = 0;
    var ty = ry0;
    while ty + step <= ry1 {
        var tx = rx0;
        while tx + step <= rx1 {
            for ly in 0..16 {
                let row_off = (ty + ly * st) * w + tx;
                for lx in 0..16 {
                    let p = rgba[row_off + lx * st];
                    tile[ly * 16 + lx] = 0.299 * vis_bgra_r(p) + 0.587 * vis_bgra_g(p) + 0.114 * vis_bgra_b(p);
                }
            }
            // 2x2 structure-tensor grain anisotropy (`Harris/Forstner`, 0 heap allocs) on interior 14x14 tile gradients
            var jxx: f64 = 0.0; var jyy: f64 = 0.0; var jxy: f64 = 0.0;
            for ly in 1..15 {
                let r = ly * 16;
                for lx in 1..15 {
                    let gx = 0.5 * (tile[r + lx + 1] - tile[r + lx - 1]);
                    let gy = 0.5 * (tile[r + 16 + lx] - tile[r - 16 + lx]);
                    jxx += gx * gx; jyy += gy * gy; jxy += gx * gy;
                }
            }
            let tr = jxx + jyy;
            if tr > 1.0e-8 {
                let diff = jxx - jyy;
                coh_sum += sqrt(diff * diff + 4.0 * jxy * jxy) / tr;
                active_tiles += 1;
            }
            var sz: i64 = 16;
            for lv in 0..4 {
                let hs = sz / 2;
                for by in 0..hs {
                    for bx in 0..hs {
                        let r0 = (by * 2) * sz + (bx * 2);
                        let r1 = r0 + sz;
                        let a = tile[r0]; let b = tile[r0 + 1];
                        let c = tile[r1]; let d = tile[r1 + 1];
                        let ll = 0.25 * (a + b + c + d);
                        let lh = 0.25 * ((a - b) + (c - d));
                        let hl = 0.25 * ((a + b) - (c + d));
                        let hh = 0.25 * ((a - b) - (c - d));
                        tile[by * hs + bx] = ll;
                        let sl = lh * lh + hl * hl;
                        be[lv] += sl + hh * hh;
                        se[lv] += sl;
                        bn[lv] += 1;
                    }
                }
                sz = hs;
            }
            sp.tiles += 1;
            tx += step;
        }
        ty += step;
    }
    if sp.tiles <= 0 { return sp; }
    let inv_ln10 = 1.0 / 2.302585092994046;
    for lv in 0..4 {
        let mean_e = be[lv] / max(1, bn[lv]);
        let mean_s = se[lv] / max(1, bn[lv]);
        sp.db[lv] = 10.0 * log(max(1.0e-9, mean_e)) * inv_ln10;
        sp.slope_db[lv] = 10.0 * log(max(1.0e-9, mean_s)) * inv_ln10;
    }
    sp.grain_coh = if active_tiles > 0 { clamp(coh_sum / active_tiles, 0.0, 1.0) } else { 0.0 };
    let e0 = be[0] / max(1, bn[0]);
    sp.alias_ratio_db = if e0 < 1.0e-5 { -30.0 } else { sp.db[0] - sp.db[1] };
    return sp;
}

pure fn vis_spectral_dist_db(a: const OctaveSpectrum&, b: const OctaveSpectrum&) -> f64 {
    var s: f64 = 0.0;
    for lv in 0..4 { s += abs(a.db[lv] - b.db[lv]); }
    return s * 0.25;
}

fn audit_spectral_aliasing(rgba: const u32[:], w: i64, h: i64, seed: u64, frame: i64,
                           th: const VisualThresholds&, rep: VisualReport&) -> f64 {
    let sp = vis_octave_spectrum(rgba, w, h, 0, 0, w, h, 1);
    rep.alias_ratio_db = sp.alias_ratio_db;
    if sp.tiles <= 0 || !is_finite(th.max_alias_db) {
        rep.rho = min(rep.rho, -1.0);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_ALIAS_BAND, seed: seed, frame: frame,
            measured: sp.alias_ratio_db,
            bound: if is_finite(th.max_alias_db) { th.max_alias_db } else { 0.0 },
            bbox: [0, 0, max(0, w - 1), max(0, h - 1)], ..
        });
        return -1.0;
    }
    let margin = th.max_alias_db - sp.alias_ratio_db;
    if margin < 0.0 {
        rep.rho = min(rep.rho, margin * 0.1);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_ALIAS_BAND, seed: seed, frame: frame,
            measured: sp.alias_ratio_db, bound: th.max_alias_db, bbox: [0, 0, w - 1, h - 1], ..
        });
    }
    return margin;
}

// ============================================================================
// 3C. Carrier-Hue-Agnostic Residual Perimeter Spill Detector (`I13`, `<0.15 ms`, 0 Heap Allocs!)
//     Projects rendered `p3_fb` opponent chroma onto `raw_fb` carrier chroma along the 2-px perimeter of
//     every visible `gt_inst` surface (`fg_mask == 0`). Catches glowing cyan/magenta 1-2px halos & raw slivers!
// ============================================================================
fn audit_carrier_spill(raw_fb: const u32[:], p3_fb: const u32[:],
                       gt_inst: const u16[:], fg_mask: const u8[:],
                       w: i64, h: i64, seed: u64, frame: i64,
                       th: const VisualThresholds&, rep: VisualReport&) -> f64 {
    if w < 8 || h < 8 || w > 65536 || h > 65536 ||
       !is_finite(th.max_perim_spill_pct) || th.max_perim_spill_pct < 0.0 ||
       raw_fb.len / w < h || p3_fb.len / w < h || gt_inst.len / w < h ||
       (fg_mask.len > 0 && fg_mask.len / w < h) {
        rep.rho = min(rep.rho, -1.0);
        return -1.0;
    }
    let has_fg = fg_mask.len / w >= h;
    var ibx0: i64[VIS_MAX_INST] = [100000; VIS_MAX_INST];
    var iby0: i64[VIS_MAX_INST] = [100000; VIS_MAX_INST];
    var ibx1: i64[VIS_MAX_INST] = [-1; VIS_MAX_INST];
    var iby1: i64[VIS_MAX_INST] = [-1; VIS_MAX_INST];
    if rep.vis_inst_cnt > 0 {
        for k in 1..VIS_MAX_INST {
            ibx0[k] = rep.inst_bbox[k * 4 + 0];
            iby0[k] = rep.inst_bbox[k * 4 + 1];
            ibx1[k] = rep.inst_bbox[k * 4 + 2];
            iby1[k] = rep.inst_bbox[k * 4 + 3];
        }
    } else {
        var y: i64 = 2;
        while y < h - 2 {
            let row = y * w;
            var x: i64 = 2;
            while x < w - 2 {
                let i = row + x;
                if !(has_fg && fg_mask[i] != 0) {
                    let k: i64 = gt_inst[i];
                    if k > 0 && k < VIS_MAX_INST {
                        if x < ibx0[k] { ibx0[k] = x; }
                        if y < iby0[k] { iby0[k] = y; }
                        if x > ibx1[k] { ibx1[k] = x; }
                        if y > iby1[k] { iby1[k] = y; }
                    }
                }
                x += 2;
            }
            y += 2;
        }
    }

    var min_r = 1.0;
    for k in 1..VIS_MAX_INST {
        if ibx1[k] < 2 || iby1[k] < 2 || ibx0[k] > ibx1[k] || iby0[k] > iby1[k] { continue; }
        let ku = k as! u16;
        let sx0 = max(2, ibx0[k] - 2);
        let sx1 = min(w - 3, ibx1[k] + 2);
        let sy0 = max(2, iby0[k] - 2);
        let sy1 = min(h - 3, iby1[k] + 2);
        var perim_tot: i64 = 0;
        var perim_spill: i64 = 0;
        for y in sy0..(sy1 + 1) {
            let row = y * w;
            for x in sx0..(sx1 + 1) {
                let i = row + x;
                if gt_inst[i] != ku { continue; }
                if has_fg && fg_mask[i] != 0 { continue; }
                let is_p = gt_inst[i - 1] != ku || gt_inst[i + 1] != ku
                        || gt_inst[i - w] != ku || gt_inst[i + w] != ku
                        || gt_inst[i - 2] != ku || gt_inst[i + 2] != ku
                        || gt_inst[i - 2 * w] != ku || gt_inst[i + 2 * w] != ku;
                if !is_p { continue; }
                let pr = raw_fb[i];
                let rr = vis_bgra_r(pr); let rg = vis_bgra_g(pr); let rb = vis_bgra_b(pr);
                let ry = 0.299 * rr + 0.587 * rg + 0.114 * rb;
                let cr_r = rr - ry; let cr_g = rg - ry; let cr_b = rb - ry;
                let n2 = cr_r * cr_r + cr_g * cr_g + cr_b * cr_b;
                if n2 < 0.0064 { continue; } // Skip already-neutral/fogged non-carrier raw pixels
                perim_tot += 1;
                let pp = p3_fb[i];
                let qr = vis_bgra_r(pp); let qg = vis_bgra_g(pp); let qb = vis_bgra_b(pp);
                let qy = 0.299 * qr + 0.587 * qg + 0.114 * qb;
                let dot_c = (qr - qy) * cr_r + (qg - qy) * cr_g + (qb - qy) * cr_b;
                // Algebraically equivalent to `(dot_c / n2) > 0.38 && (dot_c / sqrt(n2)) > 0.055` with 0 sqrt & 0 div!
                if dot_c > 0.38 * n2 && dot_c * dot_c > 0.003025 * n2 {
                    perim_spill += 1;
                }
            }
        }
        if perim_tot >= 16 {
            let sp_pct = (perim_spill * 100.0) / perim_tot;
            if sp_pct > rep.max_perim_spill_pct { rep.max_perim_spill_pct = sp_pct; }
            if sp_pct > th.max_perim_spill_pct {
                min_r = min(min_r, (th.max_perim_spill_pct - sp_pct) * 0.02);
                push_vis_finding(rep, VisualFinding {
                    code: VDEF_CARRIER_SPILL, inst_id: k, slot_id: rep.inst_best_slot[k],
                    seed: seed, frame: frame, measured: sp_pct, bound: th.max_perim_spill_pct,
                    bbox: [ibx0[k], iby0[k], ibx1[k], iby1[k]], ..
                });
            }
        }
    }
    rep.rho = min(rep.rho, min_r);
    return min_r;
}

// ============================================================================
// 4. Compact <= 4 KiB Agentic Verification Packet (`gfork.visual_vopr.v1`, mirrors `gfork.review.v1`)
//    Zero-token-waste structured findings + culprit bbox + deterministic fix guidance!
// ============================================================================
fn vis_append_f2(out: u8[>..]&, v: f64) {
    if !is_finite(v) { out.append("0.00"); return; }
    let neg = v < 0.0;
    let av = min(if neg { -v } else { v }, 1.0e15);
    let sc = (av * 100.0 + 0.5) as! i64;
    if neg && sc > 0 { out.push('-'); }
    out.append(str(sc / 100, ".", (sc / 10) % 10, sc % 10)[..]);
}

fn format_agent_packet(rep: const VisualReport&) -> u8[>..] {
    var out: u8[>..] = [];
    out.append("{\"schema\":\"gfork.visual_vopr.v1\",\"ok\":");
    out.append(if rep.rho > 0.0 { "true" } else { "false" });
    out.append(",\"rho\":"); vis_append_f2(out, rep.rho);
    out.append(",\"pq\":"); vis_append_f2(out, rep.pq);
    out.append(",\"sq\":"); vis_append_f2(out, rep.sq);
    out.append(",\"rq\":"); vis_append_f2(out, rep.rq);
    out.append(",\"fg_bleed\":"); vis_append_f2(out, rep.fg_bleed_pct);
    out.append(",\"fg_edge_bleed\":"); vis_append_f2(out, rep.fg_edge_bleed_pct);
    out.append(",\"corner_err\":"); vis_append_f2(out, rep.max_corner_err_px);
    out.append(",\"persp_ratio\":"); vis_append_f2(out, rep.max_persp_ratio);
    out.append(",\"uv_rms\":"); vis_append_f2(out, rep.max_uv_rms);
    out.append(",\"jitter_px\":"); vis_append_f2(out, rep.max_temp_jitter_px);
    out.append(",\"wobble_deg\":"); vis_append_f2(out, rep.max_ang_wobble_deg);
    out.append(",\"span_undul\":"); vis_append_f2(out, rep.max_span_undul);
    out.append(",\"ad_ext_apca\":"); vis_append_f2(out, rep.ad_ext_apca);
    out.append(",\"alias_db\":"); vis_append_f2(out, rep.alias_ratio_db);
    out.append(",\"side_ecov\":"); vis_append_f2(out, rep.min_side_edge_cov);
    out.append(",\"perim_spill\":"); vis_append_f2(out, rep.max_perim_spill_pct);
    out.append(",\"replay_hash\":"); out.append(str(rep.replay_hash)[..]);
    out.append(",\"findings\":[");
    var omitted: i64 = 0;
    var emitted: i64 = 0;
    for i in 0..rep.n_findings {
        if out.len > 3600 { omitted += 1; continue; }
        if emitted > 0 { out.push(','); }
        emitted += 1;
        let f = rep.findings[i];
        out.append("{\"code\":"); out.append(str(f.code)[..]);
        out.append(",\"name\":\""); out.append(visual_defect_name(f.code));
        out.append("\",\"inst\":"); out.append(str(f.inst_id)[..]);
        out.append(",\"slot\":"); out.append(str(f.slot_id)[..]);
        out.append(",\"seed\":"); out.append(str(f.seed)[..]);
        out.append(",\"frame\":"); out.append(str(f.frame)[..]);
        out.append(",\"meas\":"); vis_append_f2(out, f.measured);
        out.append(",\"bound\":"); vis_append_f2(out, f.bound);
        out.append(",\"bbox\":[");
        out.append(str(f.bbox[0], ",", f.bbox[1], ",", f.bbox[2], ",", f.bbox[3])[..]);
        out.append("],\"guidance\":\""); out.append(visual_fix_guidance(f.code));
        out.append("\"}");
    }
    out.append("],\"omitted\":"); out.append(str(omitted)[..]);
    out.append("}\n");
    return out;
}

// ============================================================================
// 4b. `53C-GOOSE-WRIGHT`: Zero-Pixel DOM Perceptual Audit (`DomColorBox` + `audit_dom_nodes`)
//     Audits live Blink/Lightpanda computed `(fg, bg, font_px, bbox)` boxes through APCA-W3 `|Lc|`
//     & Machado Deuteranopia CVD `Delta-E` directly into canonical `VisualReport` (`format_agent_packet`!).
// ============================================================================
struct DomColorBox {
    fg_r:    f64    = 0.0,
    fg_g:    f64    = 0.0,
    fg_b:    f64    = 0.0,
    bg_r:    f64    = 1.0,
    bg_g:    f64    = 1.0,
    bg_b:    f64    = 1.0,
    font_px: i64    = 16,
    node_id: i64    = 0,
    bbox:    i64[4] = [0, 0, 0, 0],
}

fn audit_dom_nodes(boxes: const DomColorBox[:], seed: u64, frame: i64, rep: VisualReport&,
                   min_body_lc: f64 = 52.0, min_large_lc: f64 = 45.0, min_cvd_de: f64 = 0.085) -> f64 {
    rep = VisualReport {};
    if !is_finite(min_body_lc) || !is_finite(min_large_lc) || !is_finite(min_cvd_de) ||
       min_body_lc < 0.0 || min_large_lc < 0.0 || min_cvd_de < 0.0 {
        rep.rho = -1.0;
        push_vis_finding(rep, VisualFinding {
            code: VDEF_PERCEPT, seed: seed, frame: frame,
            measured: 0.0, bound: 52.0, bbox: [0, 0, 0, 0], ..
        });
        return -1.0;
    }
    if boxes.len == 0 {
        rep.rho = 1.0;
        rep.pq = 1.0; rep.sq = 1.0; rep.rq = 1.0;
        return rep.rho;
    }
    var min_margin: f64 = 1.0;
    var worst_lc: f64 = 999.0;
    var pass_cnt: i64 = 0;
    for i in 0..boxes.len {
        let b = boxes[i];
        let lc = abs(vis_apca_lc(b.fg_r, b.fg_g, b.fg_b, b.bg_r, b.bg_g, b.bg_b));
        let de = vis_machado_deuteranopia_de(b.fg_r, b.fg_g, b.fg_b, b.bg_r, b.bg_g, b.bg_b);
        let floor_lc = if b.font_px >= 18 { min_large_lc } else { min_body_lc };
        if !is_finite(lc) || !is_finite(de) || !is_finite(floor_lc) || !is_finite(min_cvd_de) {
            if -1.0 < min_margin { min_margin = -1.0; }
            push_vis_finding(rep, VisualFinding {
                code: VDEF_PERCEPT, inst_id: b.node_id, slot_id: i,
                seed: seed, frame: frame, measured: 0.0,
                bound: if is_finite(floor_lc) { floor_lc } else { 52.0 }, bbox: b.bbox,
            });
            continue;
        }
        if lc < worst_lc { worst_lc = lc; }
        let m_lc = (lc - floor_lc) / max(floor_lc, 1.0);
        let m_de = (de - min_cvd_de) / max(min_cvd_de, 1e-6);
        let node_m = if m_lc < m_de { m_lc } else { m_de };
        if node_m < min_margin { min_margin = node_m; }
        if lc >= floor_lc && de >= min_cvd_de {
            pass_cnt += 1;
        } else if lc < floor_lc {
            push_vis_finding(rep, VisualFinding {
                code: VDEF_PERCEPT, inst_id: b.node_id, slot_id: i,
                seed: seed, frame: frame, measured: lc, bound: floor_lc, bbox: b.bbox,
            });
        } else {
            push_vis_finding(rep, VisualFinding {
                code: VDEF_PERCEPT, inst_id: b.node_id, slot_id: i,
                seed: seed, frame: frame, measured: de, bound: min_cvd_de, bbox: b.bbox,
            });
        }
    }
    rep.vis_inst_cnt = boxes.len;
    rep.tp_inst = pass_cnt;
    rep.fn_inst = boxes.len - pass_cnt;
    rep.rq = (pass_cnt * 1.0) / boxes.len;
    rep.sq = 1.0;
    rep.pq = rep.rq;
    rep.ad_ext_apca = if worst_lc < 998.0 { worst_lc } else { 0.0 };
    rep.rho = if pass_cnt == boxes.len && min_margin == 0.0 { 1e-6 } else { min_margin };
    return rep.rho;
}

// ============================================================================
// 5. Pure-CPU 20-Mutant Visual Oracle Self-Test (< 4 ms, 0 GPU, CP-218 & WASM-Ready!)
//    Proves `visual_vopr` passes clean frames (incl. mirror-X, smooth pan, rigid strafe reversal) and KILLS
//    ALL 20 defect families on a synthetic 64x64 scene (VM1..VM16 + VM17 `audit_dom_nodes` + VM18..VM20 `I3b/I8b/I13`).
// ============================================================================
fn visual_vopr_self_test() -> bool {
    let w: i64 = 64; let h: i64 = 64; let n = w * h;
    var rgba: u32[>..] = []; rgba.resize(n, 0xFF181C20);
    var gt:   u16[>..] = []; gt.resize(n, 0);
    var pred: u16[>..] = []; pred.resize(n, 0);
    var fg:   u8[>..]  = []; fg.resize(n, 0);
    var gtu:  u8[>..]  = []; gtu.resize(n, 0);
    var gtv:  u8[>..]  = []; gtv.resize(n, 0);
    // Two clean 16x16 instances (`inst=1` at [8..24, 12..28], `inst=2` at [36..52, 12..28]) w/ exact GT UVs
    for y in 12..28 {
        let vv = (((y - 12) * 255) / 16) as! u8;
        for x in 8..24 {
            let i = y * w + x; gt[i] = 1; pred[i] = 1; rgba[i] = 0xFF566068;
            gtu[i] = (((x - 8) * 255) / 16) as! u8; gtv[i] = vv;
        }
        for x in 36..52 {
            let i = y * w + x; gt[i] = 2; pred[i] = 2; rgba[i] = 0xFF566068;
            gtu[i] = (((x - 36) * 255) / 16) as! u8; gtv[i] = vv;
        }
    }
    let th = VisualThresholds {};
    var rep = VisualReport {};

    // 0. Clean frame + clean quad geometry + mirror-X reprojection + smooth/rigid temporal motion + identical replay MUST pass!
    let _ = audit_visual_frame(rgba[..], gt[..], pred[..], fg[..], w, h, 1, 0, th, rep);
    if !(rep.rho > 0.0 && rep.pq >= 0.99 && rep.n_findings == 0) { return false; }
    var sh: f64[VIS_MAX_SLOT * 8] = [0.0; VIS_MAX_SLOT * 8];
    var sv: u8[VIS_MAX_SLOT] = [0; VIS_MAX_SLOT];
    // Slot 1 exact homography mapping [8..24, 12..28] -> [0..1, 0..1]
    sh[8 + 0] = 1.0 / 16.0; sh[8 + 2] = -8.0 / 16.0; sh[8 + 4] = 1.0 / 16.0; sh[8 + 5] = -12.0 / 16.0; sv[1] = 1;
    // Slot 2 exact homography mapping [36..52, 12..28] -> [0..1, 0..1]
    sh[16 + 0] = 1.0 / 16.0; sh[16 + 2] = -36.0 / 16.0; sh[16 + 4] = 1.0 / 16.0; sh[16 + 5] = -12.0 / 16.0; sv[2] = 1;
    let c_qx: f64[4] = [8.0, 24.0, 24.0, 8.0];
    let c_qy: f64[4] = [12.0, 12.0, 28.0, 28.0];
    let c_h: f64[8] = [0.0625, 0.0, -0.5, 0.0, 0.0625, -0.75, 0.0, 0.0];
    if !(audit_quad_geometry_th(1, 1, 0, c_qx, c_qy, c_h, th, rep) > 0.0) { return false; }
    // Mirror-X reflection correspondence MUST pass when `allow_mirror_x == true`!
    let mir_qx: f64[4] = [24.0, 8.0, 8.0, 24.0];
    if !(audit_quad_reprojection(1, 1, 1, 0, mir_qx, c_qy, c_qx, c_qy, true, th, rep) > 0.0) { return false; }
    let _ = audit_uv_field_reprojection(gt[..], gtu[..], gtv[..], pred[..], fg[..], sh[..], sv[..], w, h, 1, 0, th, rep);
    if !(rep.rho > 0.0 && rep.max_uv_rms < 0.05) { return false; }
    // Clean temporal path: pure rigid strafe reversal (+8px then -8px on ALL 4 corners identically) MUST pass!
    var ts_ok = VisualTemporalState {};
    let rq0: f64[4] = [10.0, 30.0, 30.0, 10.0];
    let rq1: f64[4] = [18.0, 38.0, 38.0, 18.0];
    let rqy: f64[4] = [10.0, 10.0, 30.0, 30.0];
    let _ = audit_temporal_quad(ts_ok, 1, 1, 0, rq0, rqy, th, rep);
    let _ = audit_temporal_quad(ts_ok, 1, 1, 1, rq1, rqy, th, rep);
    if !(audit_temporal_quad(ts_ok, 1, 1, 2, rq0, rqy, th, rep) > 0.0 && rep.rho > 0.0) { return false; }
    let d_a = visual_replay_digest_frame(0, rgba[..], pred[..], w, h, rep);
    let d_b = visual_replay_digest_frame(0, rgba[..], pred[..], w, h, rep);
    if !(audit_replay_determinism(1, 0, d_a, d_b, rep) > 0.0) { return false; }

    // VM1: Spanning Merge (1 slot spans both instances -> must emit VDEF_SPAN_MERGE)
    var m_pred: u16[>..] = []; m_pred.resize(n, 0);
    for i in 0..n { m_pred[i] = if gt[i] > 0 { 1 } else { 0 }; }
    let _ = audit_visual_frame(rgba[..], gt[..], m_pred[..], fg[..], w, h, 2, 1, th, rep);
    var k1 = false; for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_SPAN_MERGE { k1 = true; } }
    if !k1 { return false; }

    // VM2: Slice / Cut (chop bottom half of inst 1 -> must emit VDEF_INST_UNDER or VDEF_EDGE_SLICE)
    for i in 0..n { m_pred[i] = pred[i]; }
    for y in 20..28 { for x in 8..24 { m_pred[y * w + x] = 0; } }
    let _ = audit_visual_frame(rgba[..], gt[..], m_pred[..], fg[..], w, h, 3, 2, th, rep);
    var k2 = false;
    for i in 0..rep.n_findings {
        if rep.findings[i].code == VDEF_INST_UNDER || rep.findings[i].code == VDEF_EDGE_SLICE { k2 = true; }
    }
    if !k2 { return false; }

    // VM3: Distant/Instance Miss (erase inst 2 -> must emit VDEF_FAR_MISS)
    for i in 0..n { m_pred[i] = if gt[i] == 2 { 0 } else { pred[i] }; }
    let _ = audit_visual_frame(rgba[..], gt[..], m_pred[..], fg[..], w, h, 4, 3, th, rep);
    var k3 = false; for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_FAR_MISS { k3 = true; } }
    if !k3 { return false; }

    // VM4: Twisted Bowtie Quad (swap bottom corners -> must emit VDEF_QUAD_TWIST)
    let bqx: f64[4] = [8.0, 24.0, 8.0, 24.0];
    let bqy: f64[4] = [12.0, 12.0, 28.0, 28.0];
    let idh: f64[8] = [0.0625, 0.0, -0.5, 0.0, 0.0625, -0.75, 0.0, 0.0];
    rep = VisualReport {};
    let _ = audit_quad_geometry(1, 5, 4, bqx, bqy, idh, rep);
    var k4 = false; for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_QUAD_TWIST { k4 = true; } }
    if !k4 { return false; }

    // VM5: Glare Sticker (blinding #FFFFFF on #181C20 wall -> must emit VDEF_PERCEPT)
    var m_rgba: u32[>..] = []; m_rgba.resize(n, 0);
    for i in 0..n { m_rgba[i] = if gt[i] == 1 { 0xFFFFFFFF } else { rgba[i] }; }
    let _ = audit_visual_frame(m_rgba[..], gt[..], pred[..], fg[..], w, h, 6, 5, th, rep);
    var k5 = false; for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_PERCEPT { k5 = true; } }
    if !k5 { return false; }

    // VM6: Triangular / Perspective Warp Skew & Reprojection Error (`VDEF_REPROJ_ERR` via BOTH quad & UV field!)
    let gt_qx: f64[4] = [8.0, 24.0, 24.0, 8.0];
    let gt_qy: f64[4] = [12.0, 12.0, 28.0, 28.0];
    let sk_qx: f64[4] = [8.0, 24.0, 24.0, 20.0]; // bottom-left collapsed 12px toward BR (triangular slice!)
    let sk_qy: f64[4] = [12.0, 12.0, 28.0, 24.0];
    rep = VisualReport {};
    let _ = audit_quad_reprojection(1, 1, 7, 6, sk_qx, sk_qy, gt_qx, gt_qy, false, th, rep);
    var k6a = false; for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_REPROJ_ERR { k6a = true; } }
    // Skewed UV homography (sheared by +0.35 in u!)
    var sh_bad = sh;
    sh_bad[8 + 1] = 0.035; // shear u += 0.035 * y!
    rep = VisualReport {};
    let _ = audit_uv_field_reprojection(gt[..], gtu[..], gtv[..], pred[..], fg[..], sh_bad[..], sv[..], w, h, 7, 6, th, rep);
    var k6b = false; for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_REPROJ_ERR { k6b = true; } }
    if !(k6a && k6b) { return false; }

    // VM7: Frame-to-Frame Corner Shaking / Undulation (`+7 px` then `-7 px` corner bounce -> `VDEF_TEMP_JITTER`!)
    var ts = VisualTemporalState {};
    rep = VisualReport {};
    let qx0: f64[4] = [10.0, 50.0, 50.0, 10.0]; let qy0: f64[4] = [10.0, 10.0, 40.0, 40.0];
    let qx1: f64[4] = [17.0, 50.0, 50.0, 10.0]; let qy1: f64[4] = [10.0, 10.0, 40.0, 40.0];
    let qx2: f64[4] = [10.0, 50.0, 50.0, 10.0]; let qy2: f64[4] = [10.0, 10.0, 40.0, 40.0];
    let _ = audit_temporal_quad(ts, 1, 8, 0, qx0, qy0, th, rep);
    let _ = audit_temporal_quad(ts, 1, 8, 1, qx1, qy1, th, rep);
    let _ = audit_temporal_quad(ts, 1, 8, 2, qx2, qy2, th, rep);
    var k7 = false;
    for i in 0..rep.n_findings {
        if rep.findings[i].code == VDEF_TEMP_JITTER && rep.findings[i].bound == th.max_temp_jitter_px { k7 = true; }
    }
    if !k7 { return false; }

    // VM8: Edge-Angle Rotational Wobble (small 4px tilt reversal on a 30px edge -> >10 deg wobble -> `VDEF_TEMP_JITTER`!)
    var ts2 = VisualTemporalState {};
    rep = VisualReport {};
    let wx0: f64[4] = [20.0, 44.0, 44.0, 20.0]; let wy0: f64[4] = [20.0, 20.0, 44.0, 44.0];
    let wx1: f64[4] = [20.0, 44.0, 44.0, 20.0]; let wy1: f64[4] = [22.0, 18.0, 42.0, 46.0];
    let wx2: f64[4] = [20.0, 44.0, 44.0, 20.0]; let wy2: f64[4] = [20.0, 20.0, 44.0, 44.0];
    let _ = audit_temporal_quad(ts2, 2, 9, 0, wx0, wy0, th, rep);
    let _ = audit_temporal_quad(ts2, 2, 9, 1, wx1, wy1, th, rep);
    let _ = audit_temporal_quad(ts2, 2, 9, 2, wx2, wy2, th, rep);
    var k8 = false;
    for i in 0..rep.n_findings {
        if rep.findings[i].code == VDEF_TEMP_JITTER && rep.findings[i].bound == th.max_ang_wobble_deg { k8 = true; }
    }
    if !k8 { return false; }

    // VM9: Local Occlusion-Boundary Rim Bleed (bleed along a small FG bar touching inst 1 while huge distant FG
    // dilutes global bleed -> MUST trigger `VDEF_EDGE_BLEED`!)
    var m_fg: u8[>..] = []; m_fg.resize(n, 0);
    for i in 0..n { m_pred[i] = pred[i]; }
    // Huge distant weapon/HUD FG (bottom half, rows 36..62)
    for y in 36..62 { for x in 4..60 { m_fg[y * w + x] = 1; } }
    // Small FG occluder strip right along inst 1's left rim (cols 6..10, rows 12..28) with bleed on cols 8..10!
    for y in 12..28 { for x in 6..10 { m_fg[y * w + x] = 1; } }
    let _ = audit_visual_frame(rgba[..], gt[..], m_pred[..], m_fg[..], w, h, 10, 9, th, rep);
    var k9 = false; for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_EDGE_BLEED { k9 = true; } }
    if !k9 { return false; }

    // VM10: Non-Deterministic Replay Drift (perturbed digest -> MUST trigger `VDEF_REPLAY_DRIFT`!)
    rep = VisualReport {};
    let _ = audit_replay_determinism(11, 10, d_a, d_a ^ 1, rep);
    var k10 = false; for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_REPLAY_DRIFT { k10 = true; } }
    if !k10 { return false; }

    // VM11: Triangle Collapse (`min_corner_sin < 0.24`, obtuse 175-deg corner on convex quad -> exact `min_corner_sin` finding!)
    let tri_qx: f64[4] = [8.0, 24.0, 24.0, 16.0];
    let tri_qy: f64[4] = [12.0, 12.0, 28.0, 20.5];
    rep = VisualReport {};
    let _ = audit_quad_geometry_th(1, 12, 11, tri_qx, tri_qy, c_h, th, rep);
    var k11 = false;
    for i in 0..rep.n_findings {
        if rep.findings[i].code == VDEF_REPROJ_ERR && rep.findings[i].bound == th.min_corner_sin { k11 = true; }
    }
    if !k11 { return false; }

    // VM12: Extreme Perspective Warp Pinch (`det_max / det_min > 28.0` via strong projective `h[6]` -> exact `max_persp_ratio` finding!)
    // At x=8: wn=0.72; at x=24: wn=0.16 -> det_max/det_min = (0.72/0.16)^3 = 91.1 > 28.0!
    let ph: f64[8] = [0.0625, 0.0, -0.5, 0.0, 0.0625, -0.75, -0.035, 0.0];
    rep = VisualReport {};
    let _ = audit_quad_geometry_th(1, 13, 12, c_qx, c_qy, ph, th, rep);
    var k12 = false;
    for i in 0..rep.n_findings {
        if rep.findings[i].code == VDEF_REPROJ_ERR && rep.findings[i].bound == th.max_persp_ratio { k12 = true; }
    }
    if !k12 { return false; }

    // VM13: Stale / Mismatched Homography UV Round-Trip (`H * q_k != uv_k` -> exact `max_uv_roundtrip` finding!)
    let stale_h: f64[8] = [0.0625, 0.0, -0.30, 0.0, 0.0625, -0.75, 0.0, 0.0];
    rep = VisualReport {};
    let _ = audit_quad_geometry_th(1, 14, 13, c_qx, c_qy, stale_h, th, rep);
    var k13 = false;
    for i in 0..rep.n_findings {
        if rep.findings[i].code == VDEF_REPROJ_ERR && rep.findings[i].bound == th.max_uv_roundtrip { k13 = true; }
    }
    if !k13 { return false; }

    // VM14: Pure Diagonal Span Breathing / Undulation (symmetric 0-deg-wobble expansion/contraction -> exact `max_span_undul` finding!)
    var ts3 = VisualTemporalState {};
    rep = VisualReport {};
    let sx0: f64[4] = [20.0, 44.0, 44.0, 20.0]; let sy0: f64[4] = [20.0, 20.0, 44.0, 44.0];
    let sx1: f64[4] = [18.0, 46.0, 46.0, 18.0]; let sy1: f64[4] = [18.0, 18.0, 46.0, 46.0];
    let _ = audit_temporal_quad(ts3, 3, 15, 0, sx0, sy0, th, rep);
    let _ = audit_temporal_quad(ts3, 3, 15, 1, sx1, sy1, th, rep);
    let _ = audit_temporal_quad(ts3, 3, 15, 2, sx0, sy0, th, rep);
    var k14 = false;
    for i in 0..rep.n_findings {
        if rep.findings[i].code == VDEF_TEMP_JITTER && rep.findings[i].bound == th.max_span_undul { k14 = true; }
    }
    if !k14 { return false; }

    // VM15: Nyquist High-Frequency Spectral Aliasing Mutant (1-px checkerboard shimmer -> `VDEF_ALIAS_BAND`!)
    let sp_clean = vis_octave_spectrum(rgba[..], w, h, 0, 0, w, h, 1);
    var m_alias: u32[>..] = []; m_alias.resize(n, 0);
    for y in 0..h {
        for x in 0..w {
            m_alias[y * w + x] = if ((x ^ y) & 1) == 0 { 0xFFE8E8E8 } else { 0xFF181818 };
        }
    }
    let sp_bad = vis_octave_spectrum(m_alias[..], w, h, 0, 0, w, h, 1);
    rep = VisualReport {};
    let _ = audit_spectral_aliasing(m_alias[..], w, h, 16, 14, th, rep);
    var k15 = false;
    for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_ALIAS_BAND { k15 = true; } }
    if !(k15 && rep.rho < 0.0 && sp_clean.alias_ratio_db <= th.max_alias_db && vis_spectral_dist_db(sp_clean, sp_bad) > 5.0) { return false; }

    // VM16: MapSynth Slope-Band Octave Spectrum + Structure-Tensor Anisotropy (`grain_coh`):
    // (a) Isotropic 8-px wave (`tr > 1e-8`, kills hardcoded `1.0` mutant!) -> `grain_coh < 0.10`;
    // (b) 45-deg diagonal stripe (`jxx == jyy`, `jxy != 0`, kills deleted `+4*jxy^2` mutant!) -> `grain_coh > 0.80`;
    // (c) Half-flat sky + half-stripe -> `grain_coh > 0.80` (kills flat-tile dilution mutant!);
    // (d) 1-px checkerboard (`hh`-only) -> `db[0] > slope_db[0] + 20.0` (kills `se = be` mutant!).
    var m_iso: u32[>..] = []; m_iso.resize(n, 0);
    var m_diag: u32[>..] = []; m_diag.resize(n, 0);
    var m_half: u32[>..] = []; m_half.resize(n, 0);
    for y in 0..h {
        let vh = (((sin(y * 0.785398) * 0.35 + 0.5) * 255.0) as! u32) & 255;
        let px_h = 0xFF000000 | (vh << 16) | (vh << 8) | vh;
        for x in 0..w {
            let vi = (((0.5 + 0.22 * sin(x * 0.785398) + 0.22 * sin(y * 0.785398)) * 255.0) as! u32) & 255;
            let vd = (((0.5 + 0.35 * sin((x + y) * 0.785398)) * 255.0) as! u32) & 255;
            m_iso[y * w + x]  = 0xFF000000 | (vi << 16) | (vi << 8) | vi;
            m_diag[y * w + x] = 0xFF000000 | (vd << 16) | (vd << 8) | vd;
            m_half[y * w + x] = if y < h / 2 { 0xFF808080 } else { px_h };
        }
    }
    let sp_iso  = vis_octave_spectrum(m_iso[..],  w, h, 0, 0, w, h, 1);
    let sp_diag = vis_octave_spectrum(m_diag[..], w, h, 0, 0, w, h, 1);
    let sp_half = vis_octave_spectrum(m_half[..], w, h, 0, 0, w, h, 1);
    if !(sp_iso.grain_coh < 0.10 && sp_diag.grain_coh > 0.80 && sp_half.grain_coh > 0.80) { return false; }
    if !(sp_half.slope_db[2] > sp_half.slope_db[0] + 6.0 && sp_bad.db[0] > sp_bad.slope_db[0] + 20.0) { return false; }

    // Edge-case guards: stride <= 0, stride > w/16, OOB/inverted ROI, and undersized image must return 0 tiles safely!
    if vis_octave_spectrum(rgba[..], w, h, 0, 0, w, h, 0).tiles != 0 { return false; }
    if vis_octave_spectrum(rgba[..], w, h, 0, 0, w, h, -1).tiles != 0 { return false; }
    if vis_octave_spectrum(rgba[..], w, h, 0, 0, w, h, 5).tiles != 0 { return false; }
    if vis_octave_spectrum(rgba[..], w, h, -1, 0, w, h, 1).tiles != 0 { return false; }
    if vis_octave_spectrum(rgba[..], w, h, 0, 0, w + 1, h, 1).tiles != 0 { return false; }
    if vis_octave_spectrum(rgba[..], w, h, 40, 0, 20, h, 1).tiles != 0 { return false; }
    if vis_octave_spectrum(rgba[..], 8, 8, 0, 0, 8, 8, 1).tiles != 0 { return false; }

    let pkt = format_agent_packet(rep);
    if !(pkt.len > 32 && pkt.len <= 4096) { return false; }

    // VM17 (`53C-GOOSE-WRIGHT`): Zero-pixel `audit_dom_nodes` clean pass + low-contrast/CVD fail!
    let good_dom: DomColorBox[1] = [DomColorBox {
        fg_r: 0.97, fg_g: 0.98, fg_b: 0.99, bg_r: 0.06, bg_g: 0.09, bg_b: 0.16,
        font_px: 16, node_id: 1, bbox: [10, 10, 120, 40],
    }];
    var dom_rep = VisualReport {};
    if !(audit_dom_nodes(good_dom[..], 7, 0, dom_rep) > 0.0 && dom_rep.n_findings == 0) { return false; }
    let bad_dom: DomColorBox[1] = [DomColorBox {
        fg_r: 0.47, fg_g: 0.47, fg_b: 0.47, bg_r: 0.50, bg_g: 0.50, bg_b: 0.50,
        font_px: 14, node_id: 2, bbox: [20, 50, 140, 72],
    }];
    if !(audit_dom_nodes(bad_dom[..], 8, 1, dom_rep) <= 0.0 && dom_rep.n_findings == 1 &&
         dom_rep.findings[0].code == VDEF_PERCEPT) { return false; }
    let nan_v = 0.0 / 0.0;
    let nan_dom: DomColorBox[1] = [DomColorBox {
        fg_r: nan_v, fg_g: 0.5, fg_b: 0.5, bg_r: 0.1, bg_g: 0.1, bg_b: 0.1,
        font_px: 16, node_id: 3, bbox: [0, 0, 50, 20],
    }];
    if !(audit_dom_nodes(nan_dom[..], 9, 2, dom_rep) < 0.0 && dom_rep.n_findings == 1) { return false; }
    let dpkt = format_agent_packet(dom_rep);
    if !(dpkt.len > 32 && dpkt.len <= 4096) { return false; }

    // VM18 (`I3b`): Single-Side 1-px Edge Erosion Mutant (strip ONLY left 1-px column of inst 1 -> kills aggregate blindness!)
    for i in 0..n { m_pred[i] = pred[i]; }
    for y in 12..28 { m_pred[y * w + 8] = 0; }
    rep = VisualReport {};
    let _ = audit_visual_frame(rgba[..], gt[..], m_pred[..], fg[..], w, h, 18, 18, th, rep);
    var k18 = false;
    for i in 0..rep.n_findings {
        if rep.findings[i].code == VDEF_EDGE_SLICE && rep.findings[i].bound == th.min_side_edge_cov { k18 = true; }
    }
    if !(k18 && rep.min_side_edge_cov < 0.05) { return false; }

    // VM19 (`I8b`): Pillar-Occluded Left-Bezel UV Shift Mutant (`u_span < 0.80` + inward +4-px shift on slot 1 ONLY -> `oob_sq == 0`, `rss_u == 0`, slot 2 clean -> 100% isolated `I8b`!)
    var occ_fg: u8[>..] = []; occ_fg.resize(n, 0);
    for y in 12..28 { for x in 19..24 { occ_fg[y * w + x] = 1; } } // pillar occludes right 31% of inst 1 (`gu_span = 0.69 < 0.80`!)
    var sh_lag = sh;
    sh_lag[8 + 2] = -4.0 / 16.0; // pu = gu + 0.25 in [0.25, 0.94] -> strictly in-bounds (`oob_sq == 0`), isolates `bdr_u_sq`!
    rep = VisualReport {};
    let _ = audit_uv_field_reprojection(gt[..], gtu[..], gtv[..], pred[..], occ_fg[..], sh_lag[..], sv[..], w, h, 19, 19, th, rep);
    if !(rep.n_findings == 1 && rep.findings[0].code == VDEF_REPROJ_ERR && rep.findings[0].inst_id == 1) { return false; }

    // VM20 (`I13`): Residual Carrier-Chroma Perimeter Halo Mutant (clean neutral ad passes; 1-px raw cyan halo -> `VDEF_CARRIER_SPILL`!)
    var raw_c: u32[>..] = []; raw_c.resize(n, 0xFF181C20);
    var p3_ok: u32[>..] = []; p3_ok.resize(n, 0xFF181C20);
    var p3_hl: u32[>..] = []; p3_hl.resize(n, 0xFF181C20);
    for y in 12..28 {
        for x in 8..24 {
            let i = y * w + x;
            raw_c[i] = 0xFF28C8DC; // bright cyan carrier
            p3_ok[i] = 0xFF34383C; // clean despilled slate ad
            p3_hl[i] = if x == 8 || x == 23 || y == 12 || y == 27 { 0xFF28C8DC } else { 0xFF34383C };
        }
    }
    rep = VisualReport {};
    let _ = audit_carrier_spill(raw_c[..], p3_ok[..], gt[..], fg[..], w, h, 20, 19, th, rep);
    if !(rep.max_perim_spill_pct < 1.0 && rep.n_findings == 0) { return false; }
    rep = VisualReport {};
    let _ = audit_carrier_spill(raw_c[..], p3_hl[..], gt[..], fg[..], w, h, 20, 20, th, rep);
    var k20 = false;
    for i in 0..rep.n_findings { if rep.findings[i].code == VDEF_CARRIER_SPILL { k20 = true; } }
    return k20 && rep.max_perim_spill_pct > 25.0;
}

#assert !effects<audit_visual_frame>().has(Alloc) && !effects<audit_visual_frame>().has(Blocking);
#assert !effects<audit_quad_geometry_th>().has(Alloc) && !effects<audit_quad_geometry_th>().has(Blocking);
#assert !effects<audit_quad_reprojection>().has(Alloc) && !effects<audit_quad_reprojection>().has(Blocking);
#assert !effects<audit_uv_field_reprojection>().has(Alloc) && !effects<audit_uv_field_reprojection>().has(Blocking);
#assert !effects<audit_temporal_quad>().has(Alloc) && !effects<audit_temporal_quad>().has(Blocking);
#assert !effects<vis_octave_spectrum>().has(Alloc) && !effects<vis_octave_spectrum>().has(Blocking);
#assert !effects<vis_spectral_dist_db>().has(Alloc) && !effects<vis_spectral_dist_db>().has(Blocking);
#assert !effects<audit_spectral_aliasing>().has(Alloc) && !effects<audit_spectral_aliasing>().has(Blocking);
#assert !effects<audit_carrier_spill>().has(Alloc) && !effects<audit_carrier_spill>().has(Blocking);
#assert !effects<visual_replay_digest_frame>().has(Alloc) && !effects<visual_replay_digest_frame>().has(Blocking);
#assert !effects<audit_replay_determinism>().has(Alloc) && !effects<audit_replay_determinism>().has(Blocking);
#assert !effects<audit_dom_nodes>().has(Alloc) && !effects<audit_dom_nodes>().has(Blocking);
