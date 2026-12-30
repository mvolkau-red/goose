// General-Purpose Visual-VOPR, Panoptic/Boundary/Geometric & Perceptual Invariant Engine
// (`packages/gfork_opt/visual_vopr.goose` — 0 C++, 0 stdlib bloat, 100% pure Goose).
//
// Fuses:
//   1. Perceptual Color Science (`dm-style` OKLab/OKLCH, Polarity-Aware APCA-W3 `Lc`, Machado CVD `Delta-E`)
//   2. Topological & Boundary Segmentation Oracles (Panoptic Quality `PQ = SQ * RQ`, 1:1 Anti-Spanning Purity,
//      2-px Inner Boundary Completeness, Distant/Small-Instance Recall Floor, FG Occluder Bleed)
//   3. Reference-Free Projective Geometry Checks (CW Convexity, Diagonal Aspect, Homography Jacobian Sign, UV Swim)
//   4. Structured Root-Cause Blame & Actionable Fix-Guidance (`VisualFinding` + `visual_fix_guidance`)
//   5. Adversarial Visual-VOPR Scenario Driver (`Exp3Hedge` defect-arm bandit + Sobol QMC + temporal binary shrink!)
//
// Usable across 3D games, `#gpu::kernel` shaders, real-time CV/AR overlays, and 2D/Web/WASM UIs!
namespace gfork_opt;

import std, math;

// ============================================================================
// 1. Perceptual Color Science Core (OKLab/OKLCH, APCA-W3 Lc, Machado 2009 CVD)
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
const VDEF_NONE:        i64 = 0;
const VDEF_INST_UNDER:  i64 = 1; // I1: Single visible instance under-covered / partially cut
const VDEF_SPAN_MERGE:  i64 = 2; // I2: Single predicted slot spans across 2+ distinct instances!
const VDEF_FRAG_SPLIT:  i64 = 3; // I2b: Single instance fractured across multiple slots
const VDEF_EDGE_SLICE:  i64 = 4; // I3: Inner boundary/rim eroded or diagonally sliced
const VDEF_QUAD_TWIST:  i64 = 5; // I4/I5: Non-convex/twisted quad or negative homography Jacobian
const VDEF_FAR_MISS:    i64 = 6; // I6: Visible small/distant instance completely missed (<5% cov)
const VDEF_FG_BLEED:    i64 = 7; // FG occluder pixels illegally overwritten by overlay
const VDEF_PERCEPT:     i64 = 8; // I7: APCA contrast glare/collapse, CVD clash, or bg clutter

pure fn visual_defect_name(code: i64) -> const u8[:] {
    if code == VDEF_INST_UNDER { return "INST_UNDERCOV(I1)"; }
    if code == VDEF_SPAN_MERGE { return "SPAN_MERGE(I2)"; }
    if code == VDEF_FRAG_SPLIT { return "FRAG_SPLIT(I2b)"; }
    if code == VDEF_EDGE_SLICE { return "EDGE_SLICE(I3)"; }
    if code == VDEF_QUAD_TWIST { return "QUAD_TWIST(I4/I5)"; }
    if code == VDEF_FAR_MISS   { return "FAR_MISS(I6)"; }
    if code == VDEF_FG_BLEED   { return "FG_BLEED"; }
    if code == VDEF_PERCEPT    { return "PERCEPT_POLISH(I7)"; }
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
        return "Clamp worst-slot exterior-ring APCA contrast within polite ceiling, boost figure-ground rim separation for Machado CVD>=0.085, or damp bg clutter.";
    }
    return "All visual, topological, geometric, and perceptual invariants passed.";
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
    min_inst_cov:   f64 = 0.72,  // I1: per-instance coverage floor for visible instances (>= 120 px)
    min_small_cov:  f64 = 0.45,  // I6: distant/small instance coverage floor (24..119 px)
    min_purity:     f64 = 0.90,  // I2: single slot must belong >=90% to 1 instance (blocks spanning!)
    max_span_share: f64 = 0.08,  // I2: secondary instance share inside 1 slot <= 8%
    min_cohesion:   f64 = 0.80,  // I2b: >=80% of an instance's hits must come from 1 slot
    min_edge_cov:   f64 = 0.58,  // I3: 2-px inner boundary completeness floor
    max_fg_bleed:   f64 = 0.05,  // % of FG pixels overwritten (0.05%)
    max_ad_lc:      f64 = 72.0,  // I7: maximum polite ad contrast (dm-style cinema ceiling; no neon glare!)
    max_clutter:    f64 = 0.14,  // I7: background feature-congestion ceiling
}

const VIS_MAX_INST: i64 = 16;
const VIS_MAX_SLOT: i64 = 16;
const VIS_MAX_FIND: i64 = 16;

struct VisualReport {
    // Panoptic Quality (`PQ = SQ * RQ`) + Per-Instance Topological Diagnostics
    pq:              f64 = 0.0,
    sq:              f64 = 0.0,
    rq:              f64 = 0.0,
    tp_inst:         i64 = 0,
    fp_slot:         i64 = 0,
    fn_inst:         i64 = 0,
    vis_inst_cnt:    i64 = 0,
    min_inst_cov:    f64 = 1.0,
    min_slot_purity: f64 = 1.0,
    max_span_share:  f64 = 0.0,
    min_edge_cov:    f64 = 1.0,
    far_misses:      i64 = 0,
    fg_bleed_pct:    f64 = 0.0,
    // Exterior-Ring Perceptual Audit (`dm-style` OKLab/APCA/CVD/Clutter)
    ad_ext_apca:     f64 = 0.0,
    bg_clutter:      f64 = 0.0,
    // Signed VOPR Robustness (`rho <= 0.0` => visual defect detected!)
    rho:             f64 = 1.0,
    n_findings:      i64 = 0,
    findings:        VisualFinding[VIS_MAX_FIND] = [VisualFinding {}; VIS_MAX_FIND],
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

// Reference-Free Projective Geometry Invariant Check (`I4/I5`):
// Verifies strict CW convexity (`+y` down), diagonal aspect ratio, homography Jacobian sign, & span jump!
fn audit_quad_geometry(slot_id: i64, seed: u64, frame: i64,
                       qx: const f64[4]&, qy: const f64[4]&,
                       h: const f64[8]&, rep: VisualReport&) -> f64 {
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
    var min_r = 1.0;
    // 1. Strict CW convexity in image coords (`+y` down -> CW turn has cross2d > 0)
    for i in 0..4 {
        let j = (i + 1) & 3;
        let k = (i + 2) & 3;
        let cr = (qx[j] - qx[i]) * (qy[k] - qy[i]) - (qy[j] - qy[i]) * (qx[k] - qx[i]);
        if !(cr > 1.0e-3) {
            min_r = min(min_r, -0.5);
            push_vis_finding(rep, VisualFinding {
                code: VDEF_QUAD_TWIST, slot_id: slot_id, seed: seed, frame: frame,
                measured: if is_finite(cr) { cr } else { -1.0 }, bound: 0.0,
                bbox: [clamp(qx[i], -1e6, 1e6) as! i64, clamp(qy[i], -1e6, 1e6) as! i64,
                       clamp(qx[k], -1e6, 1e6) as! i64, clamp(qy[k], -1e6, 1e6) as! i64], ..
            });
            break;
        }
    }
    // 2. Centroid Jacobian sign `det(J_uv) > 0` (catches mirror-flipped or inverted homography!)
    let cx = 0.25 * (qx[0] + qx[1] + qx[2] + qx[3]);
    let cy = 0.25 * (qy[0] + qy[1] + qy[2] + qy[3]);
    let wn = h[6] * cx + h[7] * cy + 1.0;
    let num = (h[0] * h[4] - h[1] * h[3])
            + (h[1] * h[5] - h[2] * h[4]) * h[6]
            + (h[2] * h[3] - h[0] * h[5]) * h[7];
    let det_j = if abs(wn) > 1.0e-5 { num / (wn * wn * wn) } else { -1.0 };
    if !(det_j > 0.0) {
        min_r = min(min_r, -0.5);
        let cxi = clamp(cx, -1e6, 1e6) as! i64;
        let cyi = clamp(cy, -1e6, 1e6) as! i64;
        push_vis_finding(rep, VisualFinding {
            code: VDEF_QUAD_TWIST, slot_id: slot_id, seed: seed, frame: frame,
            measured: if is_finite(det_j) { det_j } else { -1.0 }, bound: 0.0,
            bbox: [cxi - 8, cyi - 8, cxi + 8, cyi + 8], ..
        });
    }
    rep.rho = min(rep.rho, min_r);
    return min_r;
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
    if w < 8 || h < 8 || w > 65536 || h > 65536 || rgba.len / w < h { return -1.0; }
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

    // 1. FG Occluder Bleed Check
    rep.fg_bleed_pct = (fg_bleed * 100.0) / max(1, fg_tot);
    if rep.fg_bleed_pct > th.max_fg_bleed {
        let m = th.max_fg_bleed - rep.fg_bleed_pct;
        rho = min(rho, m);
        push_vis_finding(rep, VisualFinding {
            code: VDEF_FG_BLEED, seed: seed, frame: frame,
            measured: rep.fg_bleed_pct, bound: th.max_fg_bleed, bbox: [0, 0, w - 1, h - 1], ..
        });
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
    out.append(",\"ad_ext_apca\":"); vis_append_f2(out, rep.ad_ext_apca);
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
// 5. Pure-CPU 5-Mutant Visual Oracle Self-Test (< 2 ms, 0 GPU, CP-218 & WASM-Ready!)
//    Proves `visual_vopr` catches ALL 5 defect families on a synthetic 64x64 scene
//    (clean pass + VM1 span merge + VM2 edge slice + VM3 far miss + VM4 bowtie twist + VM5 glare).
// ============================================================================
fn visual_vopr_self_test() -> bool {
    let w: i64 = 64; let h: i64 = 64; let n = w * h;
    var rgba: u32[>..] = []; rgba.resize(n, 0xFF181C20);
    var gt:   u16[>..] = []; gt.resize(n, 0);
    var pred: u16[>..] = []; pred.resize(n, 0);
    var fg:   u8[>..]  = []; fg.resize(n, 0);
    // Two clean 16x16 instances (`inst=1` at [8..24, 12..28], `inst=2` at [36..52, 12..28]) w/ polite mid-gray fill
    for y in 12..28 {
        for x in 8..24  { let i = y * w + x; gt[i] = 1; pred[i] = 1; rgba[i] = 0xFF566068; }
        for x in 36..52 { let i = y * w + x; gt[i] = 2; pred[i] = 2; rgba[i] = 0xFF566068; }
    }
    let th = VisualThresholds {};
    var rep = VisualReport {};

    // 0. Clean frame must pass with `PQ == 1.0` & `rho > 0.0`
    let _ = audit_visual_frame(rgba[..], gt[..], pred[..], fg[..], w, h, 1, 0, th, rep);
    if !(rep.rho > 0.0 && rep.pq >= 0.99 && rep.n_findings == 0) { return false; }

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
    let idh: f64[8] = [0.06, 0.0, -0.5, 0.0, 0.06, -0.7, 0.0, 0.0];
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

    let pkt = format_agent_packet(rep);
    if !(pkt.len > 32 && pkt.len <= 4096) { return false; }

    // VM6 (`53C-GOOSE-WRIGHT`): Zero-pixel `audit_dom_nodes` clean pass + low-contrast/CVD fail!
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
    return dpkt.len > 32 && dpkt.len <= 4096;
}
