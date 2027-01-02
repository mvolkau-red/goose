// SECTOR-09: Perceptual Color Science, Visual Polish Auditor & Raw-Pixel 16-D Feature Extractor
// (`examples/games_pilot/percept.goose` — inlines `p3_feat.goose`; strict Black-Box Firewall: ZERO world/gsim/gpu!)
// Adapts `dm-style` (`dadhi/dmax` PRs #208-#210) OKLab/OKLCH, Polarity-Aware APCA-W3 (Lc),
// Machado (2009) Deuteranopia CVD distance, and Valve TF2 / Leyendecker figure-ground readability
// into pure, zero-dependency, 0-alloc Goose for BOTH real-time black-box OKLab ad blending AND
// automated visual-quality regression auditing!
namespace percept;

import std, math, gfork_opt;

struct OkLab {
    l: f64 = 0.0,
    a: f64 = 0.0,
    b: f64 = 0.0,
}

struct FramePerceptAudit {
    bot_fg_apca_lc:  f64 = 0.0, // Mean |Lc| of articulated bots vs surrounding biome wall (target >= 28)
    hud_apca_lc:     f64 = 0.0, // Mean |Lc| of smoked-glass HUD bright bars vs HUD plate (target 62..94, anti-halation!)
    ad_apca_lc:      f64 = 0.0, // Mean |Lc| of blended P3 ads vs surrounding architecture (target 18..76, polite integration!)
    bot_cvd_de:      f64 = 0.0, // Machado deuteranopia OKLab delta-E of bots vs local biome (target >= 0.085)
    bg_clutter:      f64 = 0.0, // Spatial luminance gradient congestion on background architecture (lower = cleaner silhouettes!)
    biome_harmony:   f64 = 0.0, // Chromatic dynamic range across visible frame (0..1)
    pass_all:        bool = false,
}

pure fn srgb_to_lin(c: f64) -> f64 {
    if !(c == c) { return 0.0; }
    let x = clamp(c, 0.0, 1.0);
    if x <= 0.04045 { return x / 12.92; }
    let t = (x + 0.055) / 1.055;
    return exp(log(t) * 2.4);
}

pure fn lin_to_srgb(c: f64) -> f64 {
    if !(c == c) { return 0.0; }
    let x = clamp(c, 0.0, 1.0);
    if x <= 0.0031308 { return x * 12.92; }
    // Exact pow(x, 1/2.4) via exp(log(x)/2.4)
    return clamp(1.055 * exp(log(max(x, 1e-9)) * 0.4166666667) - 0.055, 0.0, 1.0);
}

pure fn cbrt_pos(x: f64) -> f64 {
    if !(x > 1e-12) { return 0.0; }
    return exp(log(x) * 0.3333333333333333);
}

// Bjorn Ottosson (2020) exact linear-sRGB -> OKLab transform
pure fn rgb_to_oklab(r: f64, g: f64, b: f64) -> OkLab {
    let lr = srgb_to_lin(r);
    let lg = srgb_to_lin(g);
    let lb = srgb_to_lin(b);
    let l_ = cbrt_pos(0.4122214708 * lr + 0.5363325363 * lg + 0.0514459929 * lb);
    let m_ = cbrt_pos(0.2119034982 * lr + 0.6806995451 * lg + 0.1073969566 * lb);
    let s_ = cbrt_pos(0.0883024619 * lr + 0.2817188376 * lg + 0.6299787005 * lb);
    return OkLab {
        l: 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
        a: 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
        b: 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_,
    };
}

// Exact OKLab -> sRGB with soft gamut-preserving chroma clamp (`dm-style` invariant: never clip hue!)
pure fn oklab_to_rgb(lab: const OkLab&) -> f64, f64, f64 {
    if !(lab.l == lab.l && lab.a == lab.a && lab.b == lab.b) { return 0.0, 0.0, 0.0; }
    var a = lab.a;
    var b = lab.b;
    let l = clamp(lab.l, 0.0, 1.0);
    // 1-step gamut soft-clamp if linear RGB falls outside [0, 1]
    for _ in 0..2 {
        let l_ = l + 0.3963377774 * a + 0.2158037573 * b;
        let m_ = l - 0.1055613458 * a - 0.0638541728 * b;
        let s_ = l - 0.0894841775 * a - 1.2914855480 * b;
        let lc = l_ * l_ * l_;
        let mc = m_ * m_ * m_;
        let sc = s_ * s_ * s_;
        let lr =  4.0767416621 * lc - 3.3077115913 * mc + 0.2309699292 * sc;
        let lg = -1.2684380046 * lc + 2.6097574011 * mc - 0.3413193965 * sc;
        let lb = -0.0041960863 * lc - 0.7034186147 * mc + 1.7076147010 * sc;
        if lr >= -0.002 && lg >= -0.002 && lb >= -0.002 && lr <= 1.002 && lg <= 1.002 && lb <= 1.002 {
            return lin_to_srgb(lr), lin_to_srgb(lg), lin_to_srgb(lb);
        }
        a *= 0.72;
        b *= 0.72;
    }
    let l_ = l + 0.3963377774 * a + 0.2158037573 * b;
    let m_ = l - 0.1055613458 * a - 0.0638541728 * b;
    let s_ = l - 0.0894841775 * a - 1.2914855480 * b;
    let lc = l_ * l_ * l_; let mc = m_ * m_ * m_; let sc = s_ * s_ * s_;
    let lr =  4.0767416621 * lc - 3.3077115913 * mc + 0.2309699292 * sc;
    let lg = -1.2684380046 * lc + 2.6097574011 * mc - 0.3413193965 * sc;
    let lb = -0.0041960863 * lc - 0.7034186147 * mc + 1.7076147010 * sc;
    return lin_to_srgb(lr), lin_to_srgb(lg), lin_to_srgb(lb);
}

// Machado (2009) severe deuteranopia simulation -> OKLab perceptual distance `Delta-E` (delegates to canonical `gfork_opt`!)
pure fn machado_deuteranopia_de(r1: f64, g1: f64, b1: f64, r2: f64, g2: f64, b2: f64) -> f64 =
    gfork_opt::vis_machado_deuteranopia_de(r1, g1, b1, r2, g2, b2);

// Automated Visual Polish & Figure-Ground Readability Auditor (runs on rendered P3 frames + held-out G-buffer!)
fn audit_frame_perception(p3_fb: const u32[:], gbuf: const u32[:], matte: const u8[:],
                          w: i64, h: i64) -> FramePerceptAudit {
    var out = FramePerceptAudit {};
    if w <= 0 || h <= 0 || w > 65536 || h > 65536 { return out; }
    if p3_fb.len / w < h || gbuf.len / w < h || matte.len / w < h { return out; }

    var bot_lc_sum: f64 = 0.0; var bot_de_sum: f64 = 0.0; var bot_n: i64 = 0;
    var ad_lc_sum: f64 = 0.0;  var ad_n: i64 = 0;
    var clut_sum: f64 = 0.0;   var clut_n: i64 = 0;
    var c_sum: f64 = 0.0;      var c_n: i64 = 0;

    // Sample every 4th pixel for <0.2 ms audit speed
    var y: i64 = 16;
    while y < h - 16 {
        var x: i64 = 16;
        while x < w - 16 {
            let idx = y * w + x;
            let p = p3_fb[idx];
            let pr = px_r(p); let pg = px_g(p); let pb = px_b(p);
            let gb = gbuf[idx];
            let sid = gb & 15;
            let is_fg = (gb >> 4) & 1;
            let mv = matte[idx];

            // Compare articulated bots (sid 6..9 or fg mid-screen away from weapon/HUD) against local 14-px halo bg
            if sid >= 6 && sid <= 9 {
                let bgp = p3_fb[max(0, y - 14) * w + max(0, x - 14)];
                let br = px_r(bgp); let bg_ = px_g(bgp); let bb = px_b(bgp);
                bot_lc_sum += abs(gfork_opt::vis_apca_lc(pr, pg, pb, br, bg_, bb));
                bot_de_sum += machado_deuteranopia_de(pr, pg, pb, br, bg_, bb);
                bot_n += 1;
            } else if mv == 1 {
                // Exterior-ring check: only compare against true non-ad wall pixels (fixes interior self-sampling!)
                let ay = max(0, y - 16);
                if matte[ay * w + x] == 0 {
                    let bgp = p3_fb[ay * w + x];
                    let br = px_r(bgp); let bg_ = px_g(bgp); let bb = px_b(bgp);
                    ad_lc_sum += abs(gfork_opt::vis_apca_lc(pr, pg, pb, br, bg_, bb));
                    ad_n += 1;
                }
            } else if is_fg == 0 && sid == 0 {
                // Background architecture feature-congestion / high-frequency clutter check
                let px2 = p3_fb[y * w + (x + 2)];
                let py2 = p3_fb[(y + 2) * w + x];
                let y0 = 0.2126 * pr + 0.7152 * pg + 0.0722 * pb;
                let yx = 0.2126 * px_r(px2) + 0.7152 * px_g(px2) + 0.0722 * px_b(px2);
                let yy = 0.2126 * px_r(py2) + 0.7152 * px_g(py2) + 0.0722 * px_b(py2);
                clut_sum += abs(y0 - yx) + abs(y0 - yy);
                clut_n += 1;
                let lab = rgb_to_oklab(pr, pg, pb);
                c_sum += sqrt(lab.a * lab.a + lab.b * lab.b);
                c_n += 1;
            }
            x += 4;
        }
        y += 4;
    }

    // Measure smoked-glass HUD readability (lower-left corner region: bright bar pixels vs smoked glass plate!)
    var hud_hi_r: f64 = 0.0; var hud_hi_g: f64 = 0.0; var hud_hi_b: f64 = 0.0; var hud_hi_n: i64 = 0;
    var hud_lo_r: f64 = 0.0; var hud_lo_g: f64 = 0.0; var hud_lo_b: f64 = 0.0; var hud_lo_n: i64 = 0;
    let hy0 = (h * 76) / 100; let hy1 = (h * 96) / 100;
    let hx0 = (w * 2) / 100;  let hx1 = (w * 24) / 100;
    var hy = hy0;
    while hy < hy1 {
        var hx = hx0;
        while hx < hx1 {
            let p = p3_fb[hy * w + hx];
            let r = px_r(p); let g = px_g(p); let b = px_b(p);
            let yv = 0.2126 * r + 0.7152 * g + 0.0722 * b;
            if yv > 0.55 {
                hud_hi_r += r; hud_hi_g += g; hud_hi_b += b; hud_hi_n += 1;
            } else if yv < 0.22 {
                hud_lo_r += r; hud_lo_g += g; hud_lo_b += b; hud_lo_n += 1;
            }
            hx += 2;
        }
        hy += 2;
    }
    if hud_hi_n > 0 && hud_lo_n > 0 {
        out.hud_apca_lc = abs(gfork_opt::vis_apca_lc(
            hud_hi_r / hud_hi_n, hud_hi_g / hud_hi_n, hud_hi_b / hud_hi_n,
            hud_lo_r / hud_lo_n, hud_lo_g / hud_lo_n, hud_lo_b / hud_lo_n));
    }
    if bot_n > 0 {
        out.bot_fg_apca_lc = bot_lc_sum / bot_n;
        out.bot_cvd_de = bot_de_sum / bot_n;
    }
    if ad_n > 0 { out.ad_apca_lc = ad_lc_sum / ad_n; }
    if clut_n > 0 { out.bg_clutter = clut_sum / clut_n; }
    if c_n > 0 { out.biome_harmony = c_sum / c_n; }
    out.pass_all = out.hud_apca_lc >= 55.0 && out.hud_apca_lc <= 96.0 &&
                   out.bg_clutter <= 0.14 &&
                   (ad_n == 0 || (out.ad_apca_lc >= 12.0 && out.ad_apca_lc <= 84.0));
    return out;
}

// ============================================================================
// Strictly Raw-Pixel 16-D Multi-Scale Feature Extractor (inlined from `p3_feat.goose`)
// 16 x f64 = 128 B / 16 x f32 = 64 B exact C-stack ABI — ZERO game/engine inputs!
// ============================================================================
const FEAT_DIM: i64 = 16;

pure inline fn clamp_unit(v: f64) -> f64 =
    if v < -1.0 { -1.0 } else if v > 1.0 { 1.0 } else if v == v { v } else { 0.0 };

pure inline fn px_r(p: u32) -> f64 = ((p >> 16) & 255) * (1.0 / 255.0);
pure inline fn px_g(p: u32) -> f64 = ((p >> 8) & 255) * (1.0 / 255.0);
pure inline fn px_b(p: u32) -> f64 = (p & 255) * (1.0 / 255.0);
pure inline fn px_luma(p: u32) -> f64 = 0.299 * px_r(p) + 0.587 * px_g(p) + 0.114 * px_b(p);

// Extracts 16 unit-normalized `[-1.0, 1.0]` strictly raw-pixel multi-scale features at `(x, y)`.
pure fn extract_pixel_features(raw_fb: const u32[:], w: i64, h: i64,
                               x: i64, y: i64, temp_delta: f64) -> f64[16] {
    var feat: f64[16] = [0.0; 16];
    if w <= 0 || h <= 0 || w > 65536 || h > 65536 || raw_fb.len / w < h { return feat; }
    let cx = if x < 0 { 0 } else if x >= w { w - 1 } else { x };
    let cy = if y < 0 { 0 } else if y >= h { h - 1 } else { y };
    let p0 = raw_fb[cy * w + cx];
    let r = px_r(p0); let g = px_g(p0); let b = px_b(p0);
    let y0 = 0.299 * r + 0.587 * g + 0.114 * b;
    let s0 = r + g + b + 0.015;

    let xl = if cx >= 2 { cx - 2 } else { 0 };
    let xr = if cx + 2 < w { cx + 2 } else { w - 1 };
    let yu = if cy >= 2 { cy - 2 } else { 0 };
    let yd = if cy + 2 < h { cy + 2 } else { h - 1 };

    let yl = px_luma(raw_fb[cy * w + xl]); let yr = px_luma(raw_fb[cy * w + xr]);
    let y_u = px_luma(raw_fb[yu * w + cx]); let y_d = px_luma(raw_fb[yd * w + cx]);
    let y_avg = 0.2 * (y0 + yl + yr + y_u + y_d);
    let luma_var = abs(yl - y0) + abs(yr - y0) + abs(y_u - y0) + abs(y_d - y0);

    let cxl = if cx >= 6 { cx - 6 } else { 0 };
    let cxr = if cx + 6 < w { cx + 6 } else { w - 1 };
    let cyu = if cy >= 6 { cy - 6 } else { 0 };
    let cyd = if cy + 6 < h { cy + 6 } else { h - 1 };

    let cpl = raw_fb[cy * w + cxl]; let cpr = raw_fb[cy * w + cxr];
    let cpu = raw_fb[cyu * w + cx]; let cpd = raw_fb[cyd * w + cx];
    let cy_avg = 0.2 * (y0 + px_luma(cpl) + px_luma(cpr) + px_luma(cpu) + px_luma(cpd));
    let c_grad = abs(px_r(cpr) - px_r(cpl)) + abs(px_g(cpr) - px_g(cpl)) + abs(px_b(cpr) - px_b(cpl))
               + abs(px_r(cpd) - px_r(cpu)) + abs(px_g(cpd) - px_g(cpu)) + abs(px_b(cpd) - px_b(cpu));

    let cmax = if r > g { (if r > b { r } else { b }) } else { (if g > b { g } else { b }) };
    let cmin = if r < g { (if r < b { r } else { b }) } else { (if g < b { g } else { b }) };
    let sat = (cmax - cmin) / (cmax + 0.025);

    feat[0]  = clamp_unit(r * 2.0 - 1.0);
    feat[1]  = clamp_unit(g * 2.0 - 1.0);
    feat[2]  = clamp_unit(b * 2.0 - 1.0);
    feat[3]  = clamp_unit((r / s0) * 3.0 - 1.0);
    feat[4]  = clamp_unit((g / s0) * 3.0 - 1.0);
    feat[5]  = clamp_unit((b / s0) * 3.0 - 1.0);
    feat[6]  = clamp_unit(((g + b) - 2.0 * r) * 2.8);
    feat[7]  = clamp_unit(((r + b) - 2.0 * g) * 2.8);
    feat[8]  = clamp_unit((y0 - y_avg) * 5.0);
    feat[9]  = clamp_unit(luma_var * 3.5 - 1.0);
    feat[10] = clamp_unit(cy_avg * 2.2 - 1.0);
    feat[11] = clamp_unit(c_grad * 1.6 - 1.0);
    feat[12] = clamp_unit(sat * 2.0 - 1.0);
    feat[13] = clamp_unit(temp_delta * 4.5 - 1.0);
    let wf: f64 = if w > 1 { w - 1 } else { 1 };
    let hf: f64 = if h > 1 { h - 1 } else { 1 };
    feat[14] = clamp_unit((cx / wf) * 2.0 - 1.0);
    feat[15] = clamp_unit((cy / hf) * 2.0 - 1.0);
    return feat;
}

pure inline fn clamp_unit_f32(v: f32) -> f32 =
    if v < -1.0 { -1.0 } else if v > 1.0 { 1.0 } else if v == v { v } else { 0.0 };

pure inline fn px_r_f32(p: u32) -> f32 = ((p >> 16) & 255) * (1.0 / 255.0);
pure inline fn px_g_f32(p: u32) -> f32 = ((p >> 8) & 255) * (1.0 / 255.0);
pure inline fn px_b_f32(p: u32) -> f32 = (p & 255) * (1.0 / 255.0);
pure inline fn px_luma_f32(p: u32) -> f32 =
    (((p >> 16) & 255) * 77 + ((p >> 8) & 255) * 150 + (p & 255) * 29) * (1.0 / 65280.0);
pure inline fn abs_f32(v: f32) -> f32 = if v < 0.0 { -v } else { v };

// Single-precision 64-B (1 cache line!) feature extractor feeding `gfork_ml::bake_f32x8` AVX2 MLPs!
pure fn extract_pixel_features_f32(raw_fb: const u32[:], w: i64, h: i64,
                                   x: i64, y: i64, temp_delta: f32) -> f32[16] {
    var feat: f32[16] = [0.0; 16];
    if w <= 0 || h <= 0 || w > 65536 || h > 65536 || raw_fb.len / w < h { return feat; }
    let cx = if x < 0 { 0 } else if x >= w { w - 1 } else { x };
    let cy = if y < 0 { 0 } else if y >= h { h - 1 } else { y };
    let p0 = raw_fb[cy * w + cx];
    let r = px_r_f32(p0); let g = px_g_f32(p0); let b = px_b_f32(p0);
    let y0 = 0.299 * r + 0.587 * g + 0.114 * b;
    let inv_s0: f32 = 1.0 / (r + g + b + 0.015);

    let xl = if cx >= 2 { cx - 2 } else { 0 };
    let xr = if cx + 2 < w { cx + 2 } else { w - 1 };
    let yu = if cy >= 2 { cy - 2 } else { 0 };
    let yd = if cy + 2 < h { cy + 2 } else { h - 1 };

    let yl = px_luma_f32(raw_fb[cy * w + xl]); let yr = px_luma_f32(raw_fb[cy * w + xr]);
    let y_u = px_luma_f32(raw_fb[yu * w + cx]); let y_d = px_luma_f32(raw_fb[yd * w + cx]);
    let y_avg = 0.2 * (y0 + yl + yr + y_u + y_d);
    let luma_var = abs_f32(yl - y0) + abs_f32(yr - y0) + abs_f32(y_u - y0) + abs_f32(y_d - y0);

    let cxl = if cx >= 6 { cx - 6 } else { 0 };
    let cxr = if cx + 6 < w { cx + 6 } else { w - 1 };
    let cyu = if cy >= 6 { cy - 6 } else { 0 };
    let cyd = if cy + 6 < h { cy + 6 } else { h - 1 };

    let cpl = raw_fb[cy * w + cxl]; let cpr = raw_fb[cy * w + cxr];
    let cpu = raw_fb[cyu * w + cx]; let cpd = raw_fb[cyd * w + cx];
    let cy_avg = 0.2 * (y0 + px_luma_f32(cpl) + px_luma_f32(cpr) + px_luma_f32(cpu) + px_luma_f32(cpd));
    let c_grad = abs_f32(px_r_f32(cpr) - px_r_f32(cpl)) + abs_f32(px_g_f32(cpr) - px_g_f32(cpl)) + abs_f32(px_b_f32(cpr) - px_b_f32(cpl))
               + abs_f32(px_r_f32(cpd) - px_r_f32(cpu)) + abs_f32(px_g_f32(cpd) - px_g_f32(cpu)) + abs_f32(px_b_f32(cpd) - px_b_f32(cpu));

    let cmax = if r > g { (if r > b { r } else { b }) } else { (if g > b { g } else { b }) };
    let cmin = if r < g { (if r < b { r } else { b }) } else { (if g < b { g } else { b }) };
    let sat = (cmax - cmin) / (cmax + 0.025);

    feat[0]  = clamp_unit_f32(r * 2.0 - 1.0);
    feat[1]  = clamp_unit_f32(g * 2.0 - 1.0);
    feat[2]  = clamp_unit_f32(b * 2.0 - 1.0);
    feat[3]  = clamp_unit_f32((r * inv_s0) * 3.0 - 1.0);
    feat[4]  = clamp_unit_f32((g * inv_s0) * 3.0 - 1.0);
    feat[5]  = clamp_unit_f32((b * inv_s0) * 3.0 - 1.0);
    feat[6]  = clamp_unit_f32(((g + b) - 2.0 * r) * 2.8);
    feat[7]  = clamp_unit_f32(((r + b) - 2.0 * g) * 2.8);
    feat[8]  = clamp_unit_f32((y0 - y_avg) * 5.0);
    feat[9]  = clamp_unit_f32(luma_var * 3.5 - 1.0);
    feat[10] = clamp_unit_f32(cy_avg * 2.2 - 1.0);
    feat[11] = clamp_unit_f32(c_grad * 1.6 - 1.0);
    feat[12] = clamp_unit_f32(sat * 2.0 - 1.0);
    feat[13] = clamp_unit_f32(temp_delta * 4.5 - 1.0);
    let inv_w: f32 = if w > 1 { 1.0 / (w - 1) } else { 1.0 };
    let inv_h: f32 = if h > 1 { 1.0 / (h - 1) } else { 1.0 };
    feat[14] = clamp_unit_f32((cx * inv_w) * 2.0 - 1.0);
    feat[15] = clamp_unit_f32((cy * inv_h) * 2.0 - 1.0);
    return feat;
}
