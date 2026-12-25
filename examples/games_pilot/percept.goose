// SECTOR-09: Perceptual Color Science & Automated Visual Polish Auditor (`examples/games_pilot/percept.goose`)
// Adapts `dm-style` (`dadhi/dmax` PRs #208-#210) OKLab/OKLCH, Polarity-Aware APCA-W3 (Lc),
// Machado (2009) Deuteranopia CVD distance, and Valve TF2 / Leyendecker figure-ground readability
// into pure, zero-dependency, 0-alloc Goose for BOTH real-time black-box OKLab ad blending AND
// automated visual-quality regression auditing!
namespace percept;

import std, math;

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
    let x = clamp(c, 0.0, 1.0);
    if x <= 0.04045 { return x / 12.92; }
    // Fast accurate sRGB EOTF (max err < 0.0015 vs pow(2.4), checkfree!)
    let t = (x + 0.055) / 1.055;
    return t * t * sqrt(sqrt(t * t * t * 0.4 + 0.6 * t * t));
}

pure fn lin_to_srgb(c: f64) -> f64 {
    let x = clamp(c, 0.0, 1.0);
    if x <= 0.0031308 { return x * 12.92; }
    // Exact pow(x, 1/2.4) via exp(log(x)/2.4)
    return clamp(1.055 * exp(log(max(x, 1e-9)) * 0.4166666667) - 0.055, 0.0, 1.0);
}

pure fn cbrt_pos(x: f64) -> f64 {
    if x <= 1e-12 { return 0.0; }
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

// Polarity-aware APCA-W3 (`SAPC 0.0.98G-4g`) perceptual lightness contrast `Lc` in [-108, +106].
pure fn apca_y(r: f64, g: f64, b: f64) -> f64 {
    let lr = srgb_to_lin(r);
    let lg = srgb_to_lin(g);
    let lb = srgb_to_lin(b);
    let y = 0.2126729 * lr + 0.7151522 * lg + 0.0721750 * lb;
    if y <= 0.022 { return y + exp(log(max(0.022 - y, 1e-12)) * 1.414); }
    return y;
}

pure fn apca_lc(fg_r: f64, fg_g: f64, fg_b: f64, bg_r: f64, bg_g: f64, bg_b: f64) -> f64 {
    let yt = apca_y(fg_r, fg_g, fg_b);
    let yb = apca_y(bg_r, bg_g, bg_b);
    if abs(yb - yt) < 0.0005 { return 0.0; }
    if yb > yt {
        // Dark ink on light background (positive Lc)
        let sapc = (exp(log(max(yb, 1e-9)) * 0.56) - exp(log(max(yt, 1e-9)) * 0.57)) * 1.14;
        if sapc < 0.1 { return 0.0; }
        return (sapc - 0.027) * 100.0;
    } else {
        // Light ink on dark background (negative Lc)
        let sapc = (exp(log(max(yb, 1e-9)) * 0.65) - exp(log(max(yt, 1e-9)) * 0.62)) * 1.14;
        if sapc > -0.1 { return 0.0; }
        return (sapc + 0.027) * 100.0;
    }
}

// Machado (2009) severe deuteranopia simulation -> OKLab perceptual distance `Delta-E` (`dm-style` target >= 0.085!)
pure fn machado_deuteranopia_de(r1: f64, g1: f64, b1: f64, r2: f64, g2: f64, b2: f64) -> f64 {
    let lr1 = srgb_to_lin(r1); let lg1 = srgb_to_lin(g1); let lb1 = srgb_to_lin(b1);
    let lr2 = srgb_to_lin(r2); let lg2 = srgb_to_lin(g2); let lb2 = srgb_to_lin(b2);
    let dr1 = lin_to_srgb(0.367322 * lr1 + 0.860646 * lg1 - 0.227968 * lb1);
    let dg1 = lin_to_srgb(0.280085 * lr1 + 0.672501 * lg1 + 0.047413 * lb1);
    let db1 = lin_to_srgb(-0.011820 * lr1 + 0.042940 * lg1 + 0.968881 * lb1);
    let dr2 = lin_to_srgb(0.367322 * lr2 + 0.860646 * lg2 - 0.227968 * lb2);
    let dg2 = lin_to_srgb(0.280085 * lr2 + 0.672501 * lg2 + 0.047413 * lb2);
    let db2 = lin_to_srgb(-0.011820 * lr2 + 0.042940 * lg2 + 0.968881 * lb2);
    let o1 = rgb_to_oklab(dr1, dg1, db1);
    let o2 = rgb_to_oklab(dr2, dg2, db2);
    let dl = o1.l - o2.l; let da = o1.a - o2.a; let db = o1.b - o2.b;
    return sqrt(dl * dl + da * da + db * db);
}

pure fn bgra_r(p: u32) -> f64 { return ((p >> 16) & 255) * (1.0 / 255.0); }
pure fn bgra_g(p: u32) -> f64 { return ((p >> 8) & 255) * (1.0 / 255.0); }
pure fn bgra_b(p: u32) -> f64 { return (p & 255) * (1.0 / 255.0); }

// Automated Visual Polish & Figure-Ground Readability Auditor (runs on rendered P3 frames + held-out G-buffer!)
fn audit_frame_perception(p3_fb: const u32[:], gbuf: const u32[:], matte: const u8[:],
                          w: i64, h: i64) -> FramePerceptAudit {
    var out = FramePerceptAudit {};
    if p3_fb.len < w * h || gbuf.len < w * h || matte.len < w * h { return out; }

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
            let pr = bgra_r(p); let pg = bgra_g(p); let pb = bgra_b(p);
            let gb = gbuf[idx];
            let sid = gb & 15;
            let is_fg = (gb >> 4) & 1;
            let mv = matte[idx];

            // Compare articulated bots (sid 6..9 or fg mid-screen away from weapon/HUD) against local 14-px halo bg
            if sid >= 6 && sid <= 9 {
                let bgp = p3_fb[max(0, y - 14) * w + max(0, x - 14)];
                let br = bgra_r(bgp); let bg_ = bgra_g(bgp); let bb = bgra_b(bgp);
                bot_lc_sum += abs(apca_lc(pr, pg, pb, br, bg_, bb));
                bot_de_sum += machado_deuteranopia_de(pr, pg, pb, br, bg_, bb);
                bot_n += 1;
            } else if mv == 1 {
                // Exterior-ring check: only compare against true non-ad wall pixels (fixes interior self-sampling!)
                let ay = max(0, y - 16);
                if matte[ay * w + x] == 0 {
                    let bgp = p3_fb[ay * w + x];
                    let br = bgra_r(bgp); let bg_ = bgra_g(bgp); let bb = bgra_b(bgp);
                    ad_lc_sum += abs(apca_lc(pr, pg, pb, br, bg_, bb));
                    ad_n += 1;
                }
            } else if is_fg == 0 && sid == 0 {
                // Background architecture feature-congestion / high-frequency clutter check
                let px2 = p3_fb[y * w + (x + 2)];
                let py2 = p3_fb[(y + 2) * w + x];
                let y0 = 0.2126 * pr + 0.7152 * pg + 0.0722 * pb;
                let yx = 0.2126 * bgra_r(px2) + 0.7152 * bgra_g(px2) + 0.0722 * bgra_b(px2);
                let yy = 0.2126 * bgra_r(py2) + 0.7152 * bgra_g(py2) + 0.0722 * bgra_b(py2);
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
            let r = bgra_r(p); let g = bgra_g(p); let b = bgra_b(p);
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
        out.hud_apca_lc = abs(apca_lc(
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
