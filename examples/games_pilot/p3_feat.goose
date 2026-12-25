// SECTOR-09 Pass 2: Shared Strictly Raw-Pixel 16-D Multi-Scale Feature Extractor (`examples/games_pilot/p3_feat.goose`)
// 16 x f64 = 128 B exact C-stack ABI (zero data-stack spills inside 12-thread `par for` pool threads!)
// Combines lighting-invariant chromaticity, spectral opponents, 2-px fine variance, 6-px coarse luma/edge,
// ACES-resilient saturation, temporal delta, and screen-space HUD/weapon priors — ZERO game/engine inputs!
namespace p3_feat;

import std;

const FEAT_DIM: i64 = 16;

pure inline fn clamp_unit(v: f64) -> f64 =
    if v < -1.0 { -1.0 } else if v > 1.0 { 1.0 } else { v };

pure inline fn px_r(p: u32) -> f64 = ((p >> 16) & 255) * (1.0 / 255.0);
pure inline fn px_g(p: u32) -> f64 = ((p >> 8) & 255) * (1.0 / 255.0);
pure inline fn px_b(p: u32) -> f64 = (p & 255) * (1.0 / 255.0);
pure inline fn px_luma(p: u32) -> f64 = 0.299 * px_r(p) + 0.587 * px_g(p) + 0.114 * px_b(p);

// Extracts 16 unit-normalized `[-1.0, 1.0]` strictly raw-pixel multi-scale features at `(x, y)`.
pure fn extract_pixel_features(raw_fb: const u32[:], w: i64, h: i64,
                               x: i64, y: i64, temp_delta: f64) -> f64[16] {
    var feat: f64[16] = [0.0; 16];
    let cx = if x < 0 { 0 } else if x >= w { w - 1 } else { x };
    let cy = if y < 0 { 0 } else if y >= h { h - 1 } else { y };
    let p0 = raw_fb[cy * w + cx];
    let r = px_r(p0); let g = px_g(p0); let b = px_b(p0);
    let y0 = 0.299 * r + 0.587 * g + 0.114 * b;
    let s0 = r + g + b + 0.015;

    // Fine 2-px spatial context (captures louvers, rebar, HUD hairlines & surface smoothness!)
    let xl = if cx >= 2 { cx - 2 } else { 0 };
    let xr = if cx + 2 < w { cx + 2 } else { w - 1 };
    let yu = if cy >= 2 { cy - 2 } else { 0 };
    let yd = if cy + 2 < h { cy + 2 } else { h - 1 };

    let yl = px_luma(raw_fb[cy * w + xl]); let yr = px_luma(raw_fb[cy * w + xr]);
    let y_u = px_luma(raw_fb[yu * w + cx]); let y_d = px_luma(raw_fb[yd * w + cx]);
    let y_avg = 0.2 * (y0 + yl + yr + y_u + y_d);
    let luma_var = abs(yl - y0) + abs(yr - y0) + abs(y_u - y0) + abs(y_d - y0);

    // Coarse 6-px spatial context (separates wide planar panels from dark craters, ember rims & grime!)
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
    feat[6]  = clamp_unit(((g + b) - 2.0 * r) * 2.8); // Patinated slate-teal panel axis
    feat[7]  = clamp_unit(((r + b) - 2.0 * g) * 2.8); // Soviet oxblood-plum armor plate axis
    feat[8]  = clamp_unit((y0 - y_avg) * 5.0);         // Fine luminance contrast
    feat[9]  = clamp_unit(luma_var * 3.5 - 1.0);       // Fine surface roughness (panel vs concrete/rebar!)
    feat[10] = clamp_unit(cy_avg * 2.2 - 1.0);         // Coarse 6-px luminance (crater hole / ember rim!)
    feat[11] = clamp_unit(c_grad * 1.6 - 1.0);         // Coarse 6-px edge magnitude (panel bezel / blast edge!)
    feat[12] = clamp_unit(sat * 2.0 - 1.0);            // ACES-resilient saturation (enamel vs neutral concrete/smoke!)
    feat[13] = clamp_unit(temp_delta * 4.5 - 1.0);     // Temporal delta (smoke/sparks/rockets/moving bots!)
    let wf: f64 = if w > 1 { w - 1 } else { 1 };
    let hf: f64 = if h > 1 { h - 1 } else { 1 };
    feat[14] = clamp_unit((cx / wf) * 2.0 - 1.0);
    feat[15] = clamp_unit((cy / hf) * 2.0 - 1.0);
    return feat;
}

pure inline fn clamp_unit_f32(v: f32) -> f32 =
    if v < -1.0 { -1.0 } else if v > 1.0 { 1.0 } else { v };

pure inline fn px_r_f32(p: u32) -> f32 = ((p >> 16) & 255) * (1.0 / 255.0);
pure inline fn px_g_f32(p: u32) -> f32 = ((p >> 8) & 255) * (1.0 / 255.0);
pure inline fn px_b_f32(p: u32) -> f32 = (p & 255) * (1.0 / 255.0);
// Fast integer-weighted luma (`77*R + 150*G + 29*B` / 65280) eliminates 24 float unpacks/muls per pixel!
pure inline fn px_luma_f32(p: u32) -> f32 =
    (((p >> 16) & 255) * 77 + ((p >> 8) & 255) * 150 + (p & 255) * 29) * (1.0 / 65280.0);
pure inline fn abs_f32(v: f32) -> f32 = if v < 0.0 { -v } else { v };

// Single-precision 64-B (1 cache line!) feature extractor feeding `gfork_ml::bake_f32x8` AVX2 MLPs!
pure fn extract_pixel_features_f32(raw_fb: const u32[:], w: i64, h: i64,
                                   x: i64, y: i64, temp_delta: f32) -> f32[16] {
    var feat: f32[16] = [0.0; 16];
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
