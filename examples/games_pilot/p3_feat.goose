// SECTOR-09: Shared Strictly Raw-Pixel 16-D Feature Extractor (`examples/games_pilot/p3_feat.goose`)
// Used byte-identically by offline `trainer.goose` AND strictly black-box runtime `p3_ml.goose`
// (0% training/serving skew; all 16 features clamped to `[-1.0, 1.0]` for Stage-2 IBP certification!).
namespace p3_feat;

import std;

const FEAT_DIM: i64 = 16;

pure inline fn clamp_unit(v: f64) -> f64 =
    if v < -1.0 { -1.0 } else if v > 1.0 { 1.0 } else { v };

pure inline fn px_r(p: u32) -> f64 = ((p >> 16) & 255) * (1.0 / 255.0);
pure inline fn px_g(p: u32) -> f64 = ((p >> 8) & 255) * (1.0 / 255.0);
pure inline fn px_b(p: u32) -> f64 = (p & 255) * (1.0 / 255.0);
pure inline fn px_luma(p: u32) -> f64 = 0.299 * px_r(p) + 0.587 * px_g(p) + 0.114 * px_b(p);

// Extracts 16 unit-normalized `[-1.0, 1.0]` strictly raw-pixel features at `(x, y)` from a
// black-box XRGB8888/BGRA livestream frame (`raw_fb: const u32[:]`). ZERO game/engine inputs!
pure fn extract_pixel_features(raw_fb: const u32[:], w: i64, h: i64,
                               x: i64, y: i64, temp_delta: f64) -> f64[16] {
    var feat: f64[16] = [0.0; 16];
    let cx = if x < 0 { 0 } else if x >= w { w - 1 } else { x };
    let cy = if y < 0 { 0 } else if y >= h { h - 1 } else { y };
    let p0 = raw_fb[cy * w + cx];
    let r = px_r(p0);
    let g = px_g(p0);
    let b = px_b(p0);
    let y0 = 0.299 * r + 0.587 * g + 0.114 * b;
    let s0 = r + g + b + 0.015;

    // 4-neighbor spatial context at stride 2 (captures scanlines, edges, borders & local chroma!)
    let xl = if cx >= 2 { cx - 2 } else { 0 };
    let xr = if cx + 2 < w { cx + 2 } else { w - 1 };
    let yu = if cy >= 2 { cy - 2 } else { 0 };
    let yd = if cy + 2 < h { cy + 2 } else { h - 1 };

    let pl = raw_fb[cy * w + xl];
    let pr = raw_fb[cy * w + xr];
    let pu = raw_fb[yu * w + cx];
    let pd = raw_fb[yd * w + cx];

    let rl = px_r(pl); let gl = px_g(pl); let bl = px_b(pl);
    let rr = px_r(pr); let gr = px_g(pr); let br = px_b(pr);
    let ru = px_r(pu); let gu = px_g(pu); let bu = px_b(pu);
    let rd = px_r(pd); let gd = px_g(pd); let bd = px_b(pd);

    let r_avg = 0.2 * (r + rl + rr + ru + rd);
    let g_avg = 0.2 * (g + gl + gr + gu + gd);
    let b_avg = 0.2 * (b + bl + br + bu + bd);
    let s_avg = r_avg + g_avg + b_avg + 0.015;
    let y_avg = 0.299 * r_avg + 0.587 * g_avg + 0.114 * b_avg;

    let grad = abs(rr - rl) + abs(gr - gl) + abs(br - bl)
             + abs(rd - ru) + abs(gd - gu) + abs(bd - bu);

    // 0..2: Normalized RGB
    feat[0]  = clamp_unit(r * 2.0 - 1.0);
    feat[1]  = clamp_unit(g * 2.0 - 1.0);
    feat[2]  = clamp_unit(b * 2.0 - 1.0);
    // 3..5: Lighting-invariant pixel chromaticity
    feat[3]  = clamp_unit((r / s0) * 3.0 - 1.0);
    feat[4]  = clamp_unit((g / s0) * 3.0 - 1.0);
    feat[5]  = clamp_unit((b / s0) * 3.0 - 1.0);
    // 6..7: Spectral opponent indices (cyan-teal vs warm; magenta-violet vs green)
    feat[6]  = clamp_unit(((g + b) - 2.0 * r) * 2.2);
    feat[7]  = clamp_unit(((r + b) - 2.0 * g) * 2.2);
    // 8..9: Local luminance contrast & RGB edge magnitude
    feat[8]  = clamp_unit((y0 - y_avg) * 4.5);
    feat[9]  = clamp_unit(grad * 1.6 - 1.0);
    // 10..12: 5-tap neighborhood chromaticity (denoise scanlines & raindrops!)
    feat[10] = clamp_unit((r_avg / s_avg) * 3.0 - 1.0);
    feat[11] = clamp_unit((g_avg / s_avg) * 3.0 - 1.0);
    feat[12] = clamp_unit((b_avg / s_avg) * 3.0 - 1.0);
    // 13: Canonical temporal luminance delta (catches moving rockets/bots/explosions!)
    feat[13] = clamp_unit(temp_delta * 4.0 - 1.0);
    // 14..15: Screen-space priors (weapon viewmodel lower-right, crosshair center, sky top)
    let wf: f64 = if w > 1 { w - 1 } else { 1 };
    let hf: f64 = if h > 1 { h - 1 } else { 1 };
    feat[14] = clamp_unit((cx / wf) * 2.0 - 1.0);
    feat[15] = clamp_unit((cy / hf) * 2.0 - 1.0);
    return feat;
}
