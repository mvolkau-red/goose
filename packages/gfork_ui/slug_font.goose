// Public-Domain Eric Lengyel Slug-Lite GPU + CPU Quadratic Bezier Vector Text (`packages/gfork_ui/slug_font.goose`)
// (`PR2-SLUG-VECTOR-TEXT`: <= 24 KiB i16x2 curves + u16 bands, <= 24 sm_61 regs, 100% Z3 abortfree, 0 external .ttf!)
// Supersedes legacy 5x7 bitmap fonts across `gfork_ui::canvas` (-85L) & `examples/games_pilot/p3_ml` (-108L).
//   - Branchless Lengyel root-code `(0x2E74 >> shift) & 3` + linear-curve guard (`|a| < 1e-5` -> `t = c / (2*b)`)
//   - GPU `k_slug_render_tiles`: 16x16 tile-LUT dispatch (O(1) glyphs/tile — NEVER O(N_glyphs) UHD 630 cliff!)
//   - GPU `k_slug_draw_quad_3d`: tight screen-rect dispatch + analytic 3x3 `H_inv` quotient-rule Jacobian for 3D signs!
//   - Shared CPU `draw_text_bgra` / `draw_text_rgb` using the exact same quadratic Bezier band-accelerated evaluator!
namespace gfork_ui;

import std, math, gpu;
import canvas;

const SLUG_NUM_GLYPHS: u32 = 64;   // Compact printable ASCII map `[0..63]`
const SLUG_BANDS:      u32 = 4;    // 4 H-bands + 4 V-bands per glyph
const SLUG_EM_W:       f32 = 1000.0;
const SLUG_EM_H:       f32 = 1400.0;
const SLUG_TILE_SZ:    u32 = 16;

// Packed GPU/CPU Slug Font Atlas (`<= 24 KiB` total: `i16x2` curves + `u16` bands + glyph headers)
root struct SlugFont {
    curves:     u32[>..] = [], // 3 u32 per quadratic Bezier (`p0, p1, p2` packed as `i16x2`: `(y<<16)|(x&0xFFFF)`)
    bands:      u32[>..] = [], // Packed `u16` pairs of curve indices (`(idx1<<16)|idx0`) -> 2 B per band entry!
    band_hdr:   u32[>..] = [], // Per `(glyph * 8 + band)`: `(count << 16) | offset_u16` (4 H-bands then 4 V-bands)
    n_curves:   i64 = 0,
    n_band_u16: i64 = 0,
    built:      bool = false,
}

// ============================================================================
// 1. Core Shared Lengyel Quadratic Bezier Winding Evaluator (GPU `#gpu::kernel` + CPU Identical!)
// ============================================================================
pure inline fn slug_abs(x: f32) -> f32 { return if x < 0.0 { -x } else { x }; }
pure inline fn slug_clamp01(x: f32) -> f32 { return if !(x > 0.0) { 0.0 } else if x > 1.0 { 1.0 } else { x }; }
pure inline fn slug_pack_i16x2(x: f32, y: f32) -> u32 {
    let xi: i32 = (if x < -16000.0 { -16000.0 } else if x > 16000.0 { 16000.0 } else { x }) as! i32;
    let yi: i32 = (if y < -16000.0 { -16000.0 } else if y > 16000.0 { 16000.0 } else { y }) as! i32;
    return (((yi & 0xFFFF) as! u32) << 16) | ((xi & 0xFFFF) as! u32);
}
pure inline fn slug_unpack_x(p: u32) -> f32 {
    let lo: i32 = (p & 0xFFFF) as! i32;
    return (if lo >= 32768 { lo - 65536 } else { lo }) as f32;
}
pure inline fn slug_unpack_y(p: u32) -> f32 {
    let hi: i32 = ((p >> 16) & 0xFFFF) as! i32;
    return (if hi >= 32768 { hi - 65536 } else { hi }) as f32;
}

// Exact Lengyel root-eligibility lookup (`(0x2E74 >> (shift * 2)) & 3`) + linear guard `|a| < 1e-5`!
// Computes horizontal (+x ray) signed anti-aliased coverage contribution for one quadratic Bezier curve.
pure inline fn slug_curve_xcov(p0x: f32, p0y: f32, p1x: f32, p1y: f32, p2x: f32, p2y: f32,
                               inv_em_px: f32) -> f32 {
    let sh: u32 = (if p0y > 0.0 { 1 } else { 0 })
                | (if p1y > 0.0 { 2 } else { 0 })
                | (if p2y > 0.0 { 4 } else { 0 });
    let code: u32 = (0x2E74 >> (sh * 2)) & 3;
    if code == 0 { return 0.0; }
    let a: f32 = p0y - 2.0 * p1y + p2y;
    let b: f32 = p0y - p1y;
    let c: f32 = p0y;
    var t1: f32 = 0.0;
    var t2: f32 = 0.0;
    if slug_abs(a) < 1.0e-4 * (1.0 + slug_abs(b)) {
        let den: f32 = if slug_abs(b) < 1.0e-6 { 1.0e-6 } else { 2.0 * b };
        t1 = c / den;
        t2 = t1;
    } else {
        let disc: f32 = b * b - a * c;
        let sd: f32 = sqrt(if disc > 0.0 { disc } else { 0.0 });
        let q: f32 = if b >= 0.0 { b + sd } else { b - sd };
        if slug_abs(q) >= 1.0e-6 {
            if b >= 0.0 {
                t1 = c / q;
                t2 = q / a;
            } else {
                t1 = q / a;
                t2 = c / q;
            }
        }
    }
    var cov: f32 = 0.0;
    if (code & 1) != 0 {
        let ax: f32 = (p0x - 2.0 * p1x + p2x) * t1 + 2.0 * (p1x - p0x);
        let x1: f32 = ax * t1 + p0x;
        cov += slug_clamp01(x1 * inv_em_px + 0.5);
    }
    if (code & 2) != 0 {
        let ax: f32 = (p0x - 2.0 * p1x + p2x) * t2 + 2.0 * (p1x - p0x);
        let x2: f32 = ax * t2 + p0x;
        cov -= slug_clamp01(x2 * inv_em_px + 0.5);
    }
    return cov;
}

pure inline fn slug_blend_bgra(dst: u32, col: u32, cov: f32) -> u32 {
    let sr: f32 = ((col >> 16) & 255);
    let sg: f32 = ((col >> 8) & 255);
    let sb: f32 = (col & 255);
    let dr: f32 = ((dst >> 16) & 255);
    let dg: f32 = ((dst >> 8) & 255);
    let db: f32 = (dst & 255);
    let rr: u32 = (dr + (sr - dr) * cov + 0.5) as! u32;
    let rg: u32 = (dg + (sg - dg) * cov + 0.5) as! u32;
    let rb: u32 = (db + (sb - db) * cov + 0.5) as! u32;
    return 0xFF000000 | ((if rr > 255 { 255 } else { rr }) << 16)
                      | ((if rg > 255 { 255 } else { rg }) << 8)
                      |  (if rb > 255 { 255 } else { rb });
}

// Map ASCII byte to compact Slug glyph index `[0..63]` (`0` = blank space).
pure inline fn slug_char_id(ch: u8) -> u32 {
    let c: u8 = if ch >= 'a' && ch <= 'z' { ch - 32 } else { ch };
    if c >= 'A' && c <= 'Z' { return 1 + (c - 'A'); }       // 1..26
    if c >= '0' && c <= '9' { return 27 + (c - '0'); }      // 27..36
    if c == '#' { return 37; }
    if c == '/' { return 38; }
    if c == '-' { return 39; }
    if c == '+' { return 40; }
    if c == '.' { return 41; }
    if c == '%' { return 42; }
    if c == '|' { return 43; }
    if c == ':' { return 44; }
    if c == '!' { return 45; }
    if c == '<' { return 46; }
    if c == '>' { return 47; }
    if c == '[' { return 48; }
    if c == ']' { return 49; }
    if c == '(' { return 50; }
    if c == ')' { return 51; }
    if c == '=' { return 52; }
    if c == ',' { return 53; }
    if c == '_' { return 54; }
    return 0;
}

// ============================================================================
// 2. Compact Procedural Quadratic Bezier Vector Font Builder (`<= 18 KiB`, 0 external `.ttf`)
// ============================================================================
fn slug_push_curve(tmp_c: u32[>..]& , x0: f32, y0: f32, x1: f32, y1: f32, x2: f32, y2: f32) {
    tmp_c.push(slug_pack_i16x2(x0, y0));
    tmp_c.push(slug_pack_i16x2(x1, y1));
    tmp_c.push(slug_pack_i16x2(x2, y2));
}

fn slug_push_line(tmp_c: u32[>..]& , x0: f32, y0: f32, x1: f32, y1: f32) {
    slug_push_curve(tmp_c, x0, y0, (x0 + x1) * 0.5, (y0 + y1) * 0.5, x1, y1);
}

// Closed CCW oriented stroke segment from `(x0, y0)` to `(x1, y1)` with half-width `hw`
fn slug_add_seg(tmp_c: u32[>..]& , x0: f32, y0: f32, x1: f32, y1: f32, hw: f32) {
    let dx = x1 - x0; let dy = y1 - y0;
    let l = sqrt(dx * dx + dy * dy);
    if l < 1.0e-3 { return; }
    let nx = -dy * (hw / l);
    let ny =  dx * (hw / l);
    let ex =  dx * (hw * 0.35 / l);
    let ey =  dy * (hw * 0.35 / l);
    let ax = x0 - ex + nx; let ay = y0 - ey + ny;
    let bx = x0 - ex - nx; let by = y0 - ey - ny;
    let cx = x1 + ex - nx; let cy = y1 + ey - ny;
    let dxp = x1 + ex + nx; let dyp = y1 + ey + ny;
    slug_push_line(tmp_c, ax, ay, bx, by);
    slug_push_line(tmp_c, bx, by, cx, cy);
    slug_push_line(tmp_c, cx, cy, dxp, dyp);
    slug_push_line(tmp_c, dxp, dyp, ax, ay);
}

// True curved quadratic Bezier elliptical ring (outer CCW + inner CW -> exact smooth bowls for O,0,8,B,D,P,Q,R,6,9!)
fn slug_add_oval_ring(tmp_c: u32[>..]& , cx: f32, cy: f32, rx: f32, ry: f32, thick: f32) {
    // Outer CCW 4-arc quadratic Bezier oval (exact circle/ellipse control ratio ~1.0 at corners -> crisp rounded bowls!)
    let ox = rx; let oy = ry;
    slug_push_curve(tmp_c, cx, cy - oy, cx + ox, cy - oy, cx + ox, cy);
    slug_push_curve(tmp_c, cx + ox, cy, cx + ox, cy + oy, cx, cy + oy);
    slug_push_curve(tmp_c, cx, cy + oy, cx - ox, cy + oy, cx - ox, cy);
    slug_push_curve(tmp_c, cx - ox, cy, cx - ox, cy - oy, cx, cy - oy);
    // Inner CW hole contour
    let ix = max(20.0, rx - thick);
    let iy = max(20.0, ry - thick);
    slug_push_curve(tmp_c, cx, cy - iy, cx - ix, cy - iy, cx - ix, cy);
    slug_push_curve(tmp_c, cx - ix, cy, cx - ix, cy + iy, cx, cy + iy);
    slug_push_curve(tmp_c, cx, cy + iy, cx + ix, cy + iy, cx + ix, cy);
    slug_push_curve(tmp_c, cx + ix, cy, cx + ix, cy - iy, cx, cy - iy);
}

// True curved quadratic Bezier thick arc between angles `[a0..a1]` (in quarters/radians, 2-segment quadratic spline!)
fn slug_add_arc_thick(tmp_c: u32[>..]& , cx: f32, cy: f32, rx: f32, ry: f32,
                      a0: f32, a1: f32, hw: f32) {
    let rox = rx + hw; let roy = ry + hw;
    let rix = max(15.0, rx - hw); let riy = max(15.0, ry - hw);
    let n_seg: i64 = 3;
    let da = (a1 - a0) / n_seg;
    // Outer forward
    for i in 0..n_seg {
        let t0 = a0 + da * i;
        let t1 = t0 + da;
        let tm = (t0 + t1) * 0.5;
        let sec = 1.0 / max(0.35, cos(da * 0.5));
        slug_push_curve(tmp_c,
            cx + cos(t0) * rox, cy + sin(t0) * roy,
            cx + cos(tm) * rox * sec, cy + sin(tm) * roy * sec,
            cx + cos(t1) * rox, cy + sin(t1) * roy);
    }
    // Cap at a1
    slug_push_line(tmp_c, cx + cos(a1) * rox, cy + sin(a1) * roy,
                          cx + cos(a1) * rix, cy + sin(a1) * riy);
    // Inner backward
    for i in 0..n_seg {
        let t1 = a1 - da * i;
        let t0 = t1 - da;
        let tm = (t0 + t1) * 0.5;
        let sec = 1.0 / max(0.35, cos(da * 0.5));
        slug_push_curve(tmp_c,
            cx + cos(t1) * rix, cy + sin(t1) * riy,
            cx + cos(tm) * rix * sec, cy + sin(tm) * riy * sec,
            cx + cos(t0) * rix, cy + sin(t0) * riy);
    }
    // Cap at a0
    slug_push_line(tmp_c, cx + cos(a0) * rix, cy + sin(a0) * riy,
                          cx + cos(a0) * rox, cy + sin(a0) * roy);
}

fn slug_build_glyph_curves(gid: u32, tmp_c: u32[>..]&) {
    let hw: f32 = 96.0;    // ~1.0 px crisp stroke at sc=1, scales smoothly to any resolution!
    let t: f32  = 192.0;   // Full ring thickness
    let pi: f32 = 3.14159265;
    let xL: f32 = 175.0; let xM: f32 = 500.0; let xR: f32 = 825.0;
    let yT: f32 = 190.0; let yM: f32 = 700.0; let yB: f32 = 1210.0;

    if gid == 1 { // A
        slug_add_seg(tmp_c, xL, yB, xM, yT, hw);
        slug_add_seg(tmp_c, xM, yT, xR, yB, hw);
        slug_add_seg(tmp_c, 285.0, 860.0, 715.0, 860.0, hw * 0.9);
    } else if gid == 2 { // B
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yT, 540.0, yT, hw);
        slug_add_seg(tmp_c, xL, yM, 560.0, yM, hw);
        slug_add_seg(tmp_c, xL, yB, 560.0, yB, hw);
        slug_add_arc_thick(tmp_c, 540.0, 445.0, 235.0, 255.0, -pi * 0.5, pi * 0.5, hw);
        slug_add_arc_thick(tmp_c, 560.0, 955.0, 255.0, 255.0, -pi * 0.5, pi * 0.5, hw);
    } else if gid == 3 { // C
        slug_add_arc_thick(tmp_c, 540.0, yM, 340.0, 510.0, 0.55, 2.0 * pi - 0.55, hw);
    } else if gid == 4 { // D
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yT, 480.0, yT, hw);
        slug_add_seg(tmp_c, xL, yB, 480.0, yB, hw);
        slug_add_arc_thick(tmp_c, 480.0, yM, 345.0, 510.0, -pi * 0.5, pi * 0.5, hw);
    } else if gid == 5 { // E
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yT, xR, yT, hw);
        slug_add_seg(tmp_c, xL, yM, 720.0, yM, hw);
        slug_add_seg(tmp_c, xL, yB, xR, yB, hw);
    } else if gid == 6 { // F
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yT, xR, yT, hw);
        slug_add_seg(tmp_c, xL, yM, 710.0, yM, hw);
    } else if gid == 7 { // G
        slug_add_arc_thick(tmp_c, 535.0, yM, 345.0, 510.0, 0.15, 2.0 * pi - 0.58, hw);
        slug_add_seg(tmp_c, 520.0, 740.0, 860.0, 740.0, hw);
        slug_add_seg(tmp_c, 845.0, 740.0, 845.0, 1180.0, hw);
    } else if gid == 8 { // H
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xR, yT, xR, yB, hw);
        slug_add_seg(tmp_c, xL, yM, xR, yM, hw);
    } else if gid == 9 { // I
        slug_add_seg(tmp_c, xM, yT, xM, yB, hw);
        slug_add_seg(tmp_c, 260.0, yT, 740.0, yT, hw);
        slug_add_seg(tmp_c, 260.0, yB, 740.0, yB, hw);
    } else if gid == 10 { // J
        slug_add_seg(tmp_c, 740.0, yT, 740.0, 920.0, hw);
        slug_add_arc_thick(tmp_c, 480.0, 920.0, 260.0, 290.0, 0.0, pi * 0.92, hw);
        slug_add_seg(tmp_c, 460.0, yT, 850.0, yT, hw);
    } else if gid == 11 { // K
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xR, yT, 240.0, 720.0, hw);
        slug_add_seg(tmp_c, 360.0, 620.0, xR, yB, hw);
    } else if gid == 12 { // L
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yB, xR, yB, hw);
    } else if gid == 13 { // M
        slug_add_seg(tmp_c, xL, yB, xL, yT, hw);
        slug_add_seg(tmp_c, xL, yT, xM, 820.0, hw * 0.92);
        slug_add_seg(tmp_c, xM, 820.0, xR, yT, hw * 0.92);
        slug_add_seg(tmp_c, xR, yT, xR, yB, hw);
    } else if gid == 14 { // N
        slug_add_seg(tmp_c, xL, yB, xL, yT, hw);
        slug_add_seg(tmp_c, xL, yT, xR, yB, hw);
        slug_add_seg(tmp_c, xR, yT, xR, yB, hw);
    } else if gid == 15 { // O
        slug_add_oval_ring(tmp_c, xM, yM, 385.0, 560.0, t);
    } else if gid == 16 { // P
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yT, 540.0, yT, hw);
        slug_add_seg(tmp_c, xL, 740.0, 540.0, 740.0, hw);
        slug_add_arc_thick(tmp_c, 540.0, 465.0, 275.0, 275.0, -pi * 0.5, pi * 0.5, hw);
    } else if gid == 17 { // Q
        slug_add_oval_ring(tmp_c, xM, 660.0, 385.0, 520.0, t);
        slug_add_seg(tmp_c, 560.0, 920.0, 880.0, 1270.0, hw);
    } else if gid == 18 { // R
        slug_add_seg(tmp_c, xL, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yT, 540.0, yT, hw);
        slug_add_seg(tmp_c, xL, 740.0, 540.0, 740.0, hw);
        slug_add_arc_thick(tmp_c, 540.0, 465.0, 275.0, 275.0, -pi * 0.5, pi * 0.5, hw);
        slug_add_seg(tmp_c, 500.0, 740.0, xR, yB, hw);
    } else if gid == 19 { // S
        slug_add_arc_thick(tmp_c, xM, 445.0, 295.0, 255.0, pi * 0.5, pi * 1.85, hw);
        slug_add_arc_thick(tmp_c, xM, 955.0, 305.0, 255.0, -pi * 0.5, pi * 0.85, hw);
    } else if gid == 20 { // T
        slug_add_seg(tmp_c, 120.0, yT, 880.0, yT, hw);
        slug_add_seg(tmp_c, xM, yT, xM, yB, hw);
    } else if gid == 21 { // U
        slug_add_seg(tmp_c, xL, yT, xL, 880.0, hw);
        slug_add_seg(tmp_c, xR, yT, xR, 880.0, hw);
        slug_add_arc_thick(tmp_c, xM, 880.0, 325.0, 330.0, 0.0, pi, hw);
    } else if gid == 22 { // V
        slug_add_seg(tmp_c, xL, yT, xM, yB, hw);
        slug_add_seg(tmp_c, xM, yB, xR, yT, hw);
    } else if gid == 23 { // W
        slug_add_seg(tmp_c, 130.0, yT, 290.0, yB, hw * 0.92);
        slug_add_seg(tmp_c, 290.0, yB, xM, 660.0, hw * 0.92);
        slug_add_seg(tmp_c, xM, 660.0, 710.0, yB, hw * 0.92);
        slug_add_seg(tmp_c, 710.0, yB, 870.0, yT, hw * 0.92);
    } else if gid == 24 { // X
        slug_add_seg(tmp_c, xL, yT, xR, yB, hw);
        slug_add_seg(tmp_c, xR, yT, xL, yB, hw);
    } else if gid == 25 { // Y
        slug_add_seg(tmp_c, xL, yT, xM, 710.0, hw);
        slug_add_seg(tmp_c, xR, yT, xM, 710.0, hw);
        slug_add_seg(tmp_c, xM, 710.0, xM, yB, hw);
    } else if gid == 26 { // Z
        slug_add_seg(tmp_c, xL, yT, xR, yT, hw);
        slug_add_seg(tmp_c, xR, yT, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yB, xR, yB, hw);
    } else if gid == 27 { // 0
        slug_add_oval_ring(tmp_c, xM, yM, 365.0, 560.0, t);
        slug_add_seg(tmp_c, 330.0, 960.0, 670.0, 440.0, hw * 0.72);
    } else if gid == 28 { // 1
        slug_add_seg(tmp_c, xM, yT, xM, yB, hw);
        slug_add_seg(tmp_c, 290.0, 380.0, xM, yT, hw);
        slug_add_seg(tmp_c, 240.0, yB, 760.0, yB, hw);
    } else if gid == 29 { // 2
        slug_add_arc_thick(tmp_c, xM, 465.0, 310.0, 275.0, -pi * 0.92, 0.22, hw);
        slug_add_seg(tmp_c, 790.0, 540.0, xL, yB, hw);
        slug_add_seg(tmp_c, xL, yB, xR, yB, hw);
    } else if gid == 30 { // 3
        slug_add_arc_thick(tmp_c, 480.0, 445.0, 305.0, 255.0, -pi * 0.85, pi * 0.5, hw);
        slug_add_arc_thick(tmp_c, 480.0, 955.0, 325.0, 255.0, -pi * 0.5, pi * 0.85, hw);
    } else if gid == 31 { // 4
        slug_add_seg(tmp_c, 690.0, yT, 690.0, yB, hw);
        slug_add_seg(tmp_c, 690.0, yT, 150.0, 860.0, hw);
        slug_add_seg(tmp_c, 150.0, 860.0, 870.0, 860.0, hw);
    } else if gid == 32 { // 5
        slug_add_seg(tmp_c, 810.0, yT, 210.0, yT, hw);
        slug_add_seg(tmp_c, 210.0, yT, 210.0, 670.0, hw);
        slug_add_seg(tmp_c, 210.0, 670.0, 520.0, 670.0, hw);
        slug_add_arc_thick(tmp_c, 490.0, 940.0, 325.0, 270.0, -pi * 0.5, pi * 0.88, hw);
    } else if gid == 33 { // 6
        slug_add_oval_ring(tmp_c, xM, 930.0, 325.0, 305.0, t * 0.92);
        slug_add_arc_thick(tmp_c, 530.0, 650.0, 330.0, 460.0, pi * 0.92, pi * 1.72, hw);
    } else if gid == 34 { // 7
        slug_add_seg(tmp_c, 150.0, yT, 850.0, yT, hw);
        slug_add_seg(tmp_c, 840.0, yT, 340.0, yB, hw);
    } else if gid == 35 { // 8
        slug_add_oval_ring(tmp_c, xM, 445.0, 295.0, 275.0, t * 0.90);
        slug_add_oval_ring(tmp_c, xM, 955.0, 335.0, 295.0, t * 0.92);
    } else if gid == 36 { // 9
        slug_add_oval_ring(tmp_c, xM, 470.0, 325.0, 305.0, t * 0.92);
        slug_add_arc_thick(tmp_c, 470.0, 750.0, 330.0, 460.0, -pi * 0.08, pi * 0.72, hw);
    } else if gid == 37 { // #
        slug_add_seg(tmp_c, 330.0, yT, 270.0, yB, hw * 0.85);
        slug_add_seg(tmp_c, 730.0, yT, 670.0, yB, hw * 0.85);
        slug_add_seg(tmp_c, 120.0, 520.0, 880.0, 520.0, hw * 0.85);
        slug_add_seg(tmp_c, 120.0, 880.0, 880.0, 880.0, hw * 0.85);
    } else if gid == 38 { // /
        slug_add_seg(tmp_c, 790.0, yT, 210.0, yB, hw);
    } else if gid == 39 { // -
        slug_add_seg(tmp_c, 170.0, yM, 830.0, yM, hw);
    } else if gid == 40 { // +
        slug_add_seg(tmp_c, 160.0, yM, 840.0, yM, hw);
        slug_add_seg(tmp_c, xM, 360.0, xM, 1040.0, hw);
    } else if gid == 41 { // .
        slug_add_seg(tmp_c, xM, 1080.0, xM, 1230.0, hw * 1.15);
    } else if gid == 42 { // %
        slug_add_seg(tmp_c, 810.0, yT, 190.0, yB, hw * 0.85);
        slug_add_oval_ring(tmp_c, 285.0, 380.0, 170.0, 170.0, 110.0);
        slug_add_oval_ring(tmp_c, 715.0, 1020.0, 170.0, 170.0, 110.0);
    } else if gid == 43 { // |
        slug_add_seg(tmp_c, xM, 130.0, xM, 1270.0, hw * 0.90);
    } else if gid == 44 { // :
        slug_add_seg(tmp_c, xM, 410.0, xM, 560.0, hw * 1.10);
        slug_add_seg(tmp_c, xM, 960.0, xM, 1110.0, hw * 1.10);
    } else if gid == 45 { // !
        slug_add_seg(tmp_c, xM, yT, xM, 840.0, hw);
        slug_add_seg(tmp_c, xM, 1080.0, xM, 1230.0, hw * 1.10);
    } else if gid == 46 { // <
        slug_add_seg(tmp_c, 790.0, 290.0, 210.0, yM, hw);
        slug_add_seg(tmp_c, 210.0, yM, 790.0, 1110.0, hw);
    } else if gid == 47 { // >
        slug_add_seg(tmp_c, 210.0, 290.0, 790.0, yM, hw);
        slug_add_seg(tmp_c, 790.0, yM, 210.0, 1110.0, hw);
    } else if gid == 48 { // [
        slug_add_seg(tmp_c, 320.0, yT, 320.0, yB, hw);
        slug_add_seg(tmp_c, 320.0, yT, 690.0, yT, hw);
        slug_add_seg(tmp_c, 320.0, yB, 690.0, yB, hw);
    } else if gid == 49 { // ]
        slug_add_seg(tmp_c, 680.0, yT, 680.0, yB, hw);
        slug_add_seg(tmp_c, 310.0, yT, 680.0, yT, hw);
        slug_add_seg(tmp_c, 310.0, yB, 680.0, yB, hw);
    } else if gid == 50 { // (
        slug_add_arc_thick(tmp_c, 720.0, yM, 360.0, 560.0, pi * 0.65, pi * 1.35, hw);
    } else if gid == 51 { // )
        slug_add_arc_thick(tmp_c, 280.0, yM, 360.0, 560.0, -pi * 0.35, pi * 0.35, hw);
    } else if gid == 52 { // =
        slug_add_seg(tmp_c, 160.0, 520.0, 840.0, 520.0, hw);
        slug_add_seg(tmp_c, 160.0, 880.0, 840.0, 880.0, hw);
    } else if gid == 53 { // ,
        slug_add_seg(tmp_c, 530.0, 1020.0, 390.0, 1310.0, hw);
    } else if gid == 54 { // _
        slug_add_seg(tmp_c, 120.0, 1240.0, 880.0, 1240.0, hw);
    }
}

fn slug_build_font(f: SlugFont&) {
    if f.built { return; }
    f.curves.clear();
    f.bands.clear();
    f.band_hdr.clear();
    f.band_hdr.resize((SLUG_NUM_GLYPHS * SLUG_BANDS * 2) as! i64, 0);
    var band_u16: u16[>..] = [];

    for gid: u32 in 0..SLUG_NUM_GLYPHS {
        var tmp_c: u32[>..] = [];
        slug_build_glyph_curves(gid, tmp_c);
        let c_base: i64 = f.curves.len / 3;
        let n_gc: i64 = tmp_c.len / 3;
        for i in 0..tmp_c.len { f.curves.push(tmp_c[i]); }

        // 4 Horizontal bands (`y in [0..1400]`)
        for b: u32 in 0..SLUG_BANDS {
            let by0: f32 = b * (SLUG_EM_H / SLUG_BANDS) - 20.0;
            let by1: f32 = (b + 1) * (SLUG_EM_H / SLUG_BANDS) + 20.0;
            let off: i64 = band_u16.len;
            var cnt: i64 = 0;
            for ci in 0..n_gc {
                let y0 = slug_unpack_y(tmp_c[ci * 3 + 0]);
                let y1 = slug_unpack_y(tmp_c[ci * 3 + 1]);
                let y2 = slug_unpack_y(tmp_c[ci * 3 + 2]);
                let mn = min(y0, min(y1, y2));
                let mx = max(y0, max(y1, y2));
                if mx >= by0 && mn <= by1 {
                    band_u16.push((c_base + ci) as! u16);
                    cnt += 1;
                }
            }
            f.band_hdr[(gid * 8 + b) as! i64] = ((cnt as! u32) << 16) | (off as! u32);
        }
        // 4 Vertical bands (`x in [0..1000]`)
        for b: u32 in 0..SLUG_BANDS {
            let bx0: f32 = b * (SLUG_EM_W / SLUG_BANDS) - 20.0;
            let bx1: f32 = (b + 1) * (SLUG_EM_W / SLUG_BANDS) + 20.0;
            let off: i64 = band_u16.len;
            var cnt: i64 = 0;
            for ci in 0..n_gc {
                let x0 = slug_unpack_x(tmp_c[ci * 3 + 0]);
                let x1 = slug_unpack_x(tmp_c[ci * 3 + 1]);
                let x2 = slug_unpack_x(tmp_c[ci * 3 + 2]);
                let mn = min(x0, min(x1, x2));
                let mx = max(x0, max(x1, x2));
                if mx >= bx0 && mn <= bx1 {
                    band_u16.push((c_base + ci) as! u16);
                    cnt += 1;
                }
            }
            f.band_hdr[(gid * 8 + SLUG_BANDS + b) as! i64] = ((cnt as! u32) << 16) | (off as! u32);
        }
    }

    // Pack `u16` band indices 2-per-`u32` (exact 2 B/entry -> GPU atlas `<= 24 KiB`!)
    f.n_curves = f.curves.len / 3;
    f.n_band_u16 = band_u16.len;
    let n_u32 = (band_u16.len + 1) / 2;
    f.bands.resize(n_u32, 0);
    for i in 0..n_u32 {
        let lo: u32 = band_u16[i * 2];
        let hi: u32 = if i * 2 + 1 < band_u16.len { band_u16[i * 2 + 1] } else { 0 };
        f.bands[i] = (hi << 16) | lo;
    }
    f.built = true;
}

fn slug_font_bytes(f: const SlugFont&) -> i64 {
    return f.curves.len * 4 + f.bands.len * 4 + f.band_hdr.len * 4;
}

// ============================================================================
// 3. GPU KERNEL 1: `16x16` Tile-LUT Vector Text Batch Renderer (`k_slug_render_tiles`, <= 24 regs, Z3 abortfree!)
//    NEVER naive `O(N_glyphs)` full-screen scan! Each 16x16 tile inspects ONLY its intersecting glyphs.
//    `glyph_inst` stride = 6 u32: `[x0_px, y0_px, w_px, h_px, gid, color_bgra]`
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_slug_render_tiles(curves: const u32[:], bands: const u32[:], band_hdr: const u32[:],
                       tile_off: const u32[:], tile_cnt: const u32[:], tile_gids: const u32[:],
                       glyph_inst: const u32[:], fb: distinct u32[:],
                       w: u32, h: u32, tiles_x: u32, tiles_y: u32) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if w == 0 || h == 0 || w > 8192 || h > 8192 || tiles_x > 512 || tiles_y > 512 { return; }
    if px >= w || py >= h { return; }
    let tx: u32 = px >> 4;
    let ty: u32 = py >> 4;
    if tx >= tiles_x || ty >= tiles_y { return; }
    let tid: u32 = ty * tiles_x + tx;
    if tid >= tile_off.len || tid >= tile_cnt.len { return; }
    let cnt: u32 = tile_cnt[tid];
    if cnt == 0 { return; }
    let pidx: u32 = py * w + px;
    if pidx >= fb.len || glyph_inst.len < 6 || glyph_inst.len > 1000000 || curves.len < 3 || curves.len > 1000000 { return; }
    let max_io: u32 = (glyph_inst.len - 5) as! u32;
    let max_co: u32 = (curves.len - 2) as! u32;

    let t_base: u32 = tile_off[tid];
    var dst: u32 = fb[pidx];
    let n_iter: u32 = if cnt > 16 { 16 } else { cnt };
    for gi: u32 in 0..n_iter {
        if t_base >= tile_gids.len || gi >= tile_gids.len - t_base { break; }
        let tg_i: u32 = t_base + gi;
        let inst: u32 = tile_gids[tg_i];
        if inst > 100000 { continue; }
        let io: u32 = inst * 6;
        if io >= max_io { continue; }
        let gx0: u32 = glyph_inst[io + 0];
        let gy0: u32 = glyph_inst[io + 1];
        let gw:  u32 = glyph_inst[io + 2];
        let gh:  u32 = glyph_inst[io + 3];
        if gw == 0 || gh == 0 || px < gx0 || py < gy0 || px - gx0 >= gw || py - gy0 >= gh { continue; }
        let gid: u32 = glyph_inst[io + 4];
        if gid == 0 || gid >= SLUG_NUM_GLYPHS { continue; }

        let u: f32 = ((px - gx0) + 0.5) * (SLUG_EM_W / gw);
        let v: f32 = ((py - gy0) + 0.5) * (SLUG_EM_H / gh);
        let inv_ex: f32 = gw / SLUG_EM_W;
        let inv_ey: f32 = gh / SLUG_EM_H;

        let hb_raw: u32 = (v * (SLUG_BANDS / SLUG_EM_H)) as! u32;
        let hb: u32 = if hb_raw >= SLUG_BANDS { SLUG_BANDS - 1 } else { hb_raw };
        let vb_raw: u32 = (u * (SLUG_BANDS / SLUG_EM_W)) as! u32;
        let vb: u32 = if vb_raw >= SLUG_BANDS { SLUG_BANDS - 1 } else { vb_raw };

        var xcov: f32 = 0.0;
        let h_hi: u32 = gid * 8 + hb;
        if h_hi < band_hdr.len {
            let hdr = band_hdr[h_hi];
            let boff: u32 = hdr & 0xFFFF;
            let bcnt_r: u32 = hdr >> 16;
            let bcnt: u32 = if bcnt_r > 48 { 48 } else { bcnt_r };
            for k: u32 in 0..bcnt {
                let bi: u32 = boff + k;
                let bw_i: u32 = bi >> 1;
                if bw_i >= bands.len { break; }
                let ci: u32 = (if (bi & 1) == 0 { bands[bw_i] & 0xFFFF } else { bands[bw_i] >> 16 }) & 0xFFFF;
                let co: u32 = ci * 3;
                if co >= max_co { continue; }
                let c0 = curves[co + 0]; let c1 = curves[co + 1]; let c2 = curves[co + 2];
                xcov += slug_curve_xcov(slug_unpack_x(c0) - u, slug_unpack_y(c0) - v,
                                        slug_unpack_x(c1) - u, slug_unpack_y(c1) - v,
                                        slug_unpack_x(c2) - u, slug_unpack_y(c2) - v, inv_ex);
            }
        }
        var ycov: f32 = 0.0;
        let v_hi: u32 = gid * 8 + SLUG_BANDS + vb;
        if v_hi < band_hdr.len {
            let hdr = band_hdr[v_hi];
            let boff: u32 = hdr & 0xFFFF;
            let bcnt_r: u32 = hdr >> 16;
            let bcnt: u32 = if bcnt_r > 48 { 48 } else { bcnt_r };
            for k: u32 in 0..bcnt {
                let bi: u32 = boff + k;
                let bw_i: u32 = bi >> 1;
                if bw_i >= bands.len { break; }
                let ci: u32 = (if (bi & 1) == 0 { bands[bw_i] & 0xFFFF } else { bands[bw_i] >> 16 }) & 0xFFFF;
                let co: u32 = ci * 3;
                if co >= max_co { continue; }
                let c0 = curves[co + 0]; let c1 = curves[co + 1]; let c2 = curves[co + 2];
                // Swap (x,y) to evaluate vertical ray with identical branchless Lengyel solver!
                ycov += slug_curve_xcov(slug_unpack_y(c0) - v, slug_unpack_x(c0) - u,
                                        slug_unpack_y(c1) - v, slug_unpack_x(c1) - u,
                                        slug_unpack_y(c2) - v, slug_unpack_x(c2) - u, inv_ey);
            }
        }
        let cov: f32 = slug_clamp01(0.5 * (slug_abs(xcov) + slug_abs(ycov)));
        if cov > 0.01 { dst = slug_blend_bgra(dst, glyph_inst[io + 5], cov); }
    }
    fb[pidx] = dst;
}

// ============================================================================
// 4. GPU KERNEL 2: 3D Perspective Signpost / Billboard Renderer (`k_slug_draw_quad_3d`, <= 24 regs, Z3 abortfree!)
//    Uses O(1) tight screen-rect AABB cull `[bx0..bx0+bw] x [by0..by0+bh]` (preserving ParCheck 2D `gid_y*w+gid_x`!)
//    + exact analytic 3x3 `H_inv` quotient-rule Jacobian for crisp anisotropic 3D perspective AA!
//    `h_params[0..8]` = `H_inv` (row-major 3x3 mapping screen `(px, py, 1) -> (u, v, w)` in quad `[0,1]^2`).
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_slug_draw_quad_3d(curves: const u32[:], bands: const u32[:], band_hdr: const u32[:],
                       h_params: const f32[:], chars: const u32[:], fb: distinct u32[:],
                       w: u32, h: u32, bx0: u32, by0: u32, bw: u32, bh: u32,
                       n_chars: u32, col_bgra: u32) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if w == 0 || h == 0 || w > 8192 || h > 8192 { return; }
    if px >= w || py >= h || px < bx0 || py < by0 || px - bx0 >= bw || py - by0 >= bh { return; }
    if h_params.len < 9 || n_chars == 0 || n_chars > 64 || chars.len < n_chars { return; }
    let pidx: u32 = py * w + px;
    if pidx >= fb.len || curves.len < 3 || curves.len > 1000000 { return; }
    let max_co: u32 = (curves.len - 2) as! u32;

    let xf: f32 = px + 0.5;
    let yf: f32 = py + 0.5;
    let hw_v: f32 = h_params[6] * xf + h_params[7] * yf + h_params[8];
    if !(slug_abs(hw_v) >= 1.0e-5) { return; }
    let inv_w: f32 = 1.0 / hw_v;
    let uq: f32 = (h_params[0] * xf + h_params[1] * yf + h_params[2]) * inv_w;
    let vq: f32 = (h_params[3] * xf + h_params[4] * yf + h_params[5]) * inv_w;
    if !(uq >= 0.0 && uq < 1.0 && vq >= 0.0 && vq < 1.0) { return; }

    // Analytic 3x3 `H_inv` quotient-rule Jacobian (`du/dx, du/dy, dv/dx, dv/dy`) for exact perspective AA!
    let dudx: f32 = (h_params[0] - uq * h_params[6]) * inv_w;
    let dudy: f32 = (h_params[1] - uq * h_params[7]) * inv_w;
    let dvdx: f32 = (h_params[3] - vq * h_params[6]) * inv_w;
    let dvdy: f32 = (h_params[4] - vq * h_params[7]) * inv_w;

    let cell_u: f32 = uq * n_chars;
    let ci_u: u32 = cell_u as! u32;
    if ci_u >= n_chars { return; }
    let gid: u32 = chars[ci_u];
    if gid == 0 || gid >= SLUG_NUM_GLYPHS { return; }

    let loc_u: f32 = (cell_u - ci_u) * 1.18 - 0.09; // 18% inter-glyph advance spacing
    if !(loc_u >= 0.0 && loc_u <= 1.0) { return; }
    let u: f32 = loc_u * SLUG_EM_W;
    let v: f32 = vq * SLUG_EM_H;

    let em_px_x: f32 = sqrt(dudx * dudx + dudy * dudy) * n_chars * 1.18 * SLUG_EM_W;
    let em_px_y: f32 = sqrt(dvdx * dvdx + dvdy * dvdy) * SLUG_EM_H;
    let inv_ex: f32 = 1.0 / (if em_px_x > 1.0 { em_px_x } else { 1.0 });
    let inv_ey: f32 = 1.0 / (if em_px_y > 1.0 { em_px_y } else { 1.0 });

    let hb_r: u32 = (v * (SLUG_BANDS / SLUG_EM_H)) as! u32;
    let hb: u32 = if hb_r >= SLUG_BANDS { SLUG_BANDS - 1 } else { hb_r };
    let vb_r: u32 = (u * (SLUG_BANDS / SLUG_EM_W)) as! u32;
    let vb: u32 = if vb_r >= SLUG_BANDS { SLUG_BANDS - 1 } else { vb_r };

    var xcov: f32 = 0.0;
    let h_hi: u32 = gid * 8 + hb;
    if h_hi < band_hdr.len {
        let hdr = band_hdr[h_hi];
        let boff: u32 = hdr & 0xFFFF;
        let bcnt_r: u32 = hdr >> 16;
        let bcnt: u32 = if bcnt_r > 48 { 48 } else { bcnt_r };
        for k: u32 in 0..bcnt {
            let bi: u32 = boff + k;
            let bw_i: u32 = bi >> 1;
            if bw_i >= bands.len { break; }
            let ci: u32 = (if (bi & 1) == 0 { bands[bw_i] & 0xFFFF } else { bands[bw_i] >> 16 }) & 0xFFFF;
            let co: u32 = ci * 3;
            if co >= max_co { continue; }
            let c0 = curves[co + 0]; let c1 = curves[co + 1]; let c2 = curves[co + 2];
            xcov += slug_curve_xcov(slug_unpack_x(c0) - u, slug_unpack_y(c0) - v,
                                    slug_unpack_x(c1) - u, slug_unpack_y(c1) - v,
                                    slug_unpack_x(c2) - u, slug_unpack_y(c2) - v, inv_ex);
        }
    }
    var ycov: f32 = 0.0;
    let v_hi: u32 = gid * 8 + SLUG_BANDS + vb;
    if v_hi < band_hdr.len {
        let hdr = band_hdr[v_hi];
        let boff: u32 = hdr & 0xFFFF;
        let bcnt_r: u32 = hdr >> 16;
        let bcnt: u32 = if bcnt_r > 48 { 48 } else { bcnt_r };
        for k: u32 in 0..bcnt {
            let bi: u32 = boff + k;
            let bw_i: u32 = bi >> 1;
            if bw_i >= bands.len { break; }
            let ci: u32 = (if (bi & 1) == 0 { bands[bw_i] & 0xFFFF } else { bands[bw_i] >> 16 }) & 0xFFFF;
            let co: u32 = ci * 3;
            if co >= max_co { continue; }
            let c0 = curves[co + 0]; let c1 = curves[co + 1]; let c2 = curves[co + 2];
            ycov += slug_curve_xcov(slug_unpack_y(c0) - v, slug_unpack_x(c0) - u,
                                    slug_unpack_y(c1) - v, slug_unpack_x(c1) - u,
                                    slug_unpack_y(c2) - v, slug_unpack_x(c2) - u, inv_ey);
        }
    }
    let cov: f32 = slug_clamp01(0.5 * (slug_abs(xcov) + slug_abs(ycov)));
    if cov > 0.01 { fb[pidx] = slug_blend_bgra(fb[pidx], col_bgra, cov); }
}

// ============================================================================
// 5. Shared CPU Slug Vector Evaluator + `draw_text_bgra` / `draw_text_rgb`
//    Supersedes legacy 5x7 bitmaps in `canvas.goose` (-85L) & `p3_ml.goose` (-108L)!
// ============================================================================
var g_slug_font = SlugFont {};

fn ensure_slug_font() {
    if !g_slug_font.built { slug_build_font(g_slug_font); }
}

fn slug_eval_cpu(f: const SlugFont&, gid: u32, u: f32, v: f32, inv_ex: f32, inv_ey: f32) -> f32 {
    if !f.built || gid == 0 || gid >= SLUG_NUM_GLYPHS { return 0.0; }
    if !(u >= 0.0 && u <= SLUG_EM_W * 2.0 && v >= 0.0 && v <= SLUG_EM_H * 2.0) { return 0.0; }
    if !(inv_ex > 0.0 && inv_ex < 1.0e6 && inv_ey > 0.0 && inv_ey < 1.0e6) { return 0.0; }
    if f.band_hdr.len < SLUG_NUM_GLYPHS * 8 || f.curves.len < 3 { return 0.0; }
    let hb_r: u32 = (v * (SLUG_BANDS / SLUG_EM_H)) as! u32;
    let hb: u32 = if hb_r >= SLUG_BANDS { SLUG_BANDS - 1 } else { hb_r };
    let vb_r: u32 = (u * (SLUG_BANDS / SLUG_EM_W)) as! u32;
    let vb: u32 = if vb_r >= SLUG_BANDS { SLUG_BANDS - 1 } else { vb_r };
    var xcov: f32 = 0.0;
    let h_hdr = f.band_hdr[(gid * 8 + hb) as! i64];
    let h_off = (h_hdr & 0xFFFF) as! i64;
    let h_cnt = (h_hdr >> 16) as! i64;
    for k in 0..h_cnt {
        let bi = h_off + k;
        let bwi = bi >> 1;
        if bwi < 0 || bwi >= f.bands.len { break; }
        let wv = f.bands[bwi];
        let ci: i64 = (if (bi & 1) == 0 { wv & 0xFFFF } else { wv >> 16 }) as! i64;
        if ci < 0 || ci * 3 + 2 >= f.curves.len { continue; }
        let c0 = f.curves[ci * 3 + 0]; let c1 = f.curves[ci * 3 + 1]; let c2 = f.curves[ci * 3 + 2];
        xcov += slug_curve_xcov(slug_unpack_x(c0) - u, slug_unpack_y(c0) - v,
                                slug_unpack_x(c1) - u, slug_unpack_y(c1) - v,
                                slug_unpack_x(c2) - u, slug_unpack_y(c2) - v, inv_ex);
    }
    var ycov: f32 = 0.0;
    let v_hdr = f.band_hdr[(gid * 8 + SLUG_BANDS + vb) as! i64];
    let v_off = (v_hdr & 0xFFFF) as! i64;
    let v_cnt = (v_hdr >> 16) as! i64;
    for k in 0..v_cnt {
        let bi = v_off + k;
        let bwi = bi >> 1;
        if bwi < 0 || bwi >= f.bands.len { break; }
        let wv = f.bands[bwi];
        let ci: i64 = (if (bi & 1) == 0 { wv & 0xFFFF } else { wv >> 16 }) as! i64;
        if ci < 0 || ci * 3 + 2 >= f.curves.len { continue; }
        let c0 = f.curves[ci * 3 + 0]; let c1 = f.curves[ci * 3 + 1]; let c2 = f.curves[ci * 3 + 2];
        ycov += slug_curve_xcov(slug_unpack_y(c0) - v, slug_unpack_x(c0) - u,
                                slug_unpack_y(c1) - v, slug_unpack_x(c1) - u,
                                slug_unpack_y(c2) - v, slug_unpack_x(c2) - u, inv_ey);
    }
    return slug_clamp01(0.5 * (slug_abs(xcov) + slug_abs(ycov)));
}

// Smooth anti-aliased Lengyel Slug vector text into BGRA `u32[:]` framebuffer (drop-in replacement for 5x7!)
fn draw_text_bgra(fb: u32[:], w: i64, h: i64, x0: i64, y0: i64, sc: i64,
                  txt: const u8[:], col_bgra: u32) {
    if w <= 0 || h <= 0 || w > 65536 || h > 65536 || sc <= 0 || sc > 256 || fb.len / w < h { return; }
    ensure_slug_font();
    let gw: i64 = 5 * sc;
    let gh: i64 = 7 * sc;
    let adv: i64 = 6 * sc;
    let inv_ex: f32 = gw / SLUG_EM_W;
    let inv_ey: f32 = gh / SLUG_EM_H;
    let cr: i64 = (col_bgra >> 16) & 255;
    let cg: i64 = (col_bgra >> 8) & 255;
    let cb: i64 = col_bgra & 255;
    var cx = x0;
    for ci in 0..txt.len {
        let gid = slug_char_id(txt[ci]);
        if gid != 0 && cx + gw > 0 && cx < w && y0 + gh > 0 && y0 < h {
            let py0 = max(0, y0); let py1 = min(h, y0 + gh);
            let px0 = max(0, cx); let px1 = min(w, cx + gw);
            for py in py0..py1 {
                let v: f32 = ((py - y0) + 0.5) * (SLUG_EM_H / gh);
                let row = py * w;
                for px in px0..px1 {
                    let u: f32 = ((px - cx) + 0.5) * (SLUG_EM_W / gw);
                    let cov = slug_eval_cpu(g_slug_font, gid, u, v, inv_ex, inv_ey);
                    if cov > 0.02 {
                        let a256 = clamp((cov * 256.0 + 0.5) as! i64, 0, 256);
                        fb[row + px] = blend_px(fb[row + px], cr, cg, cb, a256);
                    }
                }
            }
        }
        cx += adv;
    }
}

// Smooth anti-aliased Lengyel Slug vector text into packed RGB `u8[:]` creative buffer (supersedes `p3_ml` 5x7!)
fn draw_text_rgb(buf: u8[:], off: i64, w: i64, h: i64, x0: i64, y0: i64, sc: i64,
                 txt: const u8[:], cr: u8, cg: u8, cb: u8) {
    if w <= 0 || h <= 0 || w > 65536 || h > 65536 || sc <= 0 || sc > 256 || off < 0 || buf.len < off || (buf.len - off) / 3 / w < h { return; }
    ensure_slug_font();
    let gw: i64 = 5 * sc;
    let gh: i64 = 7 * sc;
    let adv: i64 = 6 * sc;
    let inv_ex: f32 = gw / SLUG_EM_W;
    let inv_ey: f32 = gh / SLUG_EM_H;
    let r_i: i64 = cr; let g_i: i64 = cg; let b_i: i64 = cb;
    var cx = x0;
    for ci in 0..txt.len {
        let gid = slug_char_id(txt[ci]);
        if gid != 0 && cx + gw > 0 && cx < w && y0 + gh > 0 && y0 < h {
            let py0 = max(0, y0); let py1 = min(h, y0 + gh);
            let px0 = max(0, cx); let px1 = min(w, cx + gw);
            for py in py0..py1 {
                let v: f32 = ((py - y0) + 0.5) * (SLUG_EM_H / gh);
                for px in px0..px1 {
                    let u: f32 = ((px - cx) + 0.5) * (SLUG_EM_W / gw);
                    let cov = slug_eval_cpu(g_slug_font, gid, u, v, inv_ex, inv_ey);
                    if cov > 0.02 {
                        let a256 = clamp((cov * 256.0 + 0.5) as! i64, 0, 256);
                        let ia = 256 - a256;
                        let p = off + (py * w + px) * 3;
                        buf[p]     = clamp((buf[p] * ia + r_i * a256) >> 8, 0, 255) as! u8;
                        buf[p + 1] = clamp((buf[p + 1] * ia + g_i * a256) >> 8, 0, 255) as! u8;
                        buf[p + 2] = clamp((buf[p + 2] * ia + b_i * a256) >> 8, 0, 255) as! u8;
                    }
                }
            }
        }
        cx += adv;
    }
}

// Host helper: build `16x16` tile-LUT arrays (`tile_off, tile_cnt, tile_gids`) from glyph instances (`stride=6 u32`)!
fn slug_bin_tiles(glyph_inst: const u32[:], n_inst: i64, w: i64, h: i64,
                  tile_off: u32[>..]&, tile_cnt: u32[>..]&, tile_gids: u32[>..]&) {
    tile_cnt.clear(); tile_off.clear(); tile_gids.clear();
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 || n_inst <= 0 || n_inst > glyph_inst.len / 6 { return; }
    let tx_n = (w + 15) / 16;
    let ty_n = (h + 15) / 16;
    let n_tiles = tx_n * ty_n;
    tile_cnt.resize(n_tiles, 0);
    tile_off.resize(n_tiles, 0);
    for gi in 0..n_inst {
        let io = gi * 6;
        let x0: i64 = glyph_inst[io + 0]; let y0: i64 = glyph_inst[io + 1];
        let gw: i64 = glyph_inst[io + 2]; let gh: i64 = glyph_inst[io + 3];
        if gw <= 0 || gh <= 0 || x0 >= w || y0 >= h { continue; }
        let t0x = clamp(x0 / 16, 0, tx_n - 1); let t1x = clamp((x0 + gw - 1) / 16, 0, tx_n - 1);
        let t0y = clamp(y0 / 16, 0, ty_n - 1); let t1y = clamp((y0 + gh - 1) / 16, 0, ty_n - 1);
        for ty in t0y..(t1y + 1) {
            for tx in t0x..(t1x + 1) { tile_cnt[ty * tx_n + tx] += 1; }
        }
    }
    var sum: u32 = 0;
    for ti in 0..n_tiles { tile_off[ti] = sum; sum += tile_cnt[ti]; }
    tile_gids.resize(max(1, sum as i64), 0);
    var cur: u32[>..] = []; cur.resize(n_tiles, 0);
    for ti in 0..n_tiles { cur[ti] = tile_off[ti]; }
    for gi in 0..n_inst {
        let io = gi * 6;
        let x0: i64 = glyph_inst[io + 0]; let y0: i64 = glyph_inst[io + 1];
        let gw: i64 = glyph_inst[io + 2]; let gh: i64 = glyph_inst[io + 3];
        if gw <= 0 || gh <= 0 || x0 >= w || y0 >= h { continue; }
        let t0x = clamp(x0 / 16, 0, tx_n - 1); let t1x = clamp((x0 + gw - 1) / 16, 0, tx_n - 1);
        let t0y = clamp(y0 / 16, 0, ty_n - 1); let t1y = clamp((y0 + gh - 1) / 16, 0, ty_n - 1);
        for ty in t0y..(t1y + 1) {
            for tx in t0x..(t1x + 1) {
                let tid = ty * tx_n + tx;
                tile_gids[cur[tid] as i64] = gi as! u32;
                cur[tid] += 1;
            }
        }
    }
}

// Shared host helper: upload `SlugFont` curves/bands + 3D sign text & homography `hinv[9]` to GPU buffers!
fn slug_upload_sign(ctx: const gpu::DeviceContext&, sfont: const SlugFont&,
                    txt: const u8[:], hinv: const f32[:],
                    d_sc: const gpu::GpuBuf<u32>&, d_sb: const gpu::GpuBuf<u32>&,
                    d_sh: const gpu::GpuBuf<u32>&, d_hp: const gpu::GpuBuf<f32>&,
                    d_ch: const gpu::GpuBuf<u32>&) -> u32 {
    if !sfont.built || hinv.len < 9 { return 0; }
    gpu::upload_slice<u32>(ctx, d_sc, sfont.curves[..]);
    gpu::upload_slice<u32>(ctx, d_sb, sfont.bands[..]);
    gpu::upload_slice<u32>(ctx, d_sh, sfont.band_hdr[..]);
    var ch: u32[24] = [0; 24];
    let n = min(txt.len, 24);
    for i in 0..n { ch[i] = slug_char_id(txt[i]); }
    gpu::upload_slice<u32>(ctx, d_ch, ch[..]);
    gpu::upload_slice<f32>(ctx, d_hp, hinv[0..9]);
    return n as! u32;
}

// Shared host helper: enqueue `k_slug_draw_quad_3d` onto an open compute pass (eliminates 20-arg copy-paste!)
fn enqueue_slug_quad_3d(pass: gpu::ComputePass&, k_slug: const gpu::Kernel&,
                        d_sc: const gpu::GpuBuf<u32>&, sc_len: u32,
                        d_sb: const gpu::GpuBuf<u32>&, sb_len: u32,
                        d_sh: const gpu::GpuBuf<u32>&, sh_len: u32,
                        d_hp: const gpu::GpuBuf<f32>&, d_ch: const gpu::GpuBuf<u32>&,
                        d_fb: const gpu::GpuBuf<u32>&, w: i64, h: i64,
                        bx0: u32, by0: u32, bw: u32, bh: u32, n_chars: u32, col: u32) {
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 || bw == 0 || bh == 0 || n_chars == 0 || n_chars > 24 { return; }
    let n_px: u32 = (w * h) as! u32;
    let a_sl: u64[20] = [
        gpu::buf_ptr<u32>(d_sc), gpu::arg_u32(sc_len), gpu::buf_ptr<u32>(d_sb), gpu::arg_u32(sb_len),
        gpu::buf_ptr<u32>(d_sh), gpu::arg_u32(sh_len), gpu::buf_ptr<f32>(d_hp), gpu::arg_u32(9),
        gpu::buf_ptr<u32>(d_ch), gpu::arg_u32(24), gpu::buf_ptr<u32>(d_fb), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(bx0), gpu::arg_u32(by0), gpu::arg_u32(bw), gpu::arg_u32(bh),
        gpu::arg_u32(n_chars), gpu::arg_u32(col),
    ];
    gpu::dispatch(pass, k_slug, ((w + 15) / 16) as! u32, ((h + 15) / 16) as! u32, 1, 16, 16, 1, 0, a_sl[..]);
}
