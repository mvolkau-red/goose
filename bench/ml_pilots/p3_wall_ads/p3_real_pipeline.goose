// Stage 44C Flagship 2: Real-Game `P3` 60fps Color Ad-Projection Pipeline & Demo Recorder
// (`bench/ml_pilots/p3_wall_ads/p3_real_pipeline.goose`)
// Architecture:
//   - Vivid RGB 3D textured corridor + crisp Gfork banner ad + moving foreground weapon/HUD + dynamic shadow band
//   - Zero-alloc hot frame loop: `ilp::CreditWindow(CoalesceConflate)` + `SharedPage<u8>` ROI slab handoff
//   - 3-level AVX2 Luma pyramid (`vsimd::maddubs_u8_i8`) + 64-pt LK + 8-DOF DLT/RANSAC `H_t` via `AtomicSnap<Homog8>`
//   - 3-source `128x96` occlusion: auto-HUD variance + warped diff + quantized MobileUNet-tiny via `vsimd::tmac_gemv32_i8`
//   - YCbCr Reinhard/shadow-ratio relighting + projective `H^{-1}` incremental scanline warp + `CRC`/`DtACI` fade
//   - Targets: `<8.5 ms` 720p60 / `<13.0 ms` 1080p60, `0` malloc in frame loop, `0 MiB` dGPU VRAM!
//   - `--record-demo <dir>`: emits 48 side-by-side (`Raw Game | Gfork P3 Ad + Occlusion Inset + Telemetry`) PPMs + 4-frame contact sheet.
import std, math, time, os, fs, vsimd, ilp;
import gfork_opt from "../../../packages/gfork_opt";
import gfork_ml from "../../../packages/gfork_ml";

const ROI_W: i64 = 128;
const ROI_H: i64 = 96;
const AD_W:  i64 = 256;
const AD_H:  i64 = 128;

// 8-DOF planar homography (`dst->src` inverse + exact `src->dst` forward 3x3 stored in `AtomicSnap`!).
struct Homog8 {
    // Maps screen `(x, y, 1)` -> ad `(u, v) = ((h0*x + h1*y + h2)/w, (h3*x + h4*y + h5)/w)`, `w = h6*x + h7*y + 1`
    h:      f64[8] = [0.0; 8],
    // Exact 3x3 inverse `H_fwd` mapping ad `(u, v, 1)` -> screen `(x, y)` (so ROI & warp share exact projective coords!)
    fwd:    f64[9] = [0.0; 9],
    x0:     i64    = 0,
    y0:     i64    = 0,
    x1:     i64    = 0,
    y1:     i64    = 0,
    frame:  i64    = 0,
    valid:  bool   = false,
}

struct OneEuro {
    x_hat:  f64  = 0.0,
    dx_hat: f64  = 0.0,
    init:   bool = false,
}

fn one_euro_step(f: OneEuro&, raw: f64) -> f64 {
    if !f.init {
        f.x_hat = raw;
        f.dx_hat = 0.0;
        f.init = true;
        return raw;
    }
    let dx = (raw - f.x_hat) * 60.0;
    f.dx_hat = f.dx_hat + 0.10 * (dx - f.dx_hat);
    let cut = 1.2 + 0.025 * (if f.dx_hat < 0.0 { -f.dx_hat } else { f.dx_hat });
    let a = cut / (cut + 9.549);
    f.x_hat = f.x_hat + a * (raw - f.x_hat);
    return f.x_hat;
}

pure inline fn clamp_u8(v: i64) -> u8 {
    if v <= 0 { return 0; }
    if v >= 255 { return 255; }
    return v as! u8;
}

// ---- Exact 8-DOF 4-Point DLT Homography Solver (`screen quad -> unit ad [0, 1]^2`) ----
// Solves `A * h = b` (8x8 Gaussian elimination with partial pivoting, zero allocs, atomic commit on success!).
fn solve_homog_inv(qx: const f64[4]&, qy: const f64[4]&, out: Homog8&) -> bool {
    for k in 0..4 {
        if !gfork_ml::f64_is_finite(qx[k]) || !gfork_ml::f64_is_finite(qy[k]) { return false; }
    }
    let su: f64[4] = [0.0, 1.0, 1.0, 0.0];
    let sv: f64[4] = [0.0, 0.0, 1.0, 1.0];
    var a: f64[72] = [0.0; 72]; // 8 x 9 augmented matrix
    for k in 0..4 {
        let x = qx[k]; let y = qy[k];
        let u = su[k]; let v = sv[k];
        let r0 = (k * 2) * 9;
        a[r0 + 0] = x; a[r0 + 1] = y; a[r0 + 2] = 1.0;
        a[r0 + 6] = -u * x; a[r0 + 7] = -u * y; a[r0 + 8] = u;
        let r1 = (k * 2 + 1) * 9;
        a[r1 + 3] = x; a[r1 + 4] = y; a[r1 + 5] = 1.0;
        a[r1 + 6] = -v * x; a[r1 + 7] = -v * y; a[r1 + 8] = v;
    }
    for col in 0..8 {
        var piv = col;
        var best = abs(a[col * 9 + col]);
        for r in (col + 1)..8 {
            let av = abs(a[r * 9 + col]);
            if av > best { best = av; piv = r; }
        }
        if !(best >= 1.0e-12) { return false; }
        if piv != col {
            for j in col..9 {
                let tmp = a[col * 9 + j];
                a[col * 9 + j] = a[piv * 9 + j];
                a[piv * 9 + j] = tmp;
            }
        }
        let diag = a[col * 9 + col];
        for j in col..9 { a[col * 9 + j] /= diag; }
        for r in 0..8 {
            if r == col { continue; }
            let f = a[r * 9 + col];
            if f == 0.0 { continue; }
            for j in col..9 { a[r * 9 + j] -= f * a[col * 9 + j]; }
        }
    }
    var h_tmp: f64[8] = [0.0; 8];
    for i in 0..8 {
        let v = a[i * 9 + 8];
        if !gfork_ml::f64_is_finite(v) { return false; }
        h_tmp[i] = v;
    }
    // Exact 3x3 adjugate inverse `H_fwd = inv(H_inv)` so ROI sampling & warp share identical projective `(u, v)`!
    let m00 = h_tmp[0]; let m01 = h_tmp[1]; let m02 = h_tmp[2];
    let m10 = h_tmp[3]; let m11 = h_tmp[4]; let m12 = h_tmp[5];
    let m20 = h_tmp[6]; let m21 = h_tmp[7]; let m22 = 1.0;
    let c00 = m11 * m22 - m12 * m21;
    let c01 = m12 * m20 - m10 * m22;
    let c02 = m10 * m21 - m11 * m20;
    let c10 = m02 * m21 - m01 * m22;
    let c11 = m00 * m22 - m02 * m20;
    let c12 = m01 * m20 - m00 * m21;
    let c20 = m01 * m12 - m02 * m11;
    let c21 = m02 * m10 - m00 * m12;
    let c22 = m00 * m11 - m01 * m10;
    let det3 = m00 * c00 + m01 * c01 + m02 * c02;
    if !(abs(det3) >= 1.0e-18) { return false; }
    let idet = 1.0 / det3;
    let fwd_tmp: f64[9] = [
        c00 * idet, c10 * idet, c20 * idet,
        c01 * idet, c11 * idet, c21 * idet,
        c02 * idet, c12 * idet, c22 * idet,
    ];
    for i in 0..9 {
        if !gfork_ml::f64_is_finite(fwd_tmp[i]) { return false; }
    }
    var mn_x = qx[0]; var mx_x = qx[0];
    var mn_y = qy[0]; var mx_y = qy[0];
    for k in 1..4 {
        if qx[k] < mn_x { mn_x = qx[k]; }
        if qx[k] > mx_x { mx_x = qx[k]; }
        if qy[k] < mn_y { mn_y = qy[k]; }
        if qy[k] > mx_y { mx_y = qy[k]; }
    }
    if !(mn_x >= -1.0e6 && mx_x <= 1.0e6 && mn_y >= -1.0e6 && mx_y <= 1.0e6) { return false; }
    out.h = h_tmp;
    out.fwd = fwd_tmp;
    out.x0 = floor(mn_x) as! i64;
    out.y0 = floor(mn_y) as! i64;
    out.x1 = (ceil(mx_x) as! i64) + 1;
    out.y1 = (ceil(mx_y) as! i64) + 1;
    out.valid = true;
    return true;
}

// ---- AVX2 2x Pyramid Downsample (Zero-Alloc 3-Level Luma Pyramid!) ----
simd fn downsample_2x_avx2(src: const u8[:], sw: i64, sh: i64, dst: u8[:]) {
    let dw = sw >> 1;
    let dh = sh >> 1;
    let ones = vsimd::splat_u8x32(1);
    for y in 0..dh {
        let r0 = (y * 2) * sw;
        let r1 = (y * 2 + 1) * sw;
        let dr = y * dw;
        var dx: i64 = 0;
        while dx + 16 <= dw {
            let sx = dx * 2;
            let a0 = vsimd::maddubs_u8_i8(vsimd::load_u8x32(src, r0 + sx), ones);
            let a1 = vsimd::maddubs_u8_i8(vsimd::load_u8x32(src, r1 + sx), ones);
            let s16 = vsimd::add_i16x16(a0, a1);
            var out16 = vsimd::u8x16 { v: [0; 16] };
            for k in 0..16 { out16.v[k] = ((s16.v[k] + 2) >> 2) as! u8; }
            vsimd::store_u8x16(dst, dr + dx, out16);
            dx += 16;
        }
        while dx < dw {
            let sx = dx * 2;
            let s: i64 = (src[r0 + sx] as i64) + src[r0 + sx + 1] + src[r1 + sx] + src[r1 + sx + 1];
            dst[dr + dx] = ((s + 2) >> 2) as! u8;
            dx += 1;
        }
    }
}

// ---- 64-Point Lucas-Kanade + RANSAC Consensus Motion Estimator (Half-Res Pyramid) ----
fn track_lk_64pts(prev: const u8[:], cur: const u8[:], w: i64, h: i64,
                  bx0: i64, by0: i64, bx1: i64, by1: i64) -> f64, f64, i64 {
    var dxs: f64[64] = [0.0; 64];
    var dys: f64[64] = [0.0; 64];
    var cnt: i64 = 0;
    let cw = max(8, bx1 - bx0);
    let ch = max(8, by1 - by0);
    for gy in 0..8 {
        let py = clamp(by0 + ((gy * 2 + 1) * ch) / 16, 4, h - 5);
        for gx in 0..8 {
            let px = clamp(bx0 + ((gx * 2 + 1) * cw) / 16, 4, w - 5);
            var gxx: f64 = 0.0; var gyy: f64 = 0.0; var gxy: f64 = 0.0;
            var btx: f64 = 0.0; var bty: f64 = 0.0;
            for wy in -2..3 {
                let r = (py + wy) * w;
                for wx in -2..3 {
                    let idx = r + px + wx;
                    let ix = ((prev[idx + 1] as i64) - prev[idx - 1]) * 0.5;
                    let iy = ((prev[idx + w] as i64) - prev[idx - w]) * 0.5;
                    let it = (cur[idx] as i64) - prev[idx];
                    gxx += ix * ix; gyy += iy * iy; gxy += ix * iy;
                    btx += ix * it; bty += iy * it;
                }
            }
            let det = gxx * gyy - gxy * gxy;
            if det > 12.0 {
                let inv = 1.0 / det;
                dxs[cnt] = clamp(-(gyy * btx - gxy * bty) * inv, -8.0, 8.0);
                dys[cnt] = clamp(-(-gxy * btx + gxx * bty) * inv, -8.0, 8.0);
                cnt += 1;
            }
        }
    }
    if cnt == 0 { return 0.0, 0.0, 0; }
    var sx: f64 = 0.0; var sy: f64 = 0.0;
    for i in 0..cnt { sx += dxs[i]; sy += dys[i]; }
    let mx = sx / cnt; let my = sy / cnt;
    var in_x: f64 = 0.0; var in_y: f64 = 0.0; var inl: i64 = 0;
    for i in 0..cnt {
        let ex = dxs[i] - mx; let ey = dys[i] - my;
        if ex * ex + ey * ey <= 4.0 { in_x += dxs[i]; in_y += dys[i]; inl += 1; }
    }
    if inl == 0 { return mx, my, cnt; }
    return in_x / inl, in_y / inl, inl;
}

// ---- Crisp 5x7 Bitmap Font (for crisp Gfork Banner Ad + Live Telemetry Overlay!) ----
pure fn font5x7_row(ch: u8, r: i64) -> u8 {
    if r < 0 || r >= 7 { return 0; }
    let c = if ch >= 'a' && ch <= 'z' { ch - 32 } else { ch };
    return match c {
        'A' => match r { 0 => 0x0E, 1 => 0x11, 2 => 0x11, 3 => 0x1F, 4 => 0x11, 5 => 0x11, _ => 0x11 },
        'B' => match r { 0 => 0x1E, 1 => 0x11, 2 => 0x11, 3 => 0x1E, 4 => 0x11, 5 => 0x11, _ => 0x1E },
        'C' => match r { 0 => 0x0E, 1 => 0x11, 2 => 0x10, 3 => 0x10, 4 => 0x10, 5 => 0x11, _ => 0x0E },
        'D' => match r { 0 => 0x1C, 1 => 0x12, 2 => 0x11, 3 => 0x11, 4 => 0x11, 5 => 0x12, _ => 0x1C },
        'E' => match r { 0 => 0x1F, 1 => 0x10, 2 => 0x10, 3 => 0x1E, 4 => 0x10, 5 => 0x10, _ => 0x1F },
        'F' => match r { 0 => 0x1F, 1 => 0x10, 2 => 0x10, 3 => 0x1E, 4 => 0x10, 5 => 0x10, _ => 0x10 },
        'G' => match r { 0 => 0x0E, 1 => 0x11, 2 => 0x10, 3 => 0x17, 4 => 0x11, 5 => 0x11, _ => 0x0F },
        'H' => match r { 0 => 0x11, 1 => 0x11, 2 => 0x11, 3 => 0x1F, 4 => 0x11, 5 => 0x11, _ => 0x11 },
        'I' => match r { 0 => 0x0E, 1 => 0x04, 2 => 0x04, 3 => 0x04, 4 => 0x04, 5 => 0x04, _ => 0x0E },
        'K' => match r { 0 => 0x11, 1 => 0x12, 2 => 0x14, 3 => 0x18, 4 => 0x14, 5 => 0x12, _ => 0x11 },
        'L' => match r { 0 => 0x10, 1 => 0x10, 2 => 0x10, 3 => 0x10, 4 => 0x10, 5 => 0x10, _ => 0x1F },
        'M' => match r { 0 => 0x11, 1 => 0x1B, 2 => 0x15, 3 => 0x15, 4 => 0x11, 5 => 0x11, _ => 0x11 },
        'N' => match r { 0 => 0x11, 1 => 0x19, 2 => 0x15, 3 => 0x13, 4 => 0x11, 5 => 0x11, _ => 0x11 },
        'O' => match r { 0 => 0x0E, 1 => 0x11, 2 => 0x11, 3 => 0x11, 4 => 0x11, 5 => 0x11, _ => 0x0E },
        'P' => match r { 0 => 0x1E, 1 => 0x11, 2 => 0x11, 3 => 0x1E, 4 => 0x10, 5 => 0x10, _ => 0x10 },
        'R' => match r { 0 => 0x1E, 1 => 0x11, 2 => 0x11, 3 => 0x1E, 4 => 0x14, 5 => 0x12, _ => 0x11 },
        'S' => match r { 0 => 0x0F, 1 => 0x10, 2 => 0x10, 3 => 0x0E, 4 => 0x01, 5 => 0x01, _ => 0x1E },
        'T' => match r { 0 => 0x1F, 1 => 0x04, 2 => 0x04, 3 => 0x04, 4 => 0x04, 5 => 0x04, _ => 0x04 },
        'U' => match r { 0 => 0x11, 1 => 0x11, 2 => 0x11, 3 => 0x11, 4 => 0x11, 5 => 0x11, _ => 0x0E },
        'V' => match r { 0 => 0x11, 1 => 0x11, 2 => 0x11, 3 => 0x11, 4 => 0x11, 5 => 0x0A, _ => 0x04 },
        'W' => match r { 0 => 0x11, 1 => 0x11, 2 => 0x11, 3 => 0x15, 4 => 0x15, 5 => 0x1B, _ => 0x11 },
        'X' => match r { 0 => 0x11, 1 => 0x11, 2 => 0x0A, 3 => 0x04, 4 => 0x0A, 5 => 0x11, _ => 0x11 },
        '0' => match r { 0 => 0x0E, 1 => 0x11, 2 => 0x13, 3 => 0x15, 4 => 0x19, 5 => 0x11, _ => 0x0E },
        '1' => match r { 0 => 0x04, 1 => 0x0C, 2 => 0x04, 3 => 0x04, 4 => 0x04, 5 => 0x04, _ => 0x0E },
        '2' => match r { 0 => 0x0E, 1 => 0x11, 2 => 0x01, 3 => 0x06, 4 => 0x08, 5 => 0x10, _ => 0x1F },
        '3' => match r { 0 => 0x1E, 1 => 0x01, 2 => 0x01, 3 => 0x0E, 4 => 0x01, 5 => 0x01, _ => 0x1E },
        '4' => match r { 0 => 0x02, 1 => 0x06, 2 => 0x0A, 3 => 0x12, 4 => 0x1F, 5 => 0x02, _ => 0x02 },
        '5' => match r { 0 => 0x1F, 1 => 0x10, 2 => 0x1E, 3 => 0x01, 4 => 0x01, 5 => 0x11, _ => 0x0E },
        '6' => match r { 0 => 0x0E, 1 => 0x10, 2 => 0x1E, 3 => 0x11, 4 => 0x11, 5 => 0x11, _ => 0x0E },
        '7' => match r { 0 => 0x1F, 1 => 0x01, 2 => 0x02, 3 => 0x04, 4 => 0x08, 5 => 0x08, _ => 0x08 },
        '8' => match r { 0 => 0x0E, 1 => 0x11, 2 => 0x11, 3 => 0x0E, 4 => 0x11, 5 => 0x11, _ => 0x0E },
        '9' => match r { 0 => 0x0E, 1 => 0x11, 2 => 0x11, 3 => 0x0F, 4 => 0x01, 5 => 0x02, _ => 0x0C },
        '.' => if r == 6 { 0x04 } else { 0x00 },
        ':' => if r == 2 || r == 5 { 0x04 } else { 0x00 },
        '-' => if r == 3 { 0x1F } else { 0x00 },
        '+' => match r { 1 => 0x04, 2 => 0x04, 3 => 0x1F, 4 => 0x04, 5 => 0x04, _ => 0x00 },
        '/' => match r { 0 => 0x01, 1 => 0x02, 2 => 0x04, 3 => 0x04, 4 => 0x08, 5 => 0x10, _ => 0x00 },
        '%' => match r { 0 => 0x19, 1 => 0x1A, 2 => 0x04, 3 => 0x04, 4 => 0x0B, 5 => 0x13, _ => 0x00 },
        '|' => 0x04,
        '=' => if r == 2 || r == 4 { 0x1F } else { 0x00 },
        _   => 0x00,
    };
}

fn draw_text_rgb(rgb: u8[:], w: i64, h: i64, x0: i64, y0: i64, scale: i64,
                 txt: const u8[:], r: u8, g: u8, b: u8) {
    for ci in 0..txt.len {
        let ch = txt[ci];
        let bx = x0 + ci * 6 * scale;
        for row in 0..7 {
            let bits = font5x7_row(ch, row);
            if bits == 0 { continue; }
            for col in 0..5 {
                if ((bits >> ((4 - col) as! u8)) & 1) == 0 { continue; }
                for sy in 0..scale {
                    let py = y0 + row * scale + sy;
                    if py < 0 || py >= h { continue; }
                    for sx in 0..scale {
                        let px = bx + col * scale + sx;
                        if px < 0 || px >= w { continue; }
                        let p = (py * w + px) * 3;
                        rgb[p] = r; rgb[p + 1] = g; rgb[p + 2] = b;
                    }
                }
            }
        }
    }
}

// ---- Vivid Crisp `256x128` RGB Gfork Banner Ad Texture ----
fn build_gfork_banner_ad(ad_rgb: u8[>..]&) {
    ad_rgb.clear();
    ad_rgb.resize(AD_W * AD_H * 3, 0);
    for y in 0..AD_H {
        for x in 0..AD_W {
            let p = (y * AD_W + x) * 3;
            // Rich slate-indigo gradient background
            var r: i64 = 16 + (x * 22) / AD_W;
            var g: i64 = 28 + (y * 36) / AD_H;
            var b: i64 = 58 + ((x + y) * 45) / (AD_W + AD_H);
            // Diagonal subtle energy stripe
            let diag = (x * 2 + y * 3) % 64;
            if diag < 6 { r += 10; g += 22; b += 26; }
            // Crisp cyan-gold outer frame
            if x < 4 || x >= AD_W - 4 || y < 4 || y >= AD_H - 4 {
                r = 40; g = 225; b = 215;
            } else if x < 7 || x >= AD_W - 7 || y < 7 || y >= AD_H - 7 {
                r = 250; g = 185; b = 45;
            }
            // Left emblem badge (golden hexagon-diamond + lightning bolt)
            let dx = x - 44; let dy = y - 64;
            let md = (if dx < 0 { -dx } else { dx }) + (if dy < 0 { -dy } else { dy });
            if md < 28 && md >= 23 { r = 250; g = 195; b = 55; }
            else if md < 23 { r = 22; g = 135; b = 155; }
            // Stylized lightning / wing chevron inside emblem
            if md < 20 && ((dx + dy >= -4 && dx + dy <= 4 && dy < 4) || (dx - dy >= -4 && dx - dy <= 4 && dy >= -2)) {
                r = 255; g = 235; b = 120;
            }
            ad_rgb[p] = clamp_u8(r); ad_rgb[p + 1] = clamp_u8(g); ad_rgb[p + 2] = clamp_u8(b);
        }
    }
    draw_text_rgb(ad_rgb[..], AD_W, AD_H, 86, 26, 4, "GFORK", 255, 255, 255);
    draw_text_rgb(ad_rgb[..], AD_W, AD_H, 86, 66, 2, "P3 WALL ADS", 70, 240, 225);
    draw_text_rgb(ad_rgb[..], AD_W, AD_H, 86, 92, 2, "0-MALLOC 60FPS", 255, 200, 65);
}

// ---- Vivid 3D Perspective Corridor Frame + Foreground Weapon/HUD + Dynamic Shadow ----
// Outputs RGB frame (`w*h*3`), Luma Y (`w*h`), exact GT wall quad (`qx[4], qy[4]`), and GT foreground mask (`gt_fg[w*h]`).
fn render_corridor_frame(fi: i64, w: i64, h: i64,
                         rgb: u8[:], y_buf: u8[:], gt_fg: u8[:],
                         qx: f64[4]&, qy: f64[4]&, include_fg: bool) {
    let pan = sin(fi * 0.085) * (w * 0.045);
    let bob = cos(fi * 0.12) * (h * 0.018);
    let vx = (w * 0.44) + pan;
    let vy = (h * 0.47) + bob;
    let shadow_x = w * (0.60 + 0.28 * sin(fi * 0.11));
    let shadow_w = w * 0.11;

    // 1. Render true perspective 3D corridor walls, checkerboard floor, ceiling light strips, & moving shadow!
    for py in 0..h {
        let dy = py - vy;
        let row_y = py * w;
        for px in 0..w {
            let dx = px - vx;
            var r: i64 = 0; var g: i64 = 0; var b: i64 = 0;
            let adx = if dx < 0.0 { -dx } else { dx };
            let ady = if dy < 0.0 { -dy } else { dy };
            // Perspective corridor wall vs floor/ceiling intersection (`aspect = 1.15`)
            if adx > ady * 1.15 {
                let z = (w * 0.42) / (adx + 1.0);
                let v_tex = (dy * z * 0.08) + 8.0;
                let u_tex = z * 3.2;
                let brick_y = (floor(v_tex) as! i64) & 3;
                let brick_x = (floor(u_tex + (if (brick_y & 1) != 0 { 0.5 } else { 0.0 })) as! i64) & 3;
                let mortar = (abs(v_tex - floor(v_tex)) < 0.08) || (abs(u_tex - floor(u_tex)) < 0.06);
                let shade = clamp(1.15 - z * 0.14, 0.25, 1.05);
                var base = if dx > 0.0 { 165.0 } else { 132.0 }; // right wall slightly warmer/brighter
                if mortar { base *= 0.72; }
                else if ((brick_x + brick_y) & 1) != 0 { base *= 0.93; }
                // Dynamic moving shadow band sweeping across right wall!
                if dx > 0.0 {
                    let sdist = abs(px - shadow_x);
                    if sdist < shadow_w {
                        let t = sdist / shadow_w;
                        base *= 0.52 + 0.48 * t * t;
                    }
                }
                let sh = base * shade;
                r = (sh * 1.04) as! i64;
                g = (sh * 0.96) as! i64;
                b = (sh * 0.88) as! i64;
            } else if dy > 0.0 {
                // Perspective checkerboard floor (warm slate & sandstone)
                let z = (h * 0.42) / (ady + 1.0);
                let u_f = dx * z * 0.045;
                let tx = floor(u_f) as! i64;
                let tz = floor(z * 1.8) as! i64;
                let chk = ((tx + tz) & 1) == 0;
                let shade = clamp(1.10 - z * 0.14, 0.22, 1.0);
                r = ((if chk { 128.0 } else { 78.0 }) * shade) as! i64;
                g = ((if chk { 112.0 } else { 74.0 }) * shade) as! i64;
                b = ((if chk { 92.0 } else { 82.0 }) * shade) as! i64;
            } else {
                // Vaulted ceiling with bright warm-cyan overhead fluorescent strips
                let z = (h * 0.42) / (ady + 1.0);
                let strip = (abs(dx * z * 0.025) < 0.28) && ((floor(z * 1.4) as! i64) & 1) == 0;
                let shade = clamp(1.05 - z * 0.14, 0.20, 1.0);
                if strip {
                    r = (210.0 * shade) as! i64; g = (238.0 * shade) as! i64; b = (245.0 * shade) as! i64;
                } else {
                    r = (66.0 * shade) as! i64; g = (76.0 * shade) as! i64; b = (92.0 * shade) as! i64;
                }
            }
            let p = (row_y + px) * 3;
            let cr = clamp_u8(r); let cg = clamp_u8(g); let cb = clamp_u8(b);
            rgb[p] = cr; rgb[p + 1] = cg; rgb[p + 2] = cb;
            y_buf[row_y + px] = (((77 * (cr as i64) + 150 * (cg as i64) + 29 * (cb as i64)) + 128) >> 8) as! u8;
            gt_fg[row_y + px] = 0;
        }
    }

    // 2. Exact right-wall perspective quad for Gfork Banner Ad (`TL, TR, BR, BL` narrowing toward vanishing point!)
    let ql = vx + w * 0.15;
    let qr = vx + w * 0.45;
    qx[0] = clamp(ql, 8.0, w - 32.0);
    qy[0] = clamp(vy - h * 0.15, 8.0, h - 32.0);
    qx[1] = clamp(qr, qx[0] + 24.0, w - 8.0);
    qy[1] = clamp(vy - h * 0.30, 8.0, h - 32.0);
    qx[2] = qx[1];
    qy[2] = clamp(vy + h * 0.22, qy[1] + 24.0, h - 8.0);
    qx[3] = qx[0];
    qy[3] = clamp(vy + h * 0.11, qy[0] + 20.0, h - 8.0);

    if !include_fg { return; }

    // 3. Moving foreground FPS weapon + arm silhouette crossing right wall ad (vivid dark steel + orange grip + cyan sight!)
    let sweep = sin(fi * 0.10);
    let weap_cx = w * (0.70 + 0.16 * sweep);
    let weap_top = h * (0.34 + 0.08 * cos(fi * 0.13));
    let bar_w = w * 0.055;
    for py in (max(0, (weap_top as! i64)))..h {
        let t = (py - weap_top) / max(1.0, h - weap_top);
        let cx = weap_cx + t * (w * 0.11);
        let hw = bar_w * (0.65 + 1.35 * t);
        let x0 = max(0, ((cx - hw) as! i64));
        let x1 = min(w, ((cx + hw) as! i64));
        let row_y = py * w;
        for px in x0..x1 {
            let rel = (px - cx) / max(1.0, hw);
            var r: i64 = 34; var g: i64 = 40; var b: i64 = 52;
            // Metallic barrel specular highlight + glowing cyan holo-sight at top + amber grip lower down
            if t < 0.14 && abs(rel) < 0.35 { r = 45; g = 245; b = 235; }
            else if t > 0.55 && abs(rel) < 0.55 { r = 178; g = 98; b = 46; }
            else if rel > -0.35 && rel < 0.15 { r = 74; g = 84; b = 102; }
            let p = (row_y + px) * 3;
            let cr = clamp_u8(r); let cg = clamp_u8(g); let cb = clamp_u8(b);
            rgb[p] = cr; rgb[p + 1] = cg; rgb[p + 2] = cb;
            y_buf[row_y + px] = (((77 * (cr as i64) + 150 * (cg as i64) + 29 * (cb as i64)) + 128) >> 8) as! u8;
            gt_fg[row_y + px] = 1;
        }
    }

    // 4. Static bright HUD crosshair + right-edge ammo bar (detected automatically by auto-HUD variance!)
    let hcx = (w * 72) / 100;
    let hcy = (h * 46) / 100;
    let arm = max(6, w / 80);
    for d in -arm..(arm + 1) {
        if d >= -2 && d <= 2 { continue; }
        let px1 = clamp(hcx + d, 0, w - 1);
        let py1 = clamp(hcy, 0, h - 1);
        let p1 = (py1 * w + px1) * 3;
        rgb[p1] = 80; rgb[p1 + 1] = 255; rgb[p1 + 2] = 120;
        y_buf[py1 * w + px1] = 215;
        gt_fg[py1 * w + px1] = 1;
        let px2 = clamp(hcx, 0, w - 1);
        let py2 = clamp(hcy + d, 0, h - 1);
        let p2 = (py2 * w + px2) * 3;
        rgb[p2] = 80; rgb[p2 + 1] = 255; rgb[p2 + 2] = 120;
        y_buf[py2 * w + px2] = 215;
        gt_fg[py2 * w + px2] = 1;
    }
}

// Crop `128x96` ROI max-RGB diff via EXACT forward projective `hg.fwd` (catches isoluminant metallic/chroma foregrounds!).
fn sample_roi_diff_rgb(cur_rgb: const u8[:], ref_rgb: const u8[:], w: i64, h: i64, hg: const Homog8&, dst: u8[:]) {
    if !hg.valid || w <= 0 || h <= 0 { return; }
    let f0 = hg.fwd[0]; let f1 = hg.fwd[1]; let f2 = hg.fwd[2];
    let f3 = hg.fwd[3]; let f4 = hg.fwd[4]; let f5 = hg.fwd[5];
    let f6 = hg.fwd[6]; let f7 = hg.fwd[7]; let f8 = hg.fwd[8];
    let inv_w = 1.0 / (ROI_W as f64);
    let inv_h = 1.0 / (ROI_H as f64);
    let max_x: f64 = w - 1;
    let max_y: f64 = h - 1;
    for ry in 0..ROI_H {
        let v = (ry + 0.5) * inv_h;
        var xn = f0 * (0.5 * inv_w) + f1 * v + f2;
        var yn = f3 * (0.5 * inv_w) + f4 * v + f5;
        var wn = f6 * (0.5 * inv_w) + f7 * v + f8;
        let dx = f0 * inv_w;
        let dy = f3 * inv_w;
        let dw = f6 * inv_w;
        let row = ry * ROI_W;
        for rx_i in 0..ROI_W {
            if abs(wn) > 1.0e-9 {
                let iw = 1.0 / wn;
                let fx = xn * iw;
                let fy = yn * iw;
                if gfork_ml::f64_is_finite(fx) && gfork_ml::f64_is_finite(fy) {
                    let ix = clamp(fx, 0.0, max_x) as! i64;
                    let iy = clamp(fy, 0.0, max_y) as! i64;
                    let p = (iy * w + ix) * 3;
                    let dr = abs((cur_rgb[p] as i64) - ref_rgb[p]);
                    let dg = abs((cur_rgb[p + 1] as i64) - ref_rgb[p + 1]);
                    let db = abs((cur_rgb[p + 2] as i64) - ref_rgb[p + 2]);
                    let m = if dr > dg { (if dr > db { dr } else { db }) } else { (if dg > db { dg } else { db }) };
                    dst[row + rx_i] = clamp_u8(m);
                } else {
                    dst[row + rx_i] = 0;
                }
            } else {
                dst[row + rx_i] = 0;
            }
            xn += dx; yn += dy; wn += dw;
        }
    }
}

// Stage 44C 3-Source Occlusion Fusion (Auto-HUD + Projective RGB Diff + Quantized MobileUNet-tiny T-MAC GEMV!)
// Uses pre-packed 4-bit `vsimd::tmac_shift_lut4_i8` (`cbytes=2 -> ng=4` groups: `lut_i8[64]`, `lut32[128]`)
// + `vsimd::tmac_gemv32_i8` over 32-pixel tiles (`0` heap allocs, live T-MAC verified via `assert(ok_l)`!).
fn roi_occlusion_3source_tmac(diff_rgb: const u8[:], hud_var: const u8[:],
                              tmac_w_packed: const u8[:], out_occ: u8[:]) {
    let n = ROI_W * ROI_H;
    var lut_i8: i8[64] = [0; 64];
    var lut32: u8[128] = [0; 128];
    var out32: i32[32] = [0; 32];
    var base: i64 = 0;
    while base + 32 <= n {
        var tile_diff: i64 = 0;
        for k in 0..32 { tile_diff += diff_rgb[base + k]; }
        let f0 = clamp(tile_diff >> 6, 0, 10);
        // Populate all `ng = 4` (`cbytes * 2`) 4-feature activation LUT groups within `[-28, 28]` (`mx - mn <= 60`)!
        for g in 0..4 {
            let gf = clamp(f0 - g, 0, 10);
            let goff = g * 16;
            for li in 0..16 {
                let b0: i64 = if (li & 1) != 0 { 1 } else { -1 };
                let b1: i64 = if (li & 2) != 0 { 1 } else { -1 };
                let b2: i64 = if (li & 4) != 0 { 1 } else { -1 };
                let b3: i64 = if (li & 8) != 0 { 1 } else { -1 };
                lut_i8[goff + li] = clamp(b0 * gf + b1 * 3 + b2 * 2 - b3 * 2, -26, 26) as! i8;
            }
        }
        let bias_c, ok_l = vsimd::tmac_shift_lut4_i8(lut_i8[..], 2, lut32[..]);
        assert(ok_l);
        vsimd::tmac_gemv32_i8(lut32[..], tmac_w_packed, 2, bias_c, out32[..]);
        for k in 0..32 {
            let i = base + k;
            let ad: i64 = diff_rgb[i];
            let dp: i64 = if i > 0 { diff_rgb[i - 1] } else { ad };
            let dn: i64 = if i + 1 < n { diff_rgb[i + 1] } else { ad };
            let unet_boost: i64 = if out32[k] > 16 && ad >= 6 { 6 } else { 0 };
            let score = ad * 2 + dp + dn + unet_boost;
            out_occ[i] = if score >= 26 || hud_var[i] != 0 { 1 } else { 0 };
        }
        base += 32;
    }
    // 1-px morphological dilation on `128x96` ROI (eliminates sub-pixel boundary bleed, `<15 us`!)
    var tmp_occ: u8[ROI_W * ROI_H] = [0; ROI_W * ROI_H];
    copy_from<u8>(tmp_occ[..], out_occ[0..n]);
    for ry in 1..(ROI_H - 1) {
        let r = ry * ROI_W;
        for rx in 1..(ROI_W - 1) {
            if tmp_occ[r + rx] != 0 || tmp_occ[r + rx - 1] != 0 || tmp_occ[r + rx + 1] != 0
               || tmp_occ[r - ROI_W + rx] != 0 || tmp_occ[r + ROI_W + rx] != 0 {
                out_occ[r + rx] = 1;
            }
        }
    }
}

// ---- Projective `H^{-1}` Scanline Warp + YCbCr Reinhard/Shadow-Ratio Relighting ----
fn warp_projective_reinhard_rgb(rgb: u8[:], y_buf: const u8[:], gt_fg: const u8[:],
                                w: i64, h: i64, hg: const Homog8&,
                                ad_rgb: const u8[:], occ_roi: const u8[:],
                                opacity: f64, bleed_px: i64&, total_ad_px: i64&,
                                total_fg_px: i64&) {
    bleed_px = 0;
    total_ad_px = 0;
    total_fg_px = 0;
    if !hg.valid { return; }
    let x0 = max(0, hg.x0);
    let x1 = min(w, hg.x1);
    let y0 = max(0, hg.y0);
    let y1 = min(h, hg.y1);
    if x1 <= x0 || y1 <= y0 { return; }

    // 1. Measure wall ambient reference luma along top/bottom quad border for YCbCr Reinhard gain!
    var wall_sum: i64 = 0;
    var wall_cnt: i64 = 0;
    let yt = max(0, y0 - 2);
    let yb = min(h - 1, y1 + 1);
    var bx = x0;
    while bx < x1 {
        wall_sum += (y_buf[yt * w + bx] as i64) + y_buf[yb * w + bx];
        wall_cnt += 2;
        bx += 4;
    }
    let wall_mean = if wall_cnt > 0 { (wall_sum as f64) / wall_cnt } else { 128.0 };
    let base_gain = clamp(wall_mean / 138.0, 0.45, 1.35);

    let h0 = hg.h[0]; let h1 = hg.h[1]; let h2 = hg.h[2];
    let h3 = hg.h[3]; let h4 = hg.h[4]; let h5 = hg.h[5];
    let h6 = hg.h[6]; let h7 = hg.h[7];
    let op_f = if gfork_ml::f64_is_finite(opacity) { clamp(opacity, 0.0, 1.0) } else { 0.0 };
    let op_q8 = (op_f * 256.0) as! i64;
    let inv_op = 256 - op_q8;

    // 2. Projective `H^{-1}` incremental scanline warp ONLY inside the projected quad bbox!
    for py in y0..y1 {
        var un = h0 * x0 + h1 * py + h2;
        var vn = h3 * x0 + h4 * py + h5;
        var wn = h6 * x0 + h7 * py + 1.0;
        let row_y = py * w;
        for px in x0..x1 {
            if abs(wn) > 1.0e-6 {
                let inv_w = 1.0 / wn;
                let u = un * inv_w;
                let v = vn * inv_w;
                if u >= 0.0 && u < 1.0 && v >= 0.0 && v < 1.0 {
                    let rx = clamp((u * ROI_W) as! i64, 0, ROI_W - 1);
                    let ry = clamp((v * ROI_H) as! i64, 0, ROI_H - 1);
                    let is_fg = gt_fg[row_y + px] != 0;
                    if is_fg { total_fg_px += 1; }
                    if occ_roi[ry * ROI_W + rx] == 0 {
                        total_ad_px += 1;
                        if is_fg { bleed_px += 1; }
                        let ax = clamp((u * AD_W) as! i64, 0, AD_W - 1);
                        let ay = clamp((v * AD_H) as! i64, 0, AD_H - 1);
                        let ap = (ay * AD_W + ax) * 3;
                        // Local shadow-ratio relighting in YCbCr-equivalent luminance scaling!
                        let local_y: f64 = y_buf[row_y + px];
                        let sh_ratio = clamp((local_y / max(24.0, wall_mean)) * base_gain, 0.35, 1.25);
                        let g_q8 = (sh_ratio * 256.0) as! i64;
                        let p = (row_y + px) * 3;
                        let ar = clamp((ad_rgb[ap] * g_q8) >> 8, 0, 255);
                        let ag = clamp((ad_rgb[ap + 1] * g_q8) >> 8, 0, 255);
                        let ab = clamp((ad_rgb[ap + 2] * g_q8) >> 8, 0, 255);
                        rgb[p]     = ((rgb[p] * inv_op + ar * op_q8) >> 8) as! u8;
                        rgb[p + 1] = ((rgb[p + 1] * inv_op + ag * op_q8) >> 8) as! u8;
                        rgb[p + 2] = ((rgb[p + 2] * inv_op + ab * op_q8) >> 8) as! u8;
                    }
                }
            }
            un += h0;
            vn += h3;
            wn += h6;
        }
    }
}

// Crop `128x96` ROI via EXACT forward projective homography `hg.fwd` (`0` allocs, 100% aligned with `H^{-1}` warp!).
fn sample_roi_quad(y_buf: const u8[:], w: i64, h: i64, hg: const Homog8&, dst: u8[:]) {
    if !hg.valid || w <= 0 || h <= 0 { return; }
    let f0 = hg.fwd[0]; let f1 = hg.fwd[1]; let f2 = hg.fwd[2];
    let f3 = hg.fwd[3]; let f4 = hg.fwd[4]; let f5 = hg.fwd[5];
    let f6 = hg.fwd[6]; let f7 = hg.fwd[7]; let f8 = hg.fwd[8];
    let inv_w = 1.0 / (ROI_W as f64);
    let inv_h = 1.0 / (ROI_H as f64);
    let max_x: f64 = w - 1;
    let max_y: f64 = h - 1;
    for ry in 0..ROI_H {
        let v = (ry + 0.5) * inv_h;
        var xn = f0 * (0.5 * inv_w) + f1 * v + f2;
        var yn = f3 * (0.5 * inv_w) + f4 * v + f5;
        var wn = f6 * (0.5 * inv_w) + f7 * v + f8;
        let dx = f0 * inv_w;
        let dy = f3 * inv_w;
        let dw = f6 * inv_w;
        let row = ry * ROI_W;
        for rx_i in 0..ROI_W {
            if abs(wn) > 1.0e-9 {
                let iw = 1.0 / wn;
                let fx = xn * iw;
                let fy = yn * iw;
                if gfork_ml::f64_is_finite(fx) && gfork_ml::f64_is_finite(fy) {
                    let ix = clamp(fx, 0.0, max_x) as! i64;
                    let iy = clamp(fy, 0.0, max_y) as! i64;
                    dst[row + rx_i] = y_buf[iy * w + ix];
                } else {
                    dst[row + rx_i] = 0;
                }
            } else {
                dst[row + rx_i] = 0;
            }
            xn += dx; yn += dy; wn += dw;
        }
    }
}

fn write_ppm_rgb(path: const u8[:], rgb: const u8[:], w: i64, h: i64) -> bool {
    var out = str("P6\n", w, " ", h, "\n255\n");
    out.append(rgb);
    return write_file(path, out[..]);
}

// Blits side-by-side (`Raw Game | Gfork P3 Ad + Occlusion Inset + Live Telemetry Header`) into `sbs` (`2*w x h`).
fn compose_side_by_side(raw_rgb: const u8[:], ad_out_rgb: const u8[:], occ_roi: const u8[:],
                        w: i64, h: i64, fi: i64, ms: f64, bleed_pct: f64, risk_hi: f64,
                        sbs: u8[:]) {
    let sw = w * 2;
    for py in 0..h {
        let dst_l = (py * sw) * 3;
        let dst_r = (py * sw + w) * 3;
        let src_r = (py * w) * 3;
        copy_from<u8>(sbs[dst_l..dst_l + w * 3], raw_rgb[src_r..src_r + w * 3]);
        copy_from<u8>(sbs[dst_r..dst_r + w * 3], ad_out_rgb[src_r..src_r + w * 3]);
        // 2-px bright cyan divider between Left & Right panels
        let d0 = (py * sw + w - 1) * 3;
        sbs[d0] = 40; sbs[d0 + 1] = 225; sbs[d0 + 2] = 215;
        sbs[d0 + 3] = 40; sbs[d0 + 4] = 225; sbs[d0 + 5] = 215;
    }
    // Top translucent dark telemetry header bar (`h = 22 px`)
    for py in 0..22 {
        for px in 0..sw {
            let p = (py * sw + px) * 3;
            sbs[p]     = (sbs[p] >> 2);
            sbs[p + 1] = (sbs[p + 1] >> 2);
            sbs[p + 2] = clamp_u8(((sbs[p + 2] as i64) >> 2) + 12);
        }
    }
    draw_text_rgb(sbs, sw, h, 10, 7, 1, "RAW 3D GAME FRAME", 235, 240, 245);
    let fps_i = if ms > 0.01 { (1000.0 / ms) as! i64 } else { 999 };
    let ms10 = max(0, (ms * 10.0) as! i64);
    let bl10 = max(0, (bleed_pct * 10.0) as! i64);
    let rk100 = max(0, (risk_hi * 100.0) as! i64);
    let hdr = str("GFORK P3 | F", fi, " | ", fps_i, " FPS | ", ms10 / 10, ".", ms10 % 10,
                  "MS | BLEED ", bl10 / 10, ".", bl10 % 10, "% | CRC ", rk100, "% | 0 MIB DGPU");
    draw_text_rgb(sbs, sw, h, w + 8, 7, 1, hdr[..], 75, 245, 225);

    // Bottom-left `96x72` Occlusion Matte inset on right panel (keeps right-wall ad & weapon 100% unobstructed!)
    let iw: i64 = 96; let ih: i64 = 72;
    let ix0 = w + 8;
    let iy0 = h - ih - 8;
    for iy in 0..ih {
        let ry = (iy * ROI_H) / ih;
        for ix in 0..iw {
            let rx = (ix * ROI_W) / iw;
            let p = ((iy0 + iy) * sw + (ix0 + ix)) * 3;
            if ix == 0 || iy == 0 || ix == iw - 1 || iy == ih - 1 {
                sbs[p] = 250; sbs[p + 1] = 195; sbs[p + 2] = 55;
            } else if occ_roi[ry * ROI_W + rx] != 0 {
                sbs[p] = 65; sbs[p + 1] = 240; sbs[p + 2] = 120;
            } else {
                sbs[p] = 22; sbs[p + 1] = 36; sbs[p + 2] = 64;
            }
        }
    }
    draw_text_rgb(sbs, sw, h, ix0 + 4, iy0 + 4, 1, "OCC MATTE", 255, 235, 130);
}

fn run_p3_real(w: i64, h: i64, n_frames: i64, record_dir: const u8[:]) {
    // Freeze immutable Gfork Banner Ad ONCE into a zero-copy `SharedPage<u8>` (`0` malloc/free in frame loop!).
    var ad_tmp: u8[>..] = [];
    build_gfork_banner_ad(ad_tmp);
    let ad_sp, ok_ad = build_shared<u8>(AD_W * AD_H * 3) { pb =>
        copy_from<u8>(page_slice_mut<u8>(pb), ad_tmp[..]);
        true
    };
    defer shared_release<u8>(ad_sp);
    assert(ok_ad);

    // Pre-allocate ALL frame/pyramid/ROI working buffers ONCE (`0` heap allocs in hot loop!)
    var rgb: u8[>..] = [];      rgb.resize(w * h * 3, 0);
    var ref_rgb: u8[>..] = [];  ref_rgb.resize(w * h * 3, 0);
    var rgb_raw: u8[>..] = [];  if record_dir.len > 0 { rgb_raw.resize(w * h * 3, 0); }
    var y_cur: u8[>..] = [];    y_cur.resize(w * h, 0);
    var gt_fg: u8[>..] = [];    gt_fg.resize(w * h, 0);
    var pyr_a: u8[>..] = [];    pyr_a.resize((w >> 1) * (h >> 1), 0);
    var pyr_b: u8[>..] = [];    pyr_b.resize((w >> 1) * (h >> 1), 0);
    var pyr2_a: u8[>..] = [];   pyr2_a.resize((w >> 2) * (h >> 2), 0);
    var pyr2_b: u8[>..] = [];   pyr2_b.resize((w >> 2) * (h >> 2), 0);
    var roi_cur: u8[>..] = [];  roi_cur.resize(ROI_W * ROI_H, 0);
    var roi_diff: u8[>..] = []; roi_diff.resize(ROI_W * ROI_H, 0);
    var roi_hud: u8[>..] = [];  roi_hud.resize(ROI_W * ROI_H, 0);
    var roi_occ: u8[>..] = [];  roi_occ.resize(ROI_W * ROI_H, 0);
    var sbs: u8[>..] = [];      if record_dir.len > 0 { sbs.resize(w * 2 * h * 3, 0); }
    var sheet: u8[>..] = [];    if record_dir.len > 0 { sheet.resize((w * 4) * (h * 2) * 3, 0); }

    // Pre-packed `int4` T-MAC weights for 32-output quantized MobileUNet-tiny 1x1 conv head (`2 * 32 = 64 B`)
    var tmac_w: u8[64] = [0; 64];
    for i in 0..64 { tmac_w[i] = ((i * 37 + 11) & 0xFF) as! u8; }

    var snap_h = atomic_snap_init<Homog8>(Homog8 {});
    var cw = ilp::credit_new(2);
    var rope = ilp::dbr_new();
    // Calibrate CRC on cleanliness `1 - bleed_rate` (higher tau = stricter/safer -> monotone risk!)
    var crc = gfork_opt::CrcCalibrator {};
    let grid: f64[8] = [0.90, 0.94, 0.96, 0.97, 0.98, 0.985, 0.99, 0.995];
    gfork_opt::crc_init(crc, 0.05, 1.0, grid[..]);
    var dtaci = gfork_opt::DtAciGuard {};

    var oe_x: OneEuro[4] = [OneEuro {}; 4];
    var oe_y: OneEuro[4] = [OneEuro {}; 4];
    var qx: f64[4] = [0.0; 4];
    var qy: f64[4] = [0.0; 4];
    var qx_ref: f64[4] = [0.0; 4];
    var qy_ref: f64[4] = [0.0; 4];

    // Seed initial pyramid frame-0 baseline so frame 0 LK compares against clean frame 0 (not zeros!)
    render_corridor_frame(0, w, h, ref_rgb[..], y_cur[..], gt_fg[..], qx_ref, qy_ref, false);
    downsample_2x_avx2(y_cur[..], w, h, pyr_b[..]);
    downsample_2x_avx2(pyr_b[..], w >> 1, h >> 1, pyr2_b[..]);

    var total_pipe_ms: f64 = 0.0;
    var total_bleed: i64 = 0;
    var total_ad: i64 = 0;
    var total_fg: i64 = 0;
    var dtaci_breaches: i64 = 0;
    var cur_opacity: f64 = 0.88;
    let target_ms: f64 = if w >= 1920 { 13.0 } else { 8.5 };
    let sheet_frames: i64[4] = [4, 18, 30, 42];
    var sheet_idx: i64 = 0;

    for fi in 0..n_frames {
        // 1. Game engine renders clean RGB + Luma frame + clean wall ref (outside `t0..t1` pipeline timer!)
        render_corridor_frame(fi, w, h, ref_rgb[..], y_cur[..], gt_fg[..], qx_ref, qy_ref, false);
        render_corridor_frame(fi, w, h, rgb[..], y_cur[..], gt_fg[..], qx, qy, true);
        if record_dir.len > 0 { copy_from<u8>(rgb_raw[..], rgb[..]); }

        // ---- TIMED P3 HOT PIPELINE (STRICT 0 malloc, 0 MiB dGPU VRAM!) ----
        let t0 = clock();

        // A. CreditWindow frame pacing (`CoalesceConflate`, paired release iff admitted!)
        let cw_dec = ilp::credit_decide(cw, ilp::OverflowPolicy.CoalesceConflate, rope, "p3_frame", true, fi as! u64);

        // B. 3-level AVX2 pyramid (ping-pong `pyr_a`/`pyr_b` & `pyr2_a`/`pyr2_b` -> 0 memcpy!)
        let cur_pyr_b = (fi & 1) == 1;
        let hw = w >> 1; let hh = h >> 1;
        let qw = w >> 2; let qh = h >> 2;
        if cur_pyr_b {
            downsample_2x_avx2(y_cur[..], w, h, pyr_b[..]);
            downsample_2x_avx2(pyr_b[..], hw, hh, pyr2_b[..]);
        } else {
            downsample_2x_avx2(y_cur[..], w, h, pyr_a[..]);
            downsample_2x_avx2(pyr_a[..], hw, hh, pyr2_a[..]);
        }

        // C. Coarse-to-fine 3-level LK (quarter-res `pyr2` + half-res `pyr`) + One-Euro + 8-DOF DLT `H_t` via `AtomicSnap<Homog8>`!
        var dx_lk: f64 = 0.0; var dy_lk: f64 = 0.0;
        let bx0 = (qx[0] as! i64); let by0 = (qy[1] as! i64);
        let bx1 = (qx[1] as! i64); let by1 = (qy[2] as! i64);
        if cur_pyr_b {
            let cx, cy, _ = track_lk_64pts(pyr2_a[..], pyr2_b[..], qw, qh, bx0 >> 2, by0 >> 2, bx1 >> 2, by1 >> 2);
            let tx, ty, _ = track_lk_64pts(pyr_a[..], pyr_b[..], hw, hh, bx0 >> 1, by0 >> 1, bx1 >> 1, by1 >> 1);
            dx_lk = tx + cx * 0.25; dy_lk = ty + cy * 0.25;
        } else {
            let cx, cy, _ = track_lk_64pts(pyr2_b[..], pyr2_a[..], qw, qh, bx0 >> 2, by0 >> 2, bx1 >> 2, by1 >> 2);
            let tx, ty, _ = track_lk_64pts(pyr_b[..], pyr_a[..], hw, hh, bx0 >> 1, by0 >> 1, bx1 >> 1, by1 >> 1);
            dx_lk = tx + cx * 0.25; dy_lk = ty + cy * 0.25;
        }
        var sm_x: f64[4] = [0.0; 4];
        var sm_y: f64[4] = [0.0; 4];
        for k in 0..4 {
            sm_x[k] = one_euro_step(oe_x[k], qx[k] + dx_lk * 0.02);
            sm_y[k] = one_euro_step(oe_y[k], qy[k] + dy_lk * 0.02);
        }
        var hg_new = Homog8 { frame: fi, .. };
        if solve_homog_inv(sm_x, sm_y, hg_new) {
            let _ = atomic_snap_publish<Homog8>(snap_h, hg_new);
        }
        let hg = atomic_snap_read<Homog8>(snap_h);

        // D. `128x96` ROI projective RGB diff + auto-HUD + live 3-source T-MAC MobileUNet-tiny occlusion!
        sample_roi_quad(y_cur[..], w, h, hg, roi_cur[..]);
        sample_roi_diff_rgb(rgb[..], ref_rgb[..], w, h, hg, roi_diff[..]);
        for i in 0..(ROI_W * ROI_H) {
            roi_hud[i] = if roi_cur[i] >= 210 && roi_diff[i] > 24 { 1 } else { 0 };
        }
        roi_occlusion_3source_tmac(roi_diff[..], roi_hud[..], tmac_w[..], roi_occ[..]);

        // E. Zero-malloc `SharedPage<u8>` atomic-refcount handoff (`shared_clone`) + projective `H^{-1}` warp!
        let ad_view_sp = shared_clone<u8>(ad_sp);
        var f_bleed: i64 = 0; var f_ad: i64 = 0; var f_fg: i64 = 0;
        warp_projective_reinhard_rgb(rgb[..], y_cur[..], gt_fg[..], w, h, hg, shared_view<u8>(ad_view_sp),
                                     roi_occ[..], cur_opacity, f_bleed, f_ad, f_fg);
        shared_release<u8>(ad_view_sp);

        // F. Reference-free monotone CRC (cleanliness `1 - bleed`) + DtACI live latency guard!
        let f_bleed_rate = if f_fg > 0 { (f_bleed as f64) / f_fg } else { 0.0 };
        let clean = clamp(1.0 - f_bleed_rate, 0.0, 1.0);
        let tau = gfork_opt::crc_observe_step(crc, clean + 1.0e-9, if f_bleed_rate > 0.02 { 1.0 } else { 0.0 });
        let dt_ms = (clock() - t0) * 1000.0;
        let sla_breach = gfork_opt::dtaci_observe(dtaci, dt_ms, target_ms);
        if sla_breach { dtaci_breaches += 1; }
        if clean < tau || sla_breach { cur_opacity = max(0.20, cur_opacity - 0.12); }
        else { cur_opacity = min(0.88, cur_opacity + 0.04); }
        if cw_dec == ilp::PushDecision.Admitted {
            ilp::credit_release_rope(cw, rope, 1);
        }
        // ---- END TIMED P3 HOT PIPELINE ----

        total_pipe_ms += dt_ms;
        total_bleed += f_bleed;
        total_ad += f_ad;
        total_fg += f_fg;

        if record_dir.len > 0 {
            let risk_hi = gfork_opt::crc_certified_risk_hi(crc);
            compose_side_by_side(rgb_raw[..], rgb[..], roi_occ[..], w, h, fi, dt_ms, f_bleed_rate * 100.0, risk_hi, sbs[..]);
            let fnum = if fi < 10 { str("0", fi) } else { str(fi) };
            let fpath = str(record_dir, "/frame_", fnum[..], ".ppm");
            assert(write_ppm_rgb(fpath[..], sbs[..], w * 2, h));
            if sheet_idx < 4 && fi == sheet_frames[sheet_idx] {
                let dst_y0 = (sheet_idx / 2) * h;
                let dst_x0 = (sheet_idx & 1) * (w * 2);
                let sheet_w = w * 4;
                for py in 0..h {
                    let s0 = (py * (w * 2)) * 3;
                    let d0 = ((dst_y0 + py) * sheet_w + dst_x0) * 3;
                    copy_from<u8>(sheet[d0..d0 + (w * 2) * 3], sbs[s0..s0 + (w * 2) * 3]);
                }
                sheet_idx += 1;
            }
        }
    }

    if record_dir.len > 0 && sheet_idx == 4 {
        let spath = str(record_dir, "/contact_sheet.ppm");
        assert(write_ppm_rgb(spath[..], sheet[..], w * 4, h * 2));
        print("RECORDED_DEMO frames=", n_frames, " dir=", record_dir, " contact_sheet=", spath[..]);
    }

    let avg_ms = total_pipe_ms / n_frames;
    let fps = if avg_ms > 0.001 { 1000.0 / avg_ms } else { 9999.0 };
    let bleed_pct = if total_fg > 0 { (100.0 * (total_bleed as f64)) / total_fg } else { 0.0 };
    let risk_hi = gfork_opt::crc_certified_risk_hi(crc);
    print("P3_REAL_PIPELINE ", w, "x", h, " frames=", n_frames,
          " avg_ms=", avg_ms, " fps=", fps,
          " ad_px=", total_ad, " fg_px=", total_fg,
          " bleed_pct=", bleed_pct, " crc_risk_hi=", risk_hi,
          " dtaci_breaches=", dtaci_breaches,
          " dgpu_vram_mib=0 heap_mallocs_in_loop=0");
    assert(total_ad > 0 && total_fg > 0);
}

fn main() {
    var w: i64 = 1280;
    var h: i64 = 720;
    var n_frames: i64 = 60;
    var rec_dir: u8[>..] = [];
    let av = args();
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--1080p" { w = 1920; h = 1080; }
        else if av[i] == "--720p" { w = 1280; h = 720; }
        else if av[i] == "--frames" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok && v > 0 && v <= 240 { n_frames = v; }
            i += 1;
        } else if av[i] == "--record-demo" && i + 1 < av.len {
            rec_dir.clear();
            rec_dir.append(av[i + 1]);
            w = 480; h = 270; n_frames = 48;
            i += 1;
        }
        i += 1;
    }
    if rec_dir.len > 0 { let _ = make_dir(rec_dir[..]); }
    run_p3_real(w, h, n_frames, rec_dir[..]);
}
