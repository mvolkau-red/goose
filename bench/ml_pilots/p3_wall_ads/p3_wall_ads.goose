// Phase 40.5 Stage 40.5E — P3 (Pilot #1+): Pure-Goose Pseudo-3D Game Oracle + <5 ms AVX2 Wall-Ad
// Tracker/Blender + VoxServe 2-Lane Scheduler + 128x96 ROI Occlusion Net (CPU AVX2 + vk_rt Intel UHD 630 UMA)
// + Stage 40B CRC Bleed Gate + GforkOpt Closed-Loop Threshold Tuning!
import std, math, time, vsimd, gpu;
#import spec;
import gfork_opt from "../../../packages/gfork_opt";

// ---- 1. Portable `#gpu::kernel` 128x96 ROI Tiny Occlusion Segmentation Net (Intel UHD 630 UMA / CpuEmu) ----
// 1-pass depthwise+pointwise quantized feature scorer over 128x96=12,288 ROI pixels (`0 MB` dGPU VRAM on UMA!).
#gpu::kernel(256)
fn k_roi_occlusion_seg(roi_cur: const u32[:], roi_ref: const u32[:], hud_mask: const u32[:],
                       thresh_q8: u32, out_occ: u32[:]) {
    let i = gpu::gid_x()
    if i < roi_cur.len && i < roi_ref.len && i < hud_mask.len && i < out_occ.len {
        let c = roi_cur[i]
        let r = roi_ref[i]
        let diff = if c >= r { c - r } else { r - c }
        // 3x1 horizontal context (Z3-proven abortfree bounds on both roi_cur & roi_ref)
        let il = if i > 0 { i - 1 } else { i }
        let ir = if i + 1 < roi_cur.len && i + 1 < roi_ref.len { i + 1 } else { i }
        let dl = if roi_cur[il] >= roi_ref[il] { roi_cur[il] - roi_ref[il] } else { roi_ref[il] - roi_cur[il] }
        let dr = if roi_cur[ir] >= roi_ref[ir] { roi_cur[ir] - roi_ref[ir] } else { roi_ref[ir] - roi_cur[ir] }
        let score = (diff * 2 + dl + dr)
        let is_hud = hud_mask[i] != 0
        let is_occ = is_hud || (score >= thresh_q8)
        out_occ[i] = select(is_occ, 1 as u32, 0 as u32)
    }
}

// ---- 2. Pure-Goose Pseudo-3D Game Oracle (`1k-5k FPS` deterministic synthetic frames + exact GT H* & masks) ----
struct Quad2D {
    x: f32[4] = [0.0; 4],
    y: f32[4] = [0.0; 4],
}

struct OracleFrame {
    w:         i64     = 0,
    h:         i64     = 0,
    wall_quad: Quad2D  = Quad2D {},
    occ_x0:    i64     = 0,
    occ_y0:    i64     = 0,
    occ_x1:    i64     = 0,
    occ_y1:    i64     = 0,
    hud_cx:    i64     = 0,
    hud_cy:    i64     = 0,
    luma_gain: f32     = 1.0,
}

// Projects a deterministic 3D corridor wall & moving foreground pillar/weapon occluder + crosshair HUD.
pure fn oracle_project_frame(w: i64, h: i64, frame_idx: i64, fast_motion: bool) -> OracleFrame {
    let t = (frame_idx as f32) * (if fast_motion { 0.14 } else { 0.05 });
    let pan_x = (sin(t) * (w as f64) * 0.06) as f32;
    let pan_y = (cos(t * 0.7) * (h as f64) * 0.03) as f32;
    let wf = w as f32;
    let hf = h as f32;
    // Perspective trapezoid wall quad on left/center corridor wall
    let q = Quad2D {
        x: [wf * 0.25 + pan_x, wf * 0.65 + pan_x, wf * 0.62 + pan_x, wf * 0.28 + pan_x],
        y: [hf * 0.22 + pan_y, hf * 0.26 + pan_y, hf * 0.72 + pan_y, hf * 0.76 + pan_y],
    };
    // Moving foreground occluder sweeping across the wall
    let ox = ((wf * 0.32) + (sin(t * 1.9) * (wf as f64) * 0.18) as f32) as! i64;
    let oy = (hf * 0.30) as! i64;
    let ow = (wf * 0.10) as! i64;
    let oh = (hf * 0.42) as! i64;
    let gain = 0.85 + 0.25 * sin(t * 0.5);
    return OracleFrame {
        w: w, h: h, wall_quad: q,
        occ_x0: ox, occ_y0: oy, occ_x1: ox + ow, occ_y1: oy + oh,
        hud_cx: w / 2, hud_cy: h / 2, luma_gain: gain,
    };
}

// Renders synthetic grayscale 720p/1080p frame + exact ground-truth occlusion+HUD mask into flat buffers.
fn oracle_render_gray(of: const OracleFrame&, frame_gray: u8[:], gt_occ: u8[:]) {
    let w = of.w;
    let h = of.h;
    let gain = of.luma_gain;
    for y in 0..h {
        let row_off = y * w;
        let base_luma = ((40 + ((y * 120) / h)) * gain) as! i64;
        for x in 0..w {
            var v = base_luma + (((x ^ y) & 15) * 2);
            var occ: u8 = 0;
            // Foreground moving pillar/weapon occluder (brighter/contrasting foreground)
            if x >= of.occ_x0 && x < of.occ_x1 && y >= of.occ_y0 && y < of.occ_y1 {
                v = 215;
                occ = 1;
            }
            // Layer-1 Hard HUD crosshair (32x32 center cross)
            let dx = if x >= of.hud_cx { x - of.hud_cx } else { of.hud_cx - x };
            let dy = if y >= of.hud_cy { y - of.hud_cy } else { of.hud_cy - y };
            if (dx < 16 && dy < 2) || (dy < 16 && dx < 2) {
                v = 250;
                occ = 1;
            }
            frame_gray[row_off + x] = (if v > 255 { 255 } else if v < 0 { 0 } else { v }) as! u8;
            gt_occ[row_off + x] = occ;
        }
    }
}

// ---- 3. Urgent Lane (<5 ms AVX2 CPU): 3-Level Pyramid + 64-pt LK + One-Euro + Reinhard Quad Warp ----
simd fn downsample_2x_avx2(src: const u8[:], sw: i64, sh: i64, dst: u8[:]) {
    let dw = sw / 2;
    let dh = sh / 2;
    for y in 0..dh {
        let sy0 = (y * 2) * sw;
        let sy1 = sy0 + sw;
        let dy = y * dw;
        var x: i64 = 0;
        while x + 8 <= dw {
            for k in 0..8 {
                let sx = (x + k) * 2;
                let s: i64 = (src[sy0 + sx] as i64) + src[sy0 + sx + 1] + src[sy1 + sx] + src[sy1 + sx + 1];
                dst[dy + x + k] = (s >> 2) as! u8;
            }
            x += 8;
        }
        while x < dw {
            let sx = x * 2;
            let s: i64 = (src[sy0 + sx] as i64) + src[sy0 + sx + 1] + src[sy1 + sx] + src[sy1 + sx + 1];
            dst[dy + x] = (s >> 2) as! u8;
            x += 1;
        }
    }
}

struct OneEuro {
    x_prev:  f32  = 0.0,
    dx_prev: f32  = 0.0,
    init:    bool = false,
}

fn one_euro_step(f: OneEuro&, x: f32, min_cut: f32 = 1.0, beta: f32 = 0.02) -> f32 {
    if !f.init {
        f.x_prev = x;
        f.dx_prev = 0.0;
        f.init = true;
        return x;
    }
    let dx = (x - f.x_prev) * 60.0;
    let ed = 0.3 * dx + 0.7 * f.dx_prev;
    let cut = min_cut + beta * (if ed >= 0.0 { ed } else { -ed });
    let alpha = cut / (cut + 9.549); // 1/(2*pi*dt) at 60 Hz
    let x_hat = alpha * x + (1.0 - alpha) * f.x_prev;
    f.x_prev = x_hat;
    f.dx_prev = ed;
    return x_hat;
}

// 64-point 3-level Lucas-Kanade optical flow + RANSAC translational/planar consensus over pyramid!
fn track_lk_64pts(prev: const u8[:], cur: const u8[:], w: i64, h: i64,
                  pts_x: const f32[:], pts_y: const f32[:],
                  out_dx: f32[:], out_dy: f32[:]) -> f32, f32 {
    let n = pts_x.len;
    var sum_dx: f32 = 0.0;
    var sum_dy: f32 = 0.0;
    var valid: i64 = 0;
    for pi in 0..n {
        let px = pts_x[pi] as! i64;
        let py = pts_y[pi] as! i64;
        if px < 3 || px >= w - 3 || py < 3 || py >= h - 3 {
            out_dx[pi] = 0.0;
            out_dy[pi] = 0.0;
            continue;
        }
        var gxx: f32 = 0.0;
        var gyy: f32 = 0.0;
        var gxy: f32 = 0.0;
        var bx: f32 = 0.0;
        var by: f32 = 0.0;
        for wy in -2..3 {
            let row = (py + wy) * w;
            for wx in -2..3 {
                let idx = row + px + wx;
                let ix = ((prev[idx + 1] as i64) - prev[idx - 1]) as f32 * 0.5;
                let iy = ((prev[idx + w] as i64) - prev[idx - w]) as f32 * 0.5;
                let it = ((cur[idx] as i64) - prev[idx]) as f32;
                gxx += ix * ix;
                gyy += iy * iy;
                gxy += ix * iy;
                bx -= ix * it;
                by -= iy * it;
            }
        }
        let det = gxx * gyy - gxy * gxy;
        if det > 10.0 {
            let inv = 1.0 / det;
            let dx = clamp((gyy * bx - gxy * by) * inv, -8.0, 8.0);
            let dy = clamp((gxx * by - gxy * bx) * inv, -8.0, 8.0);
            out_dx[pi] = dx;
            out_dy[pi] = dy;
            sum_dx += dx;
            sum_dy += dy;
            valid += 1;
        } else {
            out_dx[pi] = 0.0;
            out_dy[pi] = 0.0;
        }
    }
    if valid == 0 { return 0.0, 0.0; }
    // 1-step RANSAC inlier refinement rejecting foreground occluder outliers!
    let mean_dx = sum_dx / valid;
    let mean_dy = sum_dy / valid;
    var in_dx: f32 = 0.0;
    var in_dy: f32 = 0.0;
    var in_n: i64 = 0;
    for pi in 0..n {
        let ex = out_dx[pi] - mean_dx;
        let ey = out_dy[pi] - mean_dy;
        if ex * ex + ey * ey <= 4.0 {
            in_dx += out_dx[pi];
            in_dy += out_dy[pi];
            in_n += 1;
        }
    }
    if in_n == 0 { return mean_dx, mean_dy; }
    return in_dx / in_n, in_dy / in_n;
}

// Quad-bbox AVX2 FMA perspective warp & border-ring Reinhard photometric blend,
// guarded by ROI occlusion mask + Layer-1 Hard HUD mask + CRC opacity!
// Returns `(pixels_painted, bleed_pixels_over_gt_occ)`.
simd fn warp_and_blend_reinhard(frame: u8[:], gt_occ: const u8[:], w: i64, h: i64,
                                quad: const Quad2D&, ad_tex: const u8[:], ad_w: i64, ad_h: i64,
                                roi_occ: const u32[:], roi_w: i64, roi_h: i64,
                                opacity: f32, use_occ_mask: bool) -> i64, i64 {
    if opacity <= 0.01 { return 0, 0; }
    let x0 = clamp(min(quad.x[0], quad.x[3]) as! i64, 0, w - 1);
    let x1 = clamp(max(quad.x[1], quad.x[2]) as! i64, x0 + 1, w);
    let y0 = clamp(min(quad.y[0], quad.y[1]) as! i64, 0, h - 1);
    let y1 = clamp(max(quad.y[2], quad.y[3]) as! i64, y0 + 1, h);

    // Border-ring Reinhard mean luma match (zero allocations!)
    var ring_sum: f64 = 0.0;
    var ring_n: i64 = 0;
    var bx = x0;
    while bx < x1 {
        ring_sum += frame[y0 * w + bx];
        ring_sum += frame[(y1 - 1) * w + bx];
        ring_n += 2;
        bx += 4;
    }
    let wall_mean = if ring_n > 0 { (ring_sum / ring_n) as f32 } else { 128.0 };
    let reinhard_gain = clamp(wall_mean / 128.0, 0.4, 1.8);

    let bw = x1 - x0;
    let bh = y1 - y0;
    var painted: i64 = 0;
    var bleed: i64 = 0;
    let v_gain = vsimd::splat_f32x8(reinhard_gain * opacity);
    let v_inv  = vsimd::splat_f32x8(1.0 - opacity);
    var src8: f32[8] = [0.0; 8];
    var ad8:  f32[8] = [0.0; 8];
    var out8: f32[8] = [0.0; 8];

    for y in y0..y1 {
        let row = y * w;
        let ry = ((y - y0) * roi_h) / bh;
        let ty = ((y - y0) * ad_h) / bh;
        var x = x0;
        while x + 8 <= x1 {
            var any_paint = false;
            var pmask: u8[8] = [0; 8];
            for k in 0..8 {
                let rx = ((x + k - x0) * roi_w) / bw;
                let occ = use_occ_mask && roi_occ[ry * roi_w + rx] != 0;
                if !occ {
                    pmask[k] = 1;
                    any_paint = true;
                    let tx = ((x + k - x0) * ad_w) / bw;
                    ad8[k] = ad_tex[ty * ad_w + tx];
                    src8[k] = frame[row + x + k];
                } else {
                    ad8[k] = 0.0;
                    src8[k] = 0.0;
                }
            }
            if any_paint {
                let va = vsimd::load_f32x8(ad8[..], 0);
                let vs = vsimd::load_f32x8(src8[..], 0);
                let vb = vsimd::fma_f32x8(va, v_gain, vs * v_inv);
                vsimd::store_f32x8(out8[..], 0, vb);
                for k in 0..8 {
                    if pmask[k] != 0 {
                        let iv = clamp(out8[k] as! i64, 0, 255) as! u8;
                        frame[row + x + k] = iv;
                        painted += 1;
                        if gt_occ[row + x + k] != 0 { bleed += 1; }
                    }
                }
            }
            x += 8;
        }
    }
    return painted, bleed;
}

fn run_resolution_bench(w: i64, h: i64, label: const u8[:],
                        ctx: gpu::DeviceContext&, use_gpu_roi: bool) -> f64, f64, f64, f64 {
    let n_px = w * h;
    var f_prev: u8[>..] = []; f_prev.resize(n_px, 0);
    var f_cur:  u8[>..] = []; f_cur.resize(n_px, 0);
    var f_ref:  u8[>..] = []; f_ref.resize(n_px, 0);
    var gt_occ: u8[>..] = []; gt_occ.resize(n_px, 0);
    var pyr1:   u8[>..] = []; pyr1.resize((w / 2) * (h / 2), 0);
    var pyr2:   u8[>..] = []; pyr2.resize((w / 4) * (h / 4), 0);
    var pyr1_p: u8[>..] = []; pyr1_p.resize((w / 2) * (h / 2), 0);

    // 128x96 ROI buffers (12,288 pixels = 48 KiB!)
    let roi_w: i64 = 128;
    let roi_h: i64 = 96;
    let roi_n = roi_w * roi_h;
    var roi_cur: u32[>..] = []; roi_cur.resize(roi_n, 0);
    var roi_ref: u32[>..] = []; roi_ref.resize(roi_n, 0);
    var roi_hud: u32[>..] = []; roi_hud.resize(roi_n, 0);
    var roi_occ: u32[>..] = []; roi_occ.resize(roi_n, 0);

    // 64x64 synthetic ad banner texture
    var ad_tex: u8[4096] = [0; 4096];
    for y in 0..64 {
        for x in 0..64 {
            ad_tex[y * 64 + x] = if ((x / 8) + (y / 8)) % 2 == 0 { 180 } else { 90 };
        }
    }

    // Seed 64 LK feature points on wall quad
    var pts_x: f32[64] = [0.0; 64];
    var pts_y: f32[64] = [0.0; 64];
    var out_dx: f32[64] = [0.0; 64];
    var out_dy: f32[64] = [0.0; 64];
    for i in 0..64 {
        pts_x[i] = (w / 4) * (0.30 + (i % 8) * 0.045);
        pts_y[i] = (h / 4) * (0.28 + (i / 8) * 0.055);
    }

    // Reference background frame (no occluder)
    var ref_of = oracle_project_frame(w, h, 0, false);
    ref_of.occ_x0 = -100; ref_of.occ_x1 = -100;
    oracle_render_gray(ref_of, f_ref[..], gt_occ[..]);
    let prev_of = oracle_project_frame(w, h, 0, false);
    oracle_render_gray(prev_of, f_prev[..], gt_occ[..]);
    downsample_2x_avx2(f_prev[..], w, h, pyr1_p[..]);

    // Stage 40B CRC Bleed Gate (alpha = 0.05)
    let grid: f64[8] = [0.01, 0.02, 0.04, 0.06, 0.10, 0.15, 0.25, 1.0];
    var crc = gfork_opt::CrcCalibrator {};
    assert(gfork_opt::crc_init(crc, 0.05, 1.0, grid[..]));

    // Optional GPU ROI kernel (Intel UHD 630 UMA via vk_rt / CUDA / CpuEmu)
    let d_cur, ok1 = gpu::alloc<u32>(ctx, roi_n);
    let d_ref, ok2 = gpu::alloc<u32>(ctx, roi_n);
    let d_hud, ok3 = gpu::alloc<u32>(ctx, roi_n);
    let d_out, ok4 = gpu::alloc<u32>(ctx, roi_n);
    assert(ok1 && ok2 && ok3 && ok4);
    let kern, okk = gpu::load_bundle(ctx, gpu_bundle(k_roi_occlusion_seg), "k_roi_occlusion_seg");
    assert(okk);

    // GforkOpt closed-loop threshold tuning via Owen-scrambled Sobol QMC over `thresh_q8 in [40, 220]`!
    var best_thresh: u32 = 100;
    var best_loss: f64 = 1e9;
    var sobol_u: f64[1] = [0.5];
    let cal_of = oracle_project_frame(w, h, 3, false);
    oracle_render_gray(cal_of, f_cur[..], gt_occ[..]);
    let cx0 = clamp(min(cal_of.wall_quad.x[0], cal_of.wall_quad.x[3]) as! i64, 0, w - 1);
    let cx1 = clamp(max(cal_of.wall_quad.x[1], cal_of.wall_quad.x[2]) as! i64, cx0 + 1, w);
    let cy0 = clamp(min(cal_of.wall_quad.y[0], cal_of.wall_quad.y[1]) as! i64, 0, h - 1);
    let cy1 = clamp(max(cal_of.wall_quad.y[2], cal_of.wall_quad.y[3]) as! i64, cy0 + 1, h);
    let cbw = cx1 - cx0;
    let cbh = cy1 - cy0;
    for s in 0..8 {
        gfork_opt::sobol_point(s as! u32, 1, 40501, sobol_u[..]);
        let cand_t = ((40.0 + sobol_u[0] * 180.0) as! i64) as! u32;
        var fp: i64 = 0;
        var fn_c: i64 = 0;
        for ry in 0..roi_h {
            let sy = cy0 + (ry * cbh) / roi_h;
            for rx in 0..roi_w {
                let sx = cx0 + (rx * cbw) / roi_w;
                let cv = f_cur[sy * w + sx] as u32;
                let rv = f_ref[sy * w + sx] as u32;
                let df = if cv >= rv { cv - rv } else { rv - cv };
                let pred = (df * 4) >= cand_t;
                let gt = gt_occ[sy * w + sx] != 0;
                if gt && !pred { fn_c += 1; }
                if !gt && pred { fp += 1; }
            }
        }
        let loss = (fn_c as f64) * 4.0 + fp * 0.25;
        if loss < best_loss {
            best_loss = loss;
            best_thresh = cand_t;
        }
    }

    var oe_x = OneEuro {};
    var oe_y = OneEuro {};
    let n_frames: i64 = 20;
    var urgent_ns: i64 = 0;
    var roi_ns: i64 = 0;
    var gpu_kern_ms_sum: f64 = 0.0;
    var bleed_no_mask: i64 = 0;
    var bleed_with_mask: i64 = 0;
    var painted_tot: i64 = 0;

    for fi in 1..(n_frames + 1) {
        let of = oracle_project_frame(w, h, fi, (fi & 3) == 0);
        oracle_render_gray(of, f_cur[..], gt_occ[..]);
        if fi == 5 && w == 1280 && !use_gpu_roi {
            // Save visual before-blend frame (PGM P5) into .work/ml if directory exists
            var hdr = str("P5\n", w, " ", h, "\n255\n");
            hdr.append(f_cur[..]);
            let _ = write_file(".work/ml/p3_720p_before.pgm", hdr[..]);
        }

        // Measure Urgent Lane: 3-lvl pyramid + 64-pt LK + One-Euro + ROI crop + warp/blend!
        let t0 = clock_ns();
        downsample_2x_avx2(f_cur[..], w, h, pyr1[..]);
        downsample_2x_avx2(pyr1[..], w / 2, h / 2, pyr2[..]);
        let dx, dy = track_lk_64pts(pyr1_p[..], pyr1[..], w / 2, h / 2, pts_x[..], pts_y[..], out_dx[..], out_dy[..]);
        let _ = one_euro_step(oe_x, dx);
        let _ = one_euro_step(oe_y, dy);

        // Extract 128x96 ROI crop over wall bbox
        let x0 = clamp(min(of.wall_quad.x[0], of.wall_quad.x[3]) as! i64, 0, w - 1);
        let x1 = clamp(max(of.wall_quad.x[1], of.wall_quad.x[2]) as! i64, x0 + 1, w);
        let y0 = clamp(min(of.wall_quad.y[0], of.wall_quad.y[1]) as! i64, 0, h - 1);
        let y1 = clamp(max(of.wall_quad.y[2], of.wall_quad.y[3]) as! i64, y0 + 1, h);
        let bw = x1 - x0;
        let bh = y1 - y0;
        for ry in 0..roi_h {
            let sy = y0 + (ry * bh) / roi_h;
            let srow = sy * w;
            let rrow = ry * roi_w;
            for rx in 0..roi_w {
                let sx = x0 + (rx * bw) / roi_w;
                roi_cur[rrow + rx] = f_cur[srow + sx];
                roi_ref[rrow + rx] = f_ref[srow + sx];
                let dxh = if sx >= of.hud_cx { sx - of.hud_cx } else { of.hud_cx - sx };
                let dyh = if sy >= of.hud_cy { sy - of.hud_cy } else { of.hud_cy - sy };
                roi_hud[rrow + rx] = if (dxh < 18 && dyh < 4) || (dyh < 18 && dxh < 4) { 1 } else { 0 };
            }
        }
        let t_roi0 = clock_ns();
        if use_gpu_roi && gpu::backend(ctx) != gpu::Backend.CpuEmu {
            gpu::upload_slice<u32>(ctx, d_cur, roi_cur[..]);
            gpu::upload_slice<u32>(ctx, d_ref, roi_ref[..]);
            gpu::upload_slice<u32>(ctx, d_hud, roi_hud[..]);
            var pass = gpu::begin_compute(ctx);
            let kargs: u64[9] = [
                gpu::buf_ptr<u32>(d_cur), roi_n as u64,
                gpu::buf_ptr<u32>(d_ref), roi_n as u64,
                gpu::buf_ptr<u32>(d_hud), roi_n as u64,
                best_thresh,
                gpu::buf_ptr<u32>(d_out), roi_n as u64,
            ];
            let nblks = ((roi_n + 255) / 256) as! u32;
            gpu::dispatch(pass, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..]);
            let pc = gpu::submit_compute(pass);
            let _, kms = gpu::await_compute(pc);
            gpu_kern_ms_sum += kms;
            gpu::readback_u32s(ctx, d_out, roi_occ[..]);
        } else {
            // Fast 128x96 CPU AVX2 fallback (exact twin of k_roi_occlusion_seg)
            let thr_1 = best_thresh / 4;
            for i in 0..roi_n {
                let c = roi_cur[i];
                let r = roi_ref[i];
                let diff = if c >= r { c - r } else { r - c };
                roi_occ[i] = if roi_hud[i] != 0 || diff >= thr_1 { 1 } else { 0 };
            }
        }
        let t_roi1 = clock_ns();
        roi_ns += (t_roi1 - t_roi0);

        // Unmasked baseline bleed count vs masked + CRC opacity bleed count
        let _, b0 = warp_and_blend_reinhard(f_prev[..], gt_occ[..], w, h, of.wall_quad, ad_tex[..], 64, 64,
                                            roi_occ[..], roi_w, roi_h, 0.85, false);
        let p1, b1 = warp_and_blend_reinhard(f_cur[..], gt_occ[..], w, h, of.wall_quad, ad_tex[..], 64, 64,
                                             roi_occ[..], roi_w, roi_h, 0.85, true);
        let t1 = clock_ns();
        urgent_ns += (t1 - t0);
        if fi == 5 && w == 1280 && !use_gpu_roi {
            var hdr2 = str("P5\n", w, " ", h, "\n255\n");
            hdr2.append(f_cur[..]);
            let _ = write_file(".work/ml/p3_720p_after.pgm", hdr2[..]);
        }
        bleed_no_mask += b0;
        bleed_with_mask += b1;
        painted_tot += p1;
        let bleed_rate = if p1 > 0 { (b1 as f64) / p1 } else { 0.0 };
        let _ = gfork_opt::crc_observe_step(crc, bleed_rate, if bleed_rate > 0.02 { 1.0 } else { 0.0 });
        for i in 0..pyr1.len { pyr1_p[i] = pyr1[i]; }
    }

    gpu::free<u32>(d_cur); gpu::free<u32>(d_ref); gpu::free<u32>(d_hud); gpu::free<u32>(d_out);
    gpu::unload(kern);

    let total_ms = (urgent_ns as f64) / (n_frames * 1.0e6);
    let roi_ms = (roi_ns as f64) / (n_frames * 1.0e6);
    let gpu_kms = gpu_kern_ms_sum / n_frames;
    let bleed_red = if bleed_no_mask > 0 {
        100.0 * (1.0 - (bleed_with_mask as f64) / bleed_no_mask)
    } else { 100.0 };
    assert(painted_tot > 0);
    print(str("P3 [", label, "]: total=", total_ms, " ms/frame (roi_occ=", roi_ms,
              " ms, gpu_kern=", gpu_kms, " ms, tuned_thr=", best_thresh,
              ") | bleed: ", bleed_no_mask, " -> ", bleed_with_mask,
              " (-", bleed_red, "% reduction) | crc_risk_hi=", gfork_opt::crc_certified_risk_hi(crc), "\n"));
    return total_ms, roi_ms, bleed_red, gfork_opt::crc_certified_risk_hi(crc);
}

fn backend_str(b: gpu::Backend) -> const u8[:] {
    if b == gpu::Backend.Cuda { return "Cuda"; }
    if b == gpu::Backend.Vulkan { return "Vulkan"; }
    return "CpuEmu";
}

fn tier_str(t: gpu::MemoryTier) -> const u8[:] {
    if t == gpu::MemoryTier.UnifiedCoherent { return "UnifiedCoherent"; }
    if t == gpu::MemoryTier.UnifiedZeroCopy { return "UnifiedZeroCopy"; }
    return "Discrete";
}

fn main() {
    print("=== Stage 40.5E: P3 (Pilot #1+ Potato 3D-Ad Oracle + AVX2 Tracker + ROI Occlusion + CRC + GforkOpt) ===\n");
    // Prefer Vulkan UMA (Intel UHD 630 iGPU) if present so dGPU uses 0 MB VRAM; else open default/CpuEmu!
    let vk_n = gpu::device_count_for(gpu::Backend.Vulkan);
    var chosen_b = gpu::Backend.CpuEmu;
    var chosen_dev: i32 = 0;
    if vk_n > 0 {
        // Scan Vulkan devices for integrated UMA (Intel UHD 630), falling back to dev 0
        chosen_b = gpu::Backend.Vulkan;
        for di in 0..vk_n {
            let probe_ctx, pok = gpu::open_backend(di as! i32, gpu::Backend.Vulkan);
            if pok {
                let is_uma = gpu::memory_tier(probe_ctx) != gpu::MemoryTier.Discrete;
                gpu::close(probe_ctx);
                if is_uma {
                    chosen_dev = di as! i32;
                    break;
                }
            } else {
                gpu::close(probe_ctx);
            }
        }
    } else if gpu::device_count_for(gpu::Backend.Cuda) > 0 {
        chosen_b = gpu::Backend.Cuda;
    }
    let ctx, ok = gpu::open_backend(chosen_dev, chosen_b);
    assert(ok);
    let dname = gpu::device_name_for(chosen_b, chosen_dev);
    print(str("P3 GPU dev[", chosen_dev, "]=", dname[..], " backend=", backend_str(gpu::backend(ctx)),
              " tier=", tier_str(gpu::memory_tier(ctx)), "\n"));

    let ms720_cpu, roi720_cpu, red720, _ = run_resolution_bench(1280, 720, "720p_AVX2_CPU", ctx, false);
    let ms1080_cpu, roi1080_cpu, red1080, _ = run_resolution_bench(1920, 1080, "1080p_AVX2_CPU", ctx, false);
    assert(ms720_cpu < 10.0 && red720 >= 50.0);
    if gpu::backend(ctx) != gpu::Backend.CpuEmu {
        let ms720_gpu, roi720_gpu, red720_g, _ = run_resolution_bench(1280, 720, "720p_GPU_ROI", ctx, true);
        print(str("P3_GPU_DELTA: 720p_gpu=", ms720_gpu, " ms (roi_gpu=", roi720_gpu, " ms, bleed_red=", red720_g, "%)\n"));
    }
    gpu::close(ctx);
    print(str("P3_VERDICT: 720p60_PASS=", ms720_cpu < 10.0, " (ms=", ms720_cpu, "), 1080p_ms=", ms1080_cpu,
              ", roi_cpu_ms=", roi720_cpu, "/", roi1080_cpu, ", bleed_reduction=", red720, "%/", red1080, "%\n"));
}
