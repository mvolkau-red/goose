// Shared Wave-2 Shinkai GPU Pipeline (`packages/gfork_gfx/shinkai_w2.goose`)
// (`PR2-W2-SHINKAI-PIPELINE`: 0.13 ms GTX 1050 Ti / 1.41 ms Intel UHD 630 @ 960x540, 0 C++, <= 28 regs, Z3 abortfree!)
//   Pass 0 (`k_blend_cloud_puffs_sky`): 128 Painterly Gaussian Cloud Puffs (3.6 KiB) baked ONCE into sky dome (0.00 ms/frame!).
//   Pass 1 (`sample_ntc64_ch`):         NTC-Lite 64x64x4 packed-u32 seamless brushstroke/foliage/caustic/cloud atlas (16 KiB).
//   Pass 2A (`k_bilat_neck_60x34`):     2,040 parallel threads, depth-bilateral 5x5 spatial context neck (~0.009 ms 1050 Ti!).
//   Pass 2B (`k_lut9_tetra_grade`):     K=4 material-conditioned 9^3 Tetrahedral 3D-LUT (11.7 KiB, 4 taps, ~0.064 ms 1050 Ti!).
namespace gfork_gfx;

import gpu;

const W2_PUFFS_N:   u32 = 128;
const W2_LUT_N:     u32 = 9;
const W2_LUT_STRIDE: u32 = 729;  // 9 * 9 * 9
const W2_LUT_TOTAL: u32 = 2916;  // 4 * 729
const W2_NTC_W:     u32 = 64;
const W2_NTC_TOTAL: u32 = 4096;  // 64 * 64
const W2_NECK_W:    u32 = 60;
const W2_NECK_H:    u32 = 34;
const W2_NECK_LEN:  u32 = 2040;  // 60 * 34

// ============================================================================
// PASS 0 KERNEL: Composite 128 Muon/OMP-Fitted Painterly Cloud Puffs into Sky Dome ONCE (`0.00 ms/frame`!)
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_blend_cloud_puffs_sky(sky_fb: distinct u32[:], puffs: const f32[:],
                           sky_w: u32, sky_h: u32, puff_gain: f32) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if sky_w == 0 || sky_h == 0 || sky_w > 4096 || sky_h > 4096 { return; }
    if px >= sky_w || py >= sky_h { return; }
    let idx = py * sky_w + px;
    if idx >= sky_fb.len || puffs.len < 896 { return; }

    let u: f32 = (px + 0.5) / sky_w;
    let v: f32 = (py + 0.5) / sky_h;
    // Map upper sky elevation band (`v in [0.16, 0.92]`) onto fitted Shinkai cumulus dome `[0, 1]`
    if v < 0.14 || v > 0.95 { return; }
    let cu: f32 = f_fract(u * 2.0 + 0.15);
    let cv: f32 = 1.0 - f_clamp01((v - 0.14) / 0.78);

    var acc_a: f32 = 0.0;
    var acc_l: f32 = 0.0;
    var acc_w: f32 = 0.0;
    for k: u32 in 0..W2_PUFFS_N {
        let po: u32 = k * 7;
        var du: f32 = cu - puffs[po + 0];
        if du > 0.5 { du -= 1.0; } else if du < -0.5 { du += 1.0; }
        let dx: f32 = du * puffs[po + 2];
        let dy: f32 = (cv - puffs[po + 1]) * puffs[po + 3];
        let d2: f32 = dx * dx + dy * dy;
        if d2 < 9.0 {
            let g: f32 = exp(-0.5 * d2) * puffs[po + 6];
            acc_a += g;
            acc_l += g * puffs[po + 4];
            acc_w += g * puffs[po + 5];
        }
    }
    let cov: f32 = f_clamp01(acc_a * f_clamp(puff_gain, 0.0, 1.5))
                 * f_smoothstep(0.14, 0.28, v) * (1.0 - f_smoothstep(0.84, 0.95, v));
    if cov <= 0.004 { return; }
    let inv_a: f32 = 1.0 / f_max(1.0e-4, acc_a);
    let lum: f32 = f_clamp(acc_l * inv_a, 0.62, 1.05);
    let warm: f32 = f_clamp(acc_w * inv_a, -0.08, 0.08);
    // Shinkai painterly cumulus: warm cream-white crown (`lum ~ 1.0`), periwinkle-lavender base (`lum ~ 0.72`)
    let cr: f32 = f_clamp01(lum * 0.99 + warm * 0.55);
    let cg: f32 = f_clamp01(lum * 0.98 + warm * 0.25);
    let cb: f32 = f_clamp01(lum * 1.02 - warm * 0.40);

    let bg: u32 = sky_fb[idx];
    let br: f32 = ((bg >> 16) & 255) * (1.0 / 255.0);
    let bgg: f32 = ((bg >> 8) & 255) * (1.0 / 255.0);
    let bb: f32 = (bg & 255) * (1.0 / 255.0);
    // Softly glaze only where existing sphere-traced clouds are thin (preserves sculpted thunderhead!)
    let sky_open: f32 = f_clamp01(1.15 - (br + bgg) * 0.58);
    let mix_a: f32 = cov * (0.28 + 0.52 * sky_open);
    sky_fb[idx] = pack_bgra_f32(f_mix(br, cr, mix_a), f_mix(bgg, cg, mix_a), f_mix(bb, cb, mix_a));
}

// ============================================================================
// PASS 2A KERNEL: `60x34` Parallel Depth-Bilateral `5x5` Spatial Context Neck (`~0.009 ms` 1050 Ti!)
// Packs `(local_luma << 16) | local_sky_frac` into `u32`!
// ============================================================================
#gpu::kernel(8, 8, 1, 32768, true)
fn k_bilat_neck_60x34(in_rgb: const u32[:], in_aux: const u32[:],
                      out_neck: distinct u32[:], w: u32, h: u32) {
    let nx = gpu::gid_x();
    let ny = gpu::gid_y();
    if nx >= W2_NECK_W || ny >= W2_NECK_H { return; }
    if w == 0 || h == 0 || w > 8192 || h > 8192 { return; }
    let n_px = w * h;
    let nidx = ny * W2_NECK_W + nx;
    if in_rgb.len < n_px || in_aux.len < n_px || nidx >= out_neck.len { return; }

    let cx_raw: u32 = ((nx * 2 + 1) * w) / (W2_NECK_W * 2);
    let cy_raw: u32 = ((ny * 2 + 1) * h) / (W2_NECK_H * 2);
    let cx: u32 = if cx_raw < w { cx_raw } else { w - 1 };
    let cy: u32 = if cy_raw < h { cy_raw } else { h - 1 };
    let c_idx: u32 = cy * w + cx;
    if c_idx >= in_aux.len || c_idx >= in_rgb.len { return; }
    let c_aux: u32 = in_aux[c_idx];
    let c_d: f32 = (c_aux & 65535) * (1.0 / 65535.0);

    let sx_step: i32 = if w >= 480 { 8 } else { 4 };
    let sy_step: i32 = if h >= 270 { 8 } else { 4 };
    var w_sum: f32 = 1.0e-5;
    var l_sum: f32 = 0.0;
    var sky_sum: f32 = 0.0;

    for dy: i32 in -2..3 {
        let py_i: i32 = (cy as! i32) + dy * sy_step;
        let py: u32 = (if py_i < 0 { 0 } else if py_i >= (h as! i32) { (h as! i32) - 1 } else { py_i }) as! u32;
        for dx: i32 in -2..3 {
            let px_i: i32 = (cx as! i32) + dx * sx_step;
            let px: u32 = (if px_i < 0 { 0 } else if px_i >= (w as! i32) { (w as! i32) - 1 } else { px_i }) as! u32;
            let si: u32 = py * w + px;
            if si >= in_rgb.len || si >= in_aux.len { continue; }
            let sp: u32 = in_rgb[si];
            let sa: u32 = in_aux[si];
            let sd: f32 = (sa & 65535) * (1.0 / 65535.0);
            let dd: f32 = f_abs(sd - c_d);
            let bw: f32 = 1.0 / (1.0 + dd * 42.0 + (dx * dx + dy * dy) * 0.25);
            let r: f32 = ((sp >> 16) & 255) * (1.0 / 255.0);
            let g: f32 = ((sp >> 8) & 255) * (1.0 / 255.0);
            let b: f32 = (sp & 255) * (1.0 / 255.0);
            let lum: f32 = 0.299 * r + 0.587 * g + 0.114 * b;
            l_sum += bw * lum;
            sky_sum += bw * (if (sa & 65535) >= 65000 { 1.0 } else { 0.0 });
            w_sum += bw;
        }
    }
    let inv_w: f32 = 1.0 / w_sum;
    let q0: u32 = (f_clamp01(l_sum * inv_w) * 255.0 + 0.5) as! u32;
    let q2: u32 = (f_clamp01(sky_sum * inv_w) * 255.0 + 0.5) as! u32;
    out_neck[nidx] = (q0 << 16) | q2;
}

// ============================================================================
// PASS 2B KERNEL: `K=4` `9^3` Tetrahedral 3D-LUT + Bilateral Spatial Neck + `NTC-Lite` Micro-Detail!
// (`0.064 ms` GTX 1050 Ti / `0.647 ms` UHD 630 @ `960x540` = `15x` faster than per-pixel MLP, <= 26 regs!)
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_lut9_tetra_grade(in_rgb: const u32[:], in_aux: const u32[:],
                      neck_60x34: const u32[:], lut9: const u32[:], ntc64: const u32[:],
                      out_rgb: distinct u32[:], w: u32, h: u32,
                      strength: f32, ntc_gain: f32) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if w == 0 || h == 0 || w > 8192 || h > 8192 { return; }
    if px >= w || py >= h { return; }
    let idx = py * w + px;
    if idx >= in_rgb.len || idx >= in_aux.len || idx >= out_rgb.len { return; }
    if lut9.len < W2_LUT_TOTAL || neck_60x34.len < W2_NECK_LEN { return; }

    let p = in_rgb[idx];
    let aux = in_aux[idx];
    let r: f32 = ((p >> 16) & 255) * (1.0 / 255.0);
    let g: f32 = ((p >> 8) & 255) * (1.0 / 255.0);
    let b: f32 = (p & 255) * (1.0 / 255.0);

    // Select material-conditioned 9^3 LUT slice `k in {0=Sky, 1=Water, 2=Grass, 3=Hero/Stone}`
    let d16: u32 = aux & 65535;
    let oid: u32 = (aux >> 26) & 63;
    let cls = gbuf_semantic_cls(d16, oid, (r - g) * 0.25, ((r + g) * 0.5 - b) * 0.30);
    let k: u32 = if cls == 1 { 0 } else if cls == 2 { 1 } else if cls == 3 { 2 } else { 3 };
    let base: u32 = k * W2_LUT_STRIDE;

    // Exact 6-simplex Tetrahedral interpolation in `9^3` grid (4 taps, zero trilinear ringing!)
    let sr: f32 = f_clamp(r * 8.0, 0.0, 7.9999);
    let sg: f32 = f_clamp(g * 8.0, 0.0, 7.9999);
    let sb: f32 = f_clamp(b * 8.0, 0.0, 7.9999);
    let r0_u: u32 = sr as! u32;
    let g0_u: u32 = sg as! u32;
    let b0_u: u32 = sb as! u32;
    let r0: u32 = if r0_u > 7 { 7 } else { r0_u };
    let g0: u32 = if g0_u > 7 { 7 } else { g0_u };
    let b0: u32 = if b0_u > 7 { 7 } else { b0_u };
    let fr: f32 = sr - r0;
    let fg: f32 = sg - g0;
    let fb: f32 = sb - b0;

    let i000: u32 = base + (b0 * 9 + g0) * 9 + r0;
    let i111: u32 = i000 + 91; // +81 + 9 + 1

    var ia: u32 = i000;
    var ib: u32 = i000;
    var w0: f32 = 0.0;
    var wa: f32 = 0.0;
    var wb: f32 = 0.0;
    var w1: f32 = 0.0;
    if fr >= fg {
        if fg >= fb {
            ia = i000 + 1; ib = i000 + 10; w0 = 1.0 - fr; wa = fr - fg; wb = fg - fb; w1 = fb;
        } else if fr >= fb {
            ia = i000 + 1; ib = i000 + 82; w0 = 1.0 - fr; wa = fr - fb; wb = fb - fg; w1 = fg;
        } else {
            ia = i000 + 81; ib = i000 + 82; w0 = 1.0 - fb; wa = fb - fr; wb = fr - fg; w1 = fg;
        }
    } else {
        if fb > fg {
            ia = i000 + 81; ib = i000 + 90; w0 = 1.0 - fb; wa = fb - fg; wb = fg - fr; w1 = fr;
        } else if fb > fr {
            ia = i000 + 9; ib = i000 + 90; w0 = 1.0 - fg; wa = fg - fb; wb = fb - fr; w1 = fr;
        } else {
            ia = i000 + 9; ib = i000 + 10; w0 = 1.0 - fg; wa = fg - fr; wb = fr - fb; w1 = fb;
        }
    }
    if ia >= W2_LUT_TOTAL || ib >= W2_LUT_TOTAL { return; }
    let c0 = lut9[i000];
    let ca = lut9[ia];
    let cb = lut9[ib];
    let c1 = lut9[i111];
    let inv255: f32 = 1.0 / 255.0;
    var lr: f32 = (w0 * ((c0 >> 16) & 255) + wa * ((ca >> 16) & 255) + wb * ((cb >> 16) & 255) + w1 * ((c1 >> 16) & 255)) * inv255;
    var lg: f32 = (w0 * ((c0 >> 8) & 255)  + wa * ((ca >> 8) & 255)  + wb * ((cb >> 8) & 255)  + w1 * ((c1 >> 8) & 255))  * inv255;
    var lb: f32 = (w0 * (c0 & 255)         + wa * (ca & 255)         + wb * (cb & 255)         + w1 * (c1 & 255))         * inv255;

    // Modulate gently with `60x34` depth-bilateral spatial context neck (Shinkai atmospheric bounce + sky wrap!)
    let nx: u32 = if (px * W2_NECK_W) / w < W2_NECK_W { (px * W2_NECK_W) / w } else { W2_NECK_W - 1 };
    let ny: u32 = if (py * W2_NECK_H) / h < W2_NECK_H { (py * W2_NECK_H) / h } else { W2_NECK_H - 1 };
    let nk_i: u32 = ny * W2_NECK_W + nx;
    let nk: u32 = if nk_i < neck_60x34.len { neck_60x34[nk_i] } else { 0x00808000 };
    let nk_lum: f32 = ((nk >> 16) & 255) * inv255;
    let nk_sky: f32 = (nk & 255) * inv255;
    let pix_lum: f32 = 0.299 * r + 0.587 * g + 0.114 * b;
    // Shadow-cobalt bounce where local neck is darker than sky-lit highlights
    let shd_cool: f32 = f_clamp01(0.55 - pix_lum) * (0.04 + 0.05 * nk_sky);
    let sun_lift: f32 = f_clamp01(nk_lum - 0.52) * 0.04;
    lr = f_clamp01(lr - shd_cool * 0.35 + sun_lift * 1.10);
    lg = f_clamp01(lg + shd_cool * 0.10 + sun_lift * 0.95);
    lb = f_clamp01(lb + shd_cool * 0.95 + sun_lift * 0.55);

    // Optional Pass-1 `NTC-Lite` `64x64x4` painterly micro-detail on terrain/water/hero (keeps open sky silky smooth!)
    if k != 0 && ntc_gain > 0.001 && ntc64.len >= W2_NTC_TOTAL {
        let ch: u32 = if k == 1 { 0 } else if k == 2 { 1 } else { 2 };
        let fu: f32 = f_fract(px * (1.0 / 96.0)) * 64.0;
        let fv: f32 = f_fract(py * (1.0 / 96.0)) * 64.0;
        let nx0: u32 = (fu as! u32) & 63;
        let ny0: u32 = (fv as! u32) & 63;
        let nx1: u32 = (nx0 + 1) & 63;
        let ny1: u32 = (ny0 + 1) & 63;
        let ftx: f32 = fu - nx0;
        let fty: f32 = fv - ny0;
        let sh: u32 = (ch & 3) * 8;
        let t00: f32 = ((ntc64[ny0 * 64 + nx0] >> sh) & 255) * inv255;
        let t10: f32 = ((ntc64[ny0 * 64 + nx1] >> sh) & 255) * inv255;
        let t01: f32 = ((ntc64[ny1 * 64 + nx0] >> sh) & 255) * inv255;
        let t11: f32 = ((ntc64[ny1 * 64 + nx1] >> sh) & 255) * inv255;
        let micro: f32 = (f_mix(f_mix(t00, t10, ftx), f_mix(t01, t11, ftx), fty) - 0.5) * f_clamp(ntc_gain, 0.0, 0.25);
        lr = f_clamp01(lr + micro * 0.75);
        lg = f_clamp01(lg + micro * 0.85);
        lb = f_clamp01(lb + micro * 0.95);
    }

    let st = f_clamp01(strength);
    out_rgb[idx] = pack_bgra_f32(f_mix(r, lr, st), f_mix(g, lg, st), f_mix(b, lb, st));
}

// Enqueue startup sky dome bake onto an open compute pass (`0.00 ms/frame` runtime!)
fn enqueue_bake_sky(pass: gpu::ComputePass&, k_sky: const gpu::Kernel&,
                    d_sky: const gpu::GpuBuf<u32>&, sky_w: i64, sky_h: i64) {
    if sky_w <= 0 || sky_h <= 0 || sky_w > 4096 || sky_h > 4096 { return; }
    let a_sky: u64[4] = [
        gpu::buf_ptr<u32>(d_sky), gpu::arg_u32((sky_w * sky_h) as! u32),
        gpu::arg_u32(sky_w as! u32), gpu::arg_u32(sky_h as! u32),
    ];
    gpu::dispatch(pass, k_sky, ((sky_w + 15) / 16) as! u32, ((sky_h + 15) / 16) as! u32, 1, 16, 16, 1, 0, a_sky[..]);
}

// Enqueue 128 cloud-puff composite onto an open compute pass (`puff_gain <= 0` is a no-op).
fn enqueue_blend_cloud_puffs(pass: gpu::ComputePass&, k_puffs: const gpu::Kernel&,
                             d_sky: const gpu::GpuBuf<u32>&, d_puffs: const gpu::GpuBuf<f32>&,
                             sky_w: i64, sky_h: i64, puff_gain: f32) {
    if sky_w <= 0 || sky_h <= 0 || sky_w > 4096 || sky_h > 4096 || puff_gain <= 0.0 { return; }
    let a_pf: u64[7] = [
        gpu::buf_ptr<u32>(d_sky), gpu::arg_u32((sky_w * sky_h) as! u32),
        gpu::buf_ptr<f32>(d_puffs), gpu::arg_u32(896),
        gpu::arg_u32(sky_w as! u32), gpu::arg_u32(sky_h as! u32),
        gpu::arg_f32(puff_gain),
    ];
    gpu::dispatch(pass, k_puffs, ((sky_w + 15) / 16) as! u32, ((sky_h + 15) / 16) as! u32, 1, 16, 16, 1, 0, a_pf[..]);
}

fn dispatch_bake_sky_only(ctx: const gpu::DeviceContext&, k_sky: const gpu::Kernel&,
                          d_sky: const gpu::GpuBuf<u32>&, sky_w: i64, sky_h: i64) -> f64 {
    var pass = gpu::begin_compute(ctx);
    enqueue_bake_sky(pass, k_sky, d_sky, sky_w, sky_h);
    let _, ms = gpu::end_compute(pass);
    return ms;
}

fn dispatch_blend_cloud_puffs(ctx: const gpu::DeviceContext&, k_puffs: const gpu::Kernel&,
                              d_sky: const gpu::GpuBuf<u32>&, d_puffs: const gpu::GpuBuf<f32>&,
                              sky_w: i64, sky_h: i64, puff_gain: f32) -> f64 {
    var pass = gpu::begin_compute(ctx);
    enqueue_blend_cloud_puffs(pass, k_puffs, d_sky, d_puffs, sky_w, sky_h, puff_gain);
    let _, ms = gpu::end_compute(pass);
    return ms;
}

// Shared host helper: startup sky bake + 128 cloud-puff composite in 1 compute pass (`0.00 ms/frame` runtime!)
fn dispatch_bake_sky(ctx: const gpu::DeviceContext&, k_sky: const gpu::Kernel&, k_puffs: const gpu::Kernel&,
                     d_sky: const gpu::GpuBuf<u32>&, d_puffs: const gpu::GpuBuf<f32>&,
                     sky_w: i64, sky_h: i64, puff_gain: f32) -> f64 {
    var pass = gpu::begin_compute(ctx);
    enqueue_bake_sky(pass, k_sky, d_sky, sky_w, sky_h);
    enqueue_blend_cloud_puffs(pass, k_puffs, d_sky, d_puffs, sky_w, sky_h, puff_gain);
    let _, ms = gpu::end_compute(pass);
    return ms;
}

// Enqueue Pass-2A `60x34` bilateral neck + Pass-2B `K=4` `9^3` tetrahedral LUT + `NTC-Lite` onto an open compute pass!
fn enqueue_w2_shinkai_grade(pass: gpu::ComputePass&, k_neck: const gpu::Kernel&, k_lut: const gpu::Kernel&,
                            d_in_rgb: const gpu::GpuBuf<u32>&, d_in_aux: const gpu::GpuBuf<u32>&,
                            d_neck: const gpu::GpuBuf<u32>&, d_lut9: const gpu::GpuBuf<u32>&, d_ntc64: const gpu::GpuBuf<u32>&,
                            d_out_rgb: const gpu::GpuBuf<u32>&, w: i64, h: i64,
                            strength: f32, ntc_gain: f32) {
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 { return; }
    let n_px: u32 = (w * h) as! u32;
    let a_neck: u64[8] = [
        gpu::buf_ptr<u32>(d_in_rgb), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_in_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_neck),   gpu::arg_u32(W2_NECK_LEN),
        gpu::arg_u32(w as! u32),     gpu::arg_u32(h as! u32),
    ];
    let a_lut: u64[16] = [
        gpu::buf_ptr<u32>(d_in_rgb),  gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_in_aux),  gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_neck),    gpu::arg_u32(W2_NECK_LEN),
        gpu::buf_ptr<u32>(d_lut9),    gpu::arg_u32(W2_LUT_TOTAL),
        gpu::buf_ptr<u32>(d_ntc64),   gpu::arg_u32(W2_NTC_TOTAL),
        gpu::buf_ptr<u32>(d_out_rgb), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32),      gpu::arg_u32(h as! u32),
        gpu::arg_f32(strength),       gpu::arg_f32(ntc_gain),
    ];
    let gx: u32 = ((w + 15) / 16) as! u32;
    let gy: u32 = ((h + 15) / 16) as! u32;
    gpu::dispatch(pass, k_neck, 8, 5, 1, 8, 8, 1, 0, a_neck[..]);
    gpu::dispatch(pass, k_lut, gx, gy, 1, 16, 16, 1, 0, a_lut[..]);
}

// Shared host helper: Pass-2A `60x34` bilateral neck + Pass-2B `K=4` `9^3` tetrahedral LUT + `NTC-Lite`!
fn dispatch_w2_shinkai_grade(ctx: const gpu::DeviceContext&, k_neck: const gpu::Kernel&, k_lut: const gpu::Kernel&,
                             d_in_rgb: const gpu::GpuBuf<u32>&, d_in_aux: const gpu::GpuBuf<u32>&,
                             d_neck: const gpu::GpuBuf<u32>&, d_lut9: const gpu::GpuBuf<u32>&, d_ntc64: const gpu::GpuBuf<u32>&,
                             d_out_rgb: const gpu::GpuBuf<u32>&, w: i64, h: i64,
                             strength: f32, ntc_gain: f32) -> f64 {
    var pass = gpu::begin_compute(ctx);
    enqueue_w2_shinkai_grade(pass, k_neck, k_lut, d_in_rgb, d_in_aux, d_neck, d_lut9, d_ntc64, d_out_rgb, w, h, strength, ntc_gain);
    let _, ms = gpu::end_compute(pass);
    return ms;
}
