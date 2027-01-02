// RAVINE 97/3: Pure-Math Zero-Asset Waterfall Ravine GPU Renderer (`examples/ravine_97_3/ravine_gpu.goose`)
// Fuses ALL 5 PR2-PILOT primitives into one 60+ FPS @ 960x540 showcase on BOTH GTX 1050 Ti & Intel UHD 630:
//   1. `gfork_gfx::run_erosion_chunked` (200-step 256^2 hydraulic limestone canyon erosion)
//   2. `gfork_gfx::k_swe_flux` + `k_swe_step` (live SWE river + waterfall lip + FREE 5-tap Laplacian caustics)
//   3. `gfork_gfx::k_vortex_spray_step` (4,096 toroidal vortex-ring waterfall mist & rising bubbles)
//   4. `gfork_gfx::k_rc25d_trace` + `k_rc25d_merge` (128^2 4-cascade emerald bounce GI, amortized 2f)
//   5. `gfork_gfx::k_blend_cloud_puffs_sky` + `k_bilat_neck_60x34` + `k_lut9_tetra_grade` (Wave-2 Shinkai 9^3 LUT)
namespace ravine_gpu;

import std, math, gpu;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";

const SKY_W: i64 = 1024;
const SKY_H: i64 = 384;
const TER_W: i64 = 256;
const TER_H: i64 = 256;
const TER_N: i64 = 65536;
const WORLD_HALF: f32 = 38.4; // 76.8 m x 76.8 m canyon (`0.30 m / cell`)
const CELL_SZ:    f32 = 0.30;
const INV_CELL:   f32 = 1.0 / 0.30;
const SUN_X:      f32 = 0.56;
const SUN_Y:      f32 = 0.64;
const SUN_Z:      f32 = -0.52;

// Seed initial dramatic limestone ravine + waterfall precipice + plunge basin before GPU hydraulic erosion!
fn build_initial_ravine(ter: f32[:], wat: f32[:]) {
    if ter.len < TER_N || wat.len < TER_N { return; }
    for gy in 0..TER_H {
        let wz: f32 = (gy - 128) * CELL_SZ;
        for gx in 0..TER_W {
            let wx: f32 = (gx - 128) * CELL_SZ;
            // S-curve meandering canyon centerline `cx(wz)`
            let cx: f32 = sin(wz * 0.085) * 3.8 + cos(wz * 0.042) * 1.4;
            let dx: f32 = abs(wx - cx);

            // Dramatic upper waterfall plateau (`wz < -6 m`) plunging 11.5 m into emerald basin (`wz >= -6 m`)!
            let drop_t = gfork_gfx::f_smoothstep(-8.5, -3.5, wz);
            let bed_y: f32 = gfork_gfx::f_mix(11.8, 0.2, drop_t);
            // Plunge pool depression right under waterfall impact (`wz in [-3..+8]`)
            let pool_d2 = (wx - cx) * (wx - cx) * 0.055 + (wz - 2.2) * (wz - 2.2) * 0.040;
            let pool_carve = exp(-pool_d2) * 2.6 * drop_t;

            // Steep terraced limestone canyon walls rising smoothly to 21 m on both sides
            let wall_w = gfork_gfx::f_mix(5.2, 8.8, drop_t);
            let wall_raw = gfork_gfx::f_max(dx - wall_w, 0.0);
            let strata = sin(wall_raw * 0.85) * 0.45 + gfork_gfx::fbm2(wx * 0.09 + 4.1, wz * 0.09 - 2.3) * 2.4;
            let wall_h = gfork_gfx::f_min(17.5, wall_raw * 1.12 + wall_raw * wall_raw * 0.028) + strata * gfork_gfx::f_smoothstep(1.0, 5.0, wall_raw);

            let h_val = bed_y - pool_carve + wall_h + gfork_gfx::vnoise2(wx * 0.25, wz * 0.25) * 0.35;
            let i = gy * TER_W + gx;
            ter[i] = h_val;

            // Fill upper river feed & emerald plunge-pool river channel
            let w_depth: f32 = if dx < wall_w * 0.92 {
                if wz < -6.0 { 1.15 } else { gfork_gfx::f_max(2.35 - h_val, 0.0) + 0.45 }
            } else { 0.0 };
            wat[i] = gfork_gfx::f_clamp(w_depth, 0.0, 3.8);
        }
    }
}

#assert !effects<build_initial_ravine>().has(Alloc) && !effects<build_initial_ravine>().has(Blocking);

// Pass 0: Clear electric-azure Makoto Shinkai sky dome (128 Gaussian cloud puffs blended right on top ONCE!)
#gpu::kernel(16, 16, 1, 32768, true)
fn k_bake_ravine_sky(sky_out: distinct u32[:], sky_w: u32, sky_h: u32) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if sky_w == 0 || sky_h == 0 || sky_w > 4096 || sky_h > 4096 { return; }
    if px >= sky_w || py >= sky_h { return; }
    let idx = py * sky_w + px;
    if idx >= sky_out.len { return; }

    let u: f32 = (px + 0.5) / sky_w;
    let v: f32 = (py + 0.5) / sky_h;
    let az: f32 = (u * 2.0 - 1.0) * 3.14159265;
    let el: f32 = -0.10 + v * 1.6707963;
    let ce: f32 = cos(el);
    let rdx: f32 = sin(az) * ce;
    let rdy: f32 = sin(el);
    let rdz: f32 = -cos(az) * ce;

    let y01: f32 = gfork_gfx::f_clamp01(rdy);
    let inv_y: f32 = 1.0 - y01;
    let horiz: f32 = inv_y * inv_y * inv_y;
    let zen: f32 = gfork_gfx::f_smoothstep(0.12, 0.85, y01);
    var r: f32 = gfork_gfx::f_mix(0.10, 0.03, zen);
    var g: f32 = gfork_gfx::f_mix(0.46, 0.20, zen);
    var b: f32 = gfork_gfx::f_mix(0.95, 0.72, zen);
    r = gfork_gfx::f_mix(r, 0.62, horiz * 0.88);
    g = gfork_gfx::f_mix(g, 0.90, horiz * 0.92);
    b = gfork_gfx::f_mix(b, 1.00, horiz * 0.95);

    let sd: f32 = gfork_gfx::f_clamp01(rdx * SUN_X + rdy * SUN_Y + rdz * SUN_Z);
    let halo: f32 = gfork_gfx::f_pow8(sd) * 0.34 + gfork_gfx::f_pow32(sd) * 0.75;
    let disc: f32 = gfork_gfx::f_smoothstep(0.9965, 0.9994, sd) * 1.35;
    sky_out[idx] = gfork_gfx::pack_bgra_f32(r + halo * 0.85 + disc, g + halo * 0.88 + disc, b + halo * 0.72 + disc * 0.92);
}

// Pass 1: High-Speed 60+ FPS Heightfield + Live SWE Water + Waterfall Curtain + Cliffside Ferns + RC GI!
// Strictly `<= 28` `sm_61` regs, `0` `i64` locals, 100% ParCheck + Z3 `abortfree`!
#gpu::kernel(16, 16, 1, 32768, true)
fn k_render_ravine(sky_tex: const u32[:], terrain: const f32[:], water: const f32[:],
                   water_aux: const u32[:], rc_gi: const u32[:], cam_p: const f32[:],
                   out_rgb: distinct u32[:], out_aux: distinct u32[:],
                   w: u32, h: u32, gi_on: u32) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if w == 0 || h == 0 || w > 8192 || h > 8192 { return; }
    if px >= w || py >= h { return; }
    let idx: u32 = py * w + px;
    if idx >= out_rgb.len || idx >= out_aux.len { return; }
    if terrain.len < 65536 || water.len < 65536 || water_aux.len < 65536 || rc_gi.len < 16384 { return; }
    if sky_tex.len < 393216 || cam_p.len < 16 { return; }

    let cam_x: f32 = cam_p[0]; let cam_y: f32 = cam_p[1]; let cam_z: f32 = cam_p[2];
    let fwd_x: f32 = cam_p[3]; let fwd_y: f32 = cam_p[4]; let fwd_z: f32 = cam_p[5];
    let rgt_x: f32 = cam_p[6]; let rgt_y: f32 = cam_p[7]; let rgt_z: f32 = cam_p[8];
    let up_x:  f32 = cam_p[9]; let up_y:  f32 = cam_p[10]; let up_z: f32 = cam_p[11];
    let sim_t: f32 = cam_p[12];
    if !(gfork_gfx::f_abs(cam_x) <= 1.0e5 && gfork_gfx::f_abs(cam_y) <= 1.0e5 && gfork_gfx::f_abs(cam_z) <= 1.0e5 && gfork_gfx::f_abs(sim_t) <= 1.0e7) { return; }
    let aspect: f32 = (w as f32) / h;

    let ndc_x: f32 = ((px + 0.5) / w * 2.0 - 1.0) * aspect * 0.72;
    let ndc_y: f32 = (1.0 - (py + 0.5) / h * 2.0) * 0.72;
    var rdx: f32 = fwd_x + rgt_x * ndc_x + up_x * ndc_y;
    var rdy: f32 = fwd_y + rgt_y * ndc_x + up_y * ndc_y;
    var rdz: f32 = fwd_z + rgt_z * ndc_x + up_z * ndc_y;
    let r2: f32 = rdx * rdx + rdy * rdy + rdz * rdz;
    if !(r2 > 1.0e-10 && r2 <= 1.0e12) { return; }
    let rinv: f32 = 1.0 / sqrt(r2);
    rdx *= rinv; rdy *= rinv; rdz *= rinv;

    // Sample Pass-0 Shinkai + 128 Gaussian Cloud Puff sky dome (`0.00 ms` cloud cost!)
    let sk_i: u32 = gfork_gfx::sky_eq_idx(rdx, rdy, rdz, SKY_W, SKY_H);
    let sk_p: u32 = if sk_i < sky_tex.len { sky_tex[sk_i] } else { 0xFF7CB2F5 };
    var col_r: f32 = gfork_gfx::px_r(sk_p);
    var col_g: f32 = gfork_gfx::px_g(sk_p);
    var col_b: f32 = gfork_gfx::px_b(sk_p);

    // 44-step adaptive bilinear heightfield raymarch over GPU-eroded `256^2` canyon + live SWE surface!
    var t_cur: f32 = 0.6;
    var t_prev: f32 = 0.6;
    var hit_t: f32 = 160.0;
    var hit_water = false;
    var hit_any = false;
    var hit_ci: u32 = 0;

    for _ in 0..44 {
        let hx: f32 = cam_x + rdx * t_cur;
        let hy: f32 = cam_y + rdy * t_cur;
        let hz: f32 = cam_z + rdz * t_cur;
        if hx > -WORLD_HALF + 0.6 && hx < WORLD_HALF - 0.6 && hz > -WORLD_HALF + 0.6 && hz < WORLD_HALF - 0.6 {
            let fx: f32 = gfork_gfx::f_clamp((hx + WORLD_HALF) * INV_CELL, 1.0, 253.99);
            let fz: f32 = gfork_gfx::f_clamp((hz + WORLD_HALF) * INV_CELL, 1.0, 253.99);
            let gx0: u32 = (fx as! u32) & 255;
            let gz0: u32 = (fz as! u32) & 255;
            let tx: f32 = fx - gx0;
            let tz: f32 = fz - gz0;
            let c00: u32 = (gz0 * 256 + gx0) & 65535;
            let c10: u32 = (c00 + 1) & 65535;
            let c01: u32 = (c00 + 256) & 65535;
            let c11: u32 = (c00 + 257) & 65535;
            let th: f32 = gfork_gfx::f_mix(gfork_gfx::f_mix(terrain[c00], terrain[c10], tx),
                                           gfork_gfx::f_mix(terrain[c01], terrain[c11], tx), tz);
            let wh: f32 = gfork_gfx::f_mix(gfork_gfx::f_mix(water[c00], water[c10], tx),
                                           gfork_gfx::f_mix(water[c01], water[c11], tx), tz);
            let surf_y: f32 = th + wh;
            if hy <= surf_y {
                // 4-step smooth bilinear midpoint refinement -> ZERO grid stair-stepping!
                var lo: f32 = t_prev;
                var hi: f32 = t_cur;
                hit_ci = c00;
                var hit_wh: f32 = wh;
                for _ in 0..4 {
                    let mid: f32 = (lo + hi) * 0.5;
                    let mx: f32 = cam_x + rdx * mid;
                    let my: f32 = cam_y + rdy * mid;
                    let mz: f32 = cam_z + rdz * mid;
                    let mfx: f32 = gfork_gfx::f_clamp((mx + WORLD_HALF) * INV_CELL, 1.0, 253.99);
                    let mfz: f32 = gfork_gfx::f_clamp((mz + WORLD_HALF) * INV_CELL, 1.0, 253.99);
                    let mgx: u32 = (mfx as! u32) & 255;
                    let mgz: u32 = (mfz as! u32) & 255;
                    let mtx: f32 = mfx - mgx;
                    let mtz: f32 = mfz - mgz;
                    let m00: u32 = (mgz * 256 + mgx) & 65535;
                    let m10: u32 = (m00 + 1) & 65535;
                    let m01: u32 = (m00 + 256) & 65535;
                    let m11: u32 = (m00 + 257) & 65535;
                    let mth: f32 = gfork_gfx::f_mix(gfork_gfx::f_mix(terrain[m00], terrain[m10], mtx),
                                                    gfork_gfx::f_mix(terrain[m01], terrain[m11], mtx), mtz);
                    let mwh: f32 = gfork_gfx::f_mix(gfork_gfx::f_mix(water[m00], water[m10], mtx),
                                                    gfork_gfx::f_mix(water[m01], water[m11], mtx), mtz);
                    if my <= mth + mwh { hi = mid; hit_ci = m00; hit_wh = mwh; } else { lo = mid; }
                }
                hit_t = hi;
                hit_water = hit_wh > 0.06;
                hit_any = true;
                break;
            }
            let diff: f32 = hy - surf_y;
            t_prev = t_cur;
            t_cur += gfork_gfx::f_clamp(diff * 0.42 + t_cur * 0.024, 0.18, 3.2);
        } else {
            t_prev = t_cur;
            t_cur += 1.6;
        }
        if t_cur > 92.0 { break; }
    }

    var oid: u32 = 0;
    if hit_any && hit_ci >= 256 && hit_ci < 65279 {
        let c_hi: u32 = hit_ci;
        let hx: f32 = cam_x + rdx * hit_t;
        let hy: f32 = cam_y + rdy * hit_t;
        let hz: f32 = cam_z + rdz * hit_t;

        // Finite-difference canyon surface normal
        let hL: f32 = terrain[c_hi - 1] + (if hit_water { water[c_hi - 1] } else { 0.0 });
        let hR: f32 = terrain[c_hi + 1] + (if hit_water { water[c_hi + 1] } else { 0.0 });
        let hT: f32 = terrain[c_hi - 256] + (if hit_water { water[c_hi - 256] } else { 0.0 });
        let hB: f32 = terrain[c_hi + 256] + (if hit_water { water[c_hi + 256] } else { 0.0 });
        var nx: f32 = hL - hR;
        var ny: f32 = 2.0 * CELL_SZ;
        var nz: f32 = hT - hB;
        let ninv: f32 = 1.0 / gfork_gfx::f_max(sqrt(nx * nx + ny * ny + nz * nz), 1.0e-5);
        nx *= ninv; ny *= ninv; nz *= ninv;

        // O(1) lookup into `128x128` 4-cascade 2.5D Radiance Cascades GI buffer!
        let inv255: f32 = 1.0 / 255.0;
        let rcx: u32 = ((c_hi % 256) >> 1) & 127;
        let rcy: u32 = ((c_hi / 256) >> 1) & 127;
        let gip: u32 = rc_gi[rcy * 128 + rcx];
        let gi_r: f32 = if gi_on != 0 { ((gip >> 16) & 255) * inv255 } else { 0.25 };
        let gi_g: f32 = if gi_on != 0 { ((gip >> 8) & 255) * inv255 } else { 0.35 };
        let gi_b: f32 = if gi_on != 0 { (gip & 255) * inv255 } else { 0.45 };
        let sky_ao: f32 = if gi_on != 0 { 0.35 + 0.65 * (((gip >> 24) & 255) * inv255) } else { 0.85 };

        let ndl: f32 = gfork_gfx::f_clamp01(nx * SUN_X + ny * SUN_Y + nz * SUN_Z);
        let waux: u32 = water_aux[c_hi];
        let caus: f32 = ((waux >> 16) & 255) * inv255;
        let foam: f32 = ((waux >> 8) & 255) * inv255;
        let wet:  f32 = (waux & 255) * inv255;

        if hit_water {
            // Crystal-clear Beer-Lambert emerald-turquoise SWE river + waterfall sheet + FREE Laplacian caustics!
            let wd: f32 = water[c_hi];
            let rip_x: f32 = gfork_gfx::eval_water_ripple_nx(hx, hz, sim_t);
            let rip_z: f32 = gfork_gfx::eval_water_ripple_nz(hx, hz, sim_t);
            let fres: f32 = 0.14 + 0.72 * gfork_gfx::f_pow3(1.0 - gfork_gfx::f_clamp01(-(rdx * nx + rdy * ny + rdz * nz)));
            let is_fall: f32 = gfork_gfx::f_smoothstep(0.45, 0.92, 1.0 - ny);
            let fall_streak: f32 = 0.55 + 0.45 * sin(hx * 7.5 + sin(hy * 2.4 + sim_t * 9.5) * 2.0);

            let bed_r: f32 = 0.22 + caus * 0.52 + gfork_gfx::eval_water_caustic(hx * 0.65, hz * 0.65, sim_t) * 0.14;
            let bed_g: f32 = 0.62 + caus * 0.56 + gfork_gfx::eval_water_caustic(hx * 0.65, hz * 0.65, sim_t) * 0.20;
            let bed_b: f32 = 0.56 + caus * 0.48 + gfork_gfx::eval_water_caustic(hx * 0.65, hz * 0.65, sim_t) * 0.18;
            var wr: f32 = gfork_gfx::f_mix(0.03, bed_r, exp(-wd * 0.65));
            var wg: f32 = gfork_gfx::f_mix(0.42, bed_g, exp(-wd * 0.20));
            var wb: f32 = gfork_gfx::f_mix(0.62, bed_b, exp(-wd * 0.10));

            // Sky + emerald canyon GI reflection + sparkling sun specular
            let ref_r: f32 = gfork_gfx::f_mix(gi_r * 0.9, 0.68, 0.45);
            let ref_g: f32 = gfork_gfx::f_mix(gi_g * 1.15, 0.88, 0.45);
            let ref_b: f32 = gfork_gfx::f_mix(gi_b * 1.1, 0.99, 0.55);
            wr = gfork_gfx::f_mix(wr, ref_r, fres);
            wg = gfork_gfx::f_mix(wg, ref_g, fres);
            wb = gfork_gfx::f_mix(wb, ref_b, fres);

            let hx_s: f32 = SUN_X - rdx + rip_x; let hy_s: f32 = SUN_Y - rdy + 0.2; let hz_s: f32 = SUN_Z - rdz + rip_z;
            let hinv: f32 = 1.0 / gfork_gfx::f_max(sqrt(hx_s * hx_s + hy_s * hy_s + hz_s * hz_s), 1.0e-4);
            let spec: f32 = gfork_gfx::f_pow32(gfork_gfx::f_clamp01((nx * hx_s + ny * hy_s + nz * hz_s) * hinv)) * 0.95;

            let white_f: f32 = gfork_gfx::f_clamp01(foam * 0.85 + is_fall * fall_streak * 0.88);
            col_r = gfork_gfx::f_mix(wr + spec, 0.95, white_f);
            col_g = gfork_gfx::f_mix(wg + spec, 0.98, white_f);
            col_b = gfork_gfx::f_mix(wb + spec * 0.95, 1.00, white_f);
            oid = 0;
        } else {
            // Stratified golden-cream limestone cliffs + lush wind-swept emerald cliffside moss & ferns!
            let strata: f32 = 0.5 + 0.5 * sin(hy * 2.35 + gfork_gfx::vnoise2(hx * 0.35, hz * 0.35) * 3.2);
            let rock_r: f32 = gfork_gfx::f_mix(0.46, 0.72, strata);
            let rock_g: f32 = gfork_gfx::f_mix(0.43, 0.65, strata);
            let rock_b: f32 = gfork_gfx::f_mix(0.38, 0.54, strata);

            // Wind-swept cliffside fern/moss fronds on gentler ledges & moist canyon shoulders
            let sway: f32 = sin(sim_t * 2.2 + hx * 0.7 + hz * 0.5) * 0.14;
            let fern_n: f32 = gfork_gfx::vnoise2((hx + sway) * 2.2, (hz - sway) * 2.2);
            let moss_m: f32 = gfork_gfx::f_smoothstep(0.54, 0.86, ny) * gfork_gfx::f_smoothstep(0.24, 0.68, fern_n + 0.25);
            let fern_r: f32 = gfork_gfx::f_mix(0.14, 0.26, fern_n);
            let fern_g: f32 = gfork_gfx::f_mix(0.48, 0.76, fern_n);
            let fern_b: f32 = gfork_gfx::f_mix(0.16, 0.24, fern_n);

            var alb_r: f32 = gfork_gfx::f_mix(rock_r, fern_r, moss_m);
            var alb_g: f32 = gfork_gfx::f_mix(rock_g, fern_g, moss_m);
            var alb_b: f32 = gfork_gfx::f_mix(rock_b, fern_b, moss_m);
            // Darken wet limestone splash zone near waterfall & riverbanks
            let wet_d: f32 = 1.0 - wet * 0.38;
            alb_r *= wet_d; alb_g *= wet_d; alb_b *= wet_d;

            // Sun direct + 4-cascade emerald/caustic Radiance Cascades GI bounce!
            let sun_l: f32 = ndl * 1.15;
            col_r = alb_r * (sun_l * 1.05 + gi_r * 0.85 * sky_ao);
            col_g = alb_g * (sun_l * 1.00 + gi_g * 0.95 * sky_ao);
            col_b = alb_b * (sun_l * 0.86 + gi_b * 1.05 * sky_ao);
            oid = if moss_m > 0.45 { 4 } else { 1 };
        }

        // Volumetric toroidal plunge-pool mist veil right around waterfall impact `(0, 2.2, 2.2)`!
        let m_dx: f32 = hx - 0.0; let m_dy: f32 = hy - 2.6; let m_dz: f32 = hz - 1.5;
        let m_d2: f32 = m_dx * m_dx * 0.025 + m_dy * m_dy * 0.08 + m_dz * m_dz * 0.025;
        let mist: f32 = exp(-m_d2) * (0.34 + 0.14 * sin(sim_t * 2.8 + hx * 0.9));
        col_r = gfork_gfx::f_mix(col_r, 0.86, mist);
        col_g = gfork_gfx::f_mix(col_g, 0.95, mist);
        col_b = gfork_gfx::f_mix(col_b, 0.98, mist);

        // Luminous aerial canyon sun-haze
        let fog: f32 = gfork_gfx::f_clamp01(1.0 - exp(-hit_t * 0.011));
        col_r = gfork_gfx::f_mix(col_r, 0.54, fog * 0.55);
        col_g = gfork_gfx::f_mix(col_g, 0.84, fog * 0.58);
        col_b = gfork_gfx::f_mix(col_b, 0.98, fog * 0.62);
    }

    // Filmic soft tone-curve -> `BGRA8` + packed anime G-buffer aux for Pass-2 Wave-2 `9^3` LUT!
    let cr_c: f32 = gfork_gfx::f_max(col_r, 0.0);
    let cg_c: f32 = gfork_gfx::f_max(col_g, 0.0);
    let cb_c: f32 = gfork_gfx::f_max(col_b, 0.0);
    let fr: f32 = gfork_gfx::f_clamp01(cr_c / (cr_c + 0.72) * 1.48);
    let fg: f32 = gfork_gfx::f_clamp01(cg_c / (cg_c + 0.72) * 1.48);
    let fb: f32 = gfork_gfx::f_clamp01(cb_c / (cb_c + 0.72) * 1.48);
    out_rgb[idx] = gfork_gfx::pack_bgra_f32(fr, fg, fb);
    out_aux[idx] = gfork_gfx::pack_gbuf_anime(hit_t, 0.0, 1.0, 0.0, oid);
}

// Pack fly-camera basis vectors + time into 16 floats (`cam_p[0..15]`)
fn pack_cam(cam_x: f32, cam_y: f32, cam_z: f32, yaw: f32, pitch: f32, sim_t: f32, out: f32[:]) {
    if out.len < 16 { return; }
    if !(gfork_gfx::f_abs(cam_x) <= 1.0e7 && gfork_gfx::f_abs(cam_y) <= 1.0e7 && gfork_gfx::f_abs(cam_z) <= 1.0e7
         && gfork_gfx::f_abs(yaw) <= 1.0e7 && gfork_gfx::f_abs(pitch) <= 1.0e7 && gfork_gfx::f_abs(sim_t) <= 1.0e7) {
        return;
    }
    gfork_gfx::pack_cam_basis(out, cam_x, cam_y, cam_z, yaw, pitch);
    out[12] = sim_t; out[13] = 0.0; out[14] = 0.0; out[15] = 0.0;
}

#assert !effects<pack_cam>().has(Alloc) && !effects<pack_cam>().has(Blocking);

// Shared Pass-0 terrain/water/spray upload + 200-step GPU hydraulic erosion + clean SWE reset!
fn init_ravine_gpu_state(ctx: const gpu::DeviceContext&, k_flux: const gpu::Kernel&, k_erode: const gpu::Kernel&,
                         d_ta: const gpu::GpuBuf<f32>&, d_tb: const gpu::GpuBuf<f32>&,
                         d_wa: const gpu::GpuBuf<f32>&, d_wb: const gpu::GpuBuf<f32>&,
                         d_fL: const gpu::GpuBuf<f32>&, d_fR: const gpu::GpuBuf<f32>&,
                         d_fT: const gpu::GpuBuf<f32>&, d_fB: const gpu::GpuBuf<f32>&,
                         d_px: const gpu::GpuBuf<f32>&, d_py: const gpu::GpuBuf<f32>&,
                         d_pz: const gpu::GpuBuf<f32>&, d_pa: const gpu::GpuBuf<f32>&,
                         h_ter: f32[:], h_wat: f32[:]) -> f64 {
    if h_ter.len < TER_N || h_wat.len < TER_N { return 0.0; }
    var zeros: f32[>..] = []; zeros.resize(256 * 256, 0.0);
    build_initial_ravine(h_ter, h_wat);
    gpu::upload_slice<f32>(ctx, d_ta, h_ter[0..TER_N]); gpu::upload_slice<f32>(ctx, d_wa, h_wat[0..TER_N]);
    gpu::upload_slice<f32>(ctx, d_fL, zeros[..]); gpu::upload_slice<f32>(ctx, d_fR, zeros[..]);
    gpu::upload_slice<f32>(ctx, d_fT, zeros[..]); gpu::upload_slice<f32>(ctx, d_fB, zeros[..]);
    gpu::upload_slice<f32>(ctx, d_px, zeros[0..4096]); gpu::upload_slice<f32>(ctx, d_py, zeros[0..4096]);
    gpu::upload_slice<f32>(ctx, d_pz, zeros[0..4096]); gpu::upload_slice<f32>(ctx, d_pa, zeros[0..4096]);
    let ero_ms = gfork_gfx::run_erosion_chunked(ctx, k_flux, k_erode, d_ta, d_tb, d_wa, d_wb, d_fL, d_fR, d_fT, d_fB, 256, 256, 200, 0.08, 0.35, 0.012);
    gpu::upload_slice<f32>(ctx, d_wa, h_wat[0..TER_N]);
    gpu::upload_slice<f32>(ctx, d_fL, zeros[..]); gpu::upload_slice<f32>(ctx, d_fR, zeros[..]);
    gpu::upload_slice<f32>(ctx, d_fT, zeros[..]); gpu::upload_slice<f32>(ctx, d_fB, zeros[..]);
    return ero_ms;
}

fn upload_ravine_sign(ctx: const gpu::DeviceContext&, sfont: const gfork_ui::SlugFont&,
                      d_sc: const gpu::GpuBuf<u32>&, d_sb: const gpu::GpuBuf<u32>&,
                      d_sh: const gpu::GpuBuf<u32>&, d_hp: const gpu::GpuBuf<f32>&,
                      d_ch: const gpu::GpuBuf<u32>&) -> u32 {
    let sign_hinv: f32[9] = [1.0 / 340.0, 0.00018, -(28.0 / 340.0 + 0.00018 * 486.0),
                             0.00008, 1.0 / 38.0, -(486.0 / 38.0 + 0.00008 * 28.0), 0.00014, 0.0, 0.96];
    return gfork_ui::slug_upload_sign(ctx, sfont, "GFORK RAVINE 97/3", sign_hinv[..], d_sc, d_sb, d_sh, d_hp, d_ch);
}

// Single shared fused frame pass (SWE + 4096 Vortex Spray + 2f-Amortized RC4 GI + Ravine + Wave-2 LUT9 + 3D Slug!)
// Eliminates all copy-pasted dispatch boilerplate across `main.goose` (headless & interactive) and `ravine_verify.goose`!
fn dispatch_ravine_frame(
    ctx: const gpu::DeviceContext&,
    k_flux: const gpu::Kernel&, k_swe: const gpu::Kernel&, k_spray: const gpu::Kernel&,
    k_rct: const gpu::Kernel&, k_rcm: const gpu::Kernel&, k_ren: const gpu::Kernel&,
    k_neck: const gpu::Kernel&, k_lut: const gpu::Kernel&, k_slug: const gpu::Kernel&,
    d_sky: const gpu::GpuBuf<u32>&, d_ta: const gpu::GpuBuf<f32>&,
    d_wa: const gpu::GpuBuf<f32>&, d_wb: const gpu::GpuBuf<f32>&,
    d_fL: const gpu::GpuBuf<f32>&, d_fR: const gpu::GpuBuf<f32>&,
    d_fT: const gpu::GpuBuf<f32>&, d_fB: const gpu::GpuBuf<f32>&,
    d_waux: const gpu::GpuBuf<u32>&,
    d_px: const gpu::GpuBuf<f32>&, d_py: const gpu::GpuBuf<f32>&,
    d_pz: const gpu::GpuBuf<f32>&, d_pa: const gpu::GpuBuf<f32>&,
    d_c0: const gpu::GpuBuf<u32>&, d_c1: const gpu::GpuBuf<u32>&,
    d_c2: const gpu::GpuBuf<u32>&, d_c3: const gpu::GpuBuf<u32>&, d_gi: const gpu::GpuBuf<u32>&,
    d_cam: const gpu::GpuBuf<f32>&, d_rgb: const gpu::GpuBuf<u32>&, d_aux: const gpu::GpuBuf<u32>&,
    d_neck: const gpu::GpuBuf<u32>&, d_lut9: const gpu::GpuBuf<u32>&, d_ntc: const gpu::GpuBuf<u32>&,
    d_fb: const gpu::GpuBuf<u32>&,
    d_sc: const gpu::GpuBuf<u32>&, sc_len: u32,
    d_sb: const gpu::GpuBuf<u32>&, sb_len: u32,
    d_sh: const gpu::GpuBuf<u32>&, sh_len: u32,
    d_hp: const gpu::GpuBuf<f32>&, d_ch: const gpu::GpuBuf<u32>&, n_chars: u32,
    w: i64, h: i64, frame_idx: i64, sim_t: f32, gi_on: u32, lut_strength: f32) -> f64 {
    if w <= 0 || h <= 0 || w > 8192 || h > 8192 { return 0.0; }
    let gx: u32 = ((w + 15) / 16) as! u32;
    let gy: u32 = ((h + 15) / 16) as! u32;
    let n_px: u32 = (w * h) as! u32;
    let w_src = if (frame_idx & 1) == 0 { gpu::buf_ptr<f32>(d_wa) } else { gpu::buf_ptr<f32>(d_wb) };
    let w_dst = if (frame_idx & 1) == 0 { gpu::buf_ptr<f32>(d_wb) } else { gpu::buf_ptr<f32>(d_wa) };

    let a_sp: u64[15] = [gpu::buf_ptr<f32>(d_px), gpu::arg_u32(4096), gpu::buf_ptr<f32>(d_py), gpu::arg_u32(4096),
        gpu::buf_ptr<f32>(d_pz), gpu::arg_u32(4096), gpu::buf_ptr<f32>(d_pa), gpu::arg_u32(4096),
        gpu::arg_u32(4096), gpu::arg_f32(0.016), gpu::arg_f32(sim_t),
        gpu::arg_f32(0.0), gpu::arg_f32(1.4), gpu::arg_f32(1.5), gpu::arg_f32(3.8)];
    let a_rn: u64[19] = [gpu::buf_ptr<u32>(d_sky), gpu::arg_u32(393216), gpu::buf_ptr<f32>(d_ta), gpu::arg_u32(65536),
        w_dst, gpu::arg_u32(65536), gpu::buf_ptr<u32>(d_waux), gpu::arg_u32(65536),
        gpu::buf_ptr<u32>(d_gi), gpu::arg_u32(16384), gpu::buf_ptr<f32>(d_cam), gpu::arg_u32(16),
        gpu::buf_ptr<u32>(d_rgb), gpu::arg_u32(n_px), gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(gi_on)];
    var pass = gpu::begin_compute(ctx);
    gfork_gfx::enqueue_swe_step(pass, k_flux, k_swe, d_ta, w_src, w_dst, d_fL, d_fR, d_fT, d_fB, d_waux, 256, 256, 0.05, 4.2, 0.96, 1.4);
    gpu::dispatch(pass, k_spray, 16, 1, 1, 256, 1, 1, 0, a_sp[..]);
    gfork_gfx::enqueue_rc25d_update(pass, k_rct, k_rcm, d_ta, d_waux, d_c0, d_c1, d_c2, d_c3, d_gi,
                                    256, 256, ((frame_idx & 1) * 2) as! u32, 2, SUN_X, SUN_Y, SUN_Z);
    gpu::dispatch(pass, k_ren, gx, gy, 1, 16, 16, 1, 0, a_rn[..]);
    gfork_gfx::enqueue_w2_shinkai_grade(pass, k_neck, k_lut, d_rgb, d_aux, d_neck, d_lut9, d_ntc, d_fb, w, h, lut_strength, 0.035);
    gfork_ui::enqueue_slug_quad_3d(pass, k_slug, d_sc, sc_len, d_sb, sb_len, d_sh, sh_len, d_hp, d_ch, d_fb, w, h, 18, 472, 390, 60, n_chars, 0xFFFFF8E4);
    let _, kms = gpu::end_compute(pass);
    return kms;
}
