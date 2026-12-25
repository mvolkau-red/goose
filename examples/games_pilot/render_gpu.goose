// SECTOR-09: THE CUBE ATRIUM — Pass-2 Cinema-Grade Moody/Gritty Portable `#gpu::kernel` (`gpu_bundle` PTX + SPIR-V)
// Uses native 1-cycle hardware GPU SFU intrinsics (`sqrt`/`sin`/`cos`/`exp`/`floor` via branch GI-01/GI-08 fix!)
// Features:
//   - ACES Filmic Tonemap + Vignette + Cold-Shadow/Warm-Highlight Grade + Fast sRGB OETF (zero acid neon!)
//   - 4 Warm Sodium-Amber Gallery Sconces + Damp Concrete Grime + Wet Oil-Slick Fresnel Puddles + Verdigris Brass
//   - TRUE 3D Parallax Banner Destruction (`BannerCrater[8]`): rockets blast jagged rebar/charred holes through banners!
//   - 6-Part Articulated Soviet-Industrial AI Bots + Grounded 12-deg Angled Sponsor Backpacks
//   - Absorptive Dark Charcoal Rocket Smoke + Ballistic Ember Sparks + Tactical Lower-Left HUD ("Hood") + Brushed-Steel RL
// (`examples/games_pilot/render_gpu.goose`)
namespace render_gpu;

import std, math, gpu;
import world;
import gsim;

const SCENE_F_LEN: i64 = 320; // 1.28 KiB uniform SSBO (core + HUD + 8 craters + weapon/fx + bots 4..5 + 6 pickups!)
const CCTV_W:      i64 = 240;
const CCTV_H:      i64 = 135;

// ---- 1-Cycle Hardware GPU SFU Math Wrappers (47A CP-161 PTX 6.0 SFU & Vulkan SPIR-V 1.3 GLSL.std.450!) ----
@z3::opaque pure fn f_abs(x: f32) -> f32 = abs(x);
@z3::opaque pure fn f_min(a: f32, b: f32) -> f32 = min(a, b);
@z3::opaque pure fn f_max(a: f32, b: f32) -> f32 = max(a, b);
@z3::opaque pure fn f_clamp(x: f32, lo: f32, hi: f32) -> f32 = clamp(x, lo, hi);
@z3::opaque pure fn f_sqrt(x: f32) -> f32 = sqrt(max(0.0, x));
@z3::opaque pure fn f_rsqrt(x: f32) -> f32 = rsqrt(max(1.0e-10, x));
@z3::opaque pure fn f_floor(x: f32) -> f32 = floor(x);
@z3::opaque pure fn f_fract(x: f32) -> f32 = fract(x);
@z3::opaque pure fn f_exp_neg(x: f32) -> f32 = exp(-max(0.0, x));
@z3::opaque pure fn f_sin(x: f32) -> f32 = sin(x);
@z3::opaque pure fn f_cos(x: f32) -> f32 = cos(x);

@z3::opaque
pure fn f_hash2(px: f32, pz: f32) -> f32 {
    let d = px * 12.9898 + pz * 78.233;
    return f_fract(f_sin(d) * 43758.5453);
}

@z3::opaque
pure fn f_noise2(px: f32, pz: f32) -> f32 {
    let ix = f_floor(px); let iz = f_floor(pz);
    let fx = px - ix;     let fz = pz - iz;
    let ux = fx * fx * (3.0 - 2.0 * fx);
    let uz = fz * fz * (3.0 - 2.0 * fz);
    let a = f_hash2(ix, iz);
    let b = f_hash2(ix + 1.0, iz);
    let c = f_hash2(ix, iz + 1.0);
    let d = f_hash2(ix + 1.0, iz + 1.0);
    return (a + (b - a) * ux) + ((c + (d - c) * ux) - (a + (b - a) * ux)) * uz;
}

// 3-octave architectural FBM for realistic cast concrete, stone grain, & brushed metal micro-detail!
@z3::opaque
pure fn f_fbm2(px: f32, pz: f32) -> f32 {
    return f_noise2(px, pz) * 0.56
         + f_noise2(px * 2.13 + 7.1, pz * 2.13 - 3.7) * 0.29
         + f_noise2(px * 4.57 - 2.3, pz * 4.57 + 5.9) * 0.15;
}

// Analytic rotated "Atomic Heart 2: The Cube" + Dual Kinetic Chrome Rings SDF!
@z3::opaque
pure fn sdf_atomic_cube(px: f32, py: f32, pz: f32, c_ang: f32, r_ang: f32) -> f32 {
    let lx = px - 32.0; let ly = py - 16.5; let lz = pz - 32.0;
    let cy = f_cos(c_ang); let sy = f_sin(c_ang);
    let rx = lx * cy - lz * sy;
    let rz = lx * sy + lz * cy;
    let ct: f32 = 0.9689; let st: f32 = 0.2474;
    let ry = ly * ct - rz * st;
    let rz2 = ly * st + rz * ct;
    let bx = f_abs(rx) - 3.3; let by = f_abs(ry) - 3.3; let bz = f_abs(rz2) - 3.3;
    let ox = f_max(bx, 0.0); let oy = f_max(by, 0.0); let oz = f_max(bz, 0.0);
    let out_d = f_sqrt(ox * ox + oy * oy + oz * oz);
    let in_d = f_min(f_max(bx, f_max(by, bz)), 0.0);
    let d_cube = out_d + in_d - 0.18;
    let slot_x = f_max(f_abs(ry) - 1.1, f_abs(rz2) - 1.1);
    let slot_z = f_max(f_abs(rx) - 1.1, f_abs(ry) - 1.1);
    let d_carved = f_max(d_cube, -f_min(slot_x, slot_z));
    let d_core = f_sqrt(lx * lx + ly * ly + lz * lz) - 2.55;
    let d_monolith = f_min(d_carved, d_core);

    let cr1 = f_cos(r_ang); let sr1 = f_sin(r_ang);
    let k1x = lx * cr1 - lz * sr1; let k1z = lx * sr1 + lz * cr1;
    let k1y = ly * 0.866 - k1z * 0.5; let k1z2 = ly * 0.5 + k1z * 0.866;
    let q1 = f_sqrt(k1x * k1x + k1z2 * k1z2) - 6.6;
    let d_ring1 = f_sqrt(q1 * q1 + k1y * k1y) - 0.36;

    let cr2 = f_cos(-r_ang * 0.72); let sr2 = f_sin(-r_ang * 0.72);
    let k2x = lx * cr2 - lz * sr2; let k2z = lx * sr2 + lz * cr2;
    let k2y = ly * 0.80 + k2x * 0.60; let k2x2 = -ly * 0.60 + k2x * 0.80;
    let q2 = f_sqrt(k2x2 * k2x2 + k2z * k2z) - 8.4;
    let d_ring2 = f_sqrt(q2 * q2 + k2y * k2y) - 0.28;

    return f_min(d_monolith, f_min(d_ring1, d_ring2));
}

// Narkowicz 2015 ACES Filmic Curve + Fast sRGB OETF + Vignette + Cold-Shadow Split Grade!
@z3::opaque
pure fn aces_film(x: f32) -> f32 {
    let xc = f_max(0.0, x);
    return f_clamp((xc * (2.51 * xc + 0.03)) / (xc * (2.43 * xc + 0.59) + 0.14), 0.0, 1.0);
}

@z3::opaque
pure fn lin_to_srgb(x: f32) -> f32 {
    let s = f_sqrt(f_clamp(x, 0.0, 1.0));
    return f_clamp(s * (1.138 - 0.138 * s), 0.0, 1.0);
}

@z3::opaque
pure fn pack_rgb_cinematic(r_in: f32, g_in: f32, b_in: f32, u_scr: f32, v_scr: f32, is_cctv: bool) -> u32 {
    var r = r_in; var g = g_in; var b = b_in;
    if !is_cctv {
        let vx = (u_scr - 0.5) * 1.65;
        let vy = (v_scr - 0.5) * 1.15;
        let vig = 1.0 - f_clamp((vx * vx + vy * vy) * 0.34, 0.0, 0.30);
        r *= vig * 1.08; g *= vig * 1.08; b *= vig * 1.08;
    }
    var tr = aces_film(r); var tg = aces_film(g); var tb = aces_film(b);
    let luma = 0.299 * tr + 0.587 * tg + 0.114 * tb;
    let sh = (1.0 - luma) * (1.0 - luma);
    tr = lin_to_srgb(tr + sh * 0.005);
    tg = lin_to_srgb(tg + sh * 0.009);
    tb = lin_to_srgb(tb + sh * 0.015);
    let ir: u32 = (tr * 255.0) as! u32;
    let ig: u32 = (tg * 255.0) as! u32;
    let ib: u32 = (tb * 255.0) as! u32;
    return 0xFF000000 | (ir << 16) | (ig << 8) | ib;
}

// Weathered, moody, non-acid industrial backlit placeholder panels:
//   - Static billboards (`surf_id 0..3`): patinated slate-teal backlit enamel (`#2C5960`) w/ subtle louvers
//   - Bot-back armor plates (`surf_id >= 5`): grounded Soviet oxblood-plum enamel (`#6E323D`) w/ brushed grain
@z3::opaque
pure fn placeholder_ad_r(u: f32, v: f32, surf_id: u32, time_s: f32) -> f32 {
    let grime = f_noise2(u * 10.0 + surf_id, v * 6.0) * 0.018;
    let t_off: f32 = if surf_id == 3 { time_s * 0.35 } else { 0.0 };
    let louver: f32 = if f_fract(v * 20.0 + t_off) < 0.14 { -0.012 } else { 0.0 };
    let base: f32 = if surf_id >= 5 { 0.24 } else { 0.042 };
    return f_max(0.01, base + grime + louver);
}

@z3::opaque
pure fn placeholder_ad_g(u: f32, v: f32, surf_id: u32, time_s: f32) -> f32 {
    let grime = f_noise2(u * 10.0 + surf_id, v * 6.0) * 0.022;
    let t_off: f32 = if surf_id == 3 { time_s * 0.35 } else { 0.0 };
    let louver: f32 = if f_fract(v * 20.0 + t_off) < 0.14 { -0.015 } else { 0.0 };
    let base: f32 = if surf_id >= 5 { 0.052 } else { 0.145 };
    return f_max(0.01, base + grime + louver);
}

@z3::opaque
pure fn placeholder_ad_b(u: f32, v: f32, surf_id: u32, time_s: f32) -> f32 {
    let grime = f_noise2(u * 10.0 + surf_id, v * 6.0) * 0.024;
    let gu = f_fract(u * 10.0);
    let seam: f32 = if gu < 0.04 { -0.014 } else { 0.0 };
    let base: f32 = if surf_id >= 5 { 0.105 } else { 0.165 };
    return f_max(0.01, base + grime + seam);
}

// Helper for analytic sphere hit inside articulated bot geometry (`t_hit`, or `1e9` on miss)
@z3::opaque
pure fn hit_sphere_t(rox: f32, roy: f32, roz: f32, rdx: f32, rdy: f32, rdz: f32,
                     cx: f32, cy: f32, cz: f32, r2: f32) -> f32 {
    let ox = rox - cx; let oy = roy - cy; let oz = roz - cz;
    let b = ox * rdx + oy * rdy + oz * rdz;
    let c = ox * ox + oy * oy + oz * oz - r2;
    let d = b * b - c;
    if d <= 0.0 { return 1.0e9; }
    let t = -b - f_sqrt(d);
    return if t > 0.08 { t } else { 1.0e9 };
}

// ============================================================================
// Portable Dual-Pass `#gpu::kernel` (`gpu_bundle` -> CUDA PTX 6.0 + Vulkan SPIR-V 1.3!)
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_render_arena(w: u32, h: u32,
                  macro_grid: const u32[:], bricks: const u32[:],
                  scene_f: const f32[:], cctv_in: const u32[:],
                  fb_out: distinct u32[:], gbuf_out: distinct u32[:]) {
    let x = gpu::gid_x();
    let y = gpu::gid_y();
    if x >= w || y >= h { return; }
    let pidx = y * w + x;
    if scene_f.len < 320 || macro_grid.len < 2048 || bricks.len < 16384 { return; }

    let cam_x = scene_f[0];  let cam_y = scene_f[1];  let cam_z = scene_f[2];
    let fwd_x = scene_f[3];  let fwd_y = scene_f[4];  let fwd_z = scene_f[5];
    let rgt_x = scene_f[6];  let rgt_y = scene_f[7];  let rgt_z = scene_f[8];
    let up_x  = scene_f[9];  let up_y  = scene_f[10]; let up_z  = scene_f[11];
    let fov_s = scene_f[12]; let time_s = scene_f[13];
    let c_ang = scene_f[14]; let r_ang = scene_f[15];
    let is_cctv = scene_f[16] > 0.5;
    let cctv_w_f = scene_f[17];
    let cctv_h_f = scene_f[18];
    let p_flash  = scene_f[19];
    let bob_x    = scene_f[20];
    let bob_y    = scene_f[21];
    let recoil   = scene_f[22];
    let p_hp     = scene_f[23];
    let p_armor  = scene_f[94];
    let p_ammo   = scene_f[95];
    let p_reload = scene_f[198];
    let n_bcraters = scene_f[199];
    let p_hurt   = scene_f[248];
    let p_hitc   = scene_f[249];
    let w_drum   = scene_f[250];
    let w_heat   = scene_f[251];
    let w_rel_a  = scene_f[252];
    let w_sway_y = scene_f[253];
    let n_bots_i: i32 = f_clamp(scene_f[254], 0.0, 6.0) as! i32;
    let p_clip_i: i32 = f_clamp(scene_f[255], 0.0, 4.0) as! i32;
    let show_pickups = scene_f[300] > 0.5;

    let wf = w as f32; let hf = h as f32;
    let aspect = wf / f_max(1.0, hf);
    let u_scr = (x + 0.5) / f_max(1.0, wf);
    let v_scr = (y + 0.5) / f_max(1.0, hf);
    let ndc_x = (u_scr * 2.0 - 1.0) * aspect * fov_s;
    let ndc_y = (1.0 - v_scr * 2.0) * fov_s;

    var rox = cam_x; var roy = cam_y; var roz = cam_z;
    var rdx = fwd_x + rgt_x * ndc_x + up_x * ndc_y;
    var rdy = fwd_y + rgt_y * ndc_x + up_y * ndc_y;
    var rdz = fwd_z + rgt_z * ndc_x + up_z * ndc_y;
    let irlen = f_rsqrt(rdx * rdx + rdy * rdy + rdz * rdz);
    rdx *= irlen; rdy *= irlen; rdz *= irlen;

    var acc_r: f32 = 0.0; var acc_g: f32 = 0.0; var acc_b: f32 = 0.0;
    var thru: f32 = 1.0;
    var from_mirror: i32 = 0;
    var primary_surf: u32 = 0; // 0=none, 1..4=static ads, 5=CCTV, 6..9=bot backs!
    var primary_fg: u32 = 0;
    var primary_u: f32 = 0.0;
    var primary_v: f32 = 0.0;
    var primary_t: f32 = 80.0;

    let max_bounces: i32 = if is_cctv { 1 } else { 2 };
    for bounce in 0..max_bounces {
        var best_t: f32 = 85.0;
        // hit_kind: 0=sky, 1=voxel, 2=cube/ring, 3=quad, 4=bot_body, 5=bot_back_ad, 6=rocket, 7=banner_char/rebar/frame
        var hit_kind: i32 = 0;
        var hit_mat: u32 = 0;
        var hit_nx: f32 = 0.0; var hit_ny: f32 = 1.0; var hit_nz: f32 = 0.0;
        var hit_u: f32 = 0.0;  var hit_v: f32 = 0.0;
        var hit_id: u32 = 0;
        var hit_extra: f32 = 0.0; // scorch/ember/sub-part intensity

        // ---- 1. 2-Level Brickmap Voxel DDA (`64x32x64`) ----
        let inv_dx: f32 = if f_abs(rdx) > 1.0e-5 { 1.0 / rdx } else if rdx >= 0.0 { 1.0e5 } else { -1.0e5 };
        let inv_dy: f32 = if f_abs(rdy) > 1.0e-5 { 1.0 / rdy } else if rdy >= 0.0 { 1.0e5 } else { -1.0e5 };
        let inv_dz: f32 = if f_abs(rdz) > 1.0e-5 { 1.0 / rdz } else if rdz >= 0.0 { 1.0e5 } else { -1.0e5 };
        var vx: i32 = f_floor(rox) as! i32;
        var vy: i32 = f_floor(roy) as! i32;
        var vz: i32 = f_floor(roz) as! i32;
        let step_x: i32 = if rdx >= 0.0 { 1 } else { -1 };
        let step_y: i32 = if rdy >= 0.0 { 1 } else { -1 };
        let step_z: i32 = if rdz >= 0.0 { 1 } else { -1 };
        let nbx: f32 = if rdx >= 0.0 { vx + 1 } else { vx };
        let nby: f32 = if rdy >= 0.0 { vy + 1 } else { vy };
        let nbz: f32 = if rdz >= 0.0 { vz + 1 } else { vz };
        var tmx = (nbx - rox) * inv_dx;
        var tmy = (nby - roy) * inv_dy;
        var tmz = (nbz - roz) * inv_dz;
        let tdx = f_abs(inv_dx);
        let tdy = f_abs(inv_dy);
        let tdz = f_abs(inv_dz);
        var last_ax: i32 = 1;
        var t_cur: f32 = 0.0;

        for _ in 0..92 {
            if vx < 0 || vx >= 64 || vy < 0 || vy >= 32 || vz < 0 || vz >= 64 { break; }
            let mx: u32 = (vx as! u32) >> 2;
            let my: u32 = (vy as! u32) >> 2;
            let mz: u32 = (vz as! u32) >> 2;
            let midx: u32 = (my * 16 + mz) * 16 + mx;
            var entry: u32 = 0;
            if midx < macro_grid.len { entry = macro_grid[midx]; }
            if entry != 0 {
                let lx: u32 = (vx as! u32) & 3;
                let ly: u32 = (vy as! u32) & 3;
                let lz: u32 = (vz as! u32) & 3;
                let lv: u32 = (ly << 4) | (lz << 2) | lx;
                let wi: u32 = (entry - 1) * 16 + (lv >> 2);
                var mat: u32 = 0;
                if wi < bricks.len { mat = (bricks[wi] >> ((lv & 3) << 3)) & 255; }
                if mat != 0 {
                    best_t = t_cur;
                    hit_kind = 1;
                    hit_mat = mat;
                    hit_nx = if last_ax == 0 { -step_x } else { 0.0 };
                    hit_ny = if last_ax == 1 { -step_y } else { 0.0 };
                    hit_nz = if last_ax == 2 { -step_z } else { 0.0 };
                    break;
                }
            }
            if tmx <= tmy && tmx <= tmz {
                t_cur = tmx; tmx += tdx; vx += step_x; last_ax = 0;
            } else if tmy <= tmz {
                t_cur = tmy; tmy += tdy; vy += step_y; last_ax = 1;
            } else {
                t_cur = tmz; tmz += tdz; vz += step_z; last_ax = 2;
            }
            if t_cur >= best_t { break; }
        }

        // ---- 2. Analytic SDF "Atomic Cube" + Dual Kinetic Chrome Rings ----
        let ocx = rox - 32.0; let ocy = roy - 16.5; let ocz = roz - 32.0;
        let b_sp = ocx * rdx + ocy * rdy + ocz * rdz;
        let c_sp = ocx * ocx + ocy * ocy + ocz * ocz - 92.16;
        let disc_sp = b_sp * b_sp - c_sp;
        if disc_sp > 0.0 {
            let sdisc = f_sqrt(disc_sp);
            var t_sdf = f_max(0.1, -b_sp - sdisc);
            let t_end = f_min(best_t, -b_sp + sdisc);
            if t_sdf < t_end {
                for _ in 0..24 {
                    let px = rox + rdx * t_sdf;
                    let py = roy + rdy * t_sdf;
                    let pz = roz + rdz * t_sdf;
                    let d = sdf_atomic_cube(px, py, pz, c_ang, r_ang);
                    if d < 0.035 {
                        best_t = t_sdf;
                        hit_kind = 2;
                        let e: f32 = 0.03;
                        let gx = sdf_atomic_cube(px + e, py, pz, c_ang, r_ang) - sdf_atomic_cube(px - e, py, pz, c_ang, r_ang);
                        let gy = sdf_atomic_cube(px, py + e, pz, c_ang, r_ang) - sdf_atomic_cube(px, py - e, pz, c_ang, r_ang);
                        let gz = sdf_atomic_cube(px, py, pz + e, c_ang, r_ang) - sdf_atomic_cube(px, py, pz - e, c_ang, r_ang);
                        let gl = f_rsqrt(gx * gx + gy * gy + gz * gz);
                        hit_nx = gx * gl; hit_ny = gy * gl; hit_nz = gz * gl;
                        let r_ctr = f_sqrt((px - 32.0) * (px - 32.0) + (py - 16.5) * (py - 16.5) + (pz - 32.0) * (pz - 32.0));
                        hit_mat = if r_ctr < 2.85 { 20 } else if r_ctr > 5.8 { 22 } else { 21 };
                        break;
                    }
                    t_sdf += f_max(0.05, d);
                    if t_sdf >= t_end { break; }
                }
            }
        }

        // ---- 3. Five Static Quads WITH REAL 3D PARALLAX BANNER DESTRUCTION & BOLTED STEEL FRAMES! ----
        for qi in 0..5 {
            let qb: u32 = 24 + (qi as! u32) * 14;
            if qb + 13 < scene_f.len {
                let qcx = scene_f[qb + 0]; let qcy = scene_f[qb + 1]; let qcz = scene_f[qb + 2];
                let qux = scene_f[qb + 3]; let quy = scene_f[qb + 4]; let quz = scene_f[qb + 5];
                let qvx = scene_f[qb + 6]; let qvy = scene_f[qb + 7]; let qvz = scene_f[qb + 8];
                let qnx = scene_f[qb + 9]; let qny = scene_f[qb + 10]; let qnz = scene_f[qb + 11];
                let qhw = scene_f[qb + 12]; let qhh = scene_f[qb + 13];
                let denom = rdx * qnx + rdy * qny + rdz * qnz;
                if denom < -1.0e-4 {
                    let tq = ((qcx - rox) * qnx + (qcy - roy) * qny + (qcz - roz) * qnz) / denom;
                    if tq > 0.1 && tq < best_t {
                        let hx = rox + rdx * tq - qcx;
                        let hy = roy + rdy * tq - qcy;
                        let hz = roz + rdz * tq - qcz;
                        let lu = hx * qux + hy * quy + hz * quz;
                        let lv = hx * qvx + hy * qvy + hz * qvz;
                        let alu = f_abs(lu); let alv = f_abs(lv);
                        if alu <= qhw && alv <= qhh {
                            // Evaluate jagged rocket blast holes on ad billboards (`qi in 0..4`)!
                            var min_nd: f32 = 9.0;
                            var best_ember: f32 = 0.0;
                            var b_dx: f32 = 0.0; var b_dy: f32 = 0.0;
                            if qi < 4 && n_bcraters > 0.5 {
                                for ci in 0..8 {
                                    let cb: u32 = 200 + (ci as! u32) * 6;
                                    if cb + 5 < scene_f.len {
                                        let cq = scene_f[cb + 0];
                                        let qf: f32 = qi;
                                        if f_abs(cq - qf) < 0.25 {
                                            let cdx = lu - scene_f[cb + 1];
                                            let cdy = lv - scene_f[cb + 2];
                                            let crad = scene_f[cb + 3];
                                            let cemb = scene_f[cb + 4];
                                            let csd  = scene_f[cb + 5];
                                            let jag = (f_noise2(lu * 2.4 + csd, lv * 2.4 - csd) - 0.5) * 0.48
                                                    + (f_noise2(lu * 6.8 + csd, lv * 6.8) - 0.5) * 0.20;
                                            let nd = f_sqrt(cdx * cdx + cdy * cdy) / f_max(0.28, crad + jag);
                                            if nd < min_nd {
                                                min_nd = nd; best_ember = cemb; b_dx = cdx; b_dy = cdy;
                                            }
                                        }
                                    }
                                }
                            }
                            let is_frame = (qi < 4) && (alu > qhw - 0.22 || alv > qhh - 0.22);
                            if min_nd < 0.80 {
                                // Zone A: Punched-through hole! Test bent steel rebar grid; else reject hit for 3D concrete parallax!
                                let wu = f_abs(f_fract((lu + b_dx * 0.18) * 2.1) - 0.5);
                                let wv = f_abs(f_fract((lv + b_dy * 0.18) * 2.1) - 0.5);
                                if wu < 0.055 || wv < 0.055 {
                                    best_t = tq; hit_kind = 7; hit_mat = 1; // Bent charred steel rebar!
                                    hit_nx = qnx; hit_ny = qny; hit_nz = qnz;
                                    hit_extra = best_ember;
                                }
                            } else if min_nd < 1.12 {
                                // Zone B: Glowing molten ember edge (0.80..0.91) + blackened delaminated soot (0.91..1.12)
                                best_t = tq; hit_kind = 7;
                                hit_mat = if min_nd < 0.91 { 2 } else { 3 };
                                hit_nx = qnx; hit_ny = qny; hit_nz = qnz;
                                hit_extra = best_ember;
                            } else if is_frame {
                                // Bolted dark gunmetal industrial bezel around banner (`fg = 1`, excluded from P3!)
                                best_t = tq; hit_kind = 7; hit_mat = 0;
                                hit_nx = qnx; hit_ny = qny; hit_nz = qnz;
                                hit_u = lu; hit_v = lv;
                            } else {
                                // Zone C: Intact ad banner or Live CCTV Jumbotron (with outer scorch feather 1.12..1.35)
                                best_t = tq; hit_kind = 3; hit_id = qi as! u32;
                                hit_nx = qnx; hit_ny = qny; hit_nz = qnz;
                                hit_u = (lu / f_max(0.1, qhw)) * 0.5 + 0.5;
                                hit_v = 0.5 - (lv / f_max(0.1, qhh)) * 0.5;
                                hit_extra = f_clamp((min_nd - 1.12) / 0.25, 0.0, 1.0); // 0=scorched rim, 1=clean
                            }
                        }
                    }
                }
            }
        }

        // ---- 4. Up to 6 Articulated Soviet-Industrial AI Bots + Tilted Riveted Sponsor Backpacks! ----
        for bi in 0..6 {
            if bi >= n_bots_i { break; }
            let bb: u32 = if bi < 4 { 96 + (bi as! u32) * 10 } else { 256 + ((bi - 4) as! u32) * 10 };
            if bb + 9 < scene_f.len && scene_f[bb + 5] > 0.5 {
                let bx = scene_f[bb + 0]; let by = scene_f[bb + 1]; let bz = scene_f[bb + 2];
                let bfx = scene_f[bb + 3]; let bfz = scene_f[bb + 4];
                let brx = bfz; let brz = -bfx; // unit right
                let b_bob = scene_f[bb + 8];
                let b_rec = scene_f[bb + 9];
                // Bounding sphere `r = 1.48m` around `(bx, by + 0.96, bz)`
                let ox = rox - bx; let oy = roy - (by + 0.96); let oz = roz - bz;
                let bs = ox * rdx + oy * rdy + oz * rdz;
                let cs = ox * ox + oy * oy + oz * oz - 2.19;
                if bs * bs - cs > 0.0 {
                    // 4a. Twin Striding Piston Legs (`y: 0..0.74m`)
                    let stride = f_sin(b_bob) * 0.20;
                    let a_cyl = rdx * rdx + rdz * rdz;
                    if a_cyl > 1.0e-5 {
                        for li in 0..2 {
                            let sgn: f32 = if li == 0 { -1.0 } else { 1.0 };
                            let lx_c = bx + brx * (sgn * 0.17) + bfx * (sgn * stride);
                            let lz_c = bz + brz * (sgn * 0.17) + bfz * (sgn * stride);
                            let lox = rox - lx_c; let loz = roz - lz_c;
                            let bc = lox * rdx + loz * rdz;
                            let cc = lox * lox + loz * loz - 0.0144; // r = 0.12m
                            let dc = bc * bc - a_cyl * cc;
                            if dc > 0.0 {
                                let tc = (-bc - f_sqrt(dc)) / a_cyl;
                                if tc > 0.1 && tc < best_t {
                                    let hy = roy + rdy * tc - by;
                                    if hy >= 0.0 && hy <= 0.76 {
                                        best_t = tc; hit_kind = 4; hit_id = bi as! u32;
                                        hit_mat = if hy > 0.34 && hy < 0.44 { 42 } else { 40 }; // brass knee ring
                                        let nx = rox + rdx * tc - lx_c; let nz = roz + rdz * tc - lz_c;
                                        let nl = f_rsqrt(nx * nx + nz * nz);
                                        hit_nx = nx * nl; hit_ny = 0.05; hit_nz = nz * nl;
                                    }
                                }
                            }
                        }
                        // 4b. Armored Chest Chassis (`r = 0.34m`, `y: 0.72..1.44m`)
                        let b_ch = ox * rdx + oz * rdz;
                        let c_ch = ox * ox + oz * oz - 0.1156;
                        let d_ch = b_ch * b_ch - a_cyl * c_ch;
                        if d_ch > 0.0 {
                            let tc = (-b_ch - f_sqrt(d_ch)) / a_cyl;
                            if tc > 0.1 && tc < best_t {
                                let hy = roy + rdy * tc - by;
                                if hy >= 0.72 && hy <= 1.44 {
                                    best_t = tc; hit_kind = 4; hit_id = bi as! u32;
                                    let nx = rox + rdx * tc - bx; let nz = roz + rdz * tc - bz;
                                    let nl = f_rsqrt(nx * nx + nz * nz);
                                    hit_nx = nx * nl; hit_ny = 0.1; hit_nz = nz * nl;
                                    let front_dot = hit_nx * bfx + hit_nz * bfz;
                                    hit_mat = if front_dot > 0.65 && hy > 1.08 && hy < 1.22 { 43 } else { 40 }; // amber chest slit
                                }
                            }
                        }
                    }
                    // 4c. Twin Brass Shoulder Pauldron Domes + Titanium Head w/ Narrow Amber Visor + Rocket Pod!
                    let t_pl = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, bx - brx * 0.36, by + 1.30, bz - brz * 0.36, 0.040);
                    if t_pl < best_t {
                        best_t = t_pl; hit_kind = 4; hit_id = bi as! u32; hit_mat = 42;
                        let nx = rox + rdx * t_pl - (bx - brx * 0.36); let ny = roy + rdy * t_pl - (by + 1.30); let nz = roz + rdz * t_pl - (bz - brz * 0.36);
                        let nl = f_rsqrt(nx * nx + ny * ny + nz * nz);
                        hit_nx = nx * nl; hit_ny = ny * nl; hit_nz = nz * nl;
                    }
                    let t_pr = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, bx + brx * 0.36, by + 1.30, bz + brz * 0.36, 0.040);
                    if t_pr < best_t {
                        best_t = t_pr; hit_kind = 4; hit_id = bi as! u32; hit_mat = 42;
                        let nx = rox + rdx * t_pr - (bx + brx * 0.36); let ny = roy + rdy * t_pr - (by + 1.30); let nz = roz + rdz * t_pr - (bz + brz * 0.36);
                        let nl = f_rsqrt(nx * nx + ny * ny + nz * nz);
                        hit_nx = nx * nl; hit_ny = ny * nl; hit_nz = nz * nl;
                    }
                    // Right shoulder rocket pod muzzle sphere
                    let pod_x = bx + brx * 0.42 + bfx * (0.28 - b_rec * 0.14);
                    let pod_z = bz + brz * 0.42 + bfz * (0.28 - b_rec * 0.14);
                    let t_pod = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, pod_x, by + 1.36, pod_z, 0.0225);
                    if t_pod < best_t {
                        best_t = t_pod; hit_kind = 4; hit_id = bi as! u32; hit_mat = if b_rec > 0.3 { 43 } else { 40 };
                        hit_nx = bfx; hit_ny = 0.2; hit_nz = bfz;
                    }
                    // Titanium dome head (`r = 0.22m` at `y = 1.62m`) w/ narrow recessed amber visor
                    let hcx = bx + bfx * 0.04; let hcy = by + 1.62; let hcz = bz + bfz * 0.04;
                    let t_hd = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, hcx, hcy, hcz, 0.0484);
                    if t_hd < best_t {
                        best_t = t_hd; hit_kind = 4; hit_id = bi as! u32;
                        let nx = rox + rdx * t_hd - hcx; let ny = roy + rdy * t_hd - hcy; let nz = roz + rdz * t_hd - hcz;
                        let nl = f_rsqrt(nx * nx + ny * ny + nz * nz);
                        hit_nx = nx * nl; hit_ny = ny * nl; hit_nz = nz * nl;
                        let vdot = hit_nx * bfx + hit_nz * bfz;
                        hit_mat = if vdot > 0.58 && hit_ny > -0.18 && hit_ny < 0.22 { 43 } else { 41 };
                    }
                    // 4d. GROUNDED 12-DEG ANGLED DORSAL SPONSOR BACKPACK PLATE (`0.84m x 0.58m`)
                    let pnx = -bfx * 0.978; let pny: f32 = 0.208; let pnz = -bfz * 0.978;
                    let pvx =  bfx * 0.208; let pvy: f32 = 0.978; let pvz =  bfz * 0.208;
                    let pcx = bx - bfx * 0.38; let pcy = by + 1.18; let pcz = bz - bfz * 0.38;
                    let pden = rdx * pnx + rdy * pny + rdz * pnz;
                    if f_abs(pden) > 1.0e-4 {
                        let tp = ((pcx - rox) * pnx + (pcy - roy) * pny + (pcz - roz) * pnz) / pden;
                        if tp > 0.1 && tp < best_t {
                            let hx = rox + rdx * tp - pcx;
                            let hy = roy + rdy * tp - pcy;
                            let hz = roz + rdz * tp - pcz;
                            let lu = hx * brx + hz * brz;
                            let lv = hx * pvx + hy * pvy + hz * pvz;
                            let alu = f_abs(lu); let alv = f_abs(lv);
                            if alu <= 0.44 && alv <= 0.30 {
                                best_t = tp;
                                hit_nx = select(pden < 0.0, pnx, -pnx);
                                hit_ny = select(pden < 0.0, pny, -pny);
                                hit_nz = select(pden < 0.0, pnz, -pnz);
                                if alu > 0.39 || alv > 0.25 {
                                    // Riveted dark gunmetal armor bezel (`fg = 1`, NOT ad surface!)
                                    hit_kind = 4; hit_id = bi as! u32; hit_mat = 40;
                                } else {
                                    hit_kind = 5; hit_id = bi as! u32;
                                    hit_u = (lu / 0.39) * 0.5 + 0.5;
                                    hit_v = 0.5 - (lv / 0.25) * 0.5;
                                }
                            }
                        }
                    }
                }
            }
        }

        // ---- 5. Active Flying Rockets (all 10!) + Physical 3D Pickups (Medkit / Armor / Rocket Ammo)! ----
        for ri in 0..10 {
            let rb: u32 = if ri < 8 { 136 + (ri as! u32) * 4 } else { 301 + ((ri - 8) as! u32) * 4 };
            if rb + 3 < scene_f.len && scene_f[rb + 3] > 0.5 {
                let tr = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, scene_f[rb + 0], scene_f[rb + 1], scene_f[rb + 2], 0.075);
                if tr < best_t { best_t = tr; hit_kind = 6; hit_id = ri as! u32; }
            }
        }
        if show_pickups && bounce == 0 {
            for pk in 0..6 {
                let pb: u32 = 276 + (pk as! u32) * 4;
                if pb + 3 < scene_f.len && scene_f[pb + 3] > 0.5 {
                    let pkind: u32 = scene_f[pb + 3] as! u32;
                    let py_b = scene_f[pb + 1] + f_sin(time_s * 2.4 + pk * 1.3) * 0.10;
                    let tp = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, scene_f[pb + 0], py_b, scene_f[pb + 2], 0.14);
                    if tp < best_t {
                        best_t = tp; hit_kind = 8; hit_mat = pkind;
                        let nx = rox + rdx * tp - scene_f[pb + 0];
                        let ny = roy + rdy * tp - py_b;
                        let nz = roz + rdz * tp - scene_f[pb + 2];
                        let nl = f_rsqrt(nx * nx + ny * ny + nz * nz);
                        hit_nx = nx * nl; hit_ny = ny * nl; hit_nz = nz * nl;
                    }
                }
            }
        }

        // ---- 6. Cinema-Grade Shading: Shadows + Core + 4 Warm Sodium Sconces + Oily Grime! ----
        let hx = rox + rdx * best_t;
        let hy = roy + rdy * best_t;
        let hz = roz + rdz * best_t;

        // 10-step voxel shadow ray toward central molten reactor core `(32, 16.5, 32)`
        var shadow: f32 = 1.0;
        if bounce == 0 && (hit_kind == 1 || hit_kind == 4 || hit_kind == 7) {
            let ldx = 32.0 - hx; let ldy = 16.5 - hy; let ldz = 32.0 - hz;
            let ldist = f_sqrt(ldx * ldx + ldy * ldy + ldz * ldz);
            let ild = 1.0 / f_max(0.1, ldist);
            let sdx = ldx * ild; let sdy = ldy * ild; let sdz = ldz * ild;
            let st_step = f_min(ldist * 0.085, 2.2);
            for si in 1..10 {
                let st = si * st_step + 0.35;
                if st >= ldist - 4.0 { break; }
                let sx: i32 = f_floor(hx + sdx * st) as! i32;
                let sy: i32 = f_floor(hy + sdy * st) as! i32;
                let sz: i32 = f_floor(hz + sdz * st) as! i32;
                if sx >= 0 && sx < 64 && sy >= 0 && sy < 32 && sz >= 0 && sz < 64 {
                    let midx: u32 = (((sy as! u32) >> 2) * 16 + ((sz as! u32) >> 2)) * 16 + ((sx as! u32) >> 2);
                    var ent: u32 = 0;
                    if midx < macro_grid.len { ent = macro_grid[midx]; }
                    if ent != 0 {
                        let lv: u32 = (((sy as! u32) & 3) << 4) | (((sz as! u32) & 3) << 2) | ((sx as! u32) & 3);
                        let wi: u32 = (ent - 1) * 16 + (lv >> 2);
                        if wi < bricks.len && ((bricks[wi] >> ((lv & 3) << 3)) & 255) != 0 {
                            shadow = 0.24;
                            break;
                        }
                    }
                }
            }
        }

        // 4-Tap Voxel Contact Ambient Occlusion (`AO` in wall-floor corners, pillars, & stair risers!)
        var ao: f32 = 1.0;
        if bounce == 0 && hit_kind == 1 {
            let ax = hx + hit_nx * 0.18;
            let ay = hy + hit_ny * 0.18;
            let az = hz + hit_nz * 0.18;
            let o1x: f32 = if f_abs(hit_nx) < 0.5 { 0.42 } else { 0.0 };
            let o1y: f32 = if f_abs(hit_nx) >= 0.5 { 0.42 } else { 0.0 };
            let o2z: f32 = if f_abs(hit_nz) < 0.5 { 0.42 } else { 0.0 };
            let o2y: f32 = if f_abs(hit_nz) >= 0.5 { 0.42 } else { 0.0 };
            var occ_n: f32 = 0.0;
            for ai_k in 0..4 {
                let s1: f32 = if ai_k == 0 { 1.0 } else if ai_k == 1 { -1.0 } else { 0.0 };
                let s2: f32 = if ai_k == 2 { 1.0 } else if ai_k == 3 { -1.0 } else { 0.0 };
                let qx: i32 = f_floor(ax + o1x * s1) as! i32;
                let qy: i32 = f_floor(ay + o1y * s1 + o2y * s2) as! i32;
                let qz: i32 = f_floor(az + o2z * s2) as! i32;
                if qx >= 0 && qx < 64 && qy >= 0 && qy < 32 && qz >= 0 && qz < 64 {
                    let mi: u32 = (((qy as! u32) >> 2) * 16 + ((qz as! u32) >> 2)) * 16 + ((qx as! u32) >> 2);
                    var ent_a: u32 = 0;
                    if mi < macro_grid.len { ent_a = macro_grid[mi]; }
                    if ent_a != 0 {
                        let lv_a: u32 = (((qy as! u32) & 3) << 4) | (((qz as! u32) & 3) << 2) | ((qx as! u32) & 3);
                        let wi_a: u32 = (ent_a - 1) * 16 + (lv_a >> 2);
                        if wi_a < bricks.len && ((bricks[wi_a] >> ((lv_a & 3) << 3)) & 255) != 0 {
                            occ_n += 1.0;
                        }
                    }
                }
            }
            ao = 1.0 - occ_n * 0.14;
        }

        // Restrained tungsten furnace core + 4 soft warm gallery sconces + calm overcast skylight!
        let clx = 32.0 - hx; let cly = 16.5 - hy; let clz = 32.0 - hz;
        let cd2 = clx * clx + cly * cly + clz * clz;
        let icd = f_rsqrt(f_max(1.0, cd2));
        let core_ndotl = f_max(0.0, (hit_nx * clx + hit_ny * cly + hit_nz * clz) * icd);
        let core_att = 128.0 / (cd2 + 44.0) * shadow;
        let sky_ndotl = (f_max(0.0, hit_ny) * 0.42 + 0.28) * ao;

        // Accumulate 4 warm tungsten gallery sconces `(10/54, 9.5, 18/46)` (calmer & wider falloff!)
        var sc_lit: f32 = 0.0;
        for si in 0..4 {
            let sx: f32 = if (si & 1) == 0 { 10.0 } else { 54.0 };
            let sz: f32 = if si < 2 { 18.0 } else { 46.0 };
            let slx = sx - hx; let sly = 9.5 - hy; let slz = sz - hz;
            let sd2 = slx * slx + sly * sly + slz * slz;
            let isd = f_rsqrt(f_max(0.25, sd2));
            let snd = f_max(0.0, (hit_nx * slx + hit_ny * sly + hit_nz * slz) * isd);
            sc_lit += snd * (24.0 / (sd2 + 12.0));
        }

        var lr: f32 = 0.0; var lg: f32 = 0.0; var lb: f32 = 0.0;
        var reflect_k: f32 = 0.0;

        if hit_kind == 0 {
            // Calm overcast architectural skylight dome (soft mist-blue / warm sandstone / muted slate)
            let sx_s = f_clamp((rdx + 0.5), 0.0, 1.0);
            let sz_s = f_clamp((rdz + 0.5), 0.0, 1.0);
            let sw_win = (1.0 - sx_s) * (1.0 - sz_s);
            let sw_sum = sx_s * (1.0 - sz_s);
            let sw_aut = sx_s * sz_s;
            let sw_spr = (1.0 - sx_s) * sz_s;
            lr = sw_win * 0.095 + sw_sum * 0.120 + sw_aut * 0.048 + sw_spr * 0.105;
            lg = sw_win * 0.118 + sw_sum * 0.112 + sw_aut * 0.056 + sw_spr * 0.125;
            lb = sw_win * 0.148 + sw_sum * 0.095 + sw_aut * 0.068 + sw_spr * 0.140;
        } else if hit_kind == 1 {
            // ---- CALM, DETAILED ARCHITECTURAL STONE & WEATHERED CONCRETE ----
            let bsx = f_clamp((hx - 28.0) * 0.125, 0.0, 1.0);
            let bsz = f_clamp((hz - 28.0) * 0.125, 0.0, 1.0);
            let w_win = (1.0 - bsx) * bsz;
            let w_sum = bsx * bsz;
            let w_aut = bsx * (1.0 - bsz);
            let w_spr = (1.0 - bsx) * (1.0 - bsz);

            var ar: f32 = 0.11; var ag: f32 = 0.115; var ab: f32 = 0.12;
            var em_r: f32 = 0.0; var em_g: f32 = 0.0; var em_b: f32 = 0.0;
            // Multi-octave architectural concrete formwork, panel joints, & tie-rod dimples!
            let tex = f_fbm2(hx * 0.85 + hy * 0.45, hz * 0.85 + hy * 0.35);
            let fine = f_noise2(hx * 5.2 + hz * 2.1, hy * 5.2) * 0.055;
            let streak = f_noise2(hx * 2.4 + hz * 2.4, hy * 0.38) * 0.10;
            let damp = 0.78 + 0.22 * f_clamp(hy / 4.2, 0.0, 1.0);
            let fhx = f_fract(hx * 0.5); let fhy = f_fract(hy * 0.5); let fhz = f_fract(hz * 0.5);
            let seam: f32 = if fhx < 0.024 || fhy < 0.024 || fhz < 0.024 { 0.80 } else { 1.0 };
            // Cast-concrete formwork tie-rod dimples on vertical walls
            let tie_u = f_abs(f_fract(hx + hz) - 0.5);
            let tie_v = f_abs(f_fract(hy) - 0.5);
            let tie_dimple: f32 = if f_abs(hit_ny) < 0.5 && (tie_u * tie_u + tie_v * tie_v) < 0.0022 { 0.62 } else { 1.0 };

            // Restrained, realistic architectural stone & concrete tones (calm low-chroma harmony!)
            let sea_r = w_win * 0.145 + w_sum * 0.185 + w_aut * 0.102 + w_spr * 0.162;
            let sea_g = w_win * 0.165 + w_sum * 0.162 + w_aut * 0.108 + w_spr * 0.176;
            let sea_b = w_win * 0.195 + w_sum * 0.135 + w_aut * 0.116 + w_spr * 0.165;

            if hit_mat == 1 {
                let v = (0.86 + tex * 0.24 - streak * 0.45 - fine) * seam * tie_dimple * damp;
                ar = sea_r * v; ag = sea_g * v; ab = sea_b * v;
                if w_win > 0.40 && hit_ny > 0.5 {
                    let sk = w_win * 0.45;
                    ar = ar * (1.0 - sk) + 0.28 * sk;
                    ag = ag * (1.0 - sk) + 0.30 * sk;
                    ab = ab * (1.0 - sk) + 0.34 * sk;
                } else if w_spr > 0.40 && hy < 3.0 && tex > 0.56 {
                    let mk = w_spr * 0.28;
                    ar = ar * (1.0 - mk) + 0.105 * mk;
                    ag = ag * (1.0 - mk) + 0.155 * mk;
                    ab = ab * (1.0 - mk) + 0.115 * mk;
                }
                if hx > 60.5 && hy > 7.0 && hy < 13.5 && hz > 12.5 && hz < 23.5 { ar *= 0.42; ag *= 0.40; ab *= 0.38; }
            } else if hit_mat == 2 {
                // Detailed damp architectural stone slabs with soft Fresnel reflections (calm, realistic!)
                let pud = f_fbm2(hx * 0.24, hz * 0.24);
                let is_wet = pud > 0.48 || w_win > 0.52;
                let slab_x = f_fract(hx * 0.5); let slab_z = f_fract(hz * 0.5);
                let slab_j: f32 = if slab_x < 0.022 || slab_z < 0.022 { 0.74 } else { 1.0 };
                let fv = (0.64 + tex * 0.20 - fine) * slab_j;
                ar = (w_win * 0.165 + w_sum * 0.155 + w_aut * 0.078 + w_spr * 0.158) * fv;
                ag = (w_win * 0.185 + w_sum * 0.145 + w_aut * 0.084 + w_spr * 0.168) * fv;
                ab = (w_win * 0.215 + w_sum * 0.128 + w_aut * 0.092 + w_spr * 0.162) * fv;
                if is_wet && hit_ny > 0.5 {
                    let rip = f_sin(hx * 9.0 + time_s * 2.2) * f_cos(hz * 9.0 - time_s * 2.0) * (0.008 * (1.0 - w_win * 0.7));
                    hit_nx += rip; hit_nz -= rip;
                    let ndv = 1.0 - f_clamp(f_abs(rdy), 0.0, 1.0);
                    reflect_k = (0.14 + 0.34 * ndv * ndv * ndv) * (0.60 + 0.40 * (w_win + w_aut));
                    ar *= 0.78; ag *= 0.78; ab *= 0.80; // Wet stone darkens physically!
                }
            } else if hit_mat == 3 {
                // Weathered architectural bronze & patinated steel ribs
                let br = 0.88 + tex * 0.16 - fine;
                if seam < 0.9 || w_spr > 0.55 { ar = 0.095 * br; ag = 0.132 * br; ab = 0.122 * br; }
                else { ar = 0.21 * br; ag = 0.155 * br; ab = 0.092 * br; }
            } else if hit_mat == 4 {
                // CALM recessed dark-steel industrial floor grates with subtle warm under-channel light (NO flashy yellow!)
                let grx = f_fract(hx * 3.0); let grz = f_fract(hz * 3.0);
                let is_bar = grx < 0.42 || grz < 0.42;
                if is_bar {
                    let bv = 0.062 + tex * 0.018;
                    ar = bv; ag = bv * 1.04; ab = bv * 1.10;
                } else {
                    let pulse = 0.92 + 0.08 * f_sin(time_s * 1.8 + hx * 0.4);
                    ar = 0.055; ag = 0.042; ab = 0.032;
                    em_r = 0.16 * pulse; em_g = 0.085 * pulse; em_b = 0.032 * pulse;
                }
            } else if hit_mat == 5 {
                // Detailed cast concrete cover pillars with subtle cracks & formwork banding
                let crk: f32 = if f_abs(tex - 0.5) < 0.028 { 0.58 } else { 1.0 };
                ar = (0.125 + sea_r * 0.35) * crk * seam * tie_dimple * damp;
                ag = (0.125 + sea_g * 0.35) * crk * seam * tie_dimple * damp;
                ab = (0.122 + sea_b * 0.35) * crk * seam * tie_dimple * damp;
            } else if hit_mat == 6 {
                let haz = fhy < 0.10 || fhy > 0.90;
                ar = (0.10 + tex * 0.03) * seam; ag = (0.115 + tex * 0.03) * seam; ab = (0.125 + tex * 0.03) * seam;
                if haz { em_r = 0.07; em_g = 0.045; em_b = 0.015; }
            } else if hit_mat == 7 {
                // Sculpted matte-steel pneumatic jump pad w/ calm warm-amber ring indicator
                let jdx = f_fract(hx * 0.333) - 0.5; let jdz = f_fract(hz * 0.333) - 0.5;
                let jr = f_sqrt(jdx * jdx + jdz * jdz);
                let on_ring = f_abs(jr - 0.28) < 0.055;
                let pulse = 0.85 + 0.15 * f_sin(time_s * 3.0);
                ar = 0.075; ag = 0.082; ab = 0.090;
                if on_ring { em_r = 0.26 * pulse; em_g = 0.17 * pulse; em_b = 0.07 * pulse; }
            } else if hit_mat == 8 {
                ar = 0.055; ag = 0.064; ab = 0.074;
                let edge_cond = f_noise2(hz * 0.8, hy * 0.8);
                reflect_k = 0.74 + edge_cond * 0.10;
            } else {
                let gx3 = f_fract(hx * 3.0); let gz3 = f_fract(hz * 3.0);
                let grate: f32 = if gx3 < 0.28 || gz3 < 0.28 { 0.60 } else { 1.0 };
                ar = (0.115 + fine) * grate; ag = (0.122 + fine) * grate; ab = (0.130 + fine) * grate;
            }
            // Balanced overcast architectural skylight + soft warm key light:
            let sky_r = w_win * 0.68 + w_sum * 0.86 + w_aut * 0.56 + w_spr * 0.80;
            let sky_g = w_win * 0.76 + w_sum * 0.80 + w_aut * 0.62 + w_spr * 0.84;
            let sky_b = w_win * 0.88 + w_sum * 0.72 + w_aut * 0.70 + w_spr * 0.84;
            lr = ar * (sky_ndotl * sky_r + core_ndotl * core_att * 0.88 + sc_lit * 0.90) + em_r;
            lg = ag * (sky_ndotl * sky_g + core_ndotl * core_att * 0.52 + sc_lit * 0.56) + em_g;
            lb = ab * (sky_ndotl * sky_b + core_ndotl * core_att * 0.26 + sc_lit * 0.28) + em_b;
        } else if hit_kind == 2 {
            if hit_mat == 20 {
                let pulse = 0.92 + 0.10 * f_sin(time_s * 2.2 + hy * 1.5);
                lr = 0.95 * pulse; lg = 0.42 * pulse; lb = 0.12 * pulse;
            } else if hit_mat == 22 {
                // Brushed architectural steel kinetic rings
                lr = 0.16 * sky_ndotl + core_ndotl * 0.42 + sc_lit * 0.28;
                lg = 0.18 * sky_ndotl + core_ndotl * 0.28 + sc_lit * 0.20;
                lb = 0.20 * sky_ndotl + core_ndotl * 0.18 + sc_lit * 0.12;
                reflect_k = 0.52;
            } else {
                let band: f32 = if f_fract((hx + hy + hz) * 0.6) < 0.12 { 1.0 } else { 0.0 };
                let ar = 0.08 + band * 0.14; let ag = 0.088 + band * 0.10; let ab = 0.096 + band * 0.05;
                lr = ar * (sky_ndotl * 0.65 + core_ndotl * 0.85 + sc_lit * 0.45);
                lg = ag * (sky_ndotl * 0.72 + core_ndotl * 0.50 + sc_lit * 0.30);
                lb = ab * (sky_ndotl * 0.80 + core_ndotl * 0.25 + sc_lit * 0.15);
            }
        } else if hit_kind == 3 {
            if hit_id == 4 && !is_cctv {
                // LIVE IN-WORLD ARENA SECURITY DRONE CCTV (`cctv_in` from Pass 1, dark gunmetal bezel!)
                let cw_i: u32 = cctv_w_f as! u32;
                let cx = f_clamp(hit_u * cctv_w_f, 0.0, f_max(0.0, cctv_w_f - 1.0)) as! u32;
                let cy = f_clamp(hit_v * cctv_h_f, 0.0, f_max(0.0, cctv_h_f - 1.0)) as! u32;
                let ci = cy * cw_i + cx;
                var px32: u32 = 0xFF10161C;
                if ci < cctv_in.len { px32 = cctv_in[ci]; }
                let scan: f32 = if (cy & 1) == 0 { 1.0 } else { 0.86 };
                let border = hit_u < 0.028 || hit_u > 0.972 || hit_v < 0.045 || hit_v > 0.955;
                let blink = f_sin(time_s * 5.5);
                let rec_dot = (hit_u > 0.86 && hit_u < 0.93 && hit_v > 0.08 && hit_v < 0.18 && blink > 0.0);
                let cr_c: f32 = ((px32 >> 16) & 255) / 255.0;
                let cg_c: f32 = ((px32 >> 8) & 255) / 255.0;
                let cb_c: f32 = (px32 & 255) / 255.0;
                // Convert sRGB CCTV pixel back to linear approx (`c*c`) so final ACES doesn't wash it out!
                lr = if rec_dot { 1.45 } else if border { 0.045 } else { cr_c * cr_c * 1.15 * scan };
                lg = if rec_dot { 0.06 } else if border { 0.052 } else { cg_c * cg_c * 1.15 * scan };
                lb = if rec_dot { 0.05 } else if border { 0.060 } else { cb_c * cb_c * 1.15 * scan };
            } else {
                // Weathered slate-teal backlit placeholder panel + outer blast scorch feather!
                let sc_k = 0.58 + 0.42 * hit_extra;
                lr = placeholder_ad_r(hit_u, hit_v, hit_id, time_s) * sc_k;
                lg = placeholder_ad_g(hit_u, hit_v, hit_id, time_s) * sc_k;
                lb = placeholder_ad_b(hit_u, hit_v, hit_id, time_s) * sc_k;
                if bounce == 0 || (bounce == 1 && from_mirror != 0 && primary_surf == 0) {
                    primary_surf = hit_id + 1;
                    primary_u = hit_u; primary_v = hit_v;
                }
            }
        } else if hit_kind == 7 {
            // Destroyed banner rebar (1), molten ember rim (2), charred soot (3), or bolted gunmetal frame (0)!
            if hit_mat == 2 {
                lr = 1.35 * hit_extra; lg = 0.36 * hit_extra; lb = 0.04 * hit_extra;
            } else if hit_mat == 1 {
                lr = 0.04 + 0.14 * hit_extra; lg = 0.042 + 0.04 * hit_extra; lb = 0.045;
            } else if hit_mat == 3 {
                let s_n = f_noise2(hx * 9.0, hy * 9.0) * 0.02;
                lr = 0.015 + s_n; lg = 0.016 + s_n; lb = 0.018 + s_n;
            } else {
                // Bolted gunmetal steel frame
                let bu = f_fract(hit_u * 2.0); let bv = f_fract(hit_v * 2.0);
                let bolt = bu < 0.12 && bv < 0.12;
                let fv: f32 = if bolt { 0.11 } else { 0.045 };
                lr = fv; lg = fv * 1.05; lb = fv * 1.12;
            }
            if bounce == 0 { primary_fg = 1; }
        } else if hit_kind == 4 {
            // Articulated Soviet-Industrial AI Bot + Valve TF2 / `dm-style` Dynamic Fresnel Rim Highlight!
            // Guarantees APCA figure-ground readability against BOTH bright Snowy Winter & dark Gloomy Autumn!
            let lit = sky_ndotl * 0.55 + core_ndotl * core_att * 0.85 + sc_lit * 0.65;
            let nv_dot = f_abs(hit_nx * rdx + hit_ny * rdy + hit_nz * rdz);
            let rim1 = f_clamp(1.0 - nv_dot, 0.0, 1.0);
            let rim = rim1 * rim1 * rim1 * 0.26;
            if hit_mat == 43 {
                lr = 1.25; lg = 0.52; lb = 0.10;
            } else if hit_mat == 42 {
                lr = 0.24 * lit + rim * 1.1; lg = 0.16 * lit + rim * 0.85; lb = 0.08 * lit + rim * 0.45;
            } else if hit_mat == 41 {
                lr = 0.15 * lit + rim * 0.85; lg = 0.17 * lit + rim * 0.95; lb = 0.20 * lit + rim * 1.10;
            } else {
                lr = 0.065 * lit + rim * 0.75; lg = 0.078 * lit + rim * 0.85; lb = 0.088 * lit + rim * 0.95;
            }
            if bounce == 0 { primary_fg = 1; }
        } else if hit_kind == 5 {
            // GROUNDED ANGLED BOT-BACK SPONSOR ARMOR PLATE (`surf_id = 6..9`, Soviet oxblood-plum enamel!)
            let sid: u32 = 5 + hit_id;
            let lit = 0.72 + 0.28 * sky_ndotl + sc_lit * 0.22;
            lr = placeholder_ad_r(hit_u, hit_v, sid, time_s) * lit;
            lg = placeholder_ad_g(hit_u, hit_v, sid, time_s) * lit;
            lb = placeholder_ad_b(hit_u, hit_v, sid, time_s) * lit;
            if bounce == 0 || (bounce == 1 && from_mirror != 0 && primary_surf == 0) {
                primary_surf = 6 + hit_id;
                primary_u = hit_u; primary_v = hit_v;
            }
        } else if hit_kind == 6 {
            lr = 1.9; lg = 0.82; lb = 0.22;
            if bounce == 0 { primary_fg = 1; }
        } else if hit_kind == 8 {
            // Calm, detailed 3D in-world pickups (1=Medkit matte-ivory + crimson cross, 2=Armor brushed brass, 3=Ammo olive steel)
            let plit = 0.55 + 0.45 * f_max(0.0, hit_ny);
            if hit_mat == 1 {
                let cross = f_abs(hit_nx) < 0.28 || f_abs(hit_ny) < 0.28;
                lr = if cross { 0.58 * plit } else { 0.44 * plit };
                lg = if cross { 0.14 * plit } else { 0.44 * plit };
                lb = if cross { 0.14 * plit } else { 0.42 * plit };
            } else if hit_mat == 2 {
                lr = 0.42 * plit; lg = 0.32 * plit; lb = 0.16 * plit;
            } else {
                let stripe = f_abs(hit_ny) < 0.20;
                lr = if stripe { 0.48 * plit } else { 0.16 * plit };
                lg = if stripe { 0.34 * plit } else { 0.20 * plit };
                lb = if stripe { 0.12 * plit } else { 0.14 * plit };
            }
            if bounce == 0 { primary_fg = 1; }
        }

        // ---- 7. Calm Atmospheric Height-Fog & Soft Volumetric Light ----
        let y_mid = 0.5 * (roy + hy);
        let fsx = f_clamp((hx - 28.0) * 0.125, 0.0, 1.0);
        let fsz = f_clamp((hz - 28.0) * 0.125, 0.0, 1.0);
        let fw_win = (1.0 - fsx) * fsz;
        let fw_sum = fsx * fsz;
        let fw_aut = fsx * (1.0 - fsz);
        let fw_spr = (1.0 - fsx) * (1.0 - fsz);
        let fog_base = fw_win * 0.0075 + fw_sum * 0.0095 + fw_aut * 0.0115 + fw_spr * 0.0070;
        let fog_density = fog_base * f_exp_neg(f_max(0.0, y_mid - 1.2) * 0.28) + 0.0018;
        let fog_t = 1.0 - f_exp_neg(best_t * fog_density);
        let dist_core_xz = f_sqrt((hx - 32.0) * (hx - 32.0) + (hz - 32.0) * (hz - 32.0));
        let warm_k = f_clamp(1.0 - dist_core_xz / 18.0, 0.0, 1.0);
        let fog_r = (fw_win * 0.105 + fw_sum * 0.145 + fw_aut * 0.068 + fw_spr * 0.118) + warm_k * 0.045;
        let fog_g = (fw_win * 0.128 + fw_sum * 0.126 + fw_aut * 0.076 + fw_spr * 0.132) + warm_k * 0.020;
        let fog_b = (fw_win * 0.162 + fw_sum * 0.105 + fw_aut * 0.088 + fw_spr * 0.136) - warm_k * 0.010;
        lr = lr * (1.0 - fog_t) + fog_r * fog_t;
        lg = lg * (1.0 - fog_t) + fog_g * fog_t;
        lb = lb * (1.0 - fog_t) + fog_b * fog_t;

        // Soft central core glow & subtle gallery sconce halos
        let t_cl = f_clamp((32.0 - rox) * rdx + (16.5 - roy) * rdy + (32.0 - roz) * rdz, 0.0, best_t);
        let gx = rox + rdx * t_cl - 32.0; let gy = roy + rdy * t_cl - 16.5; let gz = roz + rdz * t_cl - 32.0;
        let glow_c = 0.55 / (gx * gx + gy * gy + gz * gz + 16.0);
        lr += glow_c * 0.85; lg += glow_c * 0.36; lb += glow_c * 0.12;

        for si in 0..4 {
            let sx: f32 = if (si & 1) == 0 { 10.0 } else { 54.0 };
            let sz: f32 = if si < 2 { 18.0 } else { 46.0 };
            let ts = f_clamp((sx - rox) * rdx + (9.5 - roy) * rdy + (sz - roz) * rdz, 0.0, best_t);
            let dx = rox + rdx * ts - sx; let dy = roy + rdy * ts - 9.5; let dz = roz + rdz * ts - sz;
            let shalo = 0.16 / (dx * dx + dy * dy + dz * dz + 3.6);
            lr += shalo * 0.95; lg += shalo * 0.52; lb += shalo * 0.20;
        }

        // Volumetric Explosions: Early Fireball + Lingering Absorptive Charcoal Smoke + Ballistic Ember Sparks!
        for ei in 0..6 {
            let eb: u32 = 168 + (ei as! u32) * 5;
            if eb + 4 < scene_f.len && scene_f[eb + 4] > 0.02 {
                let ex = scene_f[eb + 0]; let ey = scene_f[eb + 1]; let ez = scene_f[eb + 2];
                let erad = scene_f[eb + 3]; let ealp = scene_f[eb + 4];
                let age_n = 1.0 - ealp;
                // Absorptive rising dark smoke plume (occludes billboards/bots realistically!)
                let sy_p = ey + age_n * 2.1;
                let te_s = f_clamp((ex - rox) * rdx + (sy_p - roy) * rdy + (ez - roz) * rdz, 0.0, best_t);
                let spx = rox + rdx * te_s - ex; let spy = roy + rdy * te_s - sy_p; let spz = roz + rdz * te_s - ez;
                let d2_sm = spx * spx + spy * spy + spz * spz;
                let sm_r2 = (erad * 1.15) * (erad * 1.15);
                if d2_sm < sm_r2 {
                    let puff = f_noise2(spx * 1.8 + time_s, spy * 1.8 - spz);
                    let sm_a = f_clamp((1.0 - d2_sm / f_max(0.2, sm_r2)) * (0.45 + puff * 0.45) * ealp * 1.35, 0.0, 0.82);
                    lr = lr * (1.0 - sm_a) + 0.032 * sm_a;
                    lg = lg * (1.0 - sm_a) + 0.035 * sm_a;
                    lb = lb * (1.0 - sm_a) + 0.038 * sm_a;
                    if bounce == 0 && sm_a > 0.28 { primary_fg = 1; primary_surf = 0; }
                }
                // Hot inner core fireball (strongest in early phase)
                let te = f_clamp((ex - rox) * rdx + (ey - roy) * rdy + (ez - roz) * rdz, 0.0, best_t);
                let px = rox + rdx * te - ex; let py = roy + rdy * te - ey; let pz = roz + rdz * te - ez;
                let de2 = px * px + py * py + pz * pz;
                let fire_k = ealp * ealp;
                let eg = fire_k * erad * 1.9 / (de2 + 0.55);
                lr += eg * 1.65; lg += eg * 0.62; lb += eg * 0.12;
                if bounce == 0 && eg > 0.35 { primary_fg = 1; primary_surf = 0; }
                // 4 Ballistic gravity-arcing orange ember sparks
                for ki in 0..4 {
                    let ang: f32 = ki * 1.57 + ei * 1.1;
                    let skx = ex + f_cos(ang) * (age_n * 3.8);
                    let sky = ey + age_n * 2.4 - age_n * age_n * 3.6;
                    let skz = ez + f_sin(ang) * (age_n * 3.8);
                    let tk = f_clamp((skx - rox) * rdx + (sky - roy) * rdy + (skz - roz) * rdz, 0.0, best_t);
                    let kx = rox + rdx * tk - skx; let ky = roy + rdy * tk - sky; let kz = roz + rdz * tk - skz;
                    let dk2 = kx * kx + ky * ky + kz * kz;
                    if dk2 < 0.045 {
                        lr += 2.2 * ealp; lg += 0.95 * ealp; lb += 0.18 * ealp;
                        if bounce == 0 { primary_fg = 1; primary_surf = 0; }
                    }
                }
            }
        }

        // 4-Season Atmospheric Particles (NW Snowflakes / NE Rising Steam Wisps / SE Autumn Drizzle / SW Sunlit Dew Motes!)
        if bounce == 0 && best_t > 2.5 {
            if fw_win > 0.35 {
                // Freezing Snowy Winter drifting flakes
                let snx = hx * 1.4 + f_sin(time_s * 1.6 + hy) * 0.35;
                let sny = hy * 1.1 + time_s * 2.4;
                let snn = f_hash2(f_floor(snx * 2.2), f_floor(hz * 2.2));
                let snf = f_fract(sny + snn * 9.0);
                if snn > 0.935 && snf < 0.16 {
                    let sni = 0.24 * fw_win * f_exp_neg(best_t * 0.025);
                    lr += sni * 0.85; lg += sni * 0.94; lb += sni * 1.05;
                }
            } else if fw_sum > 0.35 {
                // Hot Steamy Summer rising vapor wisps
                let stm = f_noise2(hx * 0.55 + time_s * 0.25, hy * 0.45 - time_s * 1.15);
                if stm > 0.62 && hy < 11.0 {
                    let st_a = (stm - 0.62) * 0.28 * fw_sum * f_exp_neg(best_t * 0.03);
                    lr += st_a * 0.85; lg += st_a * 0.72; lb += st_a * 0.52;
                }
            } else if fw_aut > 0.35 {
                // Moisty Gloomy Autumn falling drizzle streaks
                let rx_s = hx * 1.7 + hy * 0.16;
                let ry_s = hy * 0.55 + time_s * 13.0;
                let rn = f_hash2(f_floor(rx_s * 2.5), f_floor(hz * 2.5));
                let ry_f = f_fract(ry_s + rn * 7.0);
                if rn > 0.955 && ry_f < 0.24 {
                    let rain_i = 0.15 * fw_aut * f_exp_neg(best_t * 0.035);
                    lr += rain_i * 0.58; lg += rain_i * 0.70; lb += rain_i * 0.82;
                }
            } else if fw_spr > 0.35 {
                // Fresh Sparkling Sunny Spring floating pollen/dew sparkles
                let spn = f_hash2(f_floor(hx * 2.0), f_floor(hz * 2.0));
                let spf = f_fract(hy * 0.7 - time_s * 0.6 + spn * 8.0);
                if spn > 0.95 && spf < 0.10 {
                    let spi = 0.22 * fw_spr * f_exp_neg(best_t * 0.03);
                    lr += spi * 0.95; lg += spi * 1.00; lb += spi * 0.82;
                }
            }
        }

        if bounce == 0 { primary_t = best_t; }
        let keep = 1.0 - reflect_k;
        acc_r += thru * lr * keep;
        acc_g += thru * lg * keep;
        acc_b += thru * lb * keep;

        if reflect_k < 0.05 || bounce + 1 >= max_bounces { break; }
        from_mirror = if hit_kind == 1 && hit_mat == 8 { 1 } else { 0 };
        thru *= reflect_k;
        let dot_rn = rdx * hit_nx + rdy * hit_ny + rdz * hit_nz;
        rox = hx + hit_nx * 0.04; roy = hy + hit_ny * 0.04; roz = hz + hit_nz * 0.04;
        rdx = rdx - 2.0 * dot_rn * hit_nx;
        rdy = rdy - 2.0 * dot_rn * hit_ny;
        rdz = rdz - 2.0 * dot_rn * hit_nz;
    }

    // ---- 8. Tactical Lower-Left HUD ("Hood") + 5-Part Brushed-Steel Rocket Launcher + Warm-Ivory Reticle ----
    if !is_cctv {
        // 8A. Sculpted Multi-Part Rocket Launcher Viewmodel w/ Visible 4-Round Rotary Cylinder,
        //     Optical Reflex Sight, Spring Recoil, Barrel Heat & Cordite Smoke (`primary_fg = 1, primary_surf = 0`)
        let rel_sin = f_sin(w_rel_a * 3.14159);
        let wcx = 0.775 + bob_x * 0.011 - rel_sin * 0.055;
        let wtop = 0.495 + bob_y * 0.011 + w_sway_y * 0.55 + recoil * 0.048 + rel_sin * 0.085;
        let muz_x = wcx + 0.008;
        let muz_y = wtop - 0.008;

        // Directional 3-lobe muzzle-brake flash + rising cordite barrel smoke wisp!
        if recoil > 0.48 {
            let mfx = (u_scr - muz_x) * aspect;
            let mfy = v_scr - muz_y;
            let md2 = mfx * mfx + mfy * mfy;
            let ang_m = f_sin(f_floor((mfx + mfy) * 20.0) + time_s * 40.0) * 0.15 + 1.0;
            let lobe = f_exp_neg(md2 * 240.0) * (recoil - 0.48) * 2.4 * ang_m;
            let side_v = f_exp_neg((mfy - 0.03) * (mfy - 0.03) * 1800.0 + mfx * mfx * 75.0) * (recoil - 0.48) * 1.3;
            let fl_t = lobe + side_v;
            if fl_t > 0.02 {
                acc_r += fl_t * 1.15; acc_g += fl_t * 0.62; acc_b += fl_t * 0.20;
                if fl_t > 0.78 { primary_fg = 1; primary_surf = 0; }
            }
        }
        if w_heat > 0.12 && v_scr < wtop + 0.05 && v_scr > wtop - 0.20 {
            let rise = (wtop + 0.02) - v_scr;
            let sw_x = muz_x + f_sin(rise * 26.0 - time_s * 5.0) * 0.012 + rise * 0.08;
            let sdx = (u_scr - sw_x) * aspect;
            let sw_rad = 0.014 + rise * 0.18;
            let s_a = f_exp_neg((sdx * sdx) / f_max(0.0001, sw_rad * sw_rad)) * (1.0 - rise * 4.2)
                    * f_clamp(w_heat * 0.28, 0.0, 0.26) * (0.55 + 0.45 * f_noise2(u_scr * 28.0, v_scr * 22.0 + time_s * 2.5));
            if s_a > 0.01 {
                acc_r = acc_r * (1.0 - s_a) + 0.16 * s_a;
                acc_g = acc_g * (1.0 - s_a) + 0.17 * s_a;
                acc_b = acc_b * (1.0 - s_a) + 0.18 * s_a;
            }
        }

        if v_scr >= wtop {
            let wt = (v_scr - wtop) / f_max(0.01, 1.0 - wtop);
            // Sleek cylindrical barrel perspective cant & upward muzzle climb during recoil kick
            let cx = wcx + wt * (0.075 - rel_sin * 0.04) - recoil * 0.012 * (1.0 - wt);
            let hw = 0.028 + wt * 0.056;
            let rel = (u_scr - cx) / hw;
            let arel = f_abs(rel);

            // Part 1: Integrated 4-Chamber Rotary Rocket Cylinder + Steel Breech Yoke (tucked snugly into receiver!)
            let drum_cx: f32 = cx - hw * 0.86;
            let drum_cy: f32 = wtop + (1.0 - wtop) * 0.56;
            let drum_r:  f32 = 0.058;
            let ddx: f32 = (u_scr - drum_cx) * aspect;
            let ddy: f32 = v_scr - drum_cy;
            let dr:  f32 = f_sqrt(ddx * ddx + ddy * ddy);
            let on_drum = dr < drum_r;
            let on_yoke = wt > 0.44 && wt < 0.72 && rel > -1.30 && rel < -0.60;

            // Part 2: Sculpted Top-Left Coated Optical Reflex Sight w/ Smoked Dark Lens & Amber Dot
            let on_sight_body = (wt > 0.11 && wt < 0.34 && rel > -1.26 && rel < -0.78);
            // Part 3: Right-Side Hydraulic Recoil Damper Rod & Brass Clamps
            let on_piston = (wt > (0.28 + recoil * 0.18) && wt < 0.84 && rel > 0.94 && rel < 1.22);
            // Part 4: Slotted Steel Muzzle Brake Ears
            let on_brake = (wt < 0.125 && arel >= 0.90 && arel < 1.18);

            if arel < 1.0 || on_drum || on_yoke || on_sight_body || on_piston || on_brake {
                var wr: f32 = 0.045; var wg: f32 = 0.048; var wb: f32 = 0.054;
                let grain = f_noise2(u_scr * 160.0, v_scr * 30.0) * 0.015;

                if on_drum && !(arel < 0.68) {
                    // Revolving 4-round rotary rocket cylinder: matte titanium drum + 4 brass/olive warhead chambers!
                    let d_nz = f_sqrt(f_max(0.02, 1.0 - (dr / drum_r) * (dr / drum_r)));
                    let d_spec = f_max(0.0, (-ddx * 3.0 + d_nz * 0.85));
                    let d_rim = dr > drum_r * 0.84;
                    let d_hub = dr < drum_r * 0.16;
                    wr = (if d_hub { 0.15 } else if d_rim { 0.14 } else { 0.052 }) * d_spec + grain;
                    wg = (if d_hub { 0.12 } else if d_rim { 0.11 } else { 0.055 }) * d_spec + grain;
                    wb = (if d_hub { 0.075 } else if d_rim { 0.068 } else { 0.060 }) * d_spec + grain;
                    // Draw 4 rotating chambers (angle = w_drum + reload spin!)
                    let spin = w_drum + rel_sin * 4.5;
                    for ci in 0..4 {
                        let ca = spin + ci * 1.570796;
                        let ch_x = f_cos(ca) * (drum_r * 0.48);
                        let ch_y = f_sin(ca) * (drum_r * 0.48);
                        let cd = f_sqrt((ddx - ch_x) * (ddx - ch_x) + (ddy - ch_y) * (ddy - ch_y));
                        if cd < drum_r * 0.25 {
                            if ci < p_clip_i {
                                // Loaded warhead nose (olive collar + brushed brass ogive tip!)
                                let tip = cd < drum_r * 0.11;
                                wr = if tip { 0.34 * d_spec } else { 0.12 * d_spec };
                                wg = if tip { 0.25 * d_spec } else { 0.14 * d_spec };
                                wb = if tip { 0.10 * d_spec } else { 0.08 * d_spec };
                            } else {
                                // Empty recessed dark chamber bore
                                wr = 0.012; wg = 0.013; wb = 0.015;
                            }
                        }
                    }
                } else if on_sight_body {
                    let s_in = wt > 0.14 && wt < 0.29 && rel > -1.20 && rel < -0.84;
                    if s_in {
                        // Coated dark smoked-amber reflex optics lens (opaque dark glass + crisp amber dot, 0 carrier bleed!)
                        let d_dot = f_abs(rel + 1.02) < 0.032 && f_abs(wt - 0.215) < 0.016;
                        let glint = f_clamp(1.0 - f_abs((rel + 1.02) * 3.0 + (wt - 0.215) * 6.0), 0.0, 1.0) * 0.025;
                        wr = if d_dot { 0.96 } else { 0.042 + glint };
                        wg = if d_dot { 0.58 } else { 0.038 + glint * 0.85 };
                        wb = if d_dot { 0.16 } else { 0.034 + glint * 0.60 };
                    } else {
                        wr = 0.044 + grain; wg = 0.048 + grain; wb = 0.054 + grain;
                    }
                } else if on_yoke && !(arel < 0.88) {
                    // Solid matte gunmetal breech yoke joining rotary cylinder to main receiver
                    let yv = 0.038 + grain;
                    wr = yv; wg = yv * 1.04; wb = yv * 1.10;
                } else if on_piston {
                    let is_rod = f_abs(rel - 1.08) < 0.055;
                    let is_clamp = wt > 0.36 && wt < 0.44 || wt > 0.72 && wt < 0.78;
                    if is_clamp { wr = 0.16; wg = 0.12; wb = 0.065; }
                    else if is_rod { wr = 0.20 + grain; wg = 0.21 + grain; wb = 0.22 + grain; }
                    else { wr = 0.055; wg = 0.058; wb = 0.064; }
                } else if on_brake {
                    let vent = f_fract(wt * 32.0) < 0.42;
                    if vent {
                        wr = 0.015 + w_heat * 0.28; wg = 0.015 + w_heat * 0.10; wb = 0.018;
                    } else {
                        wr = 0.080 + grain; wg = 0.085 + grain; wb = 0.092 + grain;
                    }
                } else {
                    // Deeply shaded cylindrical fluted matte-titanium launch barrel
                    let nz = f_sqrt(f_max(0.02, 1.0 - rel * rel));
                    let flute = f_sin(rel * 15.7) * 0.06;
                    let cyl = nz * nz;
                    let spec = f_max(0.0, (-rel * 0.46 + nz * 0.88 + flute));
                    let steel = 0.024 + cyl * 0.032 + spec * spec * spec * 0.135 + grain;
                    wr = steel * 0.94; wg = steel * 1.00; wb = steel * 1.07;
                    if wt < 0.095 {
                        // Recessed rifled dark muzzle bore + beveled crown
                        if arel < 0.62 {
                            let rif = f_sin(rel * 22.0 + wt * 30.0) * 0.008;
                            wr = 0.008 + rif + w_heat * 0.24 + p_flash * 0.55;
                            wg = 0.009 + rif + w_heat * 0.08 + p_flash * 0.24;
                            wb = 0.011 + rif;
                        } else {
                            wr = 0.16 * spec; wg = 0.14 * spec; wb = 0.11 * spec;
                        }
                    } else if wt > 0.14 && wt < 0.54 && arel < 0.58 {
                        // Top Picatinny rail notches + subtle warm cooling-slot heat glow
                        let rail_slot = f_fract(wt * 18.0) < 0.36;
                        if arel < 0.18 {
                            let rv: f32 = if rail_slot { 0.028 } else { 0.095 * spec };
                            wr = rv; wg = rv * 1.03; wb = rv * 1.08;
                        } else if arel > 0.28 && rail_slot {
                            let hg = f_clamp(w_heat * 0.55, 0.0, 0.65);
                            wr = 0.024 + hg * 0.45; wg = 0.024 + hg * 0.16; wb = 0.026 + hg * 0.04;
                        }
                    } else if wt > 0.57 && wt < 0.63 {
                        // Weathered bronze barrel collar
                        wr = 0.20 * spec; wg = 0.14 * spec; wb = 0.072 * spec;
                    } else if wt > 0.66 && arel < 0.75 {
                        // Knurled grip receiver housing
                        let knurl = f_noise2(u_scr * 220.0, v_scr * 220.0) * 0.018;
                        wr = 0.036 + knurl; wg = 0.039 + knurl; wb = 0.044 + knurl;
                    }
                }
                acc_r = wr + p_flash * 0.18; acc_g = wg + p_flash * 0.08; acc_b = wb + p_flash * 0.02;
                primary_fg = 1; primary_surf = 0;
            }
        }

        // 8B. Lower-Left Tactical HUD ("Hood": smoked glass + brass hairline + HP / Armor / Rocket Ammo!)
        let in_hud = u_scr >= 0.020 && u_scr <= 0.245 && v_scr >= 0.800 && v_scr <= 0.964
                  && ((u_scr - 0.215) + (0.830 - v_scr) < 0.0);
        if in_hud {
            let on_bdr = u_scr < 0.023 || u_scr > 0.242 || v_scr < 0.804 || v_scr > 0.960
                      || ((u_scr - 0.215) + (0.830 - v_scr) > -0.005);
            // Smoked dark glass composite
            acc_r = acc_r * 0.20 + 0.014;
            acc_g = acc_g * 0.20 + 0.018;
            acc_b = acc_b * 0.20 + 0.022;
            if on_bdr { acc_r = 0.24; acc_g = 0.18; acc_b = 0.11; }
            // Row 1: HP bar (`v: 0.822..0.854`, `u: 0.052..0.220`)
            if v_scr >= 0.824 && v_scr <= 0.852 {
                let hdx = f_abs(u_scr - 0.037); let hdy = f_abs(v_scr - 0.838);
                if u_scr >= 0.030 && u_scr <= 0.044 && (hdx < 0.0025 || hdy < 0.004) {
                    acc_r = 0.58; acc_g = 0.62; acc_b = 0.64; // Cross icon
                } else if u_scr >= 0.054 && u_scr <= 0.220 {
                    let f = (u_scr - 0.054) / 0.166;
                    let seg = f_fract(f * 10.0) < 0.80;
                    if seg {
                        if f <= p_hp {
                            let low = p_hp < 0.35;
                            acc_r = if low { 0.68 } else { 0.55 };
                            acc_g = if low { 0.14 } else { 0.60 };
                            acc_b = if low { 0.10 } else { 0.62 };
                        } else { acc_r = 0.04; acc_g = 0.048; acc_b = 0.055; }
                    }
                }
            }
            // Row 2: Armor bar (`v: 0.868..0.896`)
            if v_scr >= 0.870 && v_scr <= 0.896 {
                if u_scr >= 0.031 && u_scr <= 0.043 && v_scr >= 0.873 && v_scr <= 0.893 {
                    acc_r = 0.62; acc_g = 0.36; acc_b = 0.10; // Shield icon
                } else if u_scr >= 0.054 && u_scr <= 0.220 {
                    let f = (u_scr - 0.054) / 0.166;
                    let seg = f_fract(f * 10.0) < 0.80;
                    if seg {
                        if f <= p_armor { acc_r = 0.64; acc_g = 0.36; acc_b = 0.10; }
                        else { acc_r = 0.04; acc_g = 0.045; acc_b = 0.05; }
                    }
                }
            }
            // Row 3: Rocket Ammo pips + breech reload bar (`v: 0.914..0.946`)
            if v_scr >= 0.916 && v_scr <= 0.942 && u_scr >= 0.054 && u_scr <= 0.220 {
                let f = (u_scr - 0.054) / 0.166;
                let a_norm = f_clamp(p_ammo / 24.0, 0.0, 1.0);
                if v_scr <= 0.933 {
                    let pip = f_fract(f * 6.0) < 0.72;
                    if pip && f <= a_norm { acc_r = 0.56; acc_g = 0.38; acc_b = 0.14; }
                    else if pip { acc_r = 0.04; acc_g = 0.04; acc_b = 0.045; }
                } else if v_scr >= 0.937 && f <= p_reload {
                    acc_r = 0.42; acc_g = 0.30; acc_b = 0.12;
                }
            }
            primary_fg = 1; primary_surf = 0;
        }

        // 8C. Warm-Ivory Tactical Crosshair + Hit-Confirm Brass X-Tick + Subtle Peripheral Damage Vignette!
        let cdx = f_abs(u_scr - 0.5) * wf;
        let cdy = f_abs(v_scr - 0.5) * hf;
        let on_xh = (cdx < 1.2 && cdy > 3.5 && cdy < 11.5) || (cdy < 1.2 && cdx > 3.5 && cdx < 11.5);
        let on_xh_out = (cdx < 2.2 && cdy > 2.5 && cdy < 12.5) || (cdy < 2.2 && cdx > 2.5 && cdx < 12.5);
        let on_hitx = p_hitc > 0.02 && cdx > 4.0 && cdx < 12.0 && f_abs(cdx - cdy) < 1.4;
        if on_hitx {
            acc_r = 0.92; acc_g = 0.68; acc_b = 0.28;
            primary_fg = 1; primary_surf = 0;
        } else if on_xh {
            acc_r = 0.78; acc_g = 0.72; acc_b = 0.60;
            primary_fg = 1; primary_surf = 0;
        } else if on_xh_out {
            acc_r *= 0.28; acc_g *= 0.28; acc_b *= 0.28;
            primary_fg = 1; primary_surf = 0;
        }
        if p_hurt > 0.01 {
            let ex_v = f_abs(u_scr - 0.5) * 2.0;
            let ey_v = f_abs(v_scr - 0.5) * 2.0;
            let edge_k = f_clamp((ex_v * ex_v + ey_v * ey_v - 0.45) * p_hurt * 0.55, 0.0, 0.35);
            acc_r += edge_k * 0.55; acc_g *= (1.0 - edge_k * 0.4); acc_b *= (1.0 - edge_k * 0.4);
        }
    }

    acc_r += p_flash * 0.12; acc_g += p_flash * 0.05; acc_b += p_flash * 0.015;

    if pidx < fb_out.len { fb_out[pidx] = pack_rgb_cinematic(acc_r, acc_g, acc_b, u_scr, v_scr, is_cctv); }
    if pidx < gbuf_out.len {
        let u8v: u32 = (f_clamp(primary_u, 0.0, 0.999) * 255.0) as! u32;
        let v8v: u32 = (f_clamp(primary_v, 0.0, 0.999) * 255.0) as! u32;
        let dq: u32  = (f_clamp(primary_t * 16.0, 0.0, 2047.0)) as! u32;
        gbuf_out[pidx] = (primary_surf & 15) | ((primary_fg & 1) << 4) | (u8v << 5) | (v8v << 13) | (dq << 21);
    }
}

// Packs camera, HUD telemetry, static quads, 4 articulated bots, 8 rockets, 6 explosions & 8 banner craters into `scene_f[256]`.
fn pack_scene_uniforms(st: const gsim::ArenaSim&, w: const world::ArenaWorld&,
                       is_cctv: bool, scene_f: f32[:]) {
    for i in 0..SCENE_F_LEN { scene_f[i] = 0.0; }
    var cx: f32 = st.player.px;
    var cy: f32 = st.player.py + gsim::EYE_H - st.player.land_dip;
    var cz: f32 = st.player.pz;
    var yaw: f32 = st.player.yaw;
    var pitch: f32 = st.player.pitch;

    if is_cctv {
        let ang = st.time_s * 0.42 + 0.9;
        cx = 32.0 + cos(ang) * 24.0;
        cy = 23.0;
        cz = 32.0 + sin(ang) * 24.0;
        let tx = 0.5 * (st.player.px + 32.0) - cx;
        let ty = 0.5 * (st.player.py + 8.0) - cy;
        let tz = 0.5 * (st.player.pz + 32.0) - cz;
        yaw = atan2(tx, tz);
        pitch = atan2(ty, f_sqrt(tx * tx + tz * tz));
    }

    let cp = cos(pitch); let sp = sin(pitch);
    let sy = sin(yaw);   let cyw = cos(yaw);
    let fx = sy * cp;  let fy = sp;  let fz = cyw * cp;
    let rx0 = cyw;      let ry0: f32 = 0.0; let rz0 = -sy;
    let ux0 = -sy * sp; let uy0 = cp;       let uz0 = -cyw * sp;
    // Apply critically damped FPS camera strafe-roll banking (zero GPU cost!)
    let cr = if is_cctv { 1.0 as f32 } else { cos(st.player.cam_roll) };
    let sr = if is_cctv { 0.0 as f32 } else { sin(st.player.cam_roll) };
    let rx = rx0 * cr + ux0 * sr;
    let ry = ry0 * cr + uy0 * sr;
    let rz = rz0 * cr + uz0 * sr;
    let ux = ux0 * cr - rx0 * sr;
    let uy = uy0 * cr - ry0 * sr;
    let uz = uz0 * cr - rz0 * sr;

    scene_f[0] = cx; scene_f[1] = cy; scene_f[2] = cz;
    scene_f[3] = fx; scene_f[4] = fy; scene_f[5] = fz;
    scene_f[6] = rx; scene_f[7] = ry; scene_f[8] = rz;
    scene_f[9] = ux; scene_f[10] = uy; scene_f[11] = uz;
    scene_f[12] = 0.72;
    scene_f[13] = st.time_s;
    scene_f[14] = st.time_s * 0.55;
    scene_f[15] = st.time_s * 1.15;
    scene_f[16] = if is_cctv { 1.0 } else { 0.0 };
    scene_f[17] = CCTV_W;
    scene_f[18] = CCTV_H;
    scene_f[19] = st.player_flash;
    scene_f[20] = sin(st.player.bob_phase) + st.player.sway_x * 38.0;
    scene_f[21] = abs(cos(st.player.bob_phase));
    scene_f[22] = st.player.recoil;
    scene_f[23] = f_clamp(st.player.hp / 100.0, 0.0, 1.0);
    scene_f[94] = f_clamp(st.player.armor / 100.0, 0.0, 1.0);
    scene_f[95] = st.player.ammo;
    scene_f[198] = f_clamp(1.0 - st.player.reload_t / gsim::ROCKET_CD, 0.0, 1.0);

    for qi in 0..5 {
        let q = w.quads[qi];
        let b = 24 + qi * 14;
        scene_f[b + 0] = q.cx; scene_f[b + 1] = q.cy; scene_f[b + 2] = q.cz;
        scene_f[b + 3] = q.ux; scene_f[b + 4] = q.uy; scene_f[b + 5] = q.uz;
        scene_f[b + 6] = q.vx; scene_f[b + 7] = q.vy; scene_f[b + 8] = q.vz;
        scene_f[b + 9] = q.nx; scene_f[b + 10] = q.ny; scene_f[b + 11] = q.nz;
        scene_f[b + 12] = q.hw; scene_f[b + 13] = q.hh;
    }
    for bi in 0..6 {
        let bt = st.bots[bi];
        let b = if bi < 4 { 96 + bi * 10 } else { 256 + (bi - 4) * 10 };
        scene_f[b + 0] = bt.px; scene_f[b + 1] = bt.py; scene_f[b + 2] = bt.pz;
        scene_f[b + 3] = sin(bt.yaw);
        scene_f[b + 4] = cos(bt.yaw);
        scene_f[b + 5] = if bt.alive && bi < st.active_bots { 1.0 } else { 0.0 };
        scene_f[b + 6] = bt.hurt_t;
        scene_f[b + 7] = 6 + bi;
        scene_f[b + 8] = bt.bob_phase;
        scene_f[b + 9] = bt.recoil;
    }
    scene_f[248] = st.player.hurt_t;
    scene_f[249] = st.hit_confirm_t;
    scene_f[250] = st.player.drum_ang;
    scene_f[251] = st.player.weapon_heat;
    scene_f[252] = st.player.reload_anim;
    scene_f[253] = st.player.sway_y;
    scene_f[254] = st.active_bots;
    scene_f[255] = st.player.clip;
    for pk in 0..6 {
        let b = 276 + pk * 4;
        scene_f[b + 0] = st.pickups[pk].px;
        scene_f[b + 1] = st.pickups[pk].py;
        scene_f[b + 2] = st.pickups[pk].pz;
        scene_f[b + 3] = if st.match_mode && st.pickups[pk].active { st.pickups[pk].kind } else { 0.0 };
    }
    scene_f[300] = if st.match_mode { 1.0 } else { 0.0 };
    for ri in 0..10 {
        let r = st.rockets[ri];
        let b = if ri < 8 { 136 + ri * 4 } else { 301 + (ri - 8) * 4 };
        scene_f[b + 0] = r.px; scene_f[b + 1] = r.py; scene_f[b + 2] = r.pz;
        scene_f[b + 3] = if r.active { 1.0 } else { 0.0 };
    }
    for ei in 0..6 {
        let e = st.explosions[ei];
        let b = 168 + ei * 5;
        scene_f[b + 0] = e.px; scene_f[b + 1] = e.py; scene_f[b + 2] = e.pz;
        let prog = if e.active { e.age / e.max_age } else { 1.0 };
        scene_f[b + 3] = 0.6 + prog * 3.8;
        scene_f[b + 4] = if e.active { 1.0 - prog } else { 0.0 };
    }
    // Pack up to 8 live jagged BannerCraters (`200..247`)!
    var nc: i64 = 0;
    for ci in 0..8 {
        let cr = w.banner_craters[ci];
        let b = 200 + ci * 6;
        if cr.active {
            scene_f[b + 0] = cr.quad_id;
            scene_f[b + 1] = cr.lu;
            scene_f[b + 2] = cr.lv;
            scene_f[b + 3] = cr.rad;
            scene_f[b + 4] = cr.ember;
            scene_f[b + 5] = cr.seed;
            nc += 1;
        } else {
            scene_f[b + 0] = -1.0;
        }
    }
    scene_f[199] = nc;
}

// Probes available heterogeneous GPUs (`GTX 1050 Ti` CUDA/Vulkan + `Intel UHD 630` Vulkan UMA)!
fn probe_gpus(has_cuda_out: bool&, has_vk_igpu_out: bool&, igpu_idx_out: i64&) {
    has_cuda_out = gpu::device_count_for(gpu::Backend.Cuda) > 0;
    has_vk_igpu_out = false;
    igpu_idx_out = -1;
    let nvk = gpu::device_count_for(gpu::Backend.Vulkan);
    for d in 0..nvk {
        let di = d as! i32;
        if !gpu::is_software_device(gpu::Backend.Vulkan, di) {
            let name = gpu::device_name_for(gpu::Backend.Vulkan, di);
            if find(name[..], "Intel") >= 0 || find(name[..], "UHD") >= 0 || find(name[..], "Radeon Graphics") >= 0 {
                has_vk_igpu_out = true;
                igpu_idx_out = d;
                break;
            }
        }
    }
}

// Unpacks GPU G-buffer into per-instance GT labels (`1..4` static, `6..9` bot backs, `10..15` mirror reflections),
// quantized surface UVs `(gt_u8, gt_v8)`, and FG occluder mask (`fg_mask`).
// Splits mirror reflections ONLY when separated horizontally by >110px AND sharing overlapping GT UV ranges
// (so a foreground pillar/crater splitting a single billboard NEVER creates a false second instance!).
fn unpack_gbuf(gbuf: const u32[:], w: i64, gt_inst: u16[:], gt_u8: u8[:], gt_v8: u8[:], fg_mask: u8[:]) {
    if w <= 0 || w > 2048 || gt_inst.len < gbuf.len || gt_u8.len < gbuf.len || gt_v8.len < gbuf.len || fg_mask.len < gbuf.len { return; }
    var col_seen: u8[10 * 2048] = [0; 20480];
    for i in 0..gbuf.len {
        let gb = gbuf[i];
        let sid = gb & 15;
        let is_fg = (gb >> 4) & 1;
        let keep = ((sid >= 1 && sid <= 4) || (sid >= 6 && sid <= 9)) && is_fg == 0;
        gt_inst[i] = if keep { sid as! u16 } else { 0 };
        gt_u8[i] = ((gb >> 5) & 255) as! u8;
        gt_v8[i] = ((gb >> 13) & 255) as! u8;
        fg_mask[i] = is_fg as! u8;
        if keep { col_seen[sid * w + (i % w)] = 1; }
    }
    var split_x: i64[10] = [10000; 10];
    var split_id: u16[10] = [0; 10];
    var next_id: u16 = 10;
    var any_split = false;
    for sid in 1..10 {
        if sid == 5 { continue; }
        let base = sid * w;
        var last_x: i64 = -1;
        for x in 0..w {
            if col_seen[base + x] != 0 {
                if last_x >= 0 && (x - last_x) > 110 && split_x[sid] == 10000 && next_id < 16 {
                    split_x[sid] = (last_x + x) / 2;
                    split_id[sid] = next_id;
                    next_id += 1;
                    any_split = true;
                }
                last_x = x;
            }
        }
    }
    if !any_split { return; }
    var lu_lo: i64[10] = [255; 10]; var lu_hi: i64[10] = [0; 10];
    var ru_lo: i64[10] = [255; 10]; var ru_hi: i64[10] = [0; 10];
    for i in 0..gbuf.len {
        let g: i64 = gt_inst[i];
        if g > 0 && g < 10 && split_x[g] < 10000 {
            let u: i64 = gt_u8[i];
            if (i % w) < split_x[g] {
                if u < lu_lo[g] { lu_lo[g] = u; }
                if u > lu_hi[g] { lu_hi[g] = u; }
            } else {
                if u < ru_lo[g] { ru_lo[g] = u; }
                if u > ru_hi[g] { ru_hi[g] = u; }
            }
        }
    }
    any_split = false;
    for sid in 1..10 {
        if split_x[sid] < 10000 {
            let ov = min(lu_hi[sid], ru_hi[sid]) - max(lu_lo[sid], ru_lo[sid]);
            if ov < 38 { split_x[sid] = 10000; }
            else { any_split = true; }
        }
    }
    if !any_split { return; }
    for i in 0..gbuf.len {
        let g: i64 = gt_inst[i];
        if g > 0 && g < 10 && split_x[g] < 10000 && (i % w) >= split_x[g] {
            gt_inst[i] = split_id[g];
        }
    }
}

// ============================================================================
// Canonical Multi-GPU Open, World Upload & 2-Pass CCTV+Main Dispatch Helpers
// (Single source of truth shared by `main`, `verify`, `visual_vopr_pilot`, `p3_mobo`, & `trainer`!)
// ============================================================================
fn open_arena_gpu(use_igpu: bool, has_igpu: bool, igpu_idx: i64, use_cuda: bool) -> linear gpu::DeviceContext, bool {
    if use_igpu && has_igpu { return gpu::open_backend(igpu_idx as! i32, gpu::Backend.Vulkan); }
    if use_cuda { return gpu::open_backend(0, gpu::Backend.Cuda); }
    let vk, ok_vk = gpu::open_backend(0, gpu::Backend.Vulkan);
    if ok_vk { return vk, true; }
    gpu::close(vk);
    return gpu::open_best();
}

fn open_vulkan_or_best() -> linear gpu::DeviceContext, bool {
    return open_arena_gpu(false, false, -1, false);
}

fn upload_world_if_dirty(ctx: const gpu::DeviceContext&, d_macro: const gpu::GpuBuf<u32>&,
                         d_bricks: const gpu::GpuBuf<u32>&, aw: world::ArenaWorld&) {
    if !aw.dirty_gpu { return; }
    gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
    gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
    aw.dirty_gpu = false;
}

fn dispatch_arena_pair(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                       d_macro: const gpu::GpuBuf<u32>&, d_bricks: const gpu::GpuBuf<u32>&,
                       d_scene: const gpu::GpuBuf<f32>&, d_cctv: const gpu::GpuBuf<u32>&,
                       d_cctv_g: const gpu::GpuBuf<u32>&,
                       d_fb: const gpu::GpuBuf<u32>&, d_gbuf: const gpu::GpuBuf<u32>&,
                       st: const gsim::ArenaSim&, aw: const world::ArenaWorld&,
                       w: i64, h: i64, pov_cctv: bool,
                       scene_f: f32[:], host_fb: u32[:], host_gbuf: u32[:],
                       need_gbuf: bool) -> f32 {
    pack_scene_uniforms(st, aw, true, scene_f);
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
    let a1: u64[14] = [
        gpu::arg_u32(CCTV_W as! u32), gpu::arg_u32(CCTV_H as! u32),
        gpu::buf_ptr<u32>(d_macro),  gpu::arg_u32(world::MACRO_N as! u32),
        gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
        gpu::buf_ptr<f32>(d_scene),  gpu::arg_u32(SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_cctv),   gpu::arg_u32((CCTV_W * CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_cctv),   gpu::arg_u32((CCTV_W * CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_cctv_g), gpu::arg_u32((CCTV_W * CCTV_H) as! u32),
    ];
    var p1 = gpu::begin_compute(ctx);
    gpu::dispatch(p1, k, ((CCTV_W + 15) / 16) as! u32, ((CCTV_H + 15) / 16) as! u32, 1, 16, 16, 1, 0, a1[..]);
    let _, ms1 = gpu::end_compute(p1);

    pack_scene_uniforms(st, aw, pov_cctv, scene_f);
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
    let a2: u64[14] = [
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::buf_ptr<u32>(d_macro),  gpu::arg_u32(world::MACRO_N as! u32),
        gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
        gpu::buf_ptr<f32>(d_scene),  gpu::arg_u32(SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_cctv),   gpu::arg_u32((CCTV_W * CCTV_H) as! u32),
        gpu::buf_ptr<u32>(d_fb),     gpu::arg_u32((w * h) as! u32),
        gpu::buf_ptr<u32>(d_gbuf),   gpu::arg_u32((w * h) as! u32),
    ];
    var p2 = gpu::begin_compute(ctx);
    gpu::dispatch(p2, k, ((w + 15) / 16) as! u32, ((h + 15) / 16) as! u32, 1, 16, 16, 1, 0, a2[..]);
    let _, ms2 = gpu::end_compute(p2);

    gpu::readback_u32s(ctx, d_fb, host_fb);
    if need_gbuf { gpu::readback_u32s(ctx, d_gbuf, host_gbuf); }
    return ms1 + ms2;
}
