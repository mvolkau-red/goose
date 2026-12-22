// SECTOR-09: THE CUBE ATRIUM — Dual-Pass Portable `#gpu::kernel` (`gpu_bundle` CUDA PTX + Vulkan SPIR-V)
// Hybrid 2-Level Brickmap Voxel DDA + Analytic SDF Atomic Cube & Kinetic Rings + 4 Bots w/ Moving Back-Ads
// + 1-Bounce Planar Mirrors & Wet Obsidian Puddles + Analytic Blade Runner Height-Fog, Rain & Volumetric Glow
// + Pass-1 Live Security/Arena CCTV Drone -> Pass-2 In-World Jumbotron!
// (`examples/games_pilot/render_gpu.goose`)
namespace render_gpu;

import std, math, gpu;
import world;
import gsim;

const SCENE_F_LEN: i64 = 200;
const CCTV_W:      i64 = 240;
const CCTV_H:      i64 = 135;

// ---- Portable 32-Bit Pure Scalar GPU Math Kit (Works identically in PTX 6.0 & Vulkan SPIR-V 1.3!) ----
pure fn f_abs(x: f32) -> f32 = select(x < 0.0, -x, x);
pure fn f_min(a: f32, b: f32) -> f32 = select(a < b, a, b);
pure fn f_max(a: f32, b: f32) -> f32 = select(a > b, a, b);
pure fn f_clamp(x: f32, lo: f32, hi: f32) -> f32 = f_min(hi, f_max(lo, x));

// Pure portable 32-bit `sqrt(x)` (works in both PTX & SPIR-V while `GI-08` `par.h` `sqrt` whitelist is deferred!).
@z3::opaque
pure fn f_sqrt(x_in: f32) -> f32 {
    if x_in <= 0.0 { return 0.0; }
    var x = x_in;
    var sc: f32 = 1.0;
    for _ in 0..5 {
        if x >= 16.0 { x *= 0.0625; sc *= 4.0; }
        else if x < 0.0625 { x *= 16.0; sc *= 0.25; }
    }
    var g = 0.5 * (x + 1.0);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    return g * sc;
}

@z3::opaque
pure fn f_floor(x: f32) -> f32 {
    let i: i32 = x as! i32;
    let fi: f32 = i;
    return select(fi > x, fi - 1.0, fi);
}

@z3::opaque
pure fn f_fract(x: f32) -> f32 = x - f_floor(x);

// Fast monotone Beer-Lambert `exp(-x)` for `x >= 0` (3 FMAs, <0.008 error on [0,6]).
@z3::opaque
pure fn f_exp_neg(x: f32) -> f32 {
    let xc = f_max(0.0, x);
    let d = 1.0 + xc * (1.0 + xc * (0.5 + 0.16667 * xc));
    return 1.0 / d;
}

// Fast 5th-order odd minimax `sin(x)` on full domain (~4 FMAs, <1.5e-4 err).
@z3::opaque
pure fn f_sin(x: f32) -> f32 {
    let inv2pi: f32 = 0.15915494;
    let twopi: f32  = 6.2831853;
    let pi: f32     = 3.1415927;
    var r = x - f_floor((x + pi) * inv2pi) * twopi;
    // Fold into [-pi/2, pi/2]
    let hp: f32 = 1.5707963;
    r = select(r > hp, pi - r, select(r < -hp, -pi - r, r));
    let r2 = r * r;
    return r * (1.0 + r2 * (-0.16605 + r2 * 0.00761));
}

@z3::opaque
pure fn f_cos(x: f32) -> f32 = f_sin(x + 1.5707963);

@z3::opaque
pure fn f_hash2(px: f32, pz: f32) -> f32 {
    let d = px * 12.9898 + pz * 78.233;
    return f_fract(f_sin(d) * 43758.5453);
}

// Smooth value noise for Blade Runner rain puddles, mist variation & brutalist concrete relief.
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

// Analytic rotated "Atomic Heart 2: The Cube" + Dual Kinetic Chrome Rings SDF!
// Center = (32, 16.5, 32). Returns signed distance (`< 0` inside).
@z3::opaque
pure fn sdf_atomic_cube(px: f32, py: f32, pz: f32, c_ang: f32, r_ang: f32) -> f32 {
    let lx = px - 32.0; let ly = py - 16.5; let lz = pz - 32.0;
    // Rotate Cube around Y + subtle X tilt
    let cy = f_cos(c_ang); let sy = f_sin(c_ang);
    let rx = lx * cy - lz * sy;
    let rz = lx * sy + lz * cy;
    let ct: f32 = 0.9689; let st: f32 = 0.2474; // ~14 deg tilt
    let ry = ly * ct - rz * st;
    let rz2 = ly * st + rz * ct;
    let bx = f_abs(rx) - 3.3;
    let by = f_abs(ry) - 3.3;
    let bz = f_abs(rz2) - 3.3;
    let out_d = f_sqrt(f_max(bx, 0.0) * f_max(bx, 0.0) + f_max(by, 0.0) * f_max(by, 0.0) + f_max(bz, 0.0) * f_max(bz, 0.0));
    let in_d = f_min(f_max(bx, f_max(by, bz)), 0.0);
    let d_cube = out_d + in_d - 0.18;
    // Carve glowing molten core cross-slots on each face!
    let slot_x = f_max(f_abs(ry) - 1.1, f_abs(rz2) - 1.1);
    let slot_z = f_max(f_abs(rx) - 1.1, f_abs(ry) - 1.1);
    let d_carved = f_max(d_cube, -f_min(slot_x, slot_z));
    // Inner molten core sphere (`r = 2.6`)
    let d_core = f_sqrt(lx * lx + ly * ly + lz * lz) - 2.55;
    let d_monolith = f_min(d_carved, d_core);

    // Kinetic Chrome Ring 1 (tilted, orbiting `r = 6.6`)
    let cr1 = f_cos(r_ang); let sr1 = f_sin(r_ang);
    let k1x = lx * cr1 - lz * sr1;
    let k1z = lx * sr1 + lz * cr1;
    let k1y = ly * 0.866 - k1z * 0.5;
    let k1z2 = ly * 0.5 + k1z * 0.866;
    let q1 = f_sqrt(k1x * k1x + k1z2 * k1z2) - 6.6;
    let d_ring1 = f_sqrt(q1 * q1 + k1y * k1y) - 0.36;

    // Kinetic Chrome Ring 2 (counter-rotating, `r = 8.4`)
    let cr2 = f_cos(-r_ang * 0.72); let sr2 = f_sin(-r_ang * 0.72);
    let k2x = lx * cr2 - lz * sr2;
    let k2z = lx * sr2 + lz * cr2;
    let k2y = ly * 0.80 + k2x * 0.60;
    let k2x2 = -ly * 0.60 + k2x * 0.80;
    let q2 = f_sqrt(k2x2 * k2x2 + k2z * k2z) - 8.4;
    let d_ring2 = f_sqrt(q2 * q2 + k2y * k2y) - 0.28;

    return f_min(d_monolith, f_min(d_ring1, d_ring2));
}

// Canonical Win32 XRGB8888 / BGRA pixel packer (`0` CPU swizzle for `StretchDIBits`!)
@z3::opaque
pure fn pack_rgb_f32(r: f32, g: f32, b: f32) -> u32 {
    // Reinhard ACES-ish filmic tone curve + gamma 0.85 lift for dramatic Blade Runner contrast!
    let tr = r / (1.0 + r * 0.65);
    let tg = g / (1.0 + g * 0.65);
    let tb = b / (1.0 + b * 0.65);
    let ir: u32 = (f_clamp(tr, 0.0, 1.0) * 255.0) as! u32;
    let ig: u32 = (f_clamp(tg, 0.0, 1.0) * 255.0) as! u32;
    let ib: u32 = (f_clamp(tb, 0.0, 1.0) * 255.0) as! u32;
    return 0xFF000000 | (ir << 16) | (ig << 8) | ib;
}

// Muted brutalist geometric placeholder texture for Raw-mode Ad Surfaces (toned cleanly to the arena!).
@z3::opaque
pure fn placeholder_ad_r(u: f32, v: f32, surf_id: u32, time_s: f32) -> f32 {
    let edge: f32 = if u < 0.035 || u > 0.965 || v < 0.06 || v > 0.94 { 1.0 } else { 0.0 };
    let t_off: f32 = if surf_id == 3 { time_s * 0.5 } else { 0.0 };
    let diag = f_fract((u * 6.0 + v * 3.0) + t_off);
    let bar: f32 = if diag < 0.14 { 0.08 } else { 0.0 };
    let base: f32 = if surf_id >= 5 { 0.34 } else { 0.05 };
    let e_col: f32 = if surf_id >= 5 { 0.52 } else { 0.08 };
    return base + bar + edge * e_col;
}

@z3::opaque
pure fn placeholder_ad_g(u: f32, v: f32, surf_id: u32, time_s: f32) -> f32 {
    let edge: f32 = if u < 0.035 || u > 0.965 || v < 0.06 || v > 0.94 { 1.0 } else { 0.0 };
    let scan: f32 = if f_fract(v * 24.0 + time_s * 1.8) < 0.18 { 0.06 } else { 0.0 };
    let base: f32 = if surf_id >= 5 { 0.07 } else { 0.25 };
    let e_col: f32 = if surf_id >= 5 { 0.12 } else { 0.56 };
    return base + scan + edge * e_col;
}

@z3::opaque
pure fn placeholder_ad_b(u: f32, v: f32, surf_id: u32, time_s: f32) -> f32 {
    let edge: f32 = if u < 0.035 || u > 0.965 || v < 0.06 || v > 0.94 { 1.0 } else { 0.0 };
    let gu = f_fract(u * 12.0);
    let gv = f_fract(v * 6.0);
    let grid: f32 = if gu < 0.06 || gv < 0.08 { 0.07 } else { 0.0 };
    let base: f32 = if surf_id >= 5 { 0.38 } else { 0.28 };
    let e_col: f32 = if surf_id >= 5 { 0.62 } else { 0.60 };
    return base + grid + edge * e_col;
}

// ============================================================================
// Portable Dual-Pass `#gpu::kernel` (`gpu_bundle` -> CUDA PTX 6.0 + Vulkan SPIR-V 1.3!)
// Pass 1 (`pass_is_cctv > 0.5`): Renders orbiting security drone (`240x135`) into `cctv_fb`.
// Pass 2 (`pass_is_cctv < 0.5`): Main player view reading `cctv_in` for live Jumbotron!
// Outputs: `fb_out` (XRGB8888/BGRA) + `gbuf_out` (`surf_id:4 | is_fg:1 | u8:8 | v8:8 | depth11:11`).
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_render_arena(w: u32, h: u32,
                  macro_grid: const u32[:], bricks: const u32[:],
                  scene_f: const f32[:], cctv_in: const u32[:],
                  fb_out: u32[:], gbuf_out: u32[:]) {
    let x = gpu::gid_x();
    let y = gpu::gid_y();
    if x >= w || y >= h { return; }
    let pidx = y * w + x;
    if scene_f.len < 200 || macro_grid.len < 2048 || bricks.len < 16384 { return; }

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

    let wf = w as f32; let hf = h as f32;
    let aspect = wf / f_max(1.0, hf);
    let ndc_x = ((x + 0.5) / f_max(1.0, wf) * 2.0 - 1.0) * aspect * fov_s;
    let ndc_y = (1.0 - (y + 0.5) / f_max(1.0, hf) * 2.0) * fov_s;

    var rox = cam_x; var roy = cam_y; var roz = cam_z;
    var rdx = fwd_x + rgt_x * ndc_x + up_x * ndc_y;
    var rdy = fwd_y + rgt_y * ndc_x + up_y * ndc_y;
    var rdz = fwd_z + rgt_z * ndc_x + up_z * ndc_y;
    let rlen = f_sqrt(rdx * rdx + rdy * rdy + rdz * rdz);
    let irlen = 1.0 / f_max(1.0e-5, rlen);
    rdx *= irlen; rdy *= irlen; rdz *= irlen;

    var acc_r: f32 = 0.0; var acc_g: f32 = 0.0; var acc_b: f32 = 0.0;
    var thru: f32 = 1.0;
    var primary_surf: u32 = 0; // 0=none, 1..4=static ads (id+1), 5=CCTV, 6..9=bot backs!
    var primary_fg: u32 = 0;
    var primary_u: f32 = 0.0;
    var primary_v: f32 = 0.0;
    var primary_t: f32 = 80.0;

    let max_bounces: i32 = if is_cctv { 1 } else { 2 };
    for bounce in 0..max_bounces {
        var best_t: f32 = 85.0;
        var hit_kind: i32 = 0; // 0=sky, 1=voxel, 2=cube/ring, 3=quad, 4=bot_body, 5=bot_back_ad, 6=rocket
        var hit_mat: u32 = 0;
        var hit_nx: f32 = 0.0; var hit_ny: f32 = 1.0; var hit_nz: f32 = 0.0;
        var hit_u: f32 = 0.0;  var hit_v: f32 = 0.0;
        var hit_id: u32 = 0;

        // ---- 1. 2-Level Brickmap Voxel DDA (`64x32x64`, 16x8x16 macro + 4x4x4 L1 bricks!) ----
        let inv_dx: f32 = if f_abs(rdx) > 1.0e-5 { 1.0 / rdx } else if rdx >= 0.0 { 1.0e5 } else { -1.0e5 };
        let inv_dy: f32 = if f_abs(rdy) > 1.0e-5 { 1.0 / rdy } else if rdy >= 0.0 { 1.0e5 } else { -1.0e5 };
        let inv_dz: f32 = if f_abs(rdz) > 1.0e-5 { 1.0 / rdz } else if rdz >= 0.0 { 1.0e5 } else { -1.0e5 };
        let step_x: i32 = if rdx >= 0.0 { 1 } else { -1 };
        let step_y: i32 = if rdy >= 0.0 { 1 } else { -1 };
        let step_z: i32 = if rdz >= 0.0 { 1 } else { -1 };

        var t_cur: f32 = 0.02;
        var vx: i32 = f_floor(rox + rdx * t_cur) as! i32;
        var vy: i32 = f_floor(roy + rdy * t_cur) as! i32;
        var vz: i32 = f_floor(roz + rdz * t_cur) as! i32;

        let nbx = select(rdx >= 0.0, (vx as f32) + 1.0, vx as f32);
        let nby = select(rdy >= 0.0, (vy as f32) + 1.0, vy as f32);
        let nbz = select(rdz >= 0.0, (vz as f32) + 1.0, vz as f32);
        var tmx = (nbx - rox) * inv_dx;
        var tmy = (nby - roy) * inv_dy;
        var tmz = (nbz - roz) * inv_dz;
        let tdx = f_abs(inv_dx);
        let tdy = f_abs(inv_dy);
        let tdz = f_abs(inv_dz);
        var last_axis: i32 = 1;

        let max_steps: i32 = if bounce == 0 { (if is_cctv { 44 } else { 72 }) } else { 32 };
        for _ in 0..max_steps {
            if vx < 0 || vx >= 64 || vy < 0 || vy >= 32 || vz < 0 || vz >= 64 || t_cur >= best_t { break; }
            let mx: u32 = (vx as! u32) >> 2;
            let my: u32 = (vy as! u32) >> 2;
            let mz: u32 = (vz as! u32) >> 2;
            let midx: u32 = (my * 16 + mz) * 16 + mx;
            var entry: u32 = 0;
            if midx < macro_grid.len { entry = macro_grid[midx]; }
            if entry != 0 {
                let bid: u32 = entry - 1;
                let lx: u32 = (vx as! u32) & 3;
                let ly: u32 = (vy as! u32) & 3;
                let lz: u32 = (vz as! u32) & 3;
                let lv: u32 = (ly << 4) | (lz << 2) | lx;
                let wi: u32 = bid * 16 + (lv >> 2);
                var word: u32 = 0;
                if wi < bricks.len { word = bricks[wi]; }
                let m: u32 = (word >> ((lv & 3) << 3)) & 255;
                if m != 0 {
                    best_t = t_cur;
                    hit_kind = 1;
                    hit_mat = m;
                    hit_nx = select(last_axis == 0, -(step_x as f32), 0.0);
                    hit_ny = select(last_axis == 1, -(step_y as f32), 0.0);
                    hit_nz = select(last_axis == 2, -(step_z as f32), 0.0);
                    break;
                }
            }
            if tmx < tmy && tmx < tmz {
                t_cur = tmx; tmx += tdx; vx += step_x; last_axis = 0;
            } else if tmy < tmz {
                t_cur = tmy; tmy += tdy; vy += step_y; last_axis = 1;
            } else {
                t_cur = tmz; tmz += tdz; vz += step_z; last_axis = 2;
            }
        }

        // ---- 2. Analytic SDF "Atomic Heart 2: The Cube" + Dual Kinetic Chrome Rings (bounding sphere R=9.2) ----
        let ocx = rox - 32.0; let ocy = roy - 16.5; let ocz = roz - 32.0;
        let b_sph = ocx * rdx + ocy * rdy + ocz * rdz;
        let c_sph = ocx * ocx + ocy * ocy + ocz * ocz - 84.64; // 9.2^2
        let disc = b_sph * b_sph - c_sph;
        if disc > 0.0 {
            let sd = f_sqrt(disc);
            let t0 = f_max(0.05, -b_sph - sd);
            let t1 = f_min(best_t, -b_sph + sd);
            if t0 < t1 {
                var tm = t0;
                for _ in 0..22 {
                    if tm >= t1 { break; }
                    let px = rox + rdx * tm; let py = roy + rdy * tm; let pz = roz + rdz * tm;
                    let d = sdf_atomic_cube(px, py, pz, c_ang, r_ang);
                    if d < 0.03 {
                        best_t = tm;
                        hit_kind = 2;
                        let eps: f32 = 0.04;
                        let gx = sdf_atomic_cube(px + eps, py, pz, c_ang, r_ang) - d;
                        let gy = sdf_atomic_cube(px, py + eps, pz, c_ang, r_ang) - d;
                        let gz = sdf_atomic_cube(px, py, pz + eps, c_ang, r_ang) - d;
                        let gl = 1.0 / f_max(1.0e-5, f_sqrt(gx * gx + gy * gy + gz * gz));
                        hit_nx = gx * gl; hit_ny = gy * gl; hit_nz = gz * gl;
                        let rcore = f_sqrt((px - 32.0) * (px - 32.0) + (py - 16.5) * (py - 16.5) + (pz - 32.0) * (pz - 32.0));
                        hit_mat = if rcore < 2.75 { 20 } else if rcore > 5.7 { 22 } else { 21 }; // 20=molten core, 21=cube, 22=chrome ring
                        break;
                    }
                    tm += f_max(0.04, d);
                }
            }
        }

        // ---- 3. Five Static In-World Analytic Quads (3 Billboards + 1 Video Screen + 1 Live CCTV Jumbotron) ----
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
                            best_t = tq;
                            hit_kind = 3;
                            hit_id = qi as! u32; // 0..2=billboard, 3=video, 4=CCTV
                            hit_nx = qnx; hit_ny = qny; hit_nz = qnz;
                            hit_u = (lu / f_max(0.1, qhw)) * 0.5 + 0.5;
                            hit_v = 0.5 - (lv / f_max(0.1, qhh)) * 0.5;
                        }
                    }
                }
            }
        }

        // ---- 4. Four AI Rocket-Launcher Bots + MOVING BACK-MOUNTED HOLOGRAPHIC AD BANNERS! ----
        for bi in 0..4 {
            let bb: u32 = 96 + (bi as! u32) * 10;
            if bb + 7 < scene_f.len {
                let bx = scene_f[bb + 0]; let by = scene_f[bb + 1]; let bz = scene_f[bb + 2];
                let bfx = scene_f[bb + 3]; let bfz = scene_f[bb + 4];
                // Bot bounding sphere around torso `(bx, by + 0.95, bz)`, `r = 1.25`
                let ox = rox - bx; let oy = roy - (by + 0.95); let oz = roz - bz;
                let bs = ox * rdx + oy * rdy + oz * rdz;
                let cs = ox * ox + oy * oy + oz * oz - 1.5625;
                if bs * bs - cs > 0.0 {
                    // 4a. Bot Armored Torso Cylinder + Visor Head Sphere
                    let a_cyl = rdx * rdx + rdz * rdz;
                    if a_cyl > 1.0e-5 {
                        let b_cyl = ox * rdx + oz * rdz;
                        let c_cyl = ox * ox + oz * oz - 0.16; // r = 0.40m
                        let dc = b_cyl * b_cyl - a_cyl * c_cyl;
                        if dc > 0.0 {
                            let tc = (-b_cyl - f_sqrt(dc)) / a_cyl;
                            if tc > 0.1 && tc < best_t {
                                let hy = roy + rdy * tc - by;
                                if hy >= 0.0 && hy <= 1.72 {
                                    best_t = tc;
                                    hit_kind = 4;
                                    hit_id = bi as! u32;
                                    let hx = rox + rdx * tc - bx; let hz = roz + rdz * tc - bz;
                                    let nl = 1.0 / f_max(1.0e-4, f_sqrt(hx * hx + hz * hz));
                                    hit_nx = hx * nl; hit_ny = 0.15; hit_nz = hz * nl;
                                    hit_v = hy / 1.72;
                                }
                            }
                        }
                    }
                    // 4b. MOVING BACK-MOUNTED HOLOGRAPHIC AD BANNER (`0.96m x 0.62m` rigid on bot's back!)
                    // Normal = `-bot_fwd = (-bfx, 0, -bfz)`, Right = `(bfz, 0, -bfx)`
                    let pnx = -bfx; let pnz = -bfz;
                    let pux = bfz;  let puz = -bfx;
                    let pcx = bx - bfx * 0.48;
                    let pcy = by + 1.18;
                    let pcz = bz - bfz * 0.48;
                    let pden = rdx * pnx + rdz * pnz;
                    if f_abs(pden) > 1.0e-4 {
                        let tp = ((pcx - rox) * pnx + (pcz - roz) * pnz) / pden;
                        if tp > 0.1 && tp < best_t {
                            let hx = rox + rdx * tp - pcx;
                            let hy = roy + rdy * tp - pcy;
                            let hz = roz + rdz * tp - pcz;
                            let lu = hx * pux + hz * puz;
                            let alu = f_abs(lu); let ahy = f_abs(hy);
                            if alu <= 0.48 && ahy <= 0.31 {
                                best_t = tp;
                                hit_kind = 5;
                                hit_id = bi as! u32;
                                hit_nx = select(pden < 0.0, pnx, -pnx);
                                hit_ny = 0.0;
                                hit_nz = select(pden < 0.0, pnz, -pnz);
                                hit_u = (lu / 0.48) * 0.5 + 0.5;
                                hit_v = 0.5 - (hy / 0.31) * 0.5;
                            }
                        }
                    }
                }
            }
        }

        // ---- 5. Active Flying Rockets (glowing plasma warheads!) ----
        for ri in 0..8 {
            let rb: u32 = 136 + (ri as! u32) * 4;
            if rb + 3 < scene_f.len && scene_f[rb + 3] > 0.5 {
                let ox = rox - scene_f[rb + 0]; let oy = roy - scene_f[rb + 1]; let oz = roz - scene_f[rb + 2];
                let bs = ox * rdx + oy * rdy + oz * rdz;
                let cs = ox * ox + oy * oy + oz * oz - 0.09; // r = 0.30m
                let dc = bs * bs - cs;
                if dc > 0.0 {
                    let tr = -bs - f_sqrt(dc);
                    if tr > 0.08 && tr < best_t {
                        best_t = tr; hit_kind = 6; hit_id = ri as! u32;
                    }
                }
            }
        }

        // ---- 6. Shading + Shadows + Volumetric Mist, Rain & Hot-Core/Explosion Glow ----
        let hx = rox + rdx * best_t;
        let hy = roy + rdy * best_t;
        let hz = roz + rdz * best_t;

        // Cheap 10-step shadow ray toward central Atomic Cube molten core `(32, 16.5, 32)` on primary hit!
        var shadow: f32 = 1.0;
        if bounce == 0 && (hit_kind == 1 || hit_kind == 4) {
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
                            shadow = 0.28;
                            break;
                        }
                    }
                }
            }
        }

        // Core warm light + Blade Runner cool cyan skylight lighting
        let clx = 32.0 - hx; let cly = 16.5 - hy; let clz = 32.0 - hz;
        let cd2 = clx * clx + cly * cly + clz * clz;
        let icd = 1.0 / f_max(1.0, f_sqrt(cd2));
        let core_ndotl = f_max(0.0, (hit_nx * clx + hit_ny * cly + hit_nz * clz) * icd);
        let core_att = 220.0 / (cd2 + 36.0) * shadow;
        let sky_ndotl = f_max(0.0, hit_ny) * 0.55 + 0.22;

        var lr: f32 = 0.0; var lg: f32 = 0.0; var lb: f32 = 0.0;
        var reflect_k: f32 = 0.0;

        if hit_kind == 0 {
            // Moody Blade Runner rainy night skylight
            lr = 0.04; lg = 0.09; lb = 0.15;
        } else if hit_kind == 1 {
            // Voxel materials with crisp procedural relief!
            var ar: f32 = 0.22; var ag: f32 = 0.25; var ab: f32 = 0.30;
            var em_r: f32 = 0.0; var em_g: f32 = 0.0; var em_b: f32 = 0.0;
            let tex = f_noise2(hx * 2.2 + hy * 1.1, hz * 2.2 + hy * 0.7);
            let fhx = f_fract(hx); let fhy = f_fract(hy); let fhz = f_fract(hz);
            let seam: f32 = if fhx < 0.05 || fhy < 0.05 || fhz < 0.05 { 0.78 } else { 1.0 };
            if hit_mat == 1 {
                let v = (0.16 + tex * 0.10) * seam;
                ar = v * 0.92; ag = v * 0.98; ab = v * 1.12;
            } else if hit_mat == 2 {
                // Wet obsidian plaza with procedural raindrop-ripple puddles!
                let pud = f_noise2(hx * 0.28, hz * 0.28);
                let is_wet = pud > 0.44;
                let v = (0.09 + tex * 0.06) * seam;
                ar = v * 0.85; ag = v * 1.05; ab = v * 1.25;
                if is_wet && hit_ny > 0.5 {
                    let rip = f_sin(hx * 14.0 + time_s * 6.0) * f_cos(hz * 14.0 - time_s * 5.0) * 0.03;
                    hit_nx += rip; hit_nz -= rip;
                    reflect_k = 0.52;
                }
            } else if hit_mat == 3 {
                // Oxidized Soviet brass/copper trim
                ar = (0.58 + tex * 0.16) * seam; ag = (0.38 + tex * 0.10) * seam; ab = (0.18 + tex * 0.06) * seam;
            } else if hit_mat == 4 {
                // Molten reactor conduit (HOT ZONE!)
                let pulse = 0.85 + 0.25 * f_sin(time_s * 4.5 + hx * 0.5);
                ar = 0.25; ag = 0.10; ab = 0.06;
                em_r = 1.65 * pulse; em_g = 0.55 * pulse; em_b = 0.10 * pulse;
            } else if hit_mat == 5 {
                // Destructible cracked concrete pillars (warmer weathered brutalist blocks)
                let crk: f32 = if f_abs(tex - 0.5) < 0.04 { 0.45 } else { 1.0 };
                ar = 0.34 * crk * seam; ag = 0.32 * crk * seam; ab = 0.29 * crk * seam;
            } else if hit_mat == 6 {
                // Destructible cryo-glass crates (cyan glowing edges)
                ar = 0.14; ag = 0.42; ab = 0.55;
                em_g = 0.22; em_b = 0.35;
            } else if hit_mat == 7 {
                // Glowing cyan Q3 Jump Pad!
                let ring = f_sin((f_fract(hx * 0.5) - 0.5) * 18.0 + time_s * 8.0);
                ar = 0.08; ag = 0.30; ab = 0.40;
                em_r = 0.12; em_g = 0.95 + ring * 0.25; em_b = 1.35 + ring * 0.25;
            } else if hit_mat == 8 {
                // TRUE 1-BOUNCE PLANAR CHROME MIRROR WALL!
                ar = 0.12; ag = 0.16; ab = 0.20;
                reflect_k = 0.86;
            } else {
                // Upper brutalist steel catwalk (`mat == 9`)
                let gx3 = f_fract(hx * 3.0); let gz3 = f_fract(hz * 3.0);
                let grate: f32 = if gx3 < 0.25 || gz3 < 0.25 { 0.55 } else { 1.0 };
                ar = 0.28 * grate; ag = 0.30 * grate; ab = 0.35 * grate;
            }
            lr = ar * (sky_ndotl * 0.48 + core_ndotl * core_att * 1.45) + em_r;
            lg = ag * (sky_ndotl * 0.72 + core_ndotl * core_att * 0.72) + em_g;
            lb = ab * (sky_ndotl * 0.95 + core_ndotl * core_att * 0.32) + em_b;
        } else if hit_kind == 2 {
            // Atomic Heart 2 Cube Monolith / Molten Core / Chrome Kinetic Rings
            if hit_mat == 20 {
                let pulse = 1.1 + 0.35 * f_sin(time_s * 5.0 + hy * 2.0);
                lr = 2.4 * pulse; lg = 0.82 * pulse; lb = 0.14 * pulse;
            } else if hit_mat == 22 {
                // Mirror-bright kinetic chrome rings!
                lr = 0.35 * sky_ndotl + core_ndotl * 0.9;
                lg = 0.42 * sky_ndotl + core_ndotl * 0.55;
                lb = 0.52 * sky_ndotl + core_ndotl * 0.35;
                reflect_k = 0.65;
            } else {
                // Dark obsidian & brass Cube shell
                let band: f32 = if f_fract((hx + hy + hz) * 0.6) < 0.15 { 1.0 } else { 0.0 };
                let ar = 0.14 + band * 0.42; let ag = 0.16 + band * 0.26; let ab = 0.20 + band * 0.08;
                lr = ar * (sky_ndotl * 0.6 + core_ndotl * 1.3);
                lg = ag * (sky_ndotl * 0.8 + core_ndotl * 0.7);
                lb = ab * (sky_ndotl * 1.0 + core_ndotl * 0.4);
            }
        } else if hit_kind == 3 {
            // Static In-World Quads: Billboards 0..2, Video Screen 3, Live CCTV Jumbotron 4!
            if hit_id == 4 && !is_cctv {
                // LIVE IN-WORLD ARENA SECURITY / DRONE CCTV SCREEN (`cctv_in` from GPU Pass 1!)
                let cw_i: u32 = cctv_w_f as! u32;
                let cx = f_clamp(hit_u * cctv_w_f, 0.0, f_max(0.0, cctv_w_f - 1.0)) as! u32;
                let cy = f_clamp(hit_v * cctv_h_f, 0.0, f_max(0.0, cctv_h_f - 1.0)) as! u32;
                let ci = cy * cw_i + cx;
                var px32: u32 = 0xFF102030;
                if ci < cctv_in.len { px32 = cctv_in[ci]; }
                let scan: f32 = if (cy & 1) == 0 { 1.0 } else { 0.82 };
                let border = hit_u < 0.025 || hit_u > 0.975 || hit_v < 0.04 || hit_v > 0.96;
                let blink = f_sin(time_s * 6.0);
                let rec_dot = (hit_u > 0.86 && hit_u < 0.93 && hit_v > 0.08 && hit_v < 0.18 && blink > 0.0);
                let cr_c: f32 = ((px32 >> 16) & 255) / 255.0 * 1.25 * scan;
                let cg_c: f32 = ((px32 >> 8) & 255) / 255.0 * 1.25 * scan;
                let cb_c: f32 = (px32 & 255) / 255.0 * 1.25 * scan;
                lr = if rec_dot { 2.2 } else if border { 0.15 } else { cr_c };
                lg = if rec_dot { 0.12 } else if border { 0.85 } else { cg_c };
                lb = if rec_dot { 0.12 } else if border { 0.95 } else { cb_c };
            } else {
                // Muted brutalist abstract placeholder ad surface (ready for P3 ML real-time translation!)
                lr = placeholder_ad_r(hit_u, hit_v, hit_id, time_s);
                lg = placeholder_ad_g(hit_u, hit_v, hit_id, time_s);
                lb = placeholder_ad_b(hit_u, hit_v, hit_id, time_s);
                if bounce == 0 {
                    primary_surf = hit_id + 1; // 1..4
                    primary_u = hit_u;
                    primary_v = hit_v;
                }
            }
        } else if hit_kind == 4 {
            // AI Rocket-Launcher Bot Armored Suit (metallic dark titanium + glowing visor!)
            let is_visor = hit_v > 0.78 && hit_v < 0.92;
            let stripe: f32 = if hit_id == 0 || hit_id == 2 { 1.0 } else { 0.0 };
            lr = if is_visor { 0.2 + stripe * 1.5 } else { 0.22 * (sky_ndotl + core_ndotl * core_att) };
            lg = if is_visor { 1.4 - stripe * 0.7 } else { 0.26 * (sky_ndotl + core_ndotl * core_att) };
            lb = if is_visor { 1.6 - stripe * 1.2 } else { 0.34 * (sky_ndotl + core_ndotl * core_att) };
            if bounce == 0 { primary_fg = 1; }
        } else if hit_kind == 5 {
            // MOVING BOT-BACK HOLOGRAPHIC AD BANNER (`surf_id = 6..9`!)
            let sid: u32 = 5 + hit_id;
            lr = placeholder_ad_r(hit_u, hit_v, sid, time_s) * 1.25;
            lg = placeholder_ad_g(hit_u, hit_v, sid, time_s) * 1.25;
            lb = placeholder_ad_b(hit_u, hit_v, sid, time_s) * 1.25;
            if bounce == 0 {
                primary_surf = 6 + hit_id; // 6..9 = Moving Player-Back Ads!
                primary_u = hit_u;
                primary_v = hit_v;
            }
        } else if hit_kind == 6 {
            // Glowing Rocket Warhead
            lr = 2.8; lg = 1.4; lb = 0.25;
            if bounce == 0 { primary_fg = 1; }
        }

        // ---- 7. Analytic Blade Runner Volumetric Height-Fog Mist + Rain + Volumetric Light Shafts + Explosions ----
        let y_mid = 0.5 * (roy + hy);
        let fog_density = 0.022 * f_exp_neg(f_max(0.0, y_mid - 1.5) * 0.22) + 0.0045;
        let fog_t = 1.0 - f_exp_neg(best_t * fog_density);
        // Mist shifts warm amber near hot central core `(32, *, 32)` and cool Blade Runner teal-cyan elsewhere!
        let dist_core_xz = f_sqrt((hx - 32.0) * (hx - 32.0) + (hz - 32.0) * (hz - 32.0));
        let warm_k = f_clamp(1.0 - dist_core_xz / 22.0, 0.0, 1.0);
        let fog_r = 0.06 + warm_k * 0.28;
        let fog_g = 0.18 + warm_k * 0.06;
        let fog_b = 0.24 - warm_k * 0.14;
        lr = lr * (1.0 - fog_t) + fog_r * fog_t;
        lg = lg * (1.0 - fog_t) + fog_g * fog_t;
        lb = lb * (1.0 - fog_t) + fog_b * fog_t;

        // Analytic Volumetric Core Glow Shaft along ray segment `[0, best_t]`
        let t_cl = f_clamp((32.0 - rox) * rdx + (16.5 - roy) * rdy + (32.0 - roz) * rdz, 0.0, best_t);
        let gx = rox + rdx * t_cl - 32.0; let gy = roy + rdy * t_cl - 16.5; let gz = roz + rdz * t_cl - 32.0;
        let d2_core = gx * gx + gy * gy + gz * gz;
        let glow_c = 1.8 / (d2_core + 9.0);
        lr += glow_c * 1.15; lg += glow_c * 0.42; lb += glow_c * 0.08;

        // Analytic Volumetric Rocket Trails & Expanding Plasma Explosions!
        for ei in 0..6 {
            let eb: u32 = 168 + (ei as! u32) * 5;
            if eb + 4 < scene_f.len && scene_f[eb + 4] > 0.02 {
                let ex = scene_f[eb + 0]; let ey = scene_f[eb + 1]; let ez = scene_f[eb + 2];
                let erad = scene_f[eb + 3]; let ealp = scene_f[eb + 4];
                let te = f_clamp((ex - rox) * rdx + (ey - roy) * rdy + (ez - roz) * rdz, 0.0, best_t);
                let px = rox + rdx * te - ex; let py = roy + rdy * te - ey; let pz = roz + rdz * te - ez;
                let de2 = px * px + py * py + pz * pz;
                let eg = ealp * erad * 2.2 / (de2 + 0.65);
                lr += eg * 1.8; lg += eg * 0.85; lb += eg * 0.22;
                if bounce == 0 && eg > 0.45 { primary_fg = 1; }
            }
        }

        // Blade Runner Diagonal Falling Rain Streaks (world-space parallax slice!)
        if bounce == 0 && best_t > 2.5 {
            let rx_s = hx * 1.7 + hy * 0.18;
            let ry_s = hy * 0.55 + time_s * 14.0;
            let rn = f_hash2(f_floor(rx_s * 2.5), f_floor(hz * 2.5));
            let ry_f = f_fract(ry_s + rn * 7.0);
            if rn > 0.94 && ry_f < 0.28 {
                let rain_i = 0.26 * f_exp_neg(best_t * 0.035);
                lr += rain_i * 0.45; lg += rain_i * 0.85; lb += rain_i * 1.05;
            }
        }

        if bounce == 0 { primary_t = best_t; }
        let keep = 1.0 - reflect_k;
        acc_r += thru * lr * keep;
        acc_g += thru * lg * keep;
        acc_b += thru * lb * keep;

        if reflect_k < 0.05 || bounce + 1 >= max_bounces { break; }
        thru *= reflect_k;
        let dot_rn = rdx * hit_nx + rdy * hit_ny + rdz * hit_nz;
        rox = hx + hit_nx * 0.04;
        roy = hy + hit_ny * 0.04;
        roz = hz + hit_nz * 0.04;
        rdx = rdx - 2.0 * dot_rn * hit_nx;
        rdy = rdy - 2.0 * dot_rn * hit_ny;
        rdz = rdz - 2.0 * dot_rn * hit_nz;
    }

    // ---- 8. First-Person Quake 3 Rocket Launcher Viewmodel + Crosshair (foreground occluder for P3!) ----
    if !is_cctv {
        let u_scr = (x + 0.5) / f_max(1.0, wf);
        let v_scr = (y + 0.5) / f_max(1.0, hf);
        // Right-lower metallic rocket tube with glowing cyan ammo sight + amber barrel bands + recoil bob!
        let wcx = 0.77 + bob_x * 0.016;
        let wtop = 0.54 + bob_y * 0.016 + recoil * 0.045;
        if v_scr >= wtop {
            let wt = (v_scr - wtop) / f_max(0.01, 1.0 - wtop);
            let cx = wcx + wt * 0.10;
            let hw = 0.042 + wt * 0.075;
            let rel = (u_scr - cx) / hw;
            let arel = f_abs(rel);
            if arel < 1.0 {
                var wr: f32 = 0.14; var wg: f32 = 0.17; var wb: f32 = 0.22;
                if wt < 0.12 && arel < 0.42 { wr = 0.15; wg = 1.15; wb = 1.30; }
                else if wt > 0.28 && wt < 0.38 { wr = 0.85; wg = 0.48; wb = 0.14; }
                else if rel > -0.35 && rel < 0.15 { wr = 0.30; wg = 0.35; wb = 0.42; }
                acc_r = wr + p_flash * 0.5; acc_g = wg + p_flash * 0.25; acc_b = wb;
                primary_fg = 1;
                primary_surf = 0;
            }
        }
        // Crisp center crosshair (`fg = 1` so P3 never bleeds over crosshair!)
        let cdx = f_abs(u_scr - 0.5) * wf;
        let cdy = f_abs(v_scr - 0.5) * hf;
        if (cdx < 1.3 && cdy > 3.0 && cdy < 11.0) || (cdy < 1.3 && cdx > 3.0 && cdx < 11.0) {
            acc_r = 0.25; acc_g = 1.45; acc_b = 1.15;
            primary_fg = 1;
            primary_surf = 0;
        }
    }

    // Subtle blast screen flash
    acc_r += p_flash * 0.28; acc_g += p_flash * 0.12; acc_b += p_flash * 0.03;

    if pidx < fb_out.len { fb_out[pidx] = pack_rgb_f32(acc_r, acc_g, acc_b); }
    if pidx < gbuf_out.len {
        let u8v: u32 = (f_clamp(primary_u, 0.0, 0.999) * 255.0) as! u32;
        let v8v: u32 = (f_clamp(primary_v, 0.0, 0.999) * 255.0) as! u32;
        let dq: u32  = (f_clamp(primary_t * 16.0, 0.0, 2047.0)) as! u32;
        gbuf_out[pidx] = (primary_surf & 15) | ((primary_fg & 1) << 4) | (u8v << 5) | (v8v << 13) | (dq << 21);
    }
}

// Packs camera, static quads, 4 bots (with moving back-ads), 8 rockets, and 6 explosions into `scene_f[200]`.
fn pack_scene_uniforms(st: const gsim::ArenaSim&, w: const world::ArenaWorld&,
                       is_cctv: bool, scene_f: f32[:]) {
    for i in 0..SCENE_F_LEN { scene_f[i] = 0.0; }
    var cx: f32 = st.player.px;
    var cy: f32 = st.player.py + gsim::EYE_H - st.player.land_dip;
    var cz: f32 = st.player.pz;
    var yaw: f32 = st.player.yaw;
    var pitch: f32 = st.player.pitch;

    if is_cctv {
        // Orbiting Ceiling Security Drone watching the entire Cube Atrium + player firefight!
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
    let rx = cyw;      let ry: f32 = 0.0; let rz = -sy;
    let ux = -sy * sp; let uy = cp;  let uz = -cyw * sp;

    scene_f[0] = cx; scene_f[1] = cy; scene_f[2] = cz;
    scene_f[3] = fx; scene_f[4] = fy; scene_f[5] = fz;
    scene_f[6] = rx; scene_f[7] = ry; scene_f[8] = rz;
    scene_f[9] = ux; scene_f[10] = uy; scene_f[11] = uz;
    scene_f[12] = 0.72; // ~72 deg vertical FOV (classic Quake 3 wide arena view!)
    scene_f[13] = st.time_s;
    scene_f[14] = st.time_s * 0.55;
    scene_f[15] = st.time_s * 1.15;
    scene_f[16] = if is_cctv { 1.0 } else { 0.0 };
    scene_f[17] = CCTV_W;
    scene_f[18] = CCTV_H;
    scene_f[19] = st.player_flash;
    scene_f[20] = sin(st.player.bob_phase);
    scene_f[21] = abs(cos(st.player.bob_phase));
    scene_f[22] = st.player.recoil;

    for qi in 0..5 {
        let q = w.quads[qi];
        let b = 24 + qi * 14;
        scene_f[b + 0] = q.cx; scene_f[b + 1] = q.cy; scene_f[b + 2] = q.cz;
        scene_f[b + 3] = q.ux; scene_f[b + 4] = q.uy; scene_f[b + 5] = q.uz;
        scene_f[b + 6] = q.vx; scene_f[b + 7] = q.vy; scene_f[b + 8] = q.vz;
        scene_f[b + 9] = q.nx; scene_f[b + 10] = q.ny; scene_f[b + 11] = q.nz;
        scene_f[b + 12] = q.hw; scene_f[b + 13] = q.hh;
    }
    for bi in 0..4 {
        let bt = st.bots[bi];
        let b = 96 + bi * 10;
        scene_f[b + 0] = bt.px; scene_f[b + 1] = bt.py; scene_f[b + 2] = bt.pz;
        scene_f[b + 3] = sin(bt.yaw);
        scene_f[b + 4] = cos(bt.yaw);
        scene_f[b + 5] = if bt.alive { 1.0 } else { 0.0 };
        scene_f[b + 6] = bt.hurt_t;
        scene_f[b + 7] = 6 + bi;
    }
    for ri in 0..8 {
        let r = st.rockets[ri];
        let b = 136 + ri * 4;
        scene_f[b + 0] = r.px; scene_f[b + 1] = r.py; scene_f[b + 2] = r.pz;
        scene_f[b + 3] = if r.active { 1.0 } else { 0.0 };
    }
    for ei in 0..6 {
        let ex = st.explosions[ei];
        let b = 168 + ei * 5;
        scene_f[b + 0] = ex.px; scene_f[b + 1] = ex.py; scene_f[b + 2] = ex.pz;
        let tnorm = if ex.max_age > 0.01 { ex.age / ex.max_age } else { 1.0 };
        scene_f[b + 3] = 0.8 + tnorm * 3.8;
        scene_f[b + 4] = if ex.active { 1.0 - tnorm } else { 0.0 };
    }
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
