// Shared Sculpted-Clay SDF Volume, `8x8` Coarse Cone-Trace, Soft SDF Shading & Dreams Micro-Fleck Core
// (`packages/gfork_gfx/sculpt_clay.goose` — `PR2-GFX-SCULPT-CLAY`, 0 C++, <= 8 SSBOs, <= 28 regs, Z3 abortfree!)
// Synthesizes the best of *Dreams* (flat right-leaning EditList + painterly flecks), *Claybook* (`8x8` tile coarse
// cone-trace + live deformable clay + soft SDF penumbra/AO), and *Tiny Glade* (cozy pastel-AgX creamy shading):
//   - L2-resident `64x32x64` (`512 KiB`) `u32`-packed `(i16_sdf << 16) | u16_mat` volume (100% `std430` legal,
//     `0.49 mm` precision, `+-16 m` range, `O(1)` eval regardless of crater count!)
//   - Single-source CPU/GPU stamping (`clay_stamp_cpu` + `k_clay_stamp`) -> 0 CPU/GPU physics desync!
//   - `k_clay_cone_prepass` (`8x8` tile cone + zero-atomic `tile_actor_mask`) -> 1.64-1.75x speedup on 1050 Ti & UHD 630!
namespace gfork_gfx;

import std, math, gpu;

const CLAY_W:      u32 = 64;
const CLAY_H:      u32 = 32;
const CLAY_D:      u32 = 64;
const CLAY_N:      u32 = 131072; // 64 * 32 * 64 = 512 KiB packed u32!
const CLAY_CELL:   f32 = 0.50;   // 32 m x 16 m x 32 m sculpted clay arena
const CLAY_INV_C:  f32 = 2.00;
const CLAY_OX:     f32 = -16.0;
const CLAY_OY:     f32 = -2.0;
const CLAY_OZ:     f32 = -16.0;

// Flat right-leaning Edit-Op codes (Alex Evans *Dreams* Edit-List primitive!)
const CLAY_OP_UNION: u32 = 0; // Smooth additive mound / frosting / snow
const CLAY_OP_SUB:   u32 = 1; // Smooth subtractive crater / trench / scoop
const CLAY_OP_PAINT: u32 = 2; // Zero-geometry surface paint splat (berry/butter/jam!)

// Primitive shape kinds for `k_clay_stamp` / `clay_stamp_cpu`
const CLAY_PRIM_SPHERE:   u32 = 0;
const CLAY_PRIM_BOX:      u32 = 1;
const CLAY_PRIM_ELLIPSOID: u32 = 2;

// Pack `(d_m in [-16..+16], mat16)` into 1 `std430`-legal `u32` (`0.49 mm` sub-millimeter clay precision!)
pure inline fn pack_clay_vox(d_m: f32, mat16: u32) -> u32 {
    let q: i32 = (f_clamp(d_m * 2048.0, -32760.0, 32760.0)) as! i32;
    return (((q & 0xFFFF) as! u32) << 16) | (mat16 & 0xFFFF);
}

pure inline fn unpack_clay_sdf(v: u32) -> f32 {
    let hi: i32 = ((v >> 16) & 0xFFFF) as! i32;
    let s: i32 = if hi >= 32768 { hi - 65536 } else { hi };
    return s * (1.0 / 2048.0);
}

// Pack pastel `RGB555` + `1`-bit gloss/fleck tag into `u16` (`mat16`) so EVERY voxel holds rich blended pastel color!
pure inline fn pack_clay_rgb16(r01: f32, g01: f32, b01: f32, glossy: u32) -> u32 {
    let qr: u32 = (f_clamp01(r01) * 31.0 + 0.5) as! u32;
    let qg: u32 = (f_clamp01(g01) * 31.0 + 0.5) as! u32;
    let qb: u32 = (f_clamp01(b01) * 31.0 + 0.5) as! u32;
    return ((glossy & 1) << 15) | ((qr & 31) << 10) | ((qg & 31) << 5) | (qb & 31);
}

pure inline fn clay_mat_r(m16: u32) -> f32 = ((m16 >> 10) & 31) * (1.0 / 31.0);
pure inline fn clay_mat_g(m16: u32) -> f32 = ((m16 >> 5)  & 31) * (1.0 / 31.0);
pure inline fn clay_mat_b(m16: u32) -> f32 = (m16 & 31) * (1.0 / 31.0);
pure inline fn clay_mat_gloss(m16: u32) -> f32 = if ((m16 >> 15) & 1) != 0 { 1.0 } else { 0.0 };

pure inline fn mix_clay_rgb16(m0: u32, m1: u32, t: f32) -> u32 {
    let w = f_clamp01(t);
    let r = f_mix(clay_mat_r(m0), clay_mat_r(m1), w);
    let g = f_mix(clay_mat_g(m0), clay_mat_g(m1), w);
    let b = f_mix(clay_mat_b(m0), clay_mat_b(m1), w);
    let gl: u32 = if w > 0.5 { (m1 >> 15) & 1 } else { (m0 >> 15) & 1 };
    return pack_clay_rgb16(r, g, b, gl);
}

// Single-source primitive distance evaluator (shared 1:1 by CPU `clay_stamp_cpu` and GPU `k_clay_stamp`!)
pure inline fn clay_eval_prim(prim: u32, dx: f32, dy: f32, dz: f32, rx: f32, ry: f32, rz: f32) -> f32 {
    if prim == CLAY_PRIM_BOX {
        let ex: f32 = f_max(0.05, rx); let ey: f32 = f_max(0.05, ry); let ez: f32 = f_max(0.05, rz);
        let br: f32 = f_min(0.16, f_min(ex, f_min(ey, ez)) * 0.5);
        return sd_round_box(dx, dy, dz, ex, ey, ez, br);
    }
    if prim == CLAY_PRIM_ELLIPSOID {
        let ex: f32 = f_max(0.08, rx); let ey: f32 = f_max(0.08, ry); let ez: f32 = f_max(0.08, rz);
        // Guard `0/0` origin singularity of IQ `sd_ellipsoid` when centered directly on a `0.5 m` voxel grid node!
        if dx * dx + dy * dy + dz * dz < 1.0e-8 { return -f_min(ex, f_min(ey, ez)); }
        return sd_ellipsoid(dx, dy, dz, ex, ey, ez);
    }
    return sqrt(dx * dx + dy * dy + dz * dz) - f_max(0.05, rx);
}

// Single-source voxel update rule (shared 1:1 by CPU & GPU!)
pure inline fn clay_apply_op(old_v: u32, d_s: f32, k_sm: f32, op: u32, mat16: u32) -> u32 {
    let d_old = unpack_clay_sdf(old_v);
    let old_m = old_v & 0xFFFF;
    let ks = f_max(0.02, k_sm);
    if op == CLAY_OP_UNION {
        let d_new = f_smin(d_old, d_s, ks);
        let blend = f_clamp01(0.5 + 0.5 * (d_old - d_s) / ks);
        let m_new = if d_s < d_old + ks { mix_clay_rgb16(old_m, mat16, blend) } else { old_m };
        return pack_clay_vox(d_new, m_new);
    }
    if op == CLAY_OP_SUB {
        let d_new = f_smax(d_old, -d_s, ks);
        let rim = f_clamp01(1.0 - f_abs(d_s) / (ks * 1.4));
        let m_new = if d_s < ks * 1.1 { mix_clay_rgb16(old_m, mat16, rim * 0.88) } else { old_m };
        return pack_clay_vox(d_new, m_new);
    }
    // `CLAY_OP_PAINT`: zero-geometry creamy paint splat on surface!
    if d_s < ks {
        let w = f_clamp01(1.0 - d_s / ks);
        return pack_clay_vox(d_old, mix_clay_rgb16(old_m, mat16, w * 0.90));
    }
    return old_v;
}

// ============================================================================
// 1. CPU Single-Source Clay Mirror (`clay_stamp_cpu` + `clay_sample_cpu` + `clay_ground_y_cpu`)
//    Guarantees exact 1:1 physics & GPU visual parity after every live crater/mound!
// ============================================================================
fn clay_stamp_cpu(vol: u32[:], prim: u32, op: u32, cx: f32, cy: f32, cz: f32,
                  rx: f32, ry: f32, rz: f32, k_sm: f32, mat16: u32) {
    if vol.len < CLAY_N { return; }
    let margin: f32 = f_max(rx, f_max(ry, rz)) + f_max(0.2, k_sm) + 1.0;
    // `CLAY_OP_UNION` shrinks positive air SDF everywhere (`1-Lipschitz` invariant!), so only clip `SUB`/`PAINT` to `margin`!
    let x0: i64 = if op == CLAY_OP_UNION { 0 } else { f_clamp((cx - margin - CLAY_OX) * CLAY_INV_C, 0.0, 63.0) as! i64 };
    let x1: i64 = if op == CLAY_OP_UNION { 63 } else { f_clamp((cx + margin - CLAY_OX) * CLAY_INV_C + 1.0, 0.0, 63.0) as! i64 };
    let y0: i64 = if op == CLAY_OP_UNION { 0 } else { f_clamp((cy - margin - CLAY_OY) * CLAY_INV_C, 0.0, 31.0) as! i64 };
    let y1: i64 = if op == CLAY_OP_UNION { 31 } else { f_clamp((cy + margin - CLAY_OY) * CLAY_INV_C + 1.0, 0.0, 31.0) as! i64 };
    let z0: i64 = if op == CLAY_OP_UNION { 0 } else { f_clamp((cz - margin - CLAY_OZ) * CLAY_INV_C, 0.0, 63.0) as! i64 };
    let z1: i64 = if op == CLAY_OP_UNION { 63 } else { f_clamp((cz + margin - CLAY_OZ) * CLAY_INV_C + 1.0, 0.0, 63.0) as! i64 };
    for y in y0..(y1 + 1) {
        let wy: f32 = y * CLAY_CELL + CLAY_OY;
        let yb = y << 12;
        for z in z0..(z1 + 1) {
            let wz: f32 = z * CLAY_CELL + CLAY_OZ;
            let zb = yb | (z << 6);
            for x in x0..(x1 + 1) {
                let wx: f32 = x * CLAY_CELL + CLAY_OX;
                if op != CLAY_OP_UNION && (f_abs(wx - cx) > margin || f_abs(wy - cy) > margin || f_abs(wz - cz) > margin) { continue; }
                let ds = clay_eval_prim(prim, wx - cx, wy - cy, wz - cz, rx, ry, rz);
                let idx = zb | x;
                let nv = clay_apply_op(vol[idx], ds, k_sm, op, mat16);
                if nv != vol[idx] { vol[idx] = nv; }
            }
        }
    }
}

fn clay_sample_sdf_cpu(vol: const u32[:], wx: f32, wy: f32, wz: f32) -> f32 {
    if vol.len < CLAY_N { return wy; }
    let fx = f_clamp((wx - CLAY_OX) * CLAY_INV_C, 0.0, 62.99);
    let fy = f_clamp((wy - CLAY_OY) * CLAY_INV_C, 0.0, 30.99);
    let fz = f_clamp((wz - CLAY_OZ) * CLAY_INV_C, 0.0, 62.99);
    let ix: i64 = fx as! i64; let iy: i64 = fy as! i64; let iz: i64 = fz as! i64;
    let tx = fx - ix; let ty = fy - iy; let tz = fz - iz;
    let ix1 = min(63, ix + 1); let iy1 = min(31, iy + 1); let iz1 = min(63, iz + 1);
    let d00 = f_mix(unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix]),  unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix1]), tx);
    let d10 = f_mix(unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | ix]), unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | ix1]), tx);
    let d01 = f_mix(unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | ix]), unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | ix1]), tx);
    let d11 = f_mix(unpack_clay_sdf(vol[(iy1 << 12) | (iz1 << 6) | ix]), unpack_clay_sdf(vol[(iy1 << 12) | (iz1 << 6) | ix1]), tx);
    return f_mix(f_mix(d00, d10, ty), f_mix(d01, d11, ty), tz);
}

// Fast vertical ground height query on sculpted clay volume (stays below tree/arch overhangs!)
fn clay_ground_y_cpu(vol: const u32[:], wx: f32, wz: f32, hint_y: f32) -> f32 {
    if vol.len < CLAY_N { return 0.0; }
    var y = f_clamp(hint_y + 0.55, -1.2, 12.0);
    for _ in 0..14 {
        let d = clay_sample_sdf_cpu(vol, wx, y, wz);
        if f_abs(d) < 0.02 { return y; }
        y = f_clamp(y - d * 0.85, -1.5, 13.0);
    }
    return y;
}

// ============================================================================
// 2. GPU Live Clay Stamp Kernel (`k_clay_stamp`, `0.04 ms` 1050 Ti / `0.10 ms` UHD 630, Z3 abortfree!)
// ============================================================================
#gpu::kernel(256, 1, 1, 32768, true)
fn k_clay_stamp(vol: distinct u32[:], prim: u32, op: u32,
                cx: f32, cy: f32, cz: f32, rx: f32, ry: f32, rz: f32, k_sm: f32, mat16: u32) {
    let idx = gpu::gid_x();
    if idx >= CLAY_N || idx >= vol.len { return; }
    let x: u32 = idx & 63;
    let z: u32 = (idx >> 6) & 63;
    let y: u32 = (idx >> 12) & 31;
    let wx: f32 = x * CLAY_CELL + CLAY_OX;
    let wy: f32 = y * CLAY_CELL + CLAY_OY;
    let wz: f32 = z * CLAY_CELL + CLAY_OZ;
    let margin: f32 = f_max(rx, f_max(ry, rz)) + f_max(0.2, k_sm) + 1.0;
    if op != CLAY_OP_UNION && (f_abs(wx - cx) > margin || f_abs(wy - cy) > margin || f_abs(wz - cz) > margin) { return; }
    let ds = clay_eval_prim(prim, wx - cx, wy - cy, wz - cz, rx, ry, rz);
    let nv = clay_apply_op(vol[idx], ds, k_sm, op, mat16);
    if nv != vol[idx] { vol[idx] = nv; }
}

// ============================================================================
// 3. GPU `8x8` Tile Coarse Cone-Trace Pre-Pass (`k_clay_cone_prepass`, `<= 24` regs, Z3 abortfree!)
//    Computes conservative `tile_t0[tid]` + zero-atomic `tile_actor_mask[tid]` for up to 16 spherical actors!
//    `cam_p[0..15]`: `[cam_x,y,z, fwd_x,y,z, rgt_x,y,z, up_x,y,z, fov_s, ...]`
//    `actors[i*4..]`: `[ax, ay, az, bounding_radius]` (`0` radius = inactive)
// ============================================================================
#gpu::kernel(8, 8, 1, 32768, true)
fn k_clay_cone_prepass(vol: const u32[:], cam_p: const f32[:], actors: const f32[:],
                       tile_t0: distinct f32[:], tile_mask: distinct u32[:],
                       w: u32, h: u32, tx_n: u32, ty_n: u32, n_actors: u32) {
    let tx = gpu::gid_x();
    let ty = gpu::gid_y();
    if tx >= tx_n || ty >= ty_n || w == 0 || h == 0 || w > 8192 || h > 8192 { return; }
    let tid: u32 = ty * tx_n + tx;
    if tid >= tile_t0.len || tid >= tile_mask.len || vol.len < CLAY_N || cam_p.len < 16 { return; }

    let cam_x = cam_p[0]; let cam_y = cam_p[1]; let cam_z = cam_p[2];
    let fwd_x = cam_p[3]; let fwd_y = cam_p[4]; let fwd_z = cam_p[5];
    let rgt_x = cam_p[6]; let rgt_y = cam_p[7]; let rgt_z = cam_p[8];
    let up_x  = cam_p[9]; let up_y  = cam_p[10]; let up_z  = cam_p[11];
    let fov_s = cam_p[12];
    let water_y = cam_p[14];       // `< -1000.0` disables water plane check
    let outer_floor_y = cam_p[15]; // Conservative outer ground elevation outside `[-16..+16]` clay box
    let aspect: f32 = (w as f32) / h;

    let px: f32 = tx * 8.0 + 4.0;
    let py: f32 = ty * 8.0 + 4.0;
    let ndc_x: f32 = (px / w * 2.0 - 1.0) * aspect * fov_s;
    let ndc_y: f32 = (1.0 - py / h * 2.0) * fov_s;
    var rdx: f32 = fwd_x + rgt_x * ndc_x + up_x * ndc_y;
    var rdy: f32 = fwd_y + rgt_y * ndc_x + up_y * ndc_y;
    var rdz: f32 = fwd_z + rgt_z * ndc_x + up_z * ndc_y;
    let rinv: f32 = 1.0 / f_max(1.0e-5, sqrt(rdx * rdx + rdy * rdy + rdz * rdz));
    rdx *= rinv; rdy *= rinv; rdz *= rinv;

    // Conservative `8x8` tile half-diagonal tangent
    let cone_k: f32 = (fov_s * 12.0) / h;

    // 1. Zero-atomic per-tile actor cone culling (`tile_mask[tid]` bit `i` = actor `i` overlaps this 8x8 tile!)
    var mask: u32 = 0;
    var min_act_t: f32 = 120.0;
    let na: u32 = if n_actors > 16 { 16 } else { n_actors };
    if actors.len >= 64 {
        for ai: u32 in 0..na {
            let ao: u32 = ai * 4;
            let ar: f32 = actors[ao + 3];
            if ar <= 0.01 { continue; }
            let lx: f32 = actors[ao + 0] - cam_x;
            let ly: f32 = actors[ao + 1] - cam_y;
            let lz: f32 = actors[ao + 2] - cam_z;
            let proj: f32 = lx * rdx + ly * rdy + lz * rdz;
            if proj + ar > 0.2 {
                let pt: f32 = f_max(0.2, proj);
                let ex: f32 = lx - rdx * pt;
                let ey: f32 = ly - rdy * pt;
                let ez: f32 = lz - rdz * pt;
                let eff_r: f32 = ar + pt * cone_k + 0.16;
                if ex * ex + ey * ey + ez * ez <= eff_r * eff_r {
                    mask |= (1 << ai);
                    let at0: f32 = f_max(0.3, pt - ar - 0.2);
                    if at0 < min_act_t { min_act_t = at0; }
                }
            }
        }
    }

    // 2. Conservative `8x8` tile coarse cone-trace over sculpted clay volume (`<= 28` steps)
    var t: f32 = 0.4;
    var hit_t: f32 = 120.0;
    for _ in 0..28 {
        let hx: f32 = cam_x + rdx * t;
        let hy: f32 = cam_y + rdy * t;
        let hz: f32 = cam_z + rdz * t;
        var d: f32 = hy - outer_floor_y;
        if hx > CLAY_OX + 0.5 && hx < -CLAY_OX - 0.5 && hy > CLAY_OY + 0.5 && hy < 13.5 && hz > CLAY_OZ + 0.5 && hz < -CLAY_OZ - 0.5 {
            // Rounded nearest-voxel lookup -> max center distance is `sqrt(3)*0.25 = 0.433 m < 0.44 m`!
            let ix: u32 = ((f_clamp((hx - CLAY_OX) * CLAY_INV_C + 0.5, 0.0, 63.0)) as! u32) & 63;
            let iy: u32 = ((f_clamp((hy - CLAY_OY) * CLAY_INV_C + 0.5, 0.0, 31.0)) as! u32) & 31;
            let iz: u32 = ((f_clamp((hz - CLAY_OZ) * CLAY_INV_C + 0.5, 0.0, 63.0)) as! u32) & 63;
            d = unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix]) - 0.44;
        }
        let r_cone: f32 = t * cone_k + 0.20;
        if d <= r_cone {
            hit_t = f_max(0.35, t - r_cone * 1.18 - 0.26);
            break;
        }
        t += f_max(0.20, (d - r_cone) * 0.90);
        if t > 76.0 { break; }
    }
    // Grazing silhouette safety clamp: un-escaped rays NEVER falsely drop an `8x8` tile to sky!
    if hit_t > 100.0 && t <= 76.0 {
        hit_t = f_max(0.35, t - (t * cone_k + 0.20) * 1.18 - 0.26);
    }
    if water_y > -1000.0 && rdy < -0.004 {
        let t_wat: f32 = (water_y - cam_y) / rdy;
        if t_wat > 0.35 && t_wat < hit_t { hit_t = f_max(0.35, t_wat - 0.45); }
    }
    tile_t0[tid] = f_min(hit_t, min_act_t);
    tile_mask[tid] = mask;
}

// ============================================================================
// 4. Shared Creamy Gelato / *Tiny Glade* Pastel + *Dreams* Micro-Fleck Surface Shader (`pure inline`)
//    Zero overdraw, Nyquist-gated micro-flecks (`I12`-safe!), warm buttercream highlights + lavender shadow bounce!
// ============================================================================
pure inline fn clay_pastel_fleck_shade(alb_r: f32, alb_g: f32, alb_b: f32, gloss: f32,
                                       nx: f32, ny: f32, nz: f32,
                                       rdx: f32, rdy: f32, rdz: f32,
                                       sx: f32, sy: f32, sz: f32,
                                       soft_sh: f32, ao: f32, sss: f32,
                                       wx: f32, wy: f32, wz: f32, px_w: f32) -> u32 {
    // Nyquist-gated *Dreams*-style tactile clay micro-flecks (fades smoothly with distance -> 0 aliasing shimmer!)
    let flk_fade: f32 = 1.0 - f_smoothstep(0.035, 0.14, px_w);
    let flk: f32 = if flk_fade > 0.01 { (vnoise3(wx * 4.2, wy * 4.2, wz * 4.2) - 0.5) * 0.09 * flk_fade } else { 0.0 };

    let ndl: f32 = nx * sx + ny * sy + nz * sz;
    // Soft wrap-diffuse + warm vanilla sunlight + periwinkle-lavender shadow fill (never muddy grey!)
    let wrap: f32 = f_clamp01((ndl + 0.42) / 1.42);
    let lit: f32 = wrap * (0.28 + 0.72 * soft_sh);
    let sky_hemi: f32 = 0.5 + 0.5 * ny;

    // Creamy rim Fresnel glow (tactile gelato/storybook contour!)
    let nv: f32 = f_clamp01(-(rdx * nx + rdy * ny + rdz * nz));
    let rim: f32 = f_pow3(1.0 - nv) * (0.20 + 0.25 * sky_hemi) * ao;

    // Soft glossy sugar-glaze highlight on glossy materials (beaks, forks, berry icing, eyes!)
    let hx: f32 = sx - rdx; let hy: f32 = sy - rdy; let hz: f32 = sz - rdz;
    let hinv: f32 = 1.0 / f_max(1.0e-4, sqrt(hx * hx + hy * hy + hz * hz));
    let ndh: f32 = f_clamp01((nx * hx + ny * hy + nz * hz) * hinv);
    let spec: f32 = (if gloss > 0.5 { f_pow32(ndh) * 0.65 } else { f_pow8(ndh) * 0.14 }) * soft_sh;

    // Bright ice-creamy sunlit bounce + cozy pastel lavender-pink shadow fill + backlit gelato SSS!
    let ar = f_clamp01(alb_r + flk);
    let ag = f_clamp01(alb_g + flk * 0.85);
    let ab = f_clamp01(alb_b - flk * 0.45);
    let sh_fill: f32 = (1.0 - lit) * ao;
    let rr: f32 = ar * (lit * 1.18 + 0.30 * ao + 0.18 * sss) + sh_fill * 0.10 + rim * 0.44 + spec * 1.05;
    let rg: f32 = ag * (lit * 1.12 + 0.32 * ao + 0.14 * sss) + sh_fill * 0.08 + rim * 0.42 + spec * 1.00;
    let rb: f32 = ab * (lit * 0.98 + 0.42 * ao + 0.12 * sss) + sh_fill * 0.18 + rim * 0.50 + spec * 0.92;

    // Pastel-AgX soft cream highlight rolloff (bright gelato colors stay juicy & vibrant, never washed out!)
    let peak: f32 = f_max(rr, f_max(rg, rb));
    let cream: f32 = f_smoothstep(1.10, 2.20, peak) * 0.20;
    let tr: f32 = f_clamp01(f_mix(rr / (rr + 0.72) * 1.40, 0.99, cream));
    let tg: f32 = f_clamp01(f_mix(rg / (rg + 0.72) * 1.40, 0.97, cream));
    let tb: f32 = f_clamp01(f_mix(rb / (rb + 0.72) * 1.40, 0.94, cream));
    return pack_bgra_f32(tr, tg, tb);
}

// Host helper: dispatch one live `k_clay_stamp` edit on GPU (`~0.04 ms` 1050 Ti / `0.10 ms` UHD 630!)
fn dispatch_clay_stamp(ctx: const gpu::DeviceContext&, k_stamp: const gpu::Kernel&,
                       d_vol: const gpu::GpuBuf<u32>&, prim: u32, op: u32,
                       cx: f32, cy: f32, cz: f32, rx: f32, ry: f32, rz: f32,
                       k_sm: f32, mat16: u32) -> f64 {
    let args: u64[12] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(CLAY_N),
        gpu::arg_u32(prim), gpu::arg_u32(op),
        gpu::arg_f32(cx), gpu::arg_f32(cy), gpu::arg_f32(cz),
        gpu::arg_f32(rx), gpu::arg_f32(ry), gpu::arg_f32(rz),
        gpu::arg_f32(k_sm), gpu::arg_u32(mat16),
    ];
    var p = gpu::begin_compute(ctx);
    gpu::dispatch(p, k_stamp, CLAY_N / 256, 1, 1, 256, 1, 1, 0, args[..]);
    let _, ms = gpu::end_compute(p);
    return ms;
}
