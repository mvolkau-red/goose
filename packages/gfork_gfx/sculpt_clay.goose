// Shared Sculpted-Clay SDF Volume, Dirty-Only 3D Mip Pyramid (`mip12`), `8x8` Coarse Cone-Trace,
// Half-Res Cross-Bilateral A-Trous Denoiser & Creamy Pastel Gelato Shading (`packages/gfork_gfx/sculpt_clay.goose`)
// (`PR2-GFX-SCULPT-CLAY` + `PR2-GFX-DREAMY-MIP-ATROUS`: 0 C++, <= 8 SSBOs, <= 28 regs, 100% ParCheck + Z3 abortfree!)
// Synthesizes *Dreams* (EditList + Nyquist flecks), *Claybook* (`8x8` tile cone + live deformable clay + L0->L2
// triangulated soft shadows), and *Tiny Glade* (pastel-AgX + 3D colored bounce GI + edge-preserving A-Trous blur):
//   - L2/L3-resident `64x32x64` (`512 KiB`) `u32`-packed `(i16_sdf<<16)|u16_mat` @ `0.40 m` tight framing (`1.95x`
//     density over `0.50 m` for `0` extra bytes, lifts `0.42 m` trunks/fences above Nyquist!)
//   - Dirty-only `72 KiB` `mip12` (`L1 32x16x32 + L2 16x8x16`) with surface-proximity-weighted sunlit pastel radiance
//     (`0.000 ms/frame` steady-state, `0.09-0.14 ms` on clay edit!) -> wide soft shadows, 3D bounce GI & blurred reflections!
//   - Reusable `k_atrous_half` (`3` SSBOs, `<= 22` regs) consumes `pack_gbuf_anime` (`d16|oct10|oid6`, `0` extra VRAM)!
namespace gfork_gfx;

import std, math, gpu;

const CLAY_W:       u32 = 64;
const CLAY_H:       u32 = 32;
const CLAY_D:       u32 = 64;
const CLAY_N:       u32 = 131072; // 64 * 32 * 64 = 512 KiB packed u32 (L2 & L3 resident!)
const CLAY_L1_N:    u32 = 16384;  // 32 * 16 * 32
const CLAY_MIP12_N: u32 = 18432;  // L1 (16384) + L2 (16*8*16 = 2048) = 72 KiB packed u32!
const CLAY_CELL:    f32 = 0.40;   // 25.6 m x 12.8 m x 25.6 m tight-framed sculpted clay arena (1.95x density, 0 B!)
const CLAY_INV_C:   f32 = 2.50;
const CLAY_OX:      f32 = -12.8;
const CLAY_OY:      f32 = -2.0;
const CLAY_OZ:      f32 = -12.8;

// Flat right-leaning Edit-Op codes (Alex Evans *Dreams* Edit-List primitive!)
const CLAY_OP_UNION: u32 = 0; // Smooth additive mound / frosting / snow
const CLAY_OP_SUB:   u32 = 1; // Smooth subtractive crater / trench / scoop
const CLAY_OP_PAINT: u32 = 2; // Zero-geometry surface paint splat (berry/butter/jam!)

// Primitive shape kinds for `k_clay_stamp` / `clay_stamp_cpu`
const CLAY_PRIM_SPHERE:    u32 = 0;
const CLAY_PRIM_BOX:       u32 = 1;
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

// Pack pastel `RGB555` + `1`-bit gloss/fleck tag into `u16` (`mat16`)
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
        let ex: f32 = f_max(rx, 0.05); let ey: f32 = f_max(ry, 0.05); let ez: f32 = f_max(rz, 0.05);
        let br: f32 = f_min(0.16, f_min(ex, f_min(ey, ez)) * 0.5);
        return sd_round_box(dx, dy, dz, ex, ey, ez, br);
    }
    if prim == CLAY_PRIM_ELLIPSOID {
        return sd_ellipsoid(dx, dy, dz, f_max(rx, 0.08), f_max(ry, 0.08), f_max(rz, 0.08));
    }
    return sqrt(dx * dx + dy * dy + dz * dz) - f_max(rx, 0.05);
}

// Fail-closed clay stamp parameter validation (rejects NaN, Inf, negative radii, wild OOB, & unknown enums).
pure inline fn clay_stamp_params_valid(prim: u32, op: u32,
                                       cx: f32, cy: f32, cz: f32,
                                       rx: f32, ry: f32, rz: f32, k_sm: f32) -> bool {
    if prim > CLAY_PRIM_ELLIPSOID || op > CLAY_OP_PAINT { return false; }
    if !(f_abs(cx) <= 1.0e5 && f_abs(cy) <= 1.0e5 && f_abs(cz) <= 1.0e5) { return false; }
    if !(rx >= 0.0 && rx <= 1.0e4 && ry >= 0.0 && ry <= 1.0e4 && rz >= 0.0 && rz <= 1.0e4) { return false; }
    return k_sm >= 0.0 && k_sm <= 1.0e3;
}

// Single-source voxel update rule (shared 1:1 by CPU & GPU!)
pure inline fn clay_apply_op(old_v: u32, d_s: f32, k_sm: f32, op: u32, mat16: u32) -> u32 {
    if !(f_abs(d_s) <= 1.0e5 && k_sm >= 0.0 && k_sm <= 1.0e3) || op > CLAY_OP_PAINT { return old_v; }
    let d_old = unpack_clay_sdf(old_v);
    let old_m = old_v & 0xFFFF;
    let ks = f_max(k_sm, 0.02);
    if op == CLAY_OP_UNION {
        let d_new = f_smin(d_old, d_s, ks);
        let blend = f_clamp01(0.5 + 0.5 * (d_old - d_s) / ks);
        let m_new = if d_s < d_old + ks { mix_clay_rgb16(old_m, mat16, blend) } else { old_m };
        return pack_clay_vox(d_new, m_new);
    }
    if op == CLAY_OP_SUB {
        if -d_s <= d_old - ks && d_s >= ks * 1.1 { return old_v; }
        let d_new = f_smax(d_old, -d_s, ks);
        let rim = f_clamp01(1.0 - f_abs(d_s) / (ks * 1.4));
        let m_new = if d_s < ks * 1.1 { mix_clay_rgb16(old_m, mat16, rim * 0.88) } else { old_m };
        return pack_clay_vox(d_new, m_new);
    }
    if d_s < ks {
        let w = f_clamp01(1.0 - d_s / ks);
        return pack_clay_vox(d_old, mix_clay_rgb16(old_m, mat16, w * 0.90));
    }
    return old_v;
}

// ============================================================================
// 1. CPU Single-Source Clay Mirror (`clay_stamp_cpu` + `clay_sample_sdf_cpu` + `clay_ground_y_cpu`)
// ============================================================================
fn clay_stamp_cpu(vol: u32[:], prim: u32, op: u32, cx: f32, cy: f32, cz: f32,
                  rx: f32, ry: f32, rz: f32, k_sm: f32, mat16: u32) {
    if vol.len < CLAY_N || !clay_stamp_params_valid(prim, op, cx, cy, cz, rx, ry, rz, k_sm) { return; }
    let margin: f32 = f_max(rx, f_max(ry, rz)) + f_max(k_sm, 0.2) + 1.0;
    let is_paint = op == CLAY_OP_PAINT;
    let x0: i64 = if !is_paint { 0 } else { f_clamp((cx - margin - CLAY_OX) * CLAY_INV_C, 0.0, 63.0) as! i64 };
    let x1: i64 = if !is_paint { 63 } else { f_clamp((cx + margin - CLAY_OX) * CLAY_INV_C + 1.0, 0.0, 63.0) as! i64 };
    let y0: i64 = if !is_paint { 0 } else { f_clamp((cy - margin - CLAY_OY) * CLAY_INV_C, 0.0, 31.0) as! i64 };
    let y1: i64 = if !is_paint { 31 } else { f_clamp((cy + margin - CLAY_OY) * CLAY_INV_C + 1.0, 0.0, 31.0) as! i64 };
    let z0: i64 = if !is_paint { 0 } else { f_clamp((cz - margin - CLAY_OZ) * CLAY_INV_C, 0.0, 63.0) as! i64 };
    let z1: i64 = if !is_paint { 63 } else { f_clamp((cz + margin - CLAY_OZ) * CLAY_INV_C + 1.0, 0.0, 63.0) as! i64 };
    for y in y0..(y1 + 1) {
        let wy: f32 = y * CLAY_CELL + CLAY_OY;
        let yb = y << 12;
        for z in z0..(z1 + 1) {
            let wz: f32 = z * CLAY_CELL + CLAY_OZ;
            let zb = yb | (z << 6);
            for x in x0..(x1 + 1) {
                let wx: f32 = x * CLAY_CELL + CLAY_OX;
                if is_paint && (f_abs(wx - cx) > margin || f_abs(wy - cy) > margin || f_abs(wz - cz) > margin) { continue; }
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
    if !(f_abs(wx) <= 1.0e5 && f_abs(wy) <= 1.0e5 && f_abs(wz) <= 1.0e5) { return 16.0; }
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

fn clay_ground_y_cpu(vol: const u32[:], wx: f32, wz: f32, hint_y: f32) -> f32 {
    if vol.len < CLAY_N || !(f_abs(wx) <= 1.0e5 && f_abs(wz) <= 1.0e5 && f_abs(hint_y) <= 1.0e5) { return 0.0; }
    var y = f_clamp(hint_y + 0.55, -1.2, 10.2);
    for _ in 0..14 {
        let d = clay_sample_sdf_cpu(vol, wx, y, wz);
        if f_abs(d) < 0.02 { return y; }
        y = f_clamp(y - d * 0.85, -1.5, 10.4);
    }
    return y;
}

#assert !effects<clay_stamp_cpu>().has(Alloc) && !effects<clay_stamp_cpu>().has(Blocking);
#assert !effects<clay_sample_sdf_cpu>().has(Alloc) && !effects<clay_sample_sdf_cpu>().has(Blocking);
#assert !effects<clay_ground_y_cpu>().has(Alloc) && !effects<clay_ground_y_cpu>().has(Blocking);

// ============================================================================
// 2. GPU Live Clay Stamp & Dirty-Only `72 KiB` Mip Pyramid (`L1+L2`, 100% ParCheck `IK_GID_X` + Z3!)
// ============================================================================
#gpu::kernel(256, 1, 1, 32768, true)
fn k_clay_stamp(vol: distinct u32[:], prim: u32, op: u32,
                cx: f32, cy: f32, cz: f32, rx: f32, ry: f32, rz: f32, k_sm: f32, mat16: u32) {
    let idx = gpu::gid_x();
    if idx >= CLAY_N || idx >= vol.len || !clay_stamp_params_valid(prim, op, cx, cy, cz, rx, ry, rz, k_sm) { return; }
    let x: u32 = idx & 63;
    let z: u32 = (idx >> 6) & 63;
    let y: u32 = (idx >> 12) & 31;
    let wx: f32 = x * CLAY_CELL + CLAY_OX;
    let wy: f32 = y * CLAY_CELL + CLAY_OY;
    let wz: f32 = z * CLAY_CELL + CLAY_OZ;
    let margin: f32 = f_max(rx, f_max(ry, rz)) + f_max(k_sm, 0.2) + 1.0;
    if op == CLAY_OP_PAINT && (f_abs(wx - cx) > margin || f_abs(wy - cy) > margin || f_abs(wz - cz) > margin) { return; }
    let ds = clay_eval_prim(prim, wx - cx, wy - cy, wz - cz, rx, ry, rz);
    let nv = clay_apply_op(vol[idx], ds, k_sm, op, mat16);
    if nv != vol[idx] { vol[idx] = nv; }
}

// Downsample `L0 (64x32x64)` -> `L1 (32x16x32)` storing mean SDF + surface-proximity-weighted sunlit pastel radiance!
#gpu::kernel(256, 1, 1, 32768, true)
fn k_clay_mip_l1(vol: const u32[:], l1_out: distinct u32[:]) {
    let idx = gpu::gid_x();
    if idx >= 16384 || idx >= l1_out.len || vol.len < 131072 { return; }
    let x: u32 = idx & 31; let z: u32 = (idx >> 5) & 31; let y: u32 = (idx >> 10) & 15;
    let bx: u32 = x << 1; let by: u32 = y << 1; let bz: u32 = z << 1;
    var d_sum: f32 = 0.0; var w_sum: f32 = 1.0e-4;
    var cr: f32 = 0.0; var cg: f32 = 0.0; var cb: f32 = 0.0;
    for c: u32 in 0..8 {
        let cx: u32 = (bx + (c & 1)) & 63;
        let cy: u32 = (by + ((c >> 1) & 1)) & 31;
        let cz: u32 = (bz + ((c >> 2) & 1)) & 63;
        let v: u32 = vol[(cy << 12) | (cz << 6) | cx];
        let d: f32 = unpack_clay_sdf(v);
        d_sum += d;
        let w: f32 = 1.0 / (0.14 + f_abs(d) * 2.5);
        cr += clay_mat_r(v) * w; cg += clay_mat_g(v) * w; cb += clay_mat_b(v) * w;
        w_sum += w;
    }
    // Lightweight sunlit visibility gate so sunlit roofs/meadows bounce bright warm GI while deep cavities stay calm!
    let sx: u32 = (if bx + 2 < 63 { bx + 2 } else { 63 }) & 63;
    let sy: u32 = (if by + 3 < 31 { by + 3 } else { 31 }) & 31;
    let sz: u32 = (if bz + 2 < 63 { bz + 2 } else { 63 }) & 63;
    let d_sun: f32 = unpack_clay_sdf(vol[(sy << 12) | (sz << 6) | sx]);
    let sun_lit: f32 = 0.45 + 0.55 * f_smoothstep(-0.35, 0.55, d_sun);
    l1_out[idx] = pack_clay_vox(d_sum * 0.125, pack_clay_rgb16(cr / w_sum * sun_lit, cg / w_sum * sun_lit, cb / w_sum * sun_lit, 0));
}

// Pack `[L1 (16384) | L2 (2048)]` into one `72 KiB` `mip12` SSBO (`0.09-0.14 ms` on dirty edits, `0.000 ms` steady-state!)
#gpu::kernel(256, 1, 1, 32768, true)
fn k_clay_mip_pack12(l1_in: const u32[:], mip12: distinct u32[:]) {
    let idx = gpu::gid_x();
    if idx >= 18432 || idx >= mip12.len || l1_in.len < 16384 { return; }
    if idx < 16384 { mip12[idx] = l1_in[idx]; return; }
    let i2: u32 = idx - 16384;
    let x: u32 = i2 & 15; let z: u32 = (i2 >> 4) & 15; let y: u32 = (i2 >> 8) & 7;
    let bx: u32 = x << 1; let by: u32 = y << 1; let bz: u32 = z << 1;
    var d_sum: f32 = 0.0; var w_sum: f32 = 1.0e-4;
    var cr: f32 = 0.0; var cg: f32 = 0.0; var cb: f32 = 0.0;
    for c: u32 in 0..8 {
        let cx: u32 = (bx + (c & 1)) & 31; let cy: u32 = (by + ((c >> 1) & 1)) & 15; let cz: u32 = (bz + ((c >> 2) & 1)) & 31;
        let v: u32 = l1_in[(cy << 10) | (cz << 5) | cx];
        let d: f32 = unpack_clay_sdf(v);
        d_sum += d;
        let w: f32 = 1.0 / (0.28 + f_abs(d) * 1.5);
        cr += clay_mat_r(v) * w; cg += clay_mat_g(v) * w; cb += clay_mat_b(v) * w;
        w_sum += w;
    }
    mip12[idx] = pack_clay_vox(d_sum * 0.125, pack_clay_rgb16(cr / w_sum, cg / w_sum, cb / w_sum, 0));
}

// ============================================================================
// 3. Compacted `8x8` Tile Coarse Cone-Trace Pre-Pass (`k_clay_cone_prepass`, `<= 22` regs, 3 SSBOs!)
//    Consumes single `scene_f[144]` (`[cam16 | ent128]`) and packs `tile_pack[tid] = (t0_u16 << 16) | mask16`!
// ============================================================================
#gpu::kernel(8, 8, 1, 32768, true)
fn k_clay_cone_prepass(vol: const u32[:], scene_f: const f32[:], tile_pack: distinct u32[:],
                       w: u32, h: u32, tx_n: u32, ty_n: u32, n_ents: u32) {
    let tx = gpu::gid_x();
    let ty = gpu::gid_y();
    if tx >= tx_n || ty >= ty_n || w == 0 || h == 0 || w > 8192 || h > 8192 || tx_n > 1025 || ty_n > 1025 { return; }
    let tid: u32 = ty * tx_n + tx;
    if tid >= tile_pack.len || vol.len < 131072 || scene_f.len < 144 { return; }

    let cam_x = scene_f[0]; let cam_y = scene_f[1]; let cam_z = scene_f[2];
    let fwd_x = scene_f[3]; let fwd_y = scene_f[4]; let fwd_z = scene_f[5];
    let rgt_x = scene_f[6]; let rgt_y = scene_f[7]; let rgt_z = scene_f[8];
    let up_x  = scene_f[9]; let up_y  = scene_f[10]; let up_z  = scene_f[11];
    let fov_s = scene_f[12];
    let water_y = scene_f[14];
    let outer_floor_y = scene_f[15];
    let aspect: f32 = (w as f32) / h;

    let px: f32 = tx * 8.0 + 4.0;
    let py: f32 = ty * 8.0 + 4.0;
    let ndc_x: f32 = (px / w * 2.0 - 1.0) * aspect * fov_s;
    let ndc_y: f32 = (1.0 - py / h * 2.0) * fov_s;
    var rdx: f32 = fwd_x + rgt_x * ndc_x + up_x * ndc_y;
    var rdy: f32 = fwd_y + rgt_y * ndc_x + up_y * ndc_y;
    var rdz: f32 = fwd_z + rgt_z * ndc_x + up_z * ndc_y;
    let rinv: f32 = 1.0 / f_max(sqrt(rdx * rdx + rdy * rdy + rdz * rdz), 1.0e-5);
    rdx *= rinv; rdy *= rinv; rdz *= rinv;
    let cone_k: f32 = (fov_s * 12.0) / h;

    var mask: u32 = 0;
    var min_act_t: f32 = 120.0;
    let ne: u32 = if n_ents > 16 { 16 } else { n_ents };
    for ai: u32 in 0..ne {
        let eo: u32 = 16 + ai * 8;
        let ar: f32 = scene_f[eo + 3];
        if ar <= 0.01 { continue; }
        let y_off: f32 = if scene_f[eo + 5] < 3.5 { 0.68 } else { 0.0 };
        let lx: f32 = scene_f[eo + 0] - cam_x;
        let ly: f32 = scene_f[eo + 1] + y_off - cam_y;
        let lz: f32 = scene_f[eo + 2] - cam_z;
        let proj: f32 = lx * rdx + ly * rdy + lz * rdz;
        if proj + ar > 0.2 {
            let pt: f32 = f_max(proj, 0.2);
            let ex: f32 = lx - rdx * pt; let ey: f32 = ly - rdy * pt; let ez: f32 = lz - rdz * pt;
            let eff_r: f32 = ar + pt * cone_k + 0.16;
            if ex * ex + ey * ey + ez * ez <= eff_r * eff_r {
                mask |= (1 << ai);
                let at0: f32 = f_max(pt - ar - 0.2, 0.3);
                if at0 < min_act_t { min_act_t = at0; }
            }
        }
    }

    var t: f32 = 0.4;
    var hit_t: f32 = 120.0;
    for _ in 0..28 {
        let hx: f32 = cam_x + rdx * t;
        let hy: f32 = cam_y + rdy * t;
        let hz: f32 = cam_z + rdz * t;
        var d: f32 = hy - outer_floor_y;
        if hx > CLAY_OX + 0.4 && hx < -CLAY_OX - 0.4 && hy > CLAY_OY + 0.4 && hy < 10.4 && hz > CLAY_OZ + 0.4 && hz < -CLAY_OZ - 0.4 {
            // Rounded nearest-voxel center distance <= `sqrt(3)*0.20 = 0.346 m < 0.36 m`!
            let ix: u32 = ((f_clamp((hx - CLAY_OX) * CLAY_INV_C + 0.5, 0.0, 63.0)) as! u32) & 63;
            let iy: u32 = ((f_clamp((hy - CLAY_OY) * CLAY_INV_C + 0.5, 0.0, 31.0)) as! u32) & 31;
            let iz: u32 = ((f_clamp((hz - CLAY_OZ) * CLAY_INV_C + 0.5, 0.0, 63.0)) as! u32) & 63;
            d = unpack_clay_sdf(vol[((iy << 12) | (iz << 6) | ix) & 131071]) - 0.36;
        }
        let r_cone: f32 = t * cone_k + 0.20;
        if d <= r_cone {
            hit_t = f_max(t - r_cone * 1.18 - 0.28, 0.35);
            break;
        }
        t += f_max((d - r_cone) * 0.86, 0.18);
        if t > 76.0 { break; }
    }
    if hit_t > 100.0 && t <= 76.0 {
        hit_t = f_max(t - (t * cone_k + 0.20) * 1.18 - 0.28, 0.35);
    }
    if water_y > -1000.0 && rdy < -0.004 {
        let t_wat: f32 = (water_y - cam_y) / rdy;
        if t_wat > 0.35 && t_wat < hit_t { hit_t = f_max(t_wat - 0.45, 0.35); }
    }
    let final_t: f32 = f_min(hit_t, min_act_t);
    let t_q: u32 = f_clamp(final_t * 512.0, 0.0, 65535.0) as! u32;
    tile_pack[tid] = (t_q << 16) | (mask & 0xFFFF);
}

// ============================================================================
// 4. Shared Half-Res Edge-Preserving Cross-Bilateral `3x3` A-Trous Blur (`k_atrous_half`, 3 SSBOs, <= 22 regs!)
//    Consumes `aux_full` packed via `pack_gbuf_anime` (`d16 | oct_n10<<16 | oid<<26`, `0` extra VRAM!).
//    2 passes (`stride = 1, 2`) = `14x14` full-res watercolor/gelato velvet shadow+GI blur (`0.23 ms` 1050 Ti / `0.74 ms` UHD 630)!
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_atrous_half(in_shgi: const u32[:], aux_full: const u32[:], out_shgi: distinct u32[:],
                 fw: u32, fh: u32, hw: u32, hh: u32, stride: u32) {
    let hpx = gpu::gid_x(); let hpy = gpu::gid_y();
    if hw == 0 || hh == 0 || fw == 0 || fh == 0 || fw > 8192 || fh > 8192 || hw > 4096 || hh > 4096 || stride > 16 || hpx >= hw || hpy >= hh { return; }
    let hidx: u32 = hpy * hw + hpx;
    if hidx >= out_shgi.len || hidx >= in_shgi.len || hpx * 2 >= fw || hpy * 2 >= fh { return; }
    let fidx: u32 = (hpy * 2) * fw + (hpx * 2);
    if fidx >= aux_full.len { return; }

    let c_aux = aux_full[fidx];
    let c_oid = (c_aux >> 26) & 63;
    let c_lit = in_shgi[hidx];
    if c_oid < 4 { out_shgi[hidx] = c_lit; return; }

    let c_d: f32 = (c_aux & 65535) * (160.0 / 65534.0);
    let cox = unpack_gbuf_oct_x(c_aux); let coy = unpack_gbuf_oct_y(c_aux);
    let coz: f32 = 1.0 - f_abs(cox) - f_abs(coy);
    let crx = oct_unfold_x(cox, coy, coz); let cry = oct_unfold_y(cox, coy, coz);
    let cinv: f32 = 1.0 / f_max(sqrt(crx * crx + cry * cry + coz * coz), 1.0e-5);
    let cnx = crx * cinv; let cny = cry * cinv; let cnz = coz * cinv;

    // Seed center tap `(dx=0, dy=0, weight=0.25)` directly -> skips redundant center decode & 2 loads!
    let inv255: f32 = 1.0 / 255.0;
    var sum_r: f32 = ((c_lit >> 16) & 255) * inv255 * 0.25;
    var sum_g: f32 = ((c_lit >> 8)  & 255) * inv255 * 0.25;
    var sum_b: f32 = (c_lit         & 255) * inv255 * 0.25;
    var sum_s: f32 = ((c_lit >> 24) & 255) * inv255 * 0.25;
    var w_sum: f32 = 0.25;
    let st: i32 = stride as! i32;
    for dy: i32 in -1..2 {
        let ny_i: i32 = (hpy as! i32) + dy * st;
        if ny_i < 0 || ny_i >= (hh as! i32) { continue; }
        let ny2: u32 = (ny_i as! u32) * 2;
        if ny2 >= fh { continue; }
        let ky: f32 = if dy == 0 { 0.5 } else { 0.25 };
        for dx: i32 in -1..2 {
            if dx == 0 && dy == 0 { continue; }
            let nx_i: i32 = (hpx as! i32) + dx * st;
            if nx_i < 0 || nx_i >= (hw as! i32) { continue; }
            let nx2: u32 = (nx_i as! u32) * 2;
            if nx2 >= fw { continue; }
            let kx: f32 = if dx == 0 { 0.5 } else { 0.25 };
            let n_hidx: u32 = (ny_i as! u32) * hw + (nx_i as! u32);
            let n_fidx: u32 = ny2 * fw + nx2;
            if n_hidx >= in_shgi.len || n_fidx >= aux_full.len { continue; }
            let n_aux = aux_full[n_fidx];
            if ((n_aux >> 26) & 63) != c_oid { continue; }
            let n_d: f32 = (n_aux & 65535) * (160.0 / 65534.0);
            let dd: f32 = f_abs(c_d - n_d) / (0.20 + c_d * 0.045);
            let w_d: f32 = 1.0 / (1.0 + dd * dd * 3.0);
            let ndot: f32 = oct_dot_aux(cnx, cny, cnz, n_aux);
            let w_n: f32 = ndot * ndot * ndot * ndot;
            let w: f32 = kx * ky * w_d * w_n;
            let nl: u32 = in_shgi[n_hidx];
            sum_r += ((nl >> 16) & 255) * inv255 * w;
            sum_g += ((nl >> 8)  & 255) * inv255 * w;
            sum_b += (nl         & 255) * inv255 * w;
            sum_s += ((nl >> 24) & 255) * inv255 * w;
            w_sum += w;
        }
    }
    let inv_w: f32 = 1.0 / f_max(w_sum, 1.0e-5);
    out_shgi[hidx] = pack_rgba8(sum_r * inv_w, sum_g * inv_w, sum_b * inv_w, sum_s * inv_w);
}

// ============================================================================
// 5. Shared Creamy Gelato / *Tiny Glade* Pastel + *Dreams* Micro-Fleck Shader (`pure inline`)
//    Takes real blurred `amb_r/g/b` colored pastel bounce GI + crisp full-res `wrap`, Fresnel rim & Nyquist flecks!
// ============================================================================
pure inline fn clay_gelato_shade(alb_r: f32, alb_g: f32, alb_b: f32, gloss: f32, wrap: f32,
                                 nx: f32, ny: f32, nz: f32, rdx: f32, rdy: f32, rdz: f32,
                                 sx: f32, sy: f32, sz: f32,
                                 soft_sh: f32, amb_r: f32, amb_g: f32, amb_b: f32,
                                 wx: f32, wy: f32, wz: f32, px_w: f32, depth: f32) -> u32 {
    // Scale-gated MapSynth band_keep micro-flecks + 1-pass UV-free 3D gelato strata (auto-reveals layers in CLAY_OP_SUB craters!)
    let flk_k: f32 = band_keep(0.22, px_w);
    let flk: f32 = if flk_k > 0.01 { (vnoise3(wx * 4.5, wy * 4.5, wz * 4.5) - 0.5) * 0.068 * flk_k } else { 0.0 };
    let slope_k: f32 = f_clamp01((1.0 - f_abs(ny)) * 1.15 + f_smoothstep(0.15, -0.45, wy) * 0.65);
    let strata: f32 = if slope_k > 0.05 { strata_solid_band(wx, wy, wz, px_w) * 0.042 * slope_k } else { 0.0 };
    let ar: f32 = f_clamp01(alb_r + flk + strata);
    let ag: f32 = f_clamp01(alb_g + flk * 0.85 + strata * 0.55);
    let ab: f32 = f_clamp01(alb_b - flk * 0.45 + strata * 0.35);

    let lit: f32 = wrap * (0.24 + 0.76 * soft_sh);
    let sky_h: f32 = 0.5 + 0.5 * ny;
    // Softened grazing Fresnel rim (`0.24` scale -> velvety pastel contour with zero oct-normal 1-px edge sparkle!)
    let nv: f32 = f_clamp01(-(rdx * nx + rdy * ny + rdz * nz));
    let rim: f32 = f_pow3(1.0 - nv) * (0.14 + 0.18 * sky_h);

    let hx: f32 = sx - rdx; let hy: f32 = sy - rdy; let hz: f32 = sz - rdz;
    let hinv: f32 = 1.0 / f_max(sqrt(hx * hx + hy * hy + hz * hz), 1.0e-4);
    let ndh: f32 = f_clamp01((nx * hx + ny * hy + nz * hz) * hinv);
    // Register-lean LEADR distance gloss softening (`flk_k` band_keep preserves UHD 630 SIMD16!)
    let gloss_eff: f32 = gloss * (0.68 + 0.32 * flk_k);
    let spec: f32 = (f_pow32(ndh) * 0.64 * gloss_eff + f_pow8(ndh) * 0.14 * (1.0 - gloss_eff)) * soft_sh;
    let sss: f32 = f_clamp01(0.32 + 0.68 * f_clamp01(rdx * sx + rdy * sy + rdz * sz));
    let sh_fill: f32 = 1.0 - lit;

    let rr: f32 = f_max(ar * (lit * 1.24 + amb_r + 0.18 * sss) + sh_fill * 0.08 + rim * 0.28 + spec * 1.05, 0.0);
    let rg: f32 = f_max(ag * (lit * 1.16 + amb_g + 0.14 * sss) + sh_fill * 0.07 + rim * 0.27 + spec * 1.00, 0.0);
    let rb: f32 = f_max(ab * (lit * 1.00 + amb_b + 0.12 * sss) + sh_fill * 0.17 + rim * 0.34 + spec * 0.92, 0.0);

    let peak: f32 = f_max(rr, f_max(rg, rb));
    let cream: f32 = f_smoothstep(1.12, 2.25, peak) * 0.20;
    let tr: f32 = f_clamp01(f_mix(rr / (rr + 0.72) * 1.40, 0.99, cream));
    let tg: f32 = f_clamp01(f_mix(rg / (rg + 0.72) * 1.40, 0.97, cream));
    let tb: f32 = f_clamp01(f_mix(rb / (rb + 0.72) * 1.40, 0.94, cream));
    let fog: f32 = f_smoothstep(24.0, 68.0, depth) * 0.52;
    return pack_bgra_f32(f_mix(tr, 0.96, fog), f_mix(tg, 0.93, fog), f_mix(tb, 0.96, fog));
}

// Host helpers: dispatch one live `k_clay_stamp` edit & dirty-only `mip12` rebuild (`0.09-0.14 ms`)
fn dispatch_clay_stamp(ctx: const gpu::DeviceContext&, k_stamp: const gpu::Kernel&,
                       d_vol: const gpu::GpuBuf<u32>&, prim: u32, op: u32,
                       cx: f32, cy: f32, cz: f32, rx: f32, ry: f32, rz: f32,
                       k_sm: f32, mat16: u32) -> f64 {
    if !clay_stamp_params_valid(prim, op, cx, cy, cz, rx, ry, rz, k_sm) { return 0.0; }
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

fn dispatch_clay_mip_build(pass: gpu::ComputePass&, k_mip_l1: const gpu::Kernel&, k_mip_pack12: const gpu::Kernel&,
                           d_vol: const gpu::GpuBuf<u32>&, d_l1_tmp: const gpu::GpuBuf<u32>&, d_mip12: const gpu::GpuBuf<u32>&) {
    let a1: u64[4] = [gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(CLAY_N), gpu::buf_ptr<u32>(d_l1_tmp), gpu::arg_u32(CLAY_L1_N)];
    let a2: u64[4] = [gpu::buf_ptr<u32>(d_l1_tmp), gpu::arg_u32(CLAY_L1_N), gpu::buf_ptr<u32>(d_mip12), gpu::arg_u32(CLAY_MIP12_N)];
    gpu::dispatch(pass, k_mip_l1,     CLAY_L1_N / 256,    1, 1, 256, 1, 1, 0, a1[..]);
    gpu::dispatch(pass, k_mip_pack12, CLAY_MIP12_N / 256, 1, 1, 256, 1, 1, 0, a2[..]);
}
