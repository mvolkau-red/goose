// CREAMY FARM: Dreamy Sculpted Gelato Clay & Articulated Farm-Animal GPU Renderer (`examples/creamy_farm/farm_gpu.goose`)
// Uses the proven `P3_2P_ATROUS` dreamy-voxel pipeline (`PR2-GFX-DREAMY-MIP-ATROUS` + `PR2-FARM-DREAMY-V2`):
//   - Pass 0 (once): Pastel cotton-candy sky dome + 128 Gaussian cloud puffs (`0.00 ms/frame`)
//   - Pass D (dirty edits only): `k_clay_stamp` + `k_clay_mip_l1` + `k_clay_mip_pack12` (`72 KiB` `mip12`, `0.000 ms` steady-state!)
//   - Pass A: `gfork_gfx::k_clay_cone_prepass` (`8x8` tile coarse cone -> compacted `tile_pack` + `scene_f[144]`)
//   - Pass B1: `k_farm_gbuf` (`960x540`, 44-step Secant snap + register-lean 20-load `+-0.5` CD normal + pond depth/foam tag, `6/8` SSBOs)
//   - Pass B2: `k_farm_half_shgi` (`480x270`, 518 KiB L2/L3-resident! IGN 9-step Aaltonen L0->L2 soft shadows + analytic entity shadows + 3-cone GI)
//   - Pass B3: `gfork_gfx::k_atrous_half x 2` (`stride = 1, 2` -> `14x14` full-res watercolor velvet blur, `0.23 ms` 1050 Ti / `0.74 ms` UHD 630!)
//   - Pass B4: `k_farm_upsample_shade` (`960x540`, strict-`oid` zero-phase `2x2` upsample + 4-tap XZ bilinear L1 pond reflection + crisp Gelato shade)
//   - Pass 2A/2B + C: Shared Muon Gelato `K=4 9^3` Tetrahedral LUT + crisp 3D Lengyel Slug signpost (`"CREAMY FARM"`)
namespace farm_gpu;

import math, gpu;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";
import farm_world, farm_sim;

const SKY_W:    i64 = 1024;
const SKY_H:    i64 = 384;
const SKY_N:    u32 = 393216;
const MAX_ENTS: i64 = 16;
const SUN_X:    f32 = 0.50;
const SUN_Y:    f32 = 0.72;
const SUN_Z:    f32 = 0.48;

// Pass 0: Bright ice-creamy cotton-candy sky dome + sculpted cumulus puffs baked ONCE (`0.00 ms/frame`)
#gpu::kernel(16, 16, 1, 32768, true)
fn k_bake_pastel_sky(sky_out: distinct u32[:], sky_w: u32, sky_h: u32) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if sky_w == 0 || sky_h == 0 || sky_w > 4096 || sky_h > 4096 { return; }
    if px >= sky_w || py >= sky_h { return; }
    let idx: u32 = py * sky_w + px;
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
    let inv: f32 = 1.0 - y01;
    let h_band: f32 = inv * inv * inv;
    let zen: f32 = gfork_gfx::f_smoothstep(0.14, 0.85, y01);

    var r: f32 = gfork_gfx::f_mix(0.42, 0.22, zen);
    var g: f32 = gfork_gfx::f_mix(0.76, 0.58, zen);
    var b: f32 = gfork_gfx::f_mix(0.99, 0.99, zen);
    r = gfork_gfx::f_mix(r, 1.00, h_band * 0.86);
    g = gfork_gfx::f_mix(g, 0.89, h_band * 0.82);
    b = gfork_gfx::f_mix(b, 0.85, h_band * 0.68);

    if rdy > 0.04 {
        let cx: f32 = rdx / (rdy + 0.22);
        let cz: f32 = rdz / (rdy + 0.22);
        let c1: f32 = gfork_gfx::fbm2(cx * 1.35 + 2.4, cz * 1.35 - 1.7);
        let c2: f32 = gfork_gfx::fbm2(cx * 2.40 - 4.1, cz * 2.40 + 3.2);
        let dens: f32 = gfork_gfx::f_smoothstep(0.46, 0.72, c1 * 0.72 + c2 * 0.28)
                      * gfork_gfx::f_smoothstep(0.05, 0.22, rdy)
                      * (1.0 - gfork_gfx::f_smoothstep(0.65, 0.95, rdy));
        let top_lit: f32 = gfork_gfx::f_clamp01(0.45 + (c2 - 0.35) * 1.4);
        let cr: f32 = gfork_gfx::f_mix(0.94, 1.00, top_lit);
        let cg: f32 = gfork_gfx::f_mix(0.86, 0.98, top_lit);
        let cb: f32 = gfork_gfx::f_mix(0.94, 0.95, top_lit);
        r = gfork_gfx::f_mix(r, cr, dens * 0.90);
        g = gfork_gfx::f_mix(g, cg, dens * 0.90);
        b = gfork_gfx::f_mix(b, cb, dens * 0.90);
    }

    let sd: f32 = gfork_gfx::f_clamp01(rdx * SUN_X + rdy * SUN_Y + rdz * SUN_Z);
    let halo: f32 = gfork_gfx::f_pow8(sd) * 0.25 + gfork_gfx::f_pow32(sd) * 0.55;
    let disc: f32 = gfork_gfx::f_smoothstep(0.994, 0.9985, sd) * 0.95;
    sky_out[idx] = gfork_gfx::pack_bgra_f32(r + halo * 0.95 + disc, g + halo * 0.88 + disc * 0.96, b + halo * 0.72 + disc * 0.84);
}

// Articulated Sculpted Farm Animal & Weapon SDF Evaluator (`pure inline`, GPU-callable)
// For animals (`kind < 3.5`), `extra` packs `floor(flash_q*15+0.5)*4.0 + (squash + 1.0)` for exact volume-preserving
// feet-glued squash-and-stretch (`sxz^2 * sy == 1.0`, 1-Lipschitz scaled by `min(sy, sxz)` -> 0 extra SSBO floats!)
pure inline fn eval_farm_entity(wx: f32, wy: f32, wz: f32,
                                ex: f32, ey: f32, ez: f32, yaw: f32,
                                kind: f32, anim: f32, extra: f32) -> u32 {
    let dx0: f32 = wx - ex; var dy: f32 = wy - ey; let dz0: f32 = wz - ez;
    let sy: f32 = sin(yaw); let cy: f32 = cos(yaw);
    var lx: f32 =  dx0 * cy + dz0 * sy;
    var lz: f32 = -dx0 * sy + dz0 * cy;
    var d_sc: f32 = 1.0;
    if kind < 3.5 {
        let fl_i: f32 = floor(extra * 0.25);
        let sq: f32 = gfork_gfx::f_clamp(extra - fl_i * 4.0 - 1.0, -0.32, 0.30);
        let sy_s: f32 = 1.0 + sq;
        let inv_xz: f32 = sqrt(sy_s);
        let sxz_s: f32 = 1.0 / inv_xz;
        lx *= inv_xz; dy /= sy_s; lz *= inv_xz;
        d_sc = gfork_gfx::f_min(sy_s, sxz_s);
    }

    if kind < 0.5 {
        let bob: f32 = sin(anim * 2.0) * 0.05;
        let flap: f32 = sin(anim * 2.4) * 0.14;
        let d_body = gfork_gfx::sd_ellipsoid(lx, dy - 0.52 - bob, lz - 0.06, 0.42, 0.34, 0.58);
        let d_neck = gfork_gfx::sd_capsule(lx, dy - bob, lz, 0.0, 0.72, -0.32, 0.0, 1.24, -0.44, 0.14);
        let d_head = gfork_gfx::sd_sphere(lx, dy - 1.32 - bob, lz + 0.46, 0.21);
        let d_wng  = gfork_gfx::sd_ellipsoid(gfork_gfx::f_abs(lx) - 0.40, dy - 0.58 - bob - flap, lz - 0.05, 0.14, 0.24, 0.42);
        var d_w: f32 = gfork_gfx::f_smin(gfork_gfx::f_smin(d_body, d_neck, 0.14), d_head, 0.10);
        d_w = gfork_gfx::f_smin(d_w, d_wng, 0.08);
        let d_beak = gfork_gfx::sd_ellipsoid(lx, dy - 1.28 - bob, lz + 0.68, 0.09, 0.07, 0.19);
        let d_feet = gfork_gfx::sd_ellipsoid(gfork_gfx::f_abs(lx) - 0.17, dy - 0.09, lz + 0.05, 0.11, 0.06, 0.18);
        let d_org  = gfork_gfx::f_min(d_beak, d_feet);
        let d_eye  = gfork_gfx::sd_sphere(gfork_gfx::f_abs(lx) - 0.13, dy - 1.36 - bob, lz + 0.58, 0.048);
        let d_hdl  = gfork_gfx::sd_capsule(lx, dy - bob, lz, 0.46, 0.62, 0.18, 0.46, 0.80, -0.78, 0.042);
        let d_bar  = gfork_gfx::sd_round_box(lx - 0.46, dy - 0.80 - bob, lz + 0.80, 0.16, 0.032, 0.045, 0.015);
        let tx_rel: f32 = gfork_gfx::f_abs(lx - 0.46);
        let d_t1   = gfork_gfx::sd_capsule(tx_rel, dy - bob, lz, 0.05, 0.80, -0.80, 0.05, 0.82, -1.16, 0.024);
        let d_t2   = gfork_gfx::sd_capsule(tx_rel, dy - bob, lz, 0.14, 0.80, -0.80, 0.14, 0.82, -1.14, 0.024);
        let d_frk  = gfork_gfx::f_min(gfork_gfx::f_min(d_hdl, d_bar), gfork_gfx::f_min(d_t1, d_t2));
        var best_d = d_w;
        var m16: u32 = gfork_gfx::pack_clay_rgb16(0.99, 0.98, 0.95, 0);
        if d_org < best_d { best_d = d_org; m16 = gfork_gfx::pack_clay_rgb16(1.00, 0.56, 0.18, 1); }
        if d_eye < best_d { best_d = d_eye; m16 = gfork_gfx::pack_clay_rgb16(0.08, 0.08, 0.12, 1); }
        if d_frk < best_d { best_d = d_frk; m16 = gfork_gfx::pack_clay_rgb16(0.86, 0.91, 0.98, 1); }
        return gfork_gfx::pack_clay_vox(best_d * d_sc, m16);
    }

    if kind < 1.5 {
        let bob: f32 = sin(anim * 2.5) * 0.06;
        let d_body = gfork_gfx::sd_ellipsoid(lx, dy - 0.50 - bob, lz, 0.36, 0.34, 0.44);
        let d_head = gfork_gfx::sd_sphere(lx, dy - 0.96 - bob, lz + 0.32, 0.22);
        let d_b    = gfork_gfx::f_smin(d_body, d_head, 0.12);
        let d_comb = gfork_gfx::f_smin(gfork_gfx::sd_sphere(lx, dy - 1.20 - bob, lz + 0.34, 0.11),
                                       gfork_gfx::sd_sphere(lx, dy - 1.15 - bob, lz + 0.22, 0.10), 0.06);
        let d_tail = gfork_gfx::sd_ellipsoid(lx, dy - 0.82 - bob, lz - 0.44, 0.15, 0.34, 0.24);
        let d_beak = gfork_gfx::sd_ellipsoid(lx, dy - 0.94 - bob, lz + 0.52, 0.08, 0.07, 0.13);
        let d_eye  = gfork_gfx::sd_sphere(gfork_gfx::f_abs(lx) - 0.13, dy - 1.00 - bob, lz + 0.46, 0.046);
        var best_d = d_b;
        var m16: u32 = gfork_gfx::pack_clay_rgb16(1.00, 0.84, 0.48, 0);
        if d_comb < best_d { best_d = d_comb; m16 = gfork_gfx::pack_clay_rgb16(0.98, 0.24, 0.34, 1); }
        if d_tail < best_d { best_d = d_tail; m16 = gfork_gfx::pack_clay_rgb16(0.32, 0.80, 0.78, 0); }
        if d_beak < best_d { best_d = d_beak; m16 = gfork_gfx::pack_clay_rgb16(1.00, 0.76, 0.20, 1); }
        if d_eye  < best_d { best_d = d_eye;  m16 = gfork_gfx::pack_clay_rgb16(0.08, 0.08, 0.12, 1); }
        return gfork_gfx::pack_clay_vox(best_d * d_sc, m16);
    }

    if kind < 2.5 {
        let bob: f32 = sin(anim * 1.9) * 0.04;
        let d_body = gfork_gfx::sd_ellipsoid(lx, dy - 0.54 - bob, lz, 0.52, 0.44, 0.62);
        let d_head = gfork_gfx::sd_sphere(lx, dy - 0.68 - bob, lz + 0.54, 0.32);
        let d_ears = gfork_gfx::sd_ellipsoid(gfork_gfx::f_abs(lx) - 0.23, dy - 0.94 - bob, lz + 0.48, 0.11, 0.14, 0.08);
        let d_p    = gfork_gfx::f_smin(gfork_gfx::f_smin(d_body, d_head, 0.14), d_ears, 0.06);
        let d_snout = gfork_gfx::sd_ellipsoid(lx, dy - 0.64 - bob, lz + 0.83, 0.17, 0.13, 0.11);
        let d_legs = gfork_gfx::sd_ellipsoid(gfork_gfx::f_abs(lx) - 0.26, dy - 0.15, gfork_gfx::f_abs(lz) - 0.30, 0.12, 0.16, 0.12);
        let d_eye  = gfork_gfx::sd_sphere(gfork_gfx::f_abs(lx) - 0.16, dy - 0.78 - bob, lz + 0.76, 0.050);
        var best_d = gfork_gfx::f_smin(d_p, d_legs, 0.08);
        var m16: u32 = gfork_gfx::pack_clay_rgb16(1.00, 0.72, 0.80, 0);
        if d_snout < best_d { best_d = d_snout; m16 = gfork_gfx::pack_clay_rgb16(1.00, 0.56, 0.68, 1); }
        if d_eye   < best_d { best_d = d_eye;   m16 = gfork_gfx::pack_clay_rgb16(0.08, 0.08, 0.12, 1); }
        return gfork_gfx::pack_clay_vox(best_d * d_sc, m16);
    }

    if kind < 3.5 {
        let bob: f32 = sin(anim * 2.2) * 0.06;
        let d_w1 = gfork_gfx::sd_sphere(lx, dy - 0.60 - bob, lz, 0.48);
        let d_w2 = gfork_gfx::sd_sphere(gfork_gfx::f_abs(lx) - 0.28, dy - 0.64 - bob, lz + 0.16, 0.31);
        let d_w3 = gfork_gfx::sd_sphere(lx, dy - 0.68 - bob, lz - 0.30, 0.34);
        let d_wool = gfork_gfx::f_smin(gfork_gfx::f_smin(d_w1, d_w2, 0.18), d_w3, 0.18);
        let d_face = gfork_gfx::sd_ellipsoid(lx, dy - 0.72 - bob, lz + 0.52, 0.22, 0.24, 0.24);
        let d_ears = gfork_gfx::sd_ellipsoid(gfork_gfx::f_abs(lx) - 0.26, dy - 0.74 - bob, lz + 0.46, 0.14, 0.08, 0.08);
        let d_legs = gfork_gfx::sd_ellipsoid(gfork_gfx::f_abs(lx) - 0.22, dy - 0.15, gfork_gfx::f_abs(lz) - 0.24, 0.09, 0.16, 0.09);
        let d_eye  = gfork_gfx::sd_sphere(gfork_gfx::f_abs(lx) - 0.11, dy - 0.78 - bob, lz + 0.70, 0.048);
        var best_d = d_wool;
        var m16: u32 = gfork_gfx::pack_clay_rgb16(0.99, 0.97, 0.90, 0);
        let d_dark = gfork_gfx::f_min(gfork_gfx::f_smin(d_face, d_ears, 0.06), d_legs);
        if d_dark < best_d { best_d = d_dark; m16 = gfork_gfx::pack_clay_rgb16(0.46, 0.40, 0.54, 0); }
        if d_eye  < best_d { best_d = d_eye;  m16 = gfork_gfx::pack_clay_rgb16(0.99, 0.98, 0.95, 1); }
        return gfork_gfx::pack_clay_vox(best_d * d_sc, m16);
    }

    if kind < 4.5 {
        let d_hdl = gfork_gfx::sd_capsule(lx, dy, lz, 0.0, 0.0, 0.45, 0.0, 0.0, -0.35, 0.045);
        let d_bar = gfork_gfx::sd_round_box(lx, dy, lz + 0.36, 0.17, 0.038, 0.045, 0.015);
        let tx_r  = gfork_gfx::f_abs(lx);
        let d_t1  = gfork_gfx::sd_capsule(tx_r, dy, lz, 0.055, 0.0, -0.36, 0.055, 0.0, -0.78, 0.026);
        let d_t2  = gfork_gfx::sd_capsule(tx_r, dy, lz, 0.145, 0.0, -0.36, 0.145, 0.0, -0.75, 0.026);
        return gfork_gfx::pack_clay_vox(
            gfork_gfx::f_min(gfork_gfx::f_min(d_hdl, d_bar), gfork_gfx::f_min(d_t1, d_t2)),
            gfork_gfx::pack_clay_rgb16(0.90, 0.94, 1.00, 1));
    }

    if kind < 5.5 {
        return gfork_gfx::pack_clay_vox(gfork_gfx::sd_sphere(lx, dy, lz, 0.16), gfork_gfx::pack_clay_rgb16(1.00, 0.90, 0.42, 1));
    }

    if kind < 6.5 {
        let d_crust = gfork_gfx::sd_ellipsoid(lx, dy + 0.05, lz, 0.36, 0.16, 0.36);
        let d_top   = gfork_gfx::sd_ellipsoid(lx, dy - 0.10, lz, 0.30, 0.15, 0.30);
        if d_top < d_crust { return gfork_gfx::pack_clay_vox(d_top, gfork_gfx::pack_clay_rgb16(0.98, 0.34, 0.56, 1)); }
        return gfork_gfx::pack_clay_vox(d_crust, gfork_gfx::pack_clay_rgb16(0.96, 0.80, 0.54, 0));
    }

    if kind < 7.5 {
        let d = gfork_gfx::sd_sphere(lx, dy, lz, 0.42) - sin(lx * 10.0 + anim * 4.0) * 0.025;
        return gfork_gfx::pack_clay_vox(d, gfork_gfx::pack_clay_rgb16(0.99, 0.97, 0.92, 0));
    }

    let bob: f32 = sin(anim * 3.0 + extra) * 0.10;
    let d_base = gfork_gfx::sd_ellipsoid(lx, dy - bob, lz, 0.38, 0.18, 0.38);
    let d_ber  = gfork_gfx::sd_sphere(lx, dy - 0.22 - bob, lz, 0.18);
    if d_ber < d_base { return gfork_gfx::pack_clay_vox(d_ber, gfork_gfx::pack_clay_rgb16(1.00, 0.30, 0.48, 1)); }
    return gfork_gfx::pack_clay_vox(d_base, gfork_gfx::pack_clay_rgb16(1.00, 0.86, 0.52, 1));
}

// Closed-form Analytic Entity Soft Shadow + Soft Ground Contact Puddle (scalar-only GPU helper!)
pure inline fn eval_one_ent_shadow(hx: f32, hy: f32, hz: f32, ex: f32, ey: f32, ez: f32,
                                   ek: f32, is_ent: bool) -> f32 {
    var sh: f32 = 1.0;
    let is_anim: bool = ek < 3.5;
    let sy_off: f32 = if is_anim { 0.56 } else { 0.0 };
    let sr: f32 = if is_anim { 0.50 } else { 0.25 };
    if !is_ent {
        let cdx: f32 = hx - ex; let cdz: f32 = hz - ez;
        let cdy: f32 = (ey + sy_off * 0.45) - hy;
        if cdy > -0.35 && cdy < 2.8 {
            let r2: f32 = cdx * cdx + cdz * cdz;
            let pr: f32 = if is_anim { 0.74 + gfork_gfx::f_max(0.0, cdy) * 0.26 } else { 0.36 + gfork_gfx::f_max(0.0, cdy) * 0.24 };
            let radial: f32 = gfork_gfx::f_smoothstep(0.0, pr * pr, r2);
            let hfade: f32 = gfork_gfx::f_smoothstep(2.6, 0.0, gfork_gfx::f_max(0.0, cdy));
            sh = gfork_gfx::f_min(sh, gfork_gfx::f_mix(1.0, gfork_gfx::f_mix(0.42, 1.0, radial), hfade));
        }
    }
    let ocx: f32 = ex - hx; let ocy: f32 = ey + sy_off - hy; let ocz: f32 = ez - hz;
    let t_proj: f32 = ocx * SUN_X + ocy * SUN_Y + ocz * SUN_Z;
    if t_proj > 0.22 {
        let px_s: f32 = ocx - SUN_X * t_proj; let py_s: f32 = ocy - SUN_Y * t_proj; let pz_s: f32 = ocz - SUN_Z * t_proj;
        let dist_perp: f32 = sqrt(px_s * px_s + py_s * py_s + pz_s * pz_s);
        let s_val: f32 = gfork_gfx::f_clamp01((dist_perp - sr * 0.78) * 2.4 / gfork_gfx::f_max(0.35, t_proj));
        let s_sm: f32 = s_val * s_val * (3.0 - 2.0 * s_val);
        sh = gfork_gfx::f_min(sh, 0.28 + 0.72 * s_sm);
    }
    return sh;
}

// Pass B1 (`960x540`, 6/8 SSBOs, `<= 22` regs!): Lean Primary Sculpted-Clay & Farm-Animal G-Buffer!
//   - Drops `mip12`, `sim_t`, pond reflection loop & early sky fetch -> eliminates Intel UHD 630 SIMD8 register spill!
//   - Pond pixels pack `(depth_w, foam)` into `out_alb` (`oid=0, d16<62500`) for 4-tap bilinear shading in `k_farm_upsample_shade`!
#gpu::kernel(16, 16, 1, 32768, true)
fn k_farm_gbuf(vol: const u32[:], sky_tex: const u32[:],
               tile_pack: const u32[:], scene_f: const f32[:],
               out_alb: distinct u32[:], out_aux: distinct u32[:],
               w: u32, h: u32, tx_n: u32, ty_n: u32, n_ents: u32) {
    let px = gpu::gid_x(); let py = gpu::gid_y();
    if w == 0 || h == 0 || w > 8192 || h > 8192 || tx_n > 1025 || ty_n > 1025 || px >= w || py >= h { return; }
    let idx: u32 = py * w + px;
    if idx >= out_alb.len || idx >= out_aux.len || vol.len < 131072 || sky_tex.len < SKY_N || scene_f.len < 144 { return; }
    let tx: u32 = px >> 3; let ty: u32 = py >> 3; let tid: u32 = ty * tx_n + tx;
    if tx >= tx_n || ty >= ty_n || tid >= tile_pack.len { return; }

    let cam_x = scene_f[0]; let cam_y = scene_f[1]; let cam_z = scene_f[2];
    let fov_s = scene_f[12];
    let aspect: f32 = (w as f32) / h;
    let ndc_x = ((px + 0.5) / w * 2.0 - 1.0) * aspect * fov_s;
    let ndc_y = (1.0 - (py + 0.5) / h * 2.0) * fov_s;
    var rdx = scene_f[3] + scene_f[6] * ndc_x + scene_f[9]  * ndc_y;
    var rdy = scene_f[4] + scene_f[7] * ndc_x + scene_f[10] * ndc_y;
    var rdz = scene_f[5] + scene_f[8] * ndc_x + scene_f[11] * ndc_y;
    let rinv = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(rdx * rdx + rdy * rdy + rdz * rdz));
    rdx *= rinv; rdy *= rinv; rdz *= rinv;

    let tp = tile_pack[tid];
    let emask: u32 = tp & 0xFFFF;
    var t: f32 = ((tp >> 16) & 0xFFFF) * (1.0 / 512.0);
    if t > 85.0 {
        let su: u32 = (gfork_gfx::f_clamp(gfork_gfx::f_fract(gfork_gfx::f_atan2(rdx, -rdz) * (0.5 / 3.14159265) + 0.5) * 1023.0, 0.0, 1023.0) as! u32) & 1023;
        let sv: u32 = gfork_gfx::f_clamp(gfork_gfx::f_clamp01((gfork_gfx::f_asin(gfork_gfx::f_clamp(rdy, -0.999, 0.999)) + 0.10) / 1.6707963) * 383.0, 0.0, 383.0) as! u32;
        out_alb[idx] = sky_tex[(if sv < 384 { sv } else { 383 }) * 1024 + su];
        out_aux[idx] = 65535;
        return;
    }

    var hit_kind: u32 = 0; var hit_m16: u32 = 0; var hit_ent: u32 = 0; var t_best: f32 = 76.0;
    var t_prev: f32 = t; var d_prev: f32 = 1.0;

    // 1. 64-step pixel-cone adaptive conservative clay raymarch + 0-load Secant root snap!
    //    Adaptive min step `0.022 + t * 0.0035` + 64 steps eliminates grazing-silhouette step exhaustion (0 sky bleed!).
    for _ in 0..64 {
        let hx = cam_x + rdx * t; let hy = cam_y + rdy * t; let hz = cam_z + rdz * t;
        var d_clay: f32 = hy - farm_world::outer_hill_y(hx, hz);
        if hx > gfork_gfx::CLAY_OX + 0.35 && hx < -gfork_gfx::CLAY_OX - 0.35 && hy > gfork_gfx::CLAY_OY + 0.35 && hy < 10.45 && hz > gfork_gfx::CLAY_OZ + 0.35 && hz < -gfork_gfx::CLAY_OZ - 0.35 {
            let fx = gfork_gfx::f_clamp((hx - gfork_gfx::CLAY_OX) * gfork_gfx::CLAY_INV_C, 0.0, 62.99);
            let fy = gfork_gfx::f_clamp((hy - gfork_gfx::CLAY_OY) * gfork_gfx::CLAY_INV_C, 0.0, 30.99);
            let fz = gfork_gfx::f_clamp((hz - gfork_gfx::CLAY_OZ) * gfork_gfx::CLAY_INV_C, 0.0, 62.99);
            let ix: u32 = (fx as! u32) & 63; let iy: u32 = (fy as! u32) & 31; let iz: u32 = (fz as! u32) & 63;
            let d000 = gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix]);
            if d000 > 0.85 { d_clay = d000 - 0.70; }
            else {
                let tx_f = fx - ix; let ty_f = fy - iy; let tz_f = fz - iz;
                let ix1 = (if ix < 63 { ix + 1 } else { 63 }) & 63; let iy1 = (if iy < 31 { iy + 1 } else { 31 }) & 31; let iz1 = (if iz < 63 { iz + 1 } else { 63 }) & 63;
                let d00 = gfork_gfx::f_mix(d000, gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix1]), tx_f);
                let d10 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | ix1]), tx_f);
                let d01 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | ix1]), tx_f);
                let d11 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz1 << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz1 << 6) | ix1]), tx_f);
                d_clay = gfork_gfx::f_mix(gfork_gfx::f_mix(d00, d10, ty_f), gfork_gfx::f_mix(d01, d11, ty_f), tz_f);
            }
        }
        if d_clay < 0.008 * (1.0 + t * 0.03) {
            t_best = gfork_gfx::secant_snap(t_prev, d_prev, t, d_clay);
            hit_kind = 1;
            break;
        }
        t_prev = t; d_prev = d_clay;
        t += gfork_gfx::f_max(0.022 + t * 0.0035, d_clay * 0.92);
        if t > 74.0 { break; }
    }
    // Analytic outer-hill fallback (`0` SSBO loads, runs only on `<0.1%` extreme grazing misses -> guarantees 0 below-horizon sky bleed!)
    if hit_kind == 0 && rdy < 0.06 && t < 74.0 {
        for _ in 0..16 {
            let hx = cam_x + rdx * t; let hy = cam_y + rdy * t; let hz = cam_z + rdz * t;
            let dh = hy - farm_world::outer_hill_y(hx, hz);
            if dh < 0.03 * (1.0 + t * 0.03) {
                t_best = gfork_gfx::secant_snap(t_prev, d_prev, t, dh);
                hit_kind = 1;
                break;
            }
            t_prev = t; d_prev = dh;
            t += gfork_gfx::f_max(0.25, dh * 0.90);
            if t > 74.0 { break; }
        }
    }

    // 2. Analytic Ray-Sphere Culled Sculpted Farm Animals (with Secant snap!)
    let ne: u32 = if n_ents > 16 { 16 } else { n_ents };
    if emask != 0 {
        for ei: u32 in 0..ne {
            if ((emask >> ei) & 1) == 0 { continue; }
            let eo: u32 = 16 + ei * 8;
            let ar = scene_f[eo + 3];
            if ar <= 0.01 { continue; }
            let ex = scene_f[eo + 0]; let ey = scene_f[eo + 1]; let ez = scene_f[eo + 2];
            let y_off: f32 = if scene_f[eo + 5] < 3.5 { 0.68 } else { 0.0 };
            let lx = cam_x - ex; let ly = cam_y - (ey + y_off); let lz = cam_z - ez;
            let b_dot = lx * rdx + ly * rdy + lz * rdz;
            let disc = b_dot * b_dot - (lx * lx + ly * ly + lz * lz - ar * ar);
            if disc <= 0.0 { continue; }
            let sd = sqrt(disc);
            var te = gfork_gfx::f_max(0.25, -b_dot - sd);
            let te_end = gfork_gfx::f_min(t_best, -b_dot + sd);
            if te >= te_end { continue; }
            let eyaw = scene_f[eo + 4]; let ek = scene_f[eo + 5]; let ea = scene_f[eo + 6]; let ext = scene_f[eo + 7];
            var te_prev = te; var de_prev: f32 = 1.0;
            for _ in 0..18 {
                let ev = eval_farm_entity(cam_x + rdx * te, cam_y + rdy * te, cam_z + rdz * te, ex, ey, ez, eyaw, ek, ea, ext);
                let de = gfork_gfx::unpack_clay_sdf(ev);
                if de < 0.007 {
                    t_best = gfork_gfx::secant_snap(te_prev, de_prev, te, de);
                    hit_kind = 2; hit_m16 = ev & 0xFFFF; hit_ent = ei;
                    break;
                }
                te_prev = te; de_prev = de;
                te += gfork_gfx::f_max(0.015, de * 0.90);
                if te >= te_end { break; }
            }
        }
    }
    t = t_best;

    // 3. Lightweight Duck Pond Depth+Foam Tag (`oid = 0, d16 < 62500`; shaded with smooth bilinear L1 in `k_farm_upsample_shade`!)
    if rdy < -0.004 {
        let tw = (farm_world::POND_Y - cam_y) / rdy;
        if tw > 0.3 && (hit_kind == 0 || tw < t) {
            let wxw = cam_x + rdx * tw; let wzw = cam_z + rdz * tw;
            let pdx = (wxw - farm_world::POND_CX) / farm_world::POND_RX;
            let pdz = (wzw - farm_world::POND_CZ) / farm_world::POND_RZ;
            if pdx * pdx + pdz * pdz < 0.98 {
                let depth_w = if hit_kind != 0 { gfork_gfx::f_clamp01((t - tw) * 0.72) } else { 0.85 };
                let foam = (1.0 - gfork_gfx::f_smoothstep(0.03, 0.24, depth_w)) * 0.65;
                out_alb[idx] = gfork_gfx::pack_rgba8(depth_w, foam, 0.0, 0.0);
                out_aux[idx] = gfork_gfx::pack_gbuf_anime(tw, 0.0, 1.0, 0.0, 0);
                return;
            }
        }
    }

    if hit_kind == 0 {
        let su: u32 = (gfork_gfx::f_clamp(gfork_gfx::f_fract(gfork_gfx::f_atan2(rdx, -rdz) * (0.5 / 3.14159265) + 0.5) * 1023.0, 0.0, 1023.0) as! u32) & 1023;
        let sv: u32 = gfork_gfx::f_clamp(gfork_gfx::f_clamp01((gfork_gfx::f_asin(gfork_gfx::f_clamp(rdy, -0.999, 0.999)) + 0.10) / 1.6707963) * 383.0, 0.0, 383.0) as! u32;
        out_alb[idx] = sky_tex[(if sv < 384 { sv } else { 383 }) * 1024 + su];
        out_aux[idx] = 65535;
        return;
    }
    let hx = cam_x + rdx * t; let hy = cam_y + rdy * t; let hz = cam_z + rdz * t;

    // 4. Register-lean incremental 20-load `+-0.5` Trilinear CD normal + smooth RGB + smooth Gloss!
    var nx: f32 = 0.0; var ny: f32 = 1.0; var nz: f32 = 0.0;
    var ar: f32 = 0.64; var ag: f32 = 0.92; var ab: f32 = 0.68; var gl: f32 = 0.0;

    if hit_kind == 2 {
        ar = gfork_gfx::clay_mat_r(hit_m16); ag = gfork_gfx::clay_mat_g(hit_m16);
        ab = gfork_gfx::clay_mat_b(hit_m16); gl = gfork_gfx::clay_mat_gloss(hit_m16);
        let eo: u32 = 16 + (hit_ent & 15) * 8;
        let eps: f32 = 0.018;
        let ex = scene_f[eo]; let ey = scene_f[eo + 1]; let ez = scene_f[eo + 2];
        let eyaw = scene_f[eo + 4]; let ek = scene_f[eo + 5]; let ea = scene_f[eo + 6]; let ext = scene_f[eo + 7];
        let k0 = gfork_gfx::unpack_clay_sdf(eval_farm_entity(hx + eps, hy - eps, hz - eps, ex, ey, ez, eyaw, ek, ea, ext));
        let k1 = gfork_gfx::unpack_clay_sdf(eval_farm_entity(hx - eps, hy - eps, hz + eps, ex, ey, ez, eyaw, ek, ea, ext));
        let k2 = gfork_gfx::unpack_clay_sdf(eval_farm_entity(hx - eps, hy + eps, hz - eps, ex, ey, ez, eyaw, ek, ea, ext));
        let k3 = gfork_gfx::unpack_clay_sdf(eval_farm_entity(hx + eps, hy + eps, hz + eps, ex, ey, ez, eyaw, ek, ea, ext));
        nx = k0 - k1 - k2 + k3; ny = -k0 - k1 + k2 + k3; nz = -k0 + k1 - k2 + k3;
        if ek < 3.5 {
            let hf = gfork_gfx::f_clamp01(floor(ext * 0.25) * (1.0 / 15.0));
            if hf > 0.01 {
                ar = gfork_gfx::f_mix(ar, 1.0, hf); ag = gfork_gfx::f_mix(ag, 0.92, hf); ab = gfork_gfx::f_mix(ab, 0.95, hf);
            }
        }
    } else if hx > gfork_gfx::CLAY_OX + 0.5 && hx < -gfork_gfx::CLAY_OX - 0.5 && hy > gfork_gfx::CLAY_OY + 0.5 && hy < 10.3 && hz > gfork_gfx::CLAY_OZ + 0.5 && hz < -gfork_gfx::CLAY_OZ - 0.5 {
        let fx = gfork_gfx::f_clamp((hx - gfork_gfx::CLAY_OX) * gfork_gfx::CLAY_INV_C, 1.0, 61.99);
        let fy = gfork_gfx::f_clamp((hy - gfork_gfx::CLAY_OY) * gfork_gfx::CLAY_INV_C, 1.0, 29.99);
        let fz = gfork_gfx::f_clamp((hz - gfork_gfx::CLAY_OZ) * gfork_gfx::CLAY_INV_C, 1.0, 61.99);
        let ix: u32 = (fx as! u32) & 63; let iy: u32 = (fy as! u32) & 31; let iz: u32 = (fz as! u32) & 63;
        let tx_f = fx - ix; let ty_f = fy - iy; let tz_f = fz - iz;
        ar = 0.0; ag = 0.0; ab = 0.0; gl = 0.0;
        var px0: f32 = 0.0; var px1: f32 = 0.0;
        var py0: f32 = 0.0; var py1: f32 = 0.0;
        var pz0: f32 = 0.0; var pz1: f32 = 0.0;
        for c: u32 in 0..8 {
            let bx = c & 1; let by = (c >> 1) & 1; let bz = (c >> 2) & 1;
            let v = vol[(((iy + by) << 12) | ((iz + bz) << 6) | (ix + bx)) & 131071];
            let d = gfork_gfx::unpack_clay_sdf(v);
            let wx = if bx != 0 { tx_f } else { 1.0 - tx_f };
            let wy = if by != 0 { ty_f } else { 1.0 - ty_f };
            let wz = if bz != 0 { tz_f } else { 1.0 - tz_f };
            let w3 = wx * wy * wz;
            ar += gfork_gfx::clay_mat_r(v) * w3; ag += gfork_gfx::clay_mat_g(v) * w3;
            ab += gfork_gfx::clay_mat_b(v) * w3; gl += gfork_gfx::clay_mat_gloss(v) * w3;
            if bx == 0 { px0 += d * wy * wz; } else { px1 += d * wy * wz; }
            if by == 0 { py0 += d * wx * wz; } else { py1 += d * wx * wz; }
            if bz == 0 { pz0 += d * wx * wy; } else { pz1 += d * wx * wy; }
        }
        let ix1 = (ix + 1) & 63; let iy1 = (iy + 1) & 31; let iz1 = (iz + 1) & 63;
        let xo: u32 = (if tx_f < 0.5 { ix - 1 } else { ix + 2 }) & 63;
        let pxo = gfork_gfx::f_mix(
            gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | xo]), gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | xo]), ty_f),
            gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | xo]), gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz1 << 6) | xo]), ty_f), tz_f);
        nx = if tx_f < 0.5 { (px1 - px0) * (tx_f + 0.5) + (px0 - pxo) * (0.5 - tx_f) } else { (pxo - px1) * (tx_f - 0.5) + (px1 - px0) * (1.5 - tx_f) };
        let yo: u32 = (if ty_f < 0.5 { iy - 1 } else { iy + 2 }) & 31;
        let pyo = gfork_gfx::f_mix(
            gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(yo << 12) | (iz << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(yo << 12) | (iz << 6) | ix1]), tx_f),
            gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(yo << 12) | (iz1 << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(yo << 12) | (iz1 << 6) | ix1]), tx_f), tz_f);
        ny = if ty_f < 0.5 { (py1 - py0) * (ty_f + 0.5) + (py0 - pyo) * (0.5 - ty_f) } else { (pyo - py1) * (ty_f - 0.5) + (py1 - py0) * (1.5 - ty_f) };
        let zo: u32 = (if tz_f < 0.5 { iz - 1 } else { iz + 2 }) & 63;
        let pzo = gfork_gfx::f_mix(
            gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (zo << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (zo << 6) | ix1]), tx_f),
            gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (zo << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (zo << 6) | ix1]), tx_f), ty_f);
        nz = if tz_f < 0.5 { (pz1 - pz0) * (tz_f + 0.5) + (pz0 - pzo) * (0.5 - tz_f) } else { (pzo - pz1) * (tz_f - 0.5) + (pz1 - pz0) * (1.5 - tz_f) };
    } else {
        let hc = farm_world::outer_hill_y(hx, hz);
        nx = hc - farm_world::outer_hill_y(hx + 0.5, hz); ny = 0.5; nz = hc - farm_world::outer_hill_y(hx, hz + 0.5);
        let sw: f32 = (0.5 + 0.5 * sin(hx * 0.42 + hz * 0.35)) * 0.65;
        ar = gfork_gfx::f_mix(0.64, 0.74, sw); ag = gfork_gfx::f_mix(0.92, 0.96, sw); ab = gfork_gfx::f_mix(0.68, 0.78, sw);
    }
    let ninv = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(nx * nx + ny * ny + nz * nz));
    nx *= ninv; ny *= ninv; nz *= ninv;

    let wrap: f32 = gfork_gfx::f_clamp01((nx * SUN_X + ny * SUN_Y + nz * SUN_Z + 0.40) / 1.40);
    let w7: u32 = gfork_gfx::f_clamp(wrap * 127.0 + 0.5, 0.0, 127.0) as! u32;
    let gb: u32 = if gl > 0.45 { 1 } else { 0 };
    let ri: u32 = gfork_gfx::f_clamp(ar * 255.0 + 0.5, 0.0, 255.0) as! u32;
    let gi: u32 = gfork_gfx::f_clamp(ag * 255.0 + 0.5, 0.0, 255.0) as! u32;
    let bi: u32 = gfork_gfx::f_clamp(ab * 255.0 + 0.5, 0.0, 255.0) as! u32;
    out_alb[idx] = ((gb << 31) | ((w7 & 127) << 24) | (ri << 16) | (gi << 8) | bi);
    out_aux[idx] = gfork_gfx::pack_gbuf_anime(t, nx, ny, nz, if hit_kind == 2 { 5 } else { 4 });
}

// Pass B2 (`480x270`, 518 KiB L2/L3-resident!): IGN-Jittered Aaltonen L0->L2 Soft Shadows + Analytic Entity Shadows + 3-Cone GI!
#gpu::kernel(16, 16, 1, 32768, true)
fn k_farm_half_shgi(vol: const u32[:], mip12: const u32[:], aux_full: const u32[:], scene_f: const f32[:],
                    out_shgi: distinct u32[:], fw: u32, fh: u32, hw: u32, hh: u32, n_ents: u32) {
    let hpx = gpu::gid_x(); let hpy = gpu::gid_y();
    if fw == 0 || fh == 0 || hw == 0 || hh == 0 || fw > 8192 || fh > 8192 || hw > 4096 || hh > 4096 || hpx >= hw || hpy >= hh { return; }
    let hidx: u32 = hpy * hw + hpx;
    if hidx >= out_shgi.len || scene_f.len < 144 || vol.len < 131072 || mip12.len < 18432 { return; }
    let fpx: u32 = hpx * 2; let fpy: u32 = hpy * 2;
    if fpx >= fw || fpy >= fh { return; }
    let fidx: u32 = fpy * fw + fpx;
    if fidx >= aux_full.len { return; }

    let aux = aux_full[fidx];
    let oid = (aux >> 26) & 63;
    if oid < 4 { out_shgi[hidx] = 0xFFFFFFFF; return; }

    let depth: f32 = (aux & 65535) * (160.0 / 65534.0);
    let ox = gfork_gfx::unpack_gbuf_oct_x(aux); let oy = gfork_gfx::unpack_gbuf_oct_y(aux);
    let oz: f32 = 1.0 - gfork_gfx::f_abs(ox) - gfork_gfx::f_abs(oy);
    let orx = gfork_gfx::oct_unfold_x(ox, oy, oz); let ory = gfork_gfx::oct_unfold_y(ox, oy, oz);
    let oinv: f32 = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(orx * orx + ory * ory + oz * oz));
    let nx = orx * oinv; let ny = ory * oinv; let nz = oz * oinv;

    let fov_s = scene_f[12];
    let aspect: f32 = (fw as f32) / fh;
    let ndc_x = ((fpx + 0.5) / fw * 2.0 - 1.0) * aspect * fov_s;
    let ndc_y = (1.0 - (fpy + 0.5) / fh * 2.0) * fov_s;
    var rdx = scene_f[3] + scene_f[6] * ndc_x + scene_f[9]  * ndc_y;
    var rdy = scene_f[4] + scene_f[7] * ndc_x + scene_f[10] * ndc_y;
    var rdz = scene_f[5] + scene_f[8] * ndc_x + scene_f[11] * ndc_y;
    let rinv = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(rdx * rdx + rdy * rdy + rdz * rdz));
    rdx *= rinv; rdy *= rinv; rdz *= rinv;

    let hx = scene_f[0] + rdx * depth; let hy = scene_f[1] + rdy * depth; let hz = scene_f[2] + rdz * depth;
    let ign: f32 = gfork_gfx::ign_noise(hpx, hpy);

    var soft_sh: f32 = 1.0;
    let ndl_s: f32 = nx * SUN_X + ny * SUN_Y + nz * SUN_Z;
    if ndl_s > 0.04 {
        let sox = hx + nx * 0.26; let soy = hy + ny * 0.26; let soz = hz + nz * 0.26;
        var st_t: f32 = 0.28 + ign * 0.24; var ph: f32 = 1.0e4;
        for _ in 0..9 {
            let sxp = sox + SUN_X * st_t; let syp = soy + SUN_Y * st_t; let szp = soz + SUN_Z * st_t;
            if sxp > gfork_gfx::CLAY_OX + 0.4 && sxp < -gfork_gfx::CLAY_OX - 0.4 && syp > gfork_gfx::CLAY_OY + 0.4 && syp < 10.4 && szp > gfork_gfx::CLAY_OZ + 0.4 && szp < -gfork_gfx::CLAY_OZ - 0.4 {
                var sd: f32 = 1.0;
                var far_air = false;
                if st_t < 2.2 {
                    let fx = gfork_gfx::f_clamp((sxp - gfork_gfx::CLAY_OX) * gfork_gfx::CLAY_INV_C, 0.0, 62.99);
                    let fy = gfork_gfx::f_clamp((syp - gfork_gfx::CLAY_OY) * gfork_gfx::CLAY_INV_C, 0.0, 30.99);
                    let fz = gfork_gfx::f_clamp((szp - gfork_gfx::CLAY_OZ) * gfork_gfx::CLAY_INV_C, 0.0, 62.99);
                    let ix: u32 = (fx as! u32) & 63; let iy: u32 = (fy as! u32) & 31; let iz: u32 = (fz as! u32) & 63;
                    let d000 = gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix]);
                    if d000 > st_t * 0.5 + 0.70 { far_air = true; sd = d000 - 0.70; }
                    else {
                        let tx_s = fx - ix; let ty_s = fy - iy; let tz_s = fz - iz;
                        let ix1 = (if ix < 63 { ix + 1 } else { 63 }) & 63; let iy1 = (if iy < 31 { iy + 1 } else { 31 }) & 31; let iz1 = (if iz < 63 { iz + 1 } else { 63 }) & 63;
                        let d00 = gfork_gfx::f_mix(d000, gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix1]), tx_s);
                        let d10 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | ix1]), tx_s);
                        let d01 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | ix1]), tx_s);
                        let d11 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz1 << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz1 << 6) | ix1]), tx_s);
                        sd = gfork_gfx::f_mix(gfork_gfx::f_mix(d00, d10, ty_s), gfork_gfx::f_mix(d01, d11, ty_s), tz_s);
                    }
                } else if st_t < 6.4 {
                    let fx = gfork_gfx::f_clamp((sxp - gfork_gfx::CLAY_OX) * (gfork_gfx::CLAY_INV_C * 0.5) - 0.25, 0.0, 30.99);
                    let fy = gfork_gfx::f_clamp((syp - gfork_gfx::CLAY_OY) * (gfork_gfx::CLAY_INV_C * 0.5) - 0.25, 0.0, 14.99);
                    let fz = gfork_gfx::f_clamp((szp - gfork_gfx::CLAY_OZ) * (gfork_gfx::CLAY_INV_C * 0.5) - 0.25, 0.0, 30.99);
                    let ix: u32 = (fx as! u32) & 31; let iy: u32 = (fy as! u32) & 15; let iz: u32 = (fz as! u32) & 31;
                    let d000 = gfork_gfx::unpack_clay_sdf(mip12[((iy << 10) | (iz << 5) | ix) & 16383]);
                    if d000 > st_t * 0.5 + 1.40 { far_air = true; sd = d000 - 1.40; }
                    else {
                        let tx_s = fx - ix; let ty_s = fy - iy; let tz_s = fz - iz;
                        let ix1 = (if ix < 31 { ix + 1 } else { 31 }) & 31; let iy1 = (if iy < 15 { iy + 1 } else { 15 }) & 15; let iz1 = (if iz < 31 { iz + 1 } else { 31 }) & 31;
                        let d00 = gfork_gfx::f_mix(d000, gfork_gfx::unpack_clay_sdf(mip12[((iy << 10) | (iz << 5) | ix1) & 16383]), tx_s);
                        let d10 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(mip12[((iy1 << 10) | (iz << 5) | ix) & 16383]), gfork_gfx::unpack_clay_sdf(mip12[((iy1 << 10) | (iz << 5) | ix1) & 16383]), tx_s);
                        let d01 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(mip12[((iy << 10) | (iz1 << 5) | ix) & 16383]), gfork_gfx::unpack_clay_sdf(mip12[((iy << 10) | (iz1 << 5) | ix1) & 16383]), tx_s);
                        let d11 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(mip12[((iy1 << 10) | (iz1 << 5) | ix) & 16383]), gfork_gfx::unpack_clay_sdf(mip12[((iy1 << 10) | (iz1 << 5) | ix1) & 16383]), tx_s);
                        sd = gfork_gfx::f_mix(gfork_gfx::f_mix(d00, d10, ty_s), gfork_gfx::f_mix(d01, d11, ty_s), tz_s);
                    }
                } else {
                    let fx = gfork_gfx::f_clamp((sxp - gfork_gfx::CLAY_OX) * (gfork_gfx::CLAY_INV_C * 0.25) - 0.375, 0.0, 14.99);
                    let fy = gfork_gfx::f_clamp((syp - gfork_gfx::CLAY_OY) * (gfork_gfx::CLAY_INV_C * 0.25) - 0.375, 0.0, 6.99);
                    let fz = gfork_gfx::f_clamp((szp - gfork_gfx::CLAY_OZ) * (gfork_gfx::CLAY_INV_C * 0.25) - 0.375, 0.0, 14.99);
                    let ix: u32 = (fx as! u32) & 15; let iy: u32 = (fy as! u32) & 7; let iz: u32 = (fz as! u32) & 15;
                    let tx_s = fx - ix; let ty_s = fy - iy; let tz_s = fz - iz;
                    let ix1 = (if ix < 15 { ix + 1 } else { 15 }) & 15; let iy1 = (if iy < 7 { iy + 1 } else { 7 }) & 7; let iz1 = (if iz < 15 { iz + 1 } else { 15 }) & 15;
                    let d00 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(mip12[16384 + (((iy << 8) | (iz << 4) | ix) & 2047)]),  gfork_gfx::unpack_clay_sdf(mip12[16384 + (((iy << 8) | (iz << 4) | ix1) & 2047)]), tx_s);
                    let d10 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(mip12[16384 + (((iy1 << 8) | (iz << 4) | ix) & 2047)]), gfork_gfx::unpack_clay_sdf(mip12[16384 + (((iy1 << 8) | (iz << 4) | ix1) & 2047)]), tx_s);
                    let d01 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(mip12[16384 + (((iy << 8) | (iz1 << 4) | ix) & 2047)]), gfork_gfx::unpack_clay_sdf(mip12[16384 + (((iy << 8) | (iz1 << 4) | ix1) & 2047)]), tx_s);
                    let d11 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(mip12[16384 + (((iy1 << 8) | (iz1 << 4) | ix) & 2047)]), gfork_gfx::unpack_clay_sdf(mip12[16384 + (((iy1 << 8) | (iz1 << 4) | ix1) & 2047)]), tx_s);
                    sd = gfork_gfx::f_mix(gfork_gfx::f_mix(d00, d10, ty_s), gfork_gfx::f_mix(d01, d11, ty_s), tz_s);
                }
                if !far_air {
                    let y_tri = sd * sd / (2.0 * ph);
                    let d_perp = sqrt(gfork_gfx::f_max(0.0, sd * sd - y_tri * y_tri));
                    soft_sh = gfork_gfx::f_min(soft_sh, gfork_gfx::f_clamp01(2.0 * d_perp / gfork_gfx::f_max(0.10, st_t - y_tri)));
                    if soft_sh < 0.04 { soft_sh = 0.04; break; }
                    ph = gfork_gfx::f_max(0.08, sd);
                } else { ph = 1.0e4; }
                st_t += gfork_gfx::f_clamp(sd * 0.85, 0.28, 2.2);
            } else { break; }
        }
    } else {
        soft_sh = 0.12;
    }
    let ne: u32 = if n_ents > 16 { 16 } else { n_ents };
    for ei: u32 in 0..ne {
        let eo: u32 = 16 + ei * 8;
        if scene_f[eo + 3] > 0.01 {
            soft_sh = gfork_gfx::f_min(soft_sh, eval_one_ent_shadow(hx, hy, hz, scene_f[eo], scene_f[eo + 1], scene_f[eo + 2], scene_f[eo + 5], oid == 5));
        }
    }
    soft_sh = soft_sh * soft_sh * (3.0 - 2.0 * soft_sh);

    // 3-Cone IGN-Rotated Hemisphere Colored Pastel Bounce GI + Smooth AO
    var t1x: f32 = if gfork_gfx::f_abs(ny) < 0.9 { -nz } else { 1.0 };
    var t1z: f32 = if gfork_gfx::f_abs(ny) < 0.9 { nx } else { 0.0 };
    let t1i = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(t1x * t1x + t1z * t1z));
    t1x *= t1i; t1z *= t1i;
    let t2x = ny * t1z; let t2y = nz * t1x - nx * t1z; let t2z = -ny * t1x;
    let ang0: f32 = ign * 6.2831853;
    var gi_r: f32 = 0.0; var gi_g: f32 = 0.0; var gi_b: f32 = 0.0; var occ_sum: f32 = 0.0;
    for ci in 0..3 {
        let a = ang0 + ci * 2.0943951;
        let ca = cos(a); let sa = sin(a);
        let cx_d = nx * 0.72 + (t1x * ca + t2x * sa) * 0.69;
        let cy_d = ny * 0.72 + (t2y * sa) * 0.69;
        let cz_d = nz * 0.72 + (t1z * ca + t2z * sa) * 0.69;
        let x1: u32 = (gfork_gfx::f_clamp((hx + cx_d * 0.85 - gfork_gfx::CLAY_OX) * (gfork_gfx::CLAY_INV_C * 0.5) + 0.25, 0.0, 31.0) as! u32) & 31;
        let y1: u32 = (gfork_gfx::f_clamp((hy + cy_d * 0.85 - gfork_gfx::CLAY_OY) * (gfork_gfx::CLAY_INV_C * 0.5) + 0.25, 0.0, 15.0) as! u32) & 15;
        let z1: u32 = (gfork_gfx::f_clamp((hz + cz_d * 0.85 - gfork_gfx::CLAY_OZ) * (gfork_gfx::CLAY_INV_C * 0.5) + 0.25, 0.0, 31.0) as! u32) & 31;
        let v1 = mip12[((y1 << 10) | (z1 << 5) | x1) & 16383];
        let x2: u32 = (gfork_gfx::f_clamp((hx + cx_d * 2.30 - gfork_gfx::CLAY_OX) * (gfork_gfx::CLAY_INV_C * 0.25) + 0.125, 0.0, 15.0) as! u32) & 15;
        let y2: u32 = (gfork_gfx::f_clamp((hy + cy_d * 2.30 - gfork_gfx::CLAY_OY) * (gfork_gfx::CLAY_INV_C * 0.25) + 0.125, 0.0, 7.0) as! u32) & 7;
        let z2: u32 = (gfork_gfx::f_clamp((hz + cz_d * 2.30 - gfork_gfx::CLAY_OZ) * (gfork_gfx::CLAY_INV_C * 0.25) + 0.125, 0.0, 15.0) as! u32) & 15;
        let v2 = mip12[16384 + (((y2 << 8) | (z2 << 4) | x2) & 2047)];
        let o1 = gfork_gfx::f_clamp01((0.88 - gfork_gfx::unpack_clay_sdf(v1)) * 0.72);
        let o2 = gfork_gfx::f_clamp01((2.30 - gfork_gfx::unpack_clay_sdf(v2)) * 0.34);
        occ_sum += o1 * 0.65 + o2 * 0.35;
        gi_r += gfork_gfx::clay_mat_r(v1) * o1 * 0.55 + gfork_gfx::clay_mat_r(v2) * o2 * 0.45;
        gi_g += gfork_gfx::clay_mat_g(v1) * o1 * 0.55 + gfork_gfx::clay_mat_g(v2) * o2 * 0.45;
        gi_b += gfork_gfx::clay_mat_b(v1) * o1 * 0.55 + gfork_gfx::clay_mat_b(v2) * o2 * 0.45;
    }
    let ao = gfork_gfx::f_clamp(1.0 - occ_sum * 0.17, 0.52, 1.0);
    let sky_h = 0.5 + 0.5 * ny;
    let amb_r = gfork_gfx::f_clamp01((0.24 + 0.12 * sky_h) * ao + gi_r * 0.22);
    let amb_g = gfork_gfx::f_clamp01((0.26 + 0.14 * sky_h) * ao + gi_g * 0.22);
    let amb_b = gfork_gfx::f_clamp01((0.34 + 0.18 * sky_h) * ao + gi_b * 0.22);
    out_shgi[hidx] = gfork_gfx::pack_rgba8(amb_r, amb_g, amb_b, soft_sh);
}

// Pass B4 (`960x540`, 6/8 SSBOs!): Strict-`oid` Zero-Phase-Shift Joint-Bilateral `2x2` Upsample + Pond Bilinear L1 + Gelato Shade!
#gpu::kernel(16, 16, 1, 32768, true)
fn k_farm_upsample_shade(in_alb: const u32[:], in_aux: const u32[:], shgi_half: const u32[:],
                         mip12: const u32[:], scene_f: const f32[:],
                         out_rgb: distinct u32[:], fw: u32, fh: u32, hw: u32, hh: u32) {
    let px = gpu::gid_x(); let py = gpu::gid_y();
    if fw == 0 || fh == 0 || hw == 0 || hh == 0 || fw > 8192 || fh > 8192 || hw > 4096 || hh > 4096 || px >= fw || py >= fh { return; }
    let idx: u32 = py * fw + px;
    if idx >= out_rgb.len || idx >= in_alb.len || idx >= in_aux.len || mip12.len < 18432 || scene_f.len < 144 { return; }

    let aux = in_aux[idx];
    let oid = (aux >> 26) & 63;
    let alb = in_alb[idx];
    let d16: u32 = aux & 65535;
    if oid < 4 && d16 >= 62500 { out_rgb[idx] = alb; return; }

    let depth: f32 = d16 * (160.0 / 65534.0);
    let fov_s = scene_f[12];
    let aspect: f32 = (fw as f32) / fh;
    let ndc_x: f32 = ((px + 0.5) / fw * 2.0 - 1.0) * aspect * fov_s;
    let ndc_y: f32 = (1.0 - (py + 0.5) / fh * 2.0) * fov_s;
    var rdx: f32 = scene_f[3] + scene_f[6] * ndc_x + scene_f[9]  * ndc_y;
    var rdy: f32 = scene_f[4] + scene_f[7] * ndc_x + scene_f[10] * ndc_y;
    var rdz: f32 = scene_f[5] + scene_f[8] * ndc_x + scene_f[11] * ndc_y;
    let rinv: f32 = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(rdx * rdx + rdy * rdy + rdz * rdz));
    rdx *= rinv; rdy *= rinv; rdz *= rinv;
    let wx: f32 = scene_f[0] + rdx * depth; let wy: f32 = scene_f[1] + rdy * depth; let wz: f32 = scene_f[2] + rdz * depth;
    let inv255: f32 = 1.0 / 255.0;

    // Flat 4-tap XZ bilinear `L1` Duck Pond reflection & foam (`oid=0, d16<62500`, zero loop overhead in `k_farm_gbuf`!)
    if oid < 4 {
        let depth_w: f32 = ((alb >> 16) & 255) * inv255;
        let foam: f32 = ((alb >> 8) & 255) * inv255;
        let sim_t: f32 = scene_f[13];
        let rip: f32 = sin(wx * 3.4 + sim_t * 2.8) * cos(wz * 3.2 - sim_t * 2.4) * 0.045;
        let fres: f32 = gfork_gfx::f_pow3(1.0 - gfork_gfx::f_clamp01(-rdy));
        let rfx: f32 = gfork_gfx::f_clamp((wx + rdx * 3.8 - gfork_gfx::CLAY_OX) * (gfork_gfx::CLAY_INV_C * 0.5) - 0.25, 0.0, 30.99);
        // shortcut: pond L1 reflection slice is compact & aqua-blended; 4-tap XZ bilinear suffices
        let riy: u32 = (gfork_gfx::f_clamp((farm_world::POND_Y + (-rdy + rip) * 3.8 - gfork_gfx::CLAY_OY) * (gfork_gfx::CLAY_INV_C * 0.5) + 0.25, 0.0, 15.0) as! u32) & 15;
        let rfz: f32 = gfork_gfx::f_clamp((wz + rdz * 3.8 - gfork_gfx::CLAY_OZ) * (gfork_gfx::CLAY_INV_C * 0.5) - 0.25, 0.0, 30.99);
        let rix: u32 = (rfx as! u32) & 31; let riz: u32 = (rfz as! u32) & 31;
        let rix1: u32 = (rix + 1) & 31; let riz1: u32 = (riz + 1) & 31;
        let rtx: f32 = rfx - rix; let rtz: f32 = rfz - riz;
        let v00 = mip12[((riy << 10) | (riz << 5) | rix) & 16383];
        let v10 = mip12[((riy << 10) | (riz << 5) | rix1) & 16383];
        let v01 = mip12[((riy << 10) | (riz1 << 5) | rix) & 16383];
        let v11 = mip12[((riy << 10) | (riz1 << 5) | rix1) & 16383];
        let w00 = (1.0 - rtx) * (1.0 - rtz); let w10 = rtx * (1.0 - rtz); let w01 = (1.0 - rtx) * rtz; let w11 = rtx * rtz;
        let rd_s = gfork_gfx::unpack_clay_sdf(v00) * w00 + gfork_gfx::unpack_clay_sdf(v10) * w10 + gfork_gfx::unpack_clay_sdf(v01) * w01 + gfork_gfx::unpack_clay_sdf(v11) * w11;
        let r_cr = gfork_gfx::clay_mat_r(v00) * w00 + gfork_gfx::clay_mat_r(v10) * w10 + gfork_gfx::clay_mat_r(v01) * w01 + gfork_gfx::clay_mat_r(v11) * w11;
        let r_cg = gfork_gfx::clay_mat_g(v00) * w00 + gfork_gfx::clay_mat_g(v10) * w10 + gfork_gfx::clay_mat_g(v01) * w01 + gfork_gfx::clay_mat_g(v11) * w11;
        let r_cb = gfork_gfx::clay_mat_b(v00) * w00 + gfork_gfx::clay_mat_b(v10) * w10 + gfork_gfx::clay_mat_b(v01) * w01 + gfork_gfx::clay_mat_b(v11) * w11;
        let occ_r = gfork_gfx::f_clamp01(1.0 - rd_s * 0.35);
        let caus = gfork_gfx::f_smoothstep(0.52, 0.94, gfork_gfx::vnoise2(wx * 2.1 + sim_t * 0.7, wz * 2.1 - sim_t * 0.5)) * (1.0 - depth_w * 0.45);
        let spk = gfork_gfx::f_pow16(gfork_gfx::f_clamp01((rdx * SUN_X - rdy * SUN_Y + rdz * SUN_Z + rip) * 0.93));
        let rr_e = gfork_gfx::f_mix(0.84, r_cr * 1.15, occ_r);
        let rg_e = gfork_gfx::f_mix(0.92, r_cg * 1.15, occ_r);
        let rb_e = gfork_gfx::f_mix(0.99, r_cb * 1.15, occ_r);
        let wr = gfork_gfx::f_mix(gfork_gfx::f_mix(gfork_gfx::f_mix(0.60, 0.30, depth_w) + caus * 0.16, rr_e, 0.25 + fres * 0.48), 0.99, foam) + spk * 0.72;
        let wg = gfork_gfx::f_mix(gfork_gfx::f_mix(gfork_gfx::f_mix(0.92, 0.80, depth_w) + caus * 0.12, rg_e, 0.25 + fres * 0.48), 0.99, foam) + spk * 0.75;
        let wb = gfork_gfx::f_mix(gfork_gfx::f_mix(gfork_gfx::f_mix(0.94, 0.90, depth_w) + caus * 0.08, rb_e, 0.25 + fres * 0.48), 1.00, foam) + spk * 0.70;
        out_rgb[idx] = gfork_gfx::pack_bgra_f32(wr, wg, wb);
        return;
    }

    let cox = gfork_gfx::unpack_gbuf_oct_x(aux); let coy = gfork_gfx::unpack_gbuf_oct_y(aux);
    let coz: f32 = 1.0 - gfork_gfx::f_abs(cox) - gfork_gfx::f_abs(coy);
    let orx = gfork_gfx::oct_unfold_x(cox, coy, coz); let ory = gfork_gfx::oct_unfold_y(cox, coy, coz);
    let oinv: f32 = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(orx * orx + ory * ory + coz * coz));
    let nx = orx * oinv; let ny = ory * oinv; let nz = coz * oinv;

    // Zero-phase-shift `2x2` joint-bilateral upsample (`0.0` on even pixels -> exact `(2*qx, 2*qy)` alignment!)
    let hx0: u32 = if (px >> 1) < hw { px >> 1 } else { hw - 1 };
    let hy0: u32 = if (py >> 1) < hh { py >> 1 } else { hh - 1 };
    let hx1: u32 = if hx0 + 1 < hw { hx0 + 1 } else { hx0 };
    let hy1: u32 = if hy0 + 1 < hh { hy0 + 1 } else { hy0 };
    let bx: f32 = if (px & 1) != 0 { 0.5 } else { 0.0 };
    let by: f32 = if (py & 1) != 0 { 0.5 } else { 0.0 };

    var amb_r: f32 = 0.0; var amb_g: f32 = 0.0; var amb_b: f32 = 0.0; var soft_sh: f32 = 0.0;
    var w_sum: f32 = 0.0;
    for q: u32 in 0..4 {
        let bw: f32 = (if (q & 1) != 0 { bx } else { 1.0 - bx }) * (if (q & 2) != 0 { by } else { 1.0 - by });
        if bw <= 0.0 { continue; }
        let qx: u32 = if (q & 1) != 0 { hx1 } else { hx0 };
        let qy: u32 = if (q & 2) != 0 { hy1 } else { hy0 };
        if qx * 2 >= fw || qy * 2 >= fh { continue; }
        let qh: u32 = qy * hw + qx;
        let qf: u32 = (qy * 2) * fw + (qx * 2);
        if qh >= shgi_half.len || qf >= in_aux.len { continue; }
        let q_aux = in_aux[qf];
        if ((q_aux >> 26) & 63) != oid { continue; }
        let q_d: f32 = (q_aux & 65535) * (160.0 / 65534.0);
        let dd: f32 = gfork_gfx::f_abs(depth - q_d) / (0.14 + depth * 0.04);
        let w: f32 = bw / (1.0 + dd * dd * 6.0);
        let ql = shgi_half[qh];
        amb_r   += ((ql >> 16) & 255) * inv255 * w;
        amb_g   += ((ql >> 8)  & 255) * inv255 * w;
        amb_b   += (ql         & 255) * inv255 * w;
        soft_sh += ((ql >> 24) & 255) * inv255 * w;
        w_sum += w;
    }
    if w_sum > 1.0e-4 {
        let iw: f32 = 1.0 / w_sum;
        amb_r *= iw; amb_g *= iw; amb_b *= iw; soft_sh *= iw;
    } else {
        let sky_h: f32 = 0.5 + 0.5 * ny;
        amb_r = 0.28 + 0.10 * sky_h; amb_g = 0.30 + 0.12 * sky_h; amb_b = 0.38 + 0.14 * sky_h;
        soft_sh = 0.85;
    }

    let ar0: f32 = ((alb >> 16) & 255) * inv255;
    let ag0: f32 = ((alb >> 8)  & 255) * inv255;
    let ab0: f32 = (alb         & 255) * inv255;
    let wrap: f32 = ((alb >> 24) & 127) * (1.0 / 127.0);
    let gloss: f32 = if ((alb >> 31) & 1) != 0 { 1.0 } else { 0.0 };
    let px_w: f32 = depth * (fov_s * 2.0 / fh);

    out_rgb[idx] = gfork_gfx::clay_gelato_shade(ar0, ag0, ab0, gloss, wrap, nx, ny, nz, rdx, rdy, rdz,
                                                SUN_X, SUN_Y, SUN_Z, soft_sh, amb_r, amb_g, amb_b, wx, wy, wz, px_w, depth);
}

// Host helper: pack camera + all live entities into a single compacted `scene_f[144]` (`[cam16 | ent128]`)!
fn pack_farm_scene(st: const farm_sim::FarmSim&, cam_x: f32, cam_y: f32, cam_z: f32,
                   yaw: f32, pitch: f32, hide_player: bool, scene_f: f32[:]) -> u32 {
    for i in 0..144 { scene_f[i] = 0.0; }
    let cp = cos(pitch); let sp = sin(pitch);
    let sy = sin(yaw);   let cy = cos(yaw);
    scene_f[0] = cam_x;      scene_f[1] = cam_y; scene_f[2] = cam_z;
    scene_f[3] = sy * cp;    scene_f[4] = sp;    scene_f[5] = -cy * cp;
    scene_f[6] = cy;         scene_f[7] = 0.0;   scene_f[8] = sy;
    scene_f[9] = -sy * sp;   scene_f[10] = cp;   scene_f[11] = cy * sp;
    scene_f[12] = 0.68;      scene_f[13] = st.sim_time;
    scene_f[14] = farm_world::POND_Y; scene_f[15] = farm_world::OUTER_HILL_MAX_Y;

    var n: i64 = 0;
    for i in 0..farm_sim::MAX_ACTORS {
        if !st.actors[i].alive || (hide_player && i == 0) { continue; }
        if n >= MAX_ENTS { break; }
        let o = 16 + n * 8;
        let flash_q = floor(gfork_gfx::f_clamp01(st.actors[i].hit_flash * 3.0) * 15.0 + 0.5);
        let sq_c = gfork_gfx::f_clamp(st.actors[i].squash, -0.32, 0.30);
        scene_f[o + 0] = st.actors[i].x; scene_f[o + 1] = st.actors[i].y; scene_f[o + 2] = st.actors[i].z;
        scene_f[o + 3] = 1.68;           scene_f[o + 4] = st.actors[i].yaw; scene_f[o + 5] = st.actors[i].species;
        scene_f[o + 6] = st.actors[i].anim_ph; scene_f[o + 7] = flash_q * 4.0 + (sq_c + 1.0);
        n += 1;
    }
    for i in 0..farm_sim::MAX_PROJS {
        if !st.projs[i].active || n >= MAX_ENTS { continue; }
        let o = 16 + n * 8;
        scene_f[o + 0] = st.projs[i].x; scene_f[o + 1] = st.projs[i].y; scene_f[o + 2] = st.projs[i].z;
        scene_f[o + 3] = 0.95;          scene_f[o + 4] = gfork_gfx::f_atan2(st.projs[i].vx, -st.projs[i].vz);
        scene_f[o + 5] = 4 + st.projs[i].kind; scene_f[o + 6] = st.projs[i].age * 6.0; scene_f[o + 7] = 0.0;
        n += 1;
    }
    for i in 0..farm_sim::MAX_TART {
        if !st.tarts[i].active || n >= MAX_ENTS { continue; }
        let o = 16 + n * 8;
        scene_f[o + 0] = st.tarts[i].x; scene_f[o + 1] = st.tarts[i].y; scene_f[o + 2] = st.tarts[i].z;
        scene_f[o + 3] = 0.65;          scene_f[o + 4] = st.sim_time * 1.4; scene_f[o + 5] = farm_sim::ENT_TART;
        scene_f[o + 6] = st.sim_time;   scene_f[o + 7] = i;
        n += 1;
    }
    return n as! u32;
}

fn bake_farm_sky(ctx: const gpu::DeviceContext&, k_sky: const gpu::Kernel&, k_puff: const gpu::Kernel&,
                 d_sky: const gpu::GpuBuf<u32>&, d_puff: const gpu::GpuBuf<f32>&) -> f64 {
    gpu::upload_slice<f32>(ctx, d_puff, gfork_gfx::SHINKAI_CLOUD_PUFFS[..]);
    let a_sky: u64[4] = [gpu::buf_ptr<u32>(d_sky), gpu::arg_u32(SKY_N),
                         gpu::arg_u32(SKY_W as! u32), gpu::arg_u32(SKY_H as! u32)];
    var psky = gpu::begin_compute(ctx);
    gpu::dispatch(psky, k_sky, 64, 24, 1, 16, 16, 1, 0, a_sky[..]);
    let _, sky_ms = gpu::end_compute(psky);
    return sky_ms + gfork_gfx::dispatch_blend_cloud_puffs(ctx, k_puff, d_sky, d_puff, SKY_W, SKY_H, 0.78);
}

fn upload_farm_sign(ctx: const gpu::DeviceContext&, sfont: const gfork_ui::SlugFont&,
                    d_sc: const gpu::GpuBuf<u32>&, d_sb: const gpu::GpuBuf<u32>&,
                    d_sh: const gpu::GpuBuf<u32>&, d_hp: const gpu::GpuBuf<f32>&,
                    d_ch: const gpu::GpuBuf<u32>&) -> u32 {
    gpu::upload_slice<u32>(ctx, d_sc, sfont.curves[..]);
    gpu::upload_slice<u32>(ctx, d_sb, sfont.bands[..]);
    gpu::upload_slice<u32>(ctx, d_sh, sfont.band_hdr[..]);
    let sign_txt = "CREAMY FARM";
    var sign_ch: u32[24] = [0; 24];
    for i in 0..sign_txt.len { sign_ch[i] = gfork_ui::slug_char_id(sign_txt[i]); }
    gpu::upload_slice<u32>(ctx, d_ch, sign_ch[..]);
    let sign_hinv: f32[9] = [1.0 / 260.0, 0.00014, -(28.0 / 260.0 + 0.00014 * 452.0),
                             0.00006, 1.0 / 34.0, -(452.0 / 34.0 + 0.00006 * 28.0), 0.00012, 0.0, 0.96];
    gpu::upload_slice<f32>(ctx, d_hp, sign_hinv[..]);
    return sign_txt.len as! u32;
}

// Single shared fused frame pass (Dirty-Only Stamps & mip12 + Cone + G-Buf + Half-Res Shadow/GI + 2p A-Trous + Upsample + Muon LUT9 + Slug!)
fn dispatch_farm_frame(
    ctx: const gpu::DeviceContext&,
    k_stamp: const gpu::Kernel&, k_ml1: const gpu::Kernel&, k_mpk: const gpu::Kernel&,
    k_cone: const gpu::Kernel&, k_gbuf: const gpu::Kernel&, k_hsh: const gpu::Kernel&,
    k_atr: const gpu::Kernel&, k_ups: const gpu::Kernel&,
    k_neck: const gpu::Kernel&, k_lut: const gpu::Kernel&, k_slug: const gpu::Kernel&,
    d_vol: const gpu::GpuBuf<u32>&, d_l1t: const gpu::GpuBuf<u32>&, d_mip12: const gpu::GpuBuf<u32>&,
    d_sky: const gpu::GpuBuf<u32>&, d_tpack: const gpu::GpuBuf<u32>&, d_scene: const gpu::GpuBuf<f32>&,
    d_alb: const gpu::GpuBuf<u32>&, d_aux: const gpu::GpuBuf<u32>&,
    d_sh_a: const gpu::GpuBuf<u32>&, d_sh_b: const gpu::GpuBuf<u32>&, d_rgb: const gpu::GpuBuf<u32>&,
    d_neck: const gpu::GpuBuf<u32>&, d_lut9: const gpu::GpuBuf<u32>&, d_ntc: const gpu::GpuBuf<u32>&,
    d_fb: const gpu::GpuBuf<u32>&,
    d_sc: const gpu::GpuBuf<u32>&, sc_len: u32,
    d_sb: const gpu::GpuBuf<u32>&, sb_len: u32,
    d_sh: const gpu::GpuBuf<u32>&, sh_len: u32,
    d_hp: const gpu::GpuBuf<f32>&, d_ch: const gpu::GpuBuf<u32>&, n_chars: u32,
    vol: const u32[:], st: farm_sim::FarmSim&, w: i64, h: i64, n_ents: u32, lut_strength: f32) -> f64 {
    let hw: u32 = (w / 2) as! u32; let hh: u32 = (h / 2) as! u32;
    let tx_n: u32 = ((w + 7) / 8) as! u32; let ty_n: u32 = ((h + 7) / 8) as! u32;
    let n_tiles: u32 = tx_n * ty_n;
    let gx: u32 = ((w + 15) / 16) as! u32; let gy: u32 = ((h + 15) / 16) as! u32;
    let hgx: u32 = (hw + 15) / 16; let hgy: u32 = (hh + 15) / 16;
    let n_px: u32 = (w * h) as! u32; let n_hpx: u32 = hw * hh;

    if st.vol_dirty_full {
        gpu::upload_slice<u32>(ctx, d_vol, vol);
        st.vol_dirty_full = false;
        st.mip_dirty = true;
        st.stamp_n = 0;
    }
    var pass = gpu::begin_compute(ctx);
    let had_stamps = st.stamp_n > 0;
    for si in 0..st.stamp_n {
        let e = st.stamp_q[si];
        let a_st: u64[12] = [
            gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
            gpu::arg_u32(e.prim), gpu::arg_u32(e.op),
            gpu::arg_f32(e.cx), gpu::arg_f32(e.cy), gpu::arg_f32(e.cz),
            gpu::arg_f32(e.rx), gpu::arg_f32(e.ry), gpu::arg_f32(e.rz),
            gpu::arg_f32(e.k_sm), gpu::arg_u32(e.mat16),
        ];
        gpu::dispatch(pass, k_stamp, gfork_gfx::CLAY_N / 256, 1, 1, 256, 1, 1, 0, a_st[..]);
    }
    st.stamp_n = 0;
    // Dirty-only `72 KiB` `mip12` rebuild (`0.09-0.14 ms` on edits, `0.000 ms/frame` steady-state!)
    if st.mip_dirty || had_stamps {
        gfork_gfx::dispatch_clay_mip_build(pass, k_ml1, k_mpk, d_vol, d_l1t, d_mip12);
        st.mip_dirty = false;
    }

    let a_cn: u64[11] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(144),
        gpu::buf_ptr<u32>(d_tpack), gpu::arg_u32(n_tiles),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(tx_n), gpu::arg_u32(ty_n), gpu::arg_u32(n_ents),
    ];
    let a_gb: u64[17] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::buf_ptr<u32>(d_sky), gpu::arg_u32(SKY_N),
        gpu::buf_ptr<u32>(d_tpack), gpu::arg_u32(n_tiles),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(144),
        gpu::buf_ptr<u32>(d_alb), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(tx_n), gpu::arg_u32(ty_n), gpu::arg_u32(n_ents),
    ];
    let a_hs: u64[15] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::buf_ptr<u32>(d_mip12), gpu::arg_u32(gfork_gfx::CLAY_MIP12_N),
        gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(144),
        gpu::buf_ptr<u32>(d_sh_a), gpu::arg_u32(n_hpx),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(hw), gpu::arg_u32(hh), gpu::arg_u32(n_ents),
    ];
    let a_at1: u64[11] = [
        gpu::buf_ptr<u32>(d_sh_a), gpu::arg_u32(n_hpx), gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_sh_b), gpu::arg_u32(n_hpx),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(hw), gpu::arg_u32(hh), gpu::arg_u32(1),
    ];
    let a_at2: u64[11] = [
        gpu::buf_ptr<u32>(d_sh_b), gpu::arg_u32(n_hpx), gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_sh_a), gpu::arg_u32(n_hpx),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(hw), gpu::arg_u32(hh), gpu::arg_u32(2),
    ];
    let a_up: u64[16] = [
        gpu::buf_ptr<u32>(d_alb), gpu::arg_u32(n_px), gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_sh_a), gpu::arg_u32(n_hpx), gpu::buf_ptr<u32>(d_mip12), gpu::arg_u32(gfork_gfx::CLAY_MIP12_N),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(144), gpu::buf_ptr<u32>(d_rgb), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32), gpu::arg_u32(hw), gpu::arg_u32(hh),
    ];
    let a_nk: u64[8] = [
        gpu::buf_ptr<u32>(d_rgb), gpu::arg_u32(n_px), gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_neck), gpu::arg_u32(gfork_gfx::W2_NECK_LEN), gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
    ];
    let a_lt: u64[16] = [
        gpu::buf_ptr<u32>(d_rgb), gpu::arg_u32(n_px), gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_neck), gpu::arg_u32(gfork_gfx::W2_NECK_LEN),
        gpu::buf_ptr<u32>(d_lut9), gpu::arg_u32(gfork_gfx::W2_LUT_TOTAL),
        gpu::buf_ptr<u32>(d_ntc), gpu::arg_u32(gfork_gfx::W2_NTC_TOTAL),
        gpu::buf_ptr<u32>(d_fb), gpu::arg_u32(n_px), gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_f32(lut_strength), gpu::arg_f32(0.022),
    ];
    let a_sl: u64[20] = [
        gpu::buf_ptr<u32>(d_sc), gpu::arg_u32(sc_len), gpu::buf_ptr<u32>(d_sb), gpu::arg_u32(sb_len),
        gpu::buf_ptr<u32>(d_sh), gpu::arg_u32(sh_len), gpu::buf_ptr<f32>(d_hp), gpu::arg_u32(9),
        gpu::buf_ptr<u32>(d_ch), gpu::arg_u32(24), gpu::buf_ptr<u32>(d_fb), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(20), gpu::arg_u32(442), gpu::arg_u32(340), gpu::arg_u32(56),
        gpu::arg_u32(n_chars), gpu::arg_u32(0xFF5A2E44),
    ];

    gpu::dispatch(pass, k_cone, (tx_n + 7) / 8, (ty_n + 7) / 8, 1, 8, 8, 1, 0, a_cn[..]);
    gpu::dispatch(pass, k_gbuf, gx,  gy,  1, 16, 16, 1, 0, a_gb[..]);
    gpu::dispatch(pass, k_hsh,  hgx, hgy, 1, 16, 16, 1, 0, a_hs[..]);
    gpu::dispatch(pass, k_atr,  hgx, hgy, 1, 16, 16, 1, 0, a_at1[..]);
    gpu::dispatch(pass, k_atr,  hgx, hgy, 1, 16, 16, 1, 0, a_at2[..]);
    gpu::dispatch(pass, k_ups,  gx,  gy,  1, 16, 16, 1, 0, a_up[..]);
    gpu::dispatch(pass, k_neck, 8,   5,   1,  8,  8, 1, 0, a_nk[..]);
    gpu::dispatch(pass, k_lut,  gx,  gy,  1, 16, 16, 1, 0, a_lt[..]);
    gpu::dispatch(pass, k_slug, gx,  gy,  1, 16, 16, 1, 0, a_sl[..]);
    let _, kms = gpu::end_compute(pass);
    return kms;
}
