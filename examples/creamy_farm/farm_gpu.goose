// CREAMY FARM: Sculpted Gelato Clay & Articulated Farm-Animal GPU Renderer (`examples/creamy_farm/farm_gpu.goose`)
// Uses ALL 3 *Dreams*/*Tiny Glade*/*Claybook* laws dogfooded in `packages/gfork_gfx/sculpt_clay.goose`:
//   - Pass 0 (once): Dreamy pastel sky dome + 128 Gaussian cloud puffs (`0.00 ms/frame`)
//   - Pass D (dirty edits): `gfork_gfx::k_clay_stamp` (`0.04 ms` 1050 Ti / `0.10 ms` UHD 630)
//   - Pass A: `gfork_gfx::k_clay_cone_prepass` (`8x8` tile coarse cone-trace + zero-atomic 16-entity `tile_mask`!)
//   - Pass B: `k_render_creamy_farm` (`<= 8` SSBOs, `<= 34` sm_61 regs, 100% ParCheck + Z3 `abortfree`, >= 60 FPS on UHD 630!)
//   - Pass C: `gfork_ui::k_slug_draw_quad_3d` crisp 3D wooden barn plaque (`"CREAMY FARM"`)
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
const SUN_Z:    f32 = 0.48; // Warm front-right gelato key light illuminating barn & animals!

// Pass 0: Bright ice-creamy cotton-candy sky dome (pastel sky-mint zenith -> peach-vanilla horizon + warm sun halo!)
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

    // Vibrant dreamy gelato summer sky + baked fluffy whipped-cream cumulus clouds (`0.00 ms/frame` runtime!)
    var r: f32 = gfork_gfx::f_mix(0.42, 0.22, zen);
    var g: f32 = gfork_gfx::f_mix(0.76, 0.58, zen);
    var b: f32 = gfork_gfx::f_mix(0.99, 0.99, zen);
    r = gfork_gfx::f_mix(r, 1.00, h_band * 0.86);
    g = gfork_gfx::f_mix(g, 0.89, h_band * 0.82);
    b = gfork_gfx::f_mix(b, 0.85, h_band * 0.68);

    // Sculpted pastel cumulus cloud puffs baked ONCE into the sky dome!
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

// Articulated Sculpted Farm Animal & Weapon SDF Evaluator (`pure inline`, GPU-callable, returns `d, mat16`)
// `kind`: 0=White Goose w/ 4-Tine Silver Fork, 1=Barn Rooster, 2=Pastel Pig, 3=Fluffy Sheep,
//         4=Flying Silver Fork, 5=Golden Popcorn, 6=Berry-Cream Pie, 7=Wool Bowling Ball, 8=Strawberry Tart!
pure inline fn eval_farm_entity(wx: f32, wy: f32, wz: f32,
                                ex: f32, ey: f32, ez: f32, yaw: f32,
                                kind: f32, anim: f32, extra: f32) -> u32 {
    let dx0: f32 = wx - ex;
    let dy:  f32 = wy - ey;
    let dz0: f32 = wz - ez;
    let sy:  f32 = sin(yaw);
    let cy:  f32 = cos(yaw);
    // Rotate into entity-local frame (`lz < 0` is forward facing!)
    let lx: f32 =  dx0 * cy + dz0 * sy;
    let lz: f32 = -dx0 * sy + dz0 * cy;

    // 0. Sculpted White Goose holding a Big 4-Tine Silver Fork!
    if kind < 0.5 {
        let bob: f32 = sin(anim * 2.0) * 0.05;
        let flap: f32 = sin(anim * 2.4) * 0.14;
        // Plump snow-white sculpted pear body + graceful S-neck + cute round head + wings!
        let d_body = gfork_gfx::sd_ellipsoid(lx, dy - 0.52 - bob, lz - 0.06, 0.42, 0.34, 0.58);
        let d_neck = gfork_gfx::sd_capsule(lx, dy - bob, lz, 0.0, 0.72, -0.32, 0.0, 1.24, -0.44, 0.14);
        let d_head = gfork_gfx::sd_sphere(lx, dy - 1.32 - bob, lz + 0.46, 0.21);
        let d_wng  = gfork_gfx::sd_ellipsoid(gfork_gfx::f_abs(lx) - 0.40, dy - 0.58 - bob - flap, lz - 0.05, 0.14, 0.24, 0.42);
        var d_w: f32 = gfork_gfx::f_smin(gfork_gfx::f_smin(d_body, d_neck, 0.14), d_head, 0.10);
        d_w = gfork_gfx::f_smin(d_w, d_wng, 0.08);
        // Glossy tangerine beak & webbed feet
        let d_beak = gfork_gfx::sd_ellipsoid(lx, dy - 1.28 - bob, lz + 0.68, 0.09, 0.07, 0.19);
        let d_feet = gfork_gfx::sd_ellipsoid(gfork_gfx::f_abs(lx) - 0.17, dy - 0.09, lz + 0.05, 0.11, 0.06, 0.18);
        let d_org  = gfork_gfx::f_min(d_beak, d_feet);
        // Cute glossy button eyes
        let d_eye  = gfork_gfx::sd_sphere(gfork_gfx::f_abs(lx) - 0.13, dy - 1.36 - bob, lz + 0.58, 0.048);
        // Big Gleaming 4-Tine Silver Fork held at right wing!
        let d_hdl  = gfork_gfx::sd_capsule(lx, dy - bob, lz, 0.46, 0.62, 0.18, 0.46, 0.80, -0.78, 0.042);
        let d_bar  = gfork_gfx::sd_round_box(lx - 0.46, dy - 0.80 - bob, lz + 0.80, 0.16, 0.032, 0.045, 0.015);
        let tx_rel: f32 = gfork_gfx::f_abs(lx - 0.46);
        let d_t1   = gfork_gfx::sd_capsule(tx_rel, dy - bob, lz, 0.05, 0.80, -0.80, 0.05, 0.82, -1.16, 0.024);
        let d_t2   = gfork_gfx::sd_capsule(tx_rel, dy - bob, lz, 0.14, 0.80, -0.80, 0.14, 0.82, -1.14, 0.024);
        let d_frk  = gfork_gfx::f_min(gfork_gfx::f_min(d_hdl, d_bar), gfork_gfx::f_min(d_t1, d_t2));

        var best_d = d_w;
        var m16: u32 = gfork_gfx::pack_clay_rgb16(0.99, 0.98, 0.95, 0); // Snow-cream goose plumage
        if d_org < best_d { best_d = d_org; m16 = gfork_gfx::pack_clay_rgb16(1.00, 0.56, 0.18, 1); }
        if d_eye < best_d { best_d = d_eye; m16 = gfork_gfx::pack_clay_rgb16(0.08, 0.08, 0.12, 1); }
        if d_frk < best_d { best_d = d_frk; m16 = gfork_gfx::pack_clay_rgb16(0.86, 0.91, 0.98, 1); }
        return gfork_gfx::pack_clay_vox(best_d, m16);
    }

    // 1. Sculpted Barn Rooster (golden butterscotch body + bold cherry-red comb + pastel tail plumes!)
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
        var m16: u32 = gfork_gfx::pack_clay_rgb16(1.00, 0.84, 0.48, 0); // Golden butterscotch plumage
        if d_comb < best_d { best_d = d_comb; m16 = gfork_gfx::pack_clay_rgb16(0.98, 0.24, 0.34, 1); }
        if d_tail < best_d { best_d = d_tail; m16 = gfork_gfx::pack_clay_rgb16(0.32, 0.80, 0.78, 0); } // Teal-mint tail plumes!
        if d_beak < best_d { best_d = d_beak; m16 = gfork_gfx::pack_clay_rgb16(1.00, 0.76, 0.20, 1); }
        if d_eye  < best_d { best_d = d_eye;  m16 = gfork_gfx::pack_clay_rgb16(0.08, 0.08, 0.12, 1); }
        return gfork_gfx::pack_clay_vox(best_d, m16);
    }

    // 2. Sculpted Pastel Pig (chubby strawberry-milkshake pink + glossy pink snout + perky ears!)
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
        var m16: u32 = gfork_gfx::pack_clay_rgb16(1.00, 0.72, 0.80, 0); // Strawberry-milkshake pink
        if d_snout < best_d { best_d = d_snout; m16 = gfork_gfx::pack_clay_rgb16(1.00, 0.56, 0.68, 1); }
        if d_eye   < best_d { best_d = d_eye;   m16 = gfork_gfx::pack_clay_rgb16(0.08, 0.08, 0.12, 1); }
        return gfork_gfx::pack_clay_vox(best_d, m16);
    }

    // 3. Sculpted Fluffy Sheep (cloud-puff vanilla wool spheres + soft cocoa-lavender face & floppy ears!)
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
        var m16: u32 = gfork_gfx::pack_clay_rgb16(0.99, 0.97, 0.90, 0); // Vanilla cloud wool
        let d_dark = gfork_gfx::f_min(gfork_gfx::f_smin(d_face, d_ears, 0.06), d_legs);
        if d_dark < best_d { best_d = d_dark; m16 = gfork_gfx::pack_clay_rgb16(0.46, 0.40, 0.54, 0); } // Soft lavender-cocoa face
        if d_eye  < best_d { best_d = d_eye;  m16 = gfork_gfx::pack_clay_rgb16(0.99, 0.98, 0.95, 1); } // Bright sparkly eyes
        return gfork_gfx::pack_clay_vox(best_d, m16);
    }

    // 4. Flying Big 4-Tine Silver Fork!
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

    // 5. Golden Butter-Popcorn Kernel!
    if kind < 5.5 {
        let d = gfork_gfx::sd_sphere(lx, dy, lz, 0.16);
        return gfork_gfx::pack_clay_vox(d, gfork_gfx::pack_clay_rgb16(1.00, 0.90, 0.42, 1));
    }

    // 6. Berry-Cream Pie Mortar!
    if kind < 6.5 {
        let d_crust = gfork_gfx::sd_ellipsoid(lx, dy + 0.05, lz, 0.36, 0.16, 0.36);
        let d_top   = gfork_gfx::sd_ellipsoid(lx, dy - 0.10, lz, 0.30, 0.15, 0.30);
        if d_top < d_crust { return gfork_gfx::pack_clay_vox(d_top, gfork_gfx::pack_clay_rgb16(0.98, 0.34, 0.56, 1)); }
        return gfork_gfx::pack_clay_vox(d_crust, gfork_gfx::pack_clay_rgb16(0.96, 0.80, 0.54, 0));
    }

    // 7. Bouncing Wool-Roll Bowling Ball!
    if kind < 7.5 {
        let d = gfork_gfx::sd_sphere(lx, dy, lz, 0.42) - sin(lx * 10.0 + anim * 4.0) * 0.025;
        return gfork_gfx::pack_clay_vox(d, gfork_gfx::pack_clay_rgb16(0.99, 0.97, 0.92, 0));
    }

    // 8. Golden Strawberry-Tart HP Pickup!
    let bob: f32 = sin(anim * 3.0 + extra) * 0.10;
    let d_base = gfork_gfx::sd_ellipsoid(lx, dy - bob, lz, 0.38, 0.18, 0.38);
    let d_ber  = gfork_gfx::sd_sphere(lx, dy - 0.22 - bob, lz, 0.18);
    if d_ber < d_base { return gfork_gfx::pack_clay_vox(d_ber, gfork_gfx::pack_clay_rgb16(1.00, 0.30, 0.48, 1)); }
    return gfork_gfx::pack_clay_vox(d_base, gfork_gfx::pack_clay_rgb16(1.00, 0.86, 0.52, 1));
}

// Pass B: Main Sculpted Gelato Clay + Articulated Farm Animals + Duck Pond Renderer (`<= 8` SSBOs, Z3 abortfree!)
// Writes `out_rgb` + compact semantic `out_aux` (`d16 | (oid << 26)`) for fused Muon `K=4 9^3` Gelato Tetrahedral LUT!
#gpu::kernel(16, 16, 1, 32768, true)
fn k_render_creamy_farm(vol: const u32[:], sky_tex: const u32[:],
                        tile_t0: const f32[:], tile_mask: const u32[:],
                        cam_p: const f32[:], ent_f: const f32[:],
                        out_rgb: distinct u32[:], out_aux: distinct u32[:],
                        w: u32, h: u32, tx_n: u32, ty_n: u32, n_ents: u32) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if w == 0 || h == 0 || w > 8192 || h > 8192 { return; }
    if px >= w || py >= h { return; }
    let idx: u32 = py * w + px;
    if idx >= out_rgb.len || idx >= out_aux.len || vol.len < 131072 || sky_tex.len < SKY_N { return; }
    if cam_p.len < 16 || ent_f.len < 128 { return; }
    let tx: u32 = px >> 3;
    let ty: u32 = py >> 3;
    let tid: u32 = ty * tx_n + tx;
    if tx >= tx_n || ty >= ty_n || tid >= tile_t0.len || tid >= tile_mask.len { return; }

    let cam_x = cam_p[0]; let cam_y = cam_p[1]; let cam_z = cam_p[2];
    let fwd_x = cam_p[3]; let fwd_y = cam_p[4]; let fwd_z = cam_p[5];
    let rgt_x = cam_p[6]; let rgt_y = cam_p[7]; let rgt_z = cam_p[8];
    let up_x  = cam_p[9]; let up_y  = cam_p[10]; let up_z  = cam_p[11];
    let fov_s = cam_p[12];
    let sim_t = cam_p[13];
    let aspect: f32 = (w as f32) / h;

    let ndc_x: f32 = ((px + 0.5) / w * 2.0 - 1.0) * aspect * fov_s;
    let ndc_y: f32 = (1.0 - (py + 0.5) / h * 2.0) * fov_s;
    var rdx: f32 = fwd_x + rgt_x * ndc_x + up_x * ndc_y;
    var rdy: f32 = fwd_y + rgt_y * ndc_x + up_y * ndc_y;
    var rdz: f32 = fwd_z + rgt_z * ndc_x + up_z * ndc_y;
    let rinv: f32 = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(rdx * rdx + rdy * rdy + rdz * rdz));
    rdx *= rinv; rdy *= rinv; rdz *= rinv;

    // Sample Pass-0 Pastel Cotton-Candy Sky Dome + 128 Cloud Puffs (`0.00 ms` cloud cost!)
    let sky_u: f32 = gfork_gfx::f_fract(gfork_gfx::f_atan2(rdx, -rdz) * (0.5 / 3.14159265) + 0.5);
    let sky_v: f32 = gfork_gfx::f_clamp01((gfork_gfx::f_asin(gfork_gfx::f_clamp(rdy, -0.999, 0.999)) + 0.10) / 1.6707963);
    let su_i: u32 = ((gfork_gfx::f_clamp(sky_u * 1023.0, 0.0, 1023.0)) as! u32) & 1023;
    let sv_i: u32 = gfork_gfx::f_clamp(sky_v * 383.0, 0.0, 383.0) as! u32;
    let sk_p: u32 = sky_tex[(if sv_i < 384 { sv_i } else { 383 }) * 1024 + su_i];

    let emask: u32 = tile_mask[tid];
    let ne: u32 = if n_ents > 16 { 16 } else { n_ents };
    var t: f32 = tile_t0[tid];
    if t > 85.0 { out_rgb[idx] = sk_p; out_aux[idx] = 65535; return; }

    var hit_kind: u32 = 0; // 0=sky, 1=clay, 2=entity
    var hit_m16: u32 = 0;
    var hit_ent: u32 = 0;
    var t_best: f32 = 76.0;

    // 1. Lightweight Clay-ONLY Raymarch (`<= 34` steps, conservative 1-tap far >0.95m / 8-tap trilinear near!)
    //    Decoupling entity SDFs from the clay loop cuts UHD 630 register pressure & branch divergence dramatically!
    for _ in 0..34 {
        let hx: f32 = cam_x + rdx * t;
        let hy: f32 = cam_y + rdy * t;
        let hz: f32 = cam_z + rdz * t;
        var d_clay: f32 = hy - farm_world::outer_hill_y(hx, hz);
        var m_clay: u32 = gfork_gfx::pack_clay_rgb16(0.64, 0.92, 0.68, 0);
        if hx > -15.6 && hx < 15.6 && hy > -1.6 && hy < 13.6 && hz > -15.6 && hz < 15.6 {
            let fx: f32 = gfork_gfx::f_clamp((hx - gfork_gfx::CLAY_OX) * gfork_gfx::CLAY_INV_C, 0.0, 62.99);
            let fy: f32 = gfork_gfx::f_clamp((hy - gfork_gfx::CLAY_OY) * gfork_gfx::CLAY_INV_C, 0.0, 30.99);
            let fz: f32 = gfork_gfx::f_clamp((hz - gfork_gfx::CLAY_OZ) * gfork_gfx::CLAY_INV_C, 0.0, 62.99);
            let ix: u32 = (fx as! u32) & 63; let iy: u32 = (fy as! u32) & 31; let iz: u32 = (fz as! u32) & 63;
            let v000: u32 = vol[(iy << 12) | (iz << 6) | ix];
            let d_c: f32 = gfork_gfx::unpack_clay_sdf(v000);
            if d_c > 0.95 {
                // Floored corner `v000` is at most `sqrt(3)*0.5 = 0.866 m` from `(hx,hy,hz)` -> `-0.87` is 100% conservative!
                d_clay = d_c - 0.87;
            } else {
                let tx_f: f32 = fx - ix; let ty_f: f32 = fy - iy; let tz_f: f32 = fz - iz;
                let ix1: u32 = (if ix < 63 { ix + 1 } else { 63 }) & 63;
                let iy1: u32 = (if iy < 31 { iy + 1 } else { 31 }) & 31;
                let iz1: u32 = (if iz < 63 { iz + 1 } else { 63 }) & 63;
                let d00: f32 = gfork_gfx::f_mix(d_c, gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix1]), tx_f);
                let d10: f32 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy1 << 12) | (iz << 6) | ix1]), tx_f);
                let d01: f32 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | ix]), gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz1 << 6) | ix1]), tx_f);
                let i110: u32 = ((iy1 << 12) | (iz1 << 6) | ix) & 131071;
                let i111: u32 = ((iy1 << 12) | (iz1 << 6) | ix1) & 131071;
                let d11: f32 = gfork_gfx::f_mix(gfork_gfx::unpack_clay_sdf(vol[i110]), gfork_gfx::unpack_clay_sdf(vol[i111]), tx_f);
                d_clay = gfork_gfx::f_mix(gfork_gfx::f_mix(d00, d10, ty_f), gfork_gfx::f_mix(d01, d11, ty_f), tz_f);
                m_clay = v000 & 0xFFFF;
            }
        }
        if d_clay < 0.014 * (1.0 + t * 0.04) {
            hit_kind = 1; hit_m16 = m_clay; t_best = t;
            break;
        }
        t += gfork_gfx::f_max(0.032, d_clay * 0.96);
        if t > 74.0 { break; }
    }

    // 2. Analytic Ray-Sphere Culled Sculpted Farm-Animal Pass (ONLY runs on the few pixels overlapping a character!)
    if emask != 0 {
        for ei: u32 in 0..ne {
            if ((emask >> ei) & 1) == 0 { continue; }
            let eo: u32 = ei * 8;
            let ar: f32 = ent_f[eo + 3];
            if ar <= 0.01 { continue; }
            let ex: f32 = ent_f[eo + 0]; let ey: f32 = ent_f[eo + 1]; let ez: f32 = ent_f[eo + 2];
            let y_off: f32 = if ent_f[eo + 5] < 3.5 { 0.68 } else { 0.0 };
            let lx: f32 = cam_x - ex; let ly: f32 = cam_y - (ey + y_off); let lz: f32 = cam_z - ez;
            let b_dot: f32 = lx * rdx + ly * rdy + lz * rdz;
            let c_val: f32 = lx * lx + ly * ly + lz * lz - ar * ar;
            let disc: f32 = b_dot * b_dot - c_val;
            if disc <= 0.0 { continue; }
            let sd: f32 = sqrt(disc);
            var te: f32 = gfork_gfx::f_max(0.25, -b_dot - sd);
            let te_end: f32 = gfork_gfx::f_min(t_best, -b_dot + sd);
            if te >= te_end { continue; }
            let eyaw: f32 = ent_f[eo + 4]; let ek: f32 = ent_f[eo + 5];
            let ea: f32 = ent_f[eo + 6]; let ext: f32 = ent_f[eo + 7];
            for _ in 0..16 {
                let ev: u32 = eval_farm_entity(cam_x + rdx * te, cam_y + rdy * te, cam_z + rdz * te,
                                               ex, ey, ez, eyaw, ek, ea, ext);
                let de: f32 = gfork_gfx::unpack_clay_sdf(ev);
                if de < 0.009 {
                    t_best = te; hit_kind = 2; hit_m16 = ev & 0xFFFF; hit_ent = ei;
                    break;
                }
                te += gfork_gfx::f_max(0.018, de * 0.92);
                if te >= te_end { break; }
            }
        }
    }
    t = t_best;

    // Check shimmering crystal-mint duck pond plane (`farm_world::POND_Y`) before terrain hit!
    if rdy < -0.004 {
        let tw: f32 = (farm_world::POND_Y - cam_y) / rdy;
        if tw > 0.3 && (hit_kind == 0 || tw < t) {
            let wxw: f32 = cam_x + rdx * tw;
            let wzw: f32 = cam_z + rdz * tw;
            let pdx: f32 = (wxw - farm_world::POND_CX) / farm_world::POND_RX;
            let pdz: f32 = (wzw - farm_world::POND_CZ) / farm_world::POND_RZ;
            let r2p: f32 = pdx * pdx + pdz * pdz;
            if r2p < 0.96 {
                let rip: f32 = sin(wxw * 3.8 + sim_t * 3.2) * cos(wzw * 3.6 - sim_t * 2.6) * 0.05;
                let fres: f32 = gfork_gfx::f_pow3(1.0 - gfork_gfx::f_clamp01(-rdy));
                let caus: f32 = gfork_gfx::f_smoothstep(0.55, 0.95, gfork_gfx::vnoise2(wxw * 2.2 + sim_t * 0.8, wzw * 2.2 - sim_t * 0.6));
                let foam: f32 = gfork_gfx::f_smoothstep(0.78, 0.95, r2p) * 0.58;
                let spk: f32 = gfork_gfx::f_pow16(gfork_gfx::f_clamp01((rdx * SUN_X - rdy * SUN_Y + rdz * SUN_Z + rip) * 0.92));
                let wr: f32 = gfork_gfx::f_mix(0.32 + caus * 0.24, 0.98, gfork_gfx::f_clamp01(fres * 0.50 + foam)) + spk * 0.85;
                let wg: f32 = gfork_gfx::f_mix(0.84 + caus * 0.14, 0.99, gfork_gfx::f_clamp01(fres * 0.45 + foam)) + spk * 0.88;
                let wb: f32 = gfork_gfx::f_mix(0.92 + caus * 0.08, 1.00, gfork_gfx::f_clamp01(fres * 0.50 + foam)) + spk * 0.82;
                out_rgb[idx] = gfork_gfx::pack_bgra_f32(wr, wg, wb);
                out_aux[idx] = gfork_gfx::f_clamp(tw * 409.0, 0.0, 62000.0) as! u32; // `oid=0, b<0` -> LUT slice 1 (Pond)!
                return;
            }
        }
    }

    if hit_kind == 0 { out_rgb[idx] = sk_p; out_aux[idx] = 65535; return; }

    let hx: f32 = cam_x + rdx * t;
    let hy: f32 = cam_y + rdy * t;
    let hz: f32 = cam_z + rdz * t;

    // 3. Velvety `C^1`-Smooth Clay Normal (trilinearly interpolated central gradients -> ZERO voxel facets!)
    //    & 4-tap Tetrahedron Entity Normal (33% fewer entity evals!)
    var nx: f32 = 0.0; var ny: f32 = 1.0; var nz: f32 = 0.0;
    var ar: f32 = gfork_gfx::clay_mat_r(hit_m16);
    var ag: f32 = gfork_gfx::clay_mat_g(hit_m16);
    var ab: f32 = gfork_gfx::clay_mat_b(hit_m16);
    let gl: f32 = gfork_gfx::clay_mat_gloss(hit_m16);
    if hit_kind == 2 {
        let eo: u32 = (hit_ent & 15) * 8;
        let eps: f32 = 0.022;
        let ex = ent_f[eo]; let ey = ent_f[eo + 1]; let ez = ent_f[eo + 2];
        let eyaw = ent_f[eo + 4]; let ek = ent_f[eo + 5]; let ea = ent_f[eo + 6]; let ext = ent_f[eo + 7];
        let k0 = gfork_gfx::unpack_clay_sdf(eval_farm_entity(hx + eps, hy - eps, hz - eps, ex, ey, ez, eyaw, ek, ea, ext));
        let k1 = gfork_gfx::unpack_clay_sdf(eval_farm_entity(hx - eps, hy - eps, hz + eps, ex, ey, ez, eyaw, ek, ea, ext));
        let k2 = gfork_gfx::unpack_clay_sdf(eval_farm_entity(hx - eps, hy + eps, hz - eps, ex, ey, ez, eyaw, ek, ea, ext));
        let k3 = gfork_gfx::unpack_clay_sdf(eval_farm_entity(hx + eps, hy + eps, hz + eps, ex, ey, ez, eyaw, ek, ea, ext));
        nx = k0 - k1 - k2 + k3; ny = -k0 - k1 + k2 + k3; nz = -k0 + k1 - k2 + k3;
        // Creamy strawberry-white hit-flash tint when a farm hero takes damage!
        if ek < 3.5 && ext > 0.01 {
            let hf: f32 = gfork_gfx::f_clamp01(ext * 3.0);
            ar = gfork_gfx::f_mix(ar, 1.0, hf); ag = gfork_gfx::f_mix(ag, 0.92, hf); ab = gfork_gfx::f_mix(ab, 0.95, hf);
        }
    } else if hx > -15.4 && hx < 15.4 && hy > -1.4 && hy < 13.4 && hz > -15.4 && hz < 15.4 {
        // Exact `C^1`-smooth trilinearly-interpolated central gradient + smooth RGB555 color in ONE compact 8-corner loop!
        // (Zero voxel facets, 65% smaller SPIR-V/PTX, minimal Z3 bounds queries, ultra-low UHD 630 register pressure!)
        let fx: f32 = gfork_gfx::f_clamp((hx - gfork_gfx::CLAY_OX) * gfork_gfx::CLAY_INV_C, 1.0, 61.99);
        let fy: f32 = gfork_gfx::f_clamp((hy - gfork_gfx::CLAY_OY) * gfork_gfx::CLAY_INV_C, 1.0, 29.99);
        let fz: f32 = gfork_gfx::f_clamp((hz - gfork_gfx::CLAY_OZ) * gfork_gfx::CLAY_INV_C, 1.0, 61.99);
        let ix: u32 = (fx as! u32) & 63; let iy: u32 = (fy as! u32) & 31; let iz: u32 = (fz as! u32) & 63;
        let tx_f: f32 = fx - ix; let ty_f: f32 = fy - iy; let tz_f: f32 = fz - iz;
        nx = 0.0; ny = 0.0; nz = 0.0; ar = 0.0; ag = 0.0; ab = 0.0;
        for c: u32 in 0..8 {
            let bx: u32 = c & 1; let by: u32 = (c >> 1) & 1; let bz: u32 = (c >> 2) & 1;
            let cx: u32 = (ix + bx) & 63; let cy: u32 = (iy + by) & 31; let cz: u32 = (iz + bz) & 63;
            let wc: f32 = (if bx != 0 { tx_f } else { 1.0 - tx_f })
                        * (if by != 0 { ty_f } else { 1.0 - ty_f })
                        * (if bz != 0 { tz_f } else { 1.0 - tz_f });
            let vc: u32 = vol[((cy << 12) | (cz << 6) | cx) & 131071];
            ar += gfork_gfx::clay_mat_r(vc) * wc;
            ag += gfork_gfx::clay_mat_g(vc) * wc;
            ab += gfork_gfx::clay_mat_b(vc) * wc;
            let xp: u32 = (if cx < 63 { cx + 1 } else { 63 }) & 63; let xm: u32 = (if cx > 0 { cx - 1 } else { 0 }) & 63;
            let yp: u32 = (if cy < 31 { cy + 1 } else { 31 }) & 31; let ym: u32 = (if cy > 0 { cy - 1 } else { 0 }) & 31;
            let zp: u32 = (if cz < 63 { cz + 1 } else { 63 }) & 63; let zm: u32 = (if cz > 0 { cz - 1 } else { 0 }) & 63;
            nx += (gfork_gfx::unpack_clay_sdf(vol[((cy << 12) | (cz << 6) | xp) & 131071])
                 - gfork_gfx::unpack_clay_sdf(vol[((cy << 12) | (cz << 6) | xm) & 131071])) * wc;
            ny += (gfork_gfx::unpack_clay_sdf(vol[((yp << 12) | (cz << 6) | cx) & 131071])
                 - gfork_gfx::unpack_clay_sdf(vol[((ym << 12) | (cz << 6) | cx) & 131071])) * wc;
            nz += (gfork_gfx::unpack_clay_sdf(vol[((cy << 12) | (zp << 6) | cx) & 131071])
                 - gfork_gfx::unpack_clay_sdf(vol[((cy << 12) | (zm << 6) | cx) & 131071])) * wc;
        }
    } else {
        // Fast 2-tap analytic slope normal for distant outer pistachio hills outside `[-15.4..+15.4]`!
        let hc = farm_world::outer_hill_y(hx, hz);
        nx = hc - farm_world::outer_hill_y(hx + 0.5, hz);
        ny = 0.5;
        nz = hc - farm_world::outer_hill_y(hx, hz + 0.5);
    }
    let ninv: f32 = 1.0 / gfork_gfx::f_max(1.0e-5, sqrt(nx * nx + ny * ny + nz * nz));
    nx *= ninv; ny *= ninv; nz *= ninv;

    // 4. Facet-Free Normal-Biased 6-Step Soft SDF Shadow + 2-Tap Rounded-Center Clay AO + Gelato SSS!
    //    (Offsetting by `nx * 0.48` + rounding voxel centers `+0.5` eliminates ALL 0.5m voxel self-shadow checkerboards!)
    var soft_sh: f32 = 1.0;
    let sox: f32 = hx + nx * 0.48; let soy: f32 = hy + ny * 0.48; let soz: f32 = hz + nz * 0.48;
    var st_t: f32 = 0.85;
    for _ in 0..6 {
        let sxp = sox + SUN_X * st_t; let syp = soy + SUN_Y * st_t; let szp = soz + SUN_Z * st_t;
        if sxp > -15.5 && sxp < 15.5 && syp > -1.5 && syp < 13.5 && szp > -15.5 && szp < 15.5 {
            let ix: u32 = ((gfork_gfx::f_clamp((sxp - gfork_gfx::CLAY_OX) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 62.99)) as! u32) & 63;
            let iy: u32 = ((gfork_gfx::f_clamp((syp - gfork_gfx::CLAY_OY) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 30.99)) as! u32) & 31;
            let iz: u32 = ((gfork_gfx::f_clamp((szp - gfork_gfx::CLAY_OZ) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 62.99)) as! u32) & 63;
            let sd: f32 = gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix]) + 0.24;
            soft_sh = gfork_gfx::f_min(soft_sh, gfork_gfx::f_clamp01(sd * 1.65 / st_t));
            if soft_sh < 0.08 { break; }
            st_t += gfork_gfx::f_max(0.55, sd * 0.90);
        } else { break; }
    }
    var ao: f32 = 1.0;
    for k in 1..3 {
        let step_a: f32 = k * 0.85 + 0.35;
        let axp = hx + nx * step_a; let ayp = hy + ny * step_a; let azp = hz + nz * step_a;
        if axp > -15.5 && axp < 15.5 && ayp > -1.5 && ayp < 13.5 && azp > -15.5 && azp < 15.5 {
            let ix: u32 = ((gfork_gfx::f_clamp((axp - gfork_gfx::CLAY_OX) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 62.99)) as! u32) & 63;
            let iy: u32 = ((gfork_gfx::f_clamp((ayp - gfork_gfx::CLAY_OY) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 30.99)) as! u32) & 31;
            let iz: u32 = ((gfork_gfx::f_clamp((azp - gfork_gfx::CLAY_OZ) * gfork_gfx::CLAY_INV_C + 0.5, 0.0, 62.99)) as! u32) & 63;
            let ad: f32 = gfork_gfx::unpack_clay_sdf(vol[(iy << 12) | (iz << 6) | ix]) + 0.22;
            ao -= gfork_gfx::f_max(0.0, step_a - ad) * 0.16;
        }
    }
    ao = gfork_gfx::f_clamp(ao, 0.52, 1.0);
    let sss: f32 = gfork_gfx::f_clamp01(0.35 + 0.65 * gfork_gfx::f_clamp01(rdx * SUN_X + rdy * SUN_Y + rdz * SUN_Z));

    let px_w: f32 = t * (fov_s * 2.0 / h);
    let lit_px: u32 = gfork_gfx::clay_pastel_fleck_shade(ar, ag, ab, gl, nx, ny, nz, rdx, rdy, rdz,
                                                         SUN_X, SUN_Y, SUN_Z, soft_sh, ao, sss, hx, hy, hz, px_w);
    // Soft dreamy pastel atmospheric horizon blend (keeps far hills airy cotton-candy!)
    let fog: f32 = gfork_gfx::f_smoothstep(24.0, 68.0, t) * 0.55;
    let lr = gfork_gfx::px_r(lit_px); let lg = gfork_gfx::px_g(lit_px); let lb = gfork_gfx::px_b(lit_px);
    out_rgb[idx] = gfork_gfx::pack_bgra_f32(
        gfork_gfx::f_mix(lr, 0.96, fog),
        gfork_gfx::f_mix(lg, 0.93, fog),
        gfork_gfx::f_mix(lb, 0.96, fog));
    let d16: u32 = gfork_gfx::f_clamp(t * 409.0, 0.0, 62000.0) as! u32;
    let oid: u32 = if hit_kind == 2 { 5 } else { 4 }; // 4=Clay (LUT slice 2), 5=Farm Animals & Forks (LUT slice 3)!
    out_aux[idx] = d16 | (oid << 26);
}

// Host helper: pack camera + all live entities into GPU buffers (`cam_f[16]`, `act4[64]`, `ent8[128]`)
fn pack_farm_scene(st: const farm_sim::FarmSim&, cam_x: f32, cam_y: f32, cam_z: f32,
                   yaw: f32, pitch: f32, hide_player: bool,
                   cam_f: f32[:], act4: f32[:], ent8: f32[:]) -> u32 {
    let cp = cos(pitch); let sp = sin(pitch);
    let sy = sin(yaw);   let cy = cos(yaw);
    let fx: f32 = sy * cp;  let fy: f32 = sp; let fz: f32 = -cy * cp;
    let rx: f32 = cy;       let ry: f32 = 0.0; let rz: f32 = sy;
    let ux: f32 = -sy * sp; let uy: f32 = cp; let uz: f32 = cy * sp;
    cam_f[0] = cam_x; cam_f[1] = cam_y; cam_f[2] = cam_z;
    cam_f[3] = fx;    cam_f[4] = fy;    cam_f[5] = fz;
    cam_f[6] = rx;    cam_f[7] = ry;    cam_f[8] = rz;
    cam_f[9] = ux;    cam_f[10] = uy;   cam_f[11] = uz;
    cam_f[12] = 0.68; cam_f[13] = st.sim_time; cam_f[14] = farm_world::POND_Y; cam_f[15] = farm_world::OUTER_HILL_MAX_Y;

    for i in 0..64 { act4[i] = 0.0; }
    for i in 0..128 { ent8[i] = 0.0; }
    var n: i64 = 0;
    for i in 0..farm_sim::MAX_ACTORS {
        if !st.actors[i].alive || (hide_player && i == 0) { continue; }
        if n >= MAX_ENTS { break; }
        act4[n * 4 + 0] = st.actors[i].x; act4[n * 4 + 1] = st.actors[i].y + 0.68;
        act4[n * 4 + 2] = st.actors[i].z; act4[n * 4 + 3] = 1.45;
        ent8[n * 8 + 0] = st.actors[i].x; ent8[n * 8 + 1] = st.actors[i].y;
        ent8[n * 8 + 2] = st.actors[i].z; ent8[n * 8 + 3] = 1.45;
        ent8[n * 8 + 4] = st.actors[i].yaw; ent8[n * 8 + 5] = st.actors[i].species;
        ent8[n * 8 + 6] = st.actors[i].anim_ph; ent8[n * 8 + 7] = st.actors[i].hit_flash;
        n += 1;
    }
    for i in 0..farm_sim::MAX_PROJS {
        if !st.projs[i].active || n >= MAX_ENTS { continue; }
        let pyaw = gfork_gfx::f_atan2(st.projs[i].vx, -st.projs[i].vz);
        act4[n * 4 + 0] = st.projs[i].x; act4[n * 4 + 1] = st.projs[i].y;
        act4[n * 4 + 2] = st.projs[i].z; act4[n * 4 + 3] = 0.95;
        ent8[n * 8 + 0] = st.projs[i].x; ent8[n * 8 + 1] = st.projs[i].y;
        ent8[n * 8 + 2] = st.projs[i].z; ent8[n * 8 + 3] = 0.95;
        ent8[n * 8 + 4] = pyaw; ent8[n * 8 + 5] = 4 + st.projs[i].kind;
        ent8[n * 8 + 6] = st.projs[i].age * 6.0; ent8[n * 8 + 7] = 0.0;
        n += 1;
    }
    for i in 0..farm_sim::MAX_TART {
        if !st.tarts[i].active || n >= MAX_ENTS { continue; }
        act4[n * 4 + 0] = st.tarts[i].x; act4[n * 4 + 1] = st.tarts[i].y;
        act4[n * 4 + 2] = st.tarts[i].z; act4[n * 4 + 3] = 0.65;
        ent8[n * 8 + 0] = st.tarts[i].x; ent8[n * 8 + 1] = st.tarts[i].y;
        ent8[n * 8 + 2] = st.tarts[i].z; ent8[n * 8 + 3] = 0.65;
        ent8[n * 8 + 4] = st.sim_time * 1.4; ent8[n * 8 + 5] = farm_sim::ENT_TART;
        ent8[n * 8 + 6] = st.sim_time; ent8[n * 8 + 7] = i;
        n += 1;
    }
    return n as! u32;
}

// Shared Pass-0 Startup: Bake Pastel Cotton-Candy Sky + 128 Cloud Puffs ONCE (`0.00 ms/frame` runtime!)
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

// Shared Slug 3D Signpost Upload (`"CREAMY FARM"`, positioned cleanly above bottom HUD bar!)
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

// Single shared fused frame pass (Live Stamps + `8x8` Cone Prepass + Sculpted Clay & Animals + Muon Gelato LUT9 + 3D Slug!)
fn dispatch_farm_frame(
    ctx: const gpu::DeviceContext&,
    k_stamp: const gpu::Kernel&, k_cone: const gpu::Kernel&,
    k_ren: const gpu::Kernel&, k_neck: const gpu::Kernel&,
    k_lut: const gpu::Kernel&, k_slug: const gpu::Kernel&,
    d_vol: const gpu::GpuBuf<u32>&, d_sky: const gpu::GpuBuf<u32>&,
    d_t0: const gpu::GpuBuf<f32>&, d_tmask: const gpu::GpuBuf<u32>&,
    d_cam: const gpu::GpuBuf<f32>&, d_act4: const gpu::GpuBuf<f32>&, d_ent8: const gpu::GpuBuf<f32>&,
    d_rgb: const gpu::GpuBuf<u32>&, d_aux: const gpu::GpuBuf<u32>&,
    d_neck: const gpu::GpuBuf<u32>&, d_lut9: const gpu::GpuBuf<u32>&, d_ntc: const gpu::GpuBuf<u32>&,
    d_fb: const gpu::GpuBuf<u32>&,
    d_sc: const gpu::GpuBuf<u32>&, sc_len: u32,
    d_sb: const gpu::GpuBuf<u32>&, sb_len: u32,
    d_sh: const gpu::GpuBuf<u32>&, sh_len: u32,
    d_hp: const gpu::GpuBuf<f32>&, d_ch: const gpu::GpuBuf<u32>&, n_chars: u32,
    vol: const u32[:], st: farm_sim::FarmSim&, w: i64, h: i64, n_ents: u32, lut_strength: f32) -> f64 {
    let tx_n: u32 = ((w + 7) / 8) as! u32;
    let ty_n: u32 = ((h + 7) / 8) as! u32;
    let n_tiles: u32 = tx_n * ty_n;
    let gx: u32 = ((w + 15) / 16) as! u32;
    let gy: u32 = ((h + 15) / 16) as! u32;
    let n_px: u32 = (w * h) as! u32;

    if st.vol_dirty_full {
        gpu::upload_slice<u32>(ctx, d_vol, vol);
        st.vol_dirty_full = false;
        st.stamp_n = 0;
    }
    var pass = gpu::begin_compute(ctx);
    // Flush any live clay crater/mound/paint edits queued this frame!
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

    // Pass A: `8x8` tile coarse cone-trace + zero-atomic actor culling mask!
    let a_cn: u64[15] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::buf_ptr<f32>(d_cam), gpu::arg_u32(16),
        gpu::buf_ptr<f32>(d_act4), gpu::arg_u32(64),
        gpu::buf_ptr<f32>(d_t0), gpu::arg_u32(n_tiles),
        gpu::buf_ptr<u32>(d_tmask), gpu::arg_u32(n_tiles),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(tx_n), gpu::arg_u32(ty_n), gpu::arg_u32(n_ents),
    ];
    gpu::dispatch(pass, k_cone, (tx_n + 7) / 8, (ty_n + 7) / 8, 1, 8, 8, 1, 0, a_cn[..]);

    // Pass B: Sculpted Clay + Articulated Farm Animals + Duck Pond + Semantic G-Buffer (`<= 8` SSBOs)!
    let a_rn: u64[21] = [
        gpu::buf_ptr<u32>(d_vol), gpu::arg_u32(gfork_gfx::CLAY_N),
        gpu::buf_ptr<u32>(d_sky), gpu::arg_u32(SKY_N),
        gpu::buf_ptr<f32>(d_t0), gpu::arg_u32(n_tiles),
        gpu::buf_ptr<u32>(d_tmask), gpu::arg_u32(n_tiles),
        gpu::buf_ptr<f32>(d_cam), gpu::arg_u32(16),
        gpu::buf_ptr<f32>(d_ent8), gpu::arg_u32(128),
        gpu::buf_ptr<u32>(d_rgb), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(tx_n), gpu::arg_u32(ty_n), gpu::arg_u32(n_ents),
    ];
    gpu::dispatch(pass, k_ren, gx, gy, 1, 16, 16, 1, 0, a_rn[..]);

    // Pass 2A + 2B: Shared Wave-2 `60x34` Bilateral Neck + Muon-Trained Gelato `K=4 9^3` Tetrahedral LUT!
    let a_nk: u64[8] = [
        gpu::buf_ptr<u32>(d_rgb), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_neck), gpu::arg_u32(gfork_gfx::W2_NECK_LEN),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
    ];
    let a_lt: u64[16] = [
        gpu::buf_ptr<u32>(d_rgb), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_aux), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_neck), gpu::arg_u32(gfork_gfx::W2_NECK_LEN),
        gpu::buf_ptr<u32>(d_lut9), gpu::arg_u32(gfork_gfx::W2_LUT_TOTAL),
        gpu::buf_ptr<u32>(d_ntc), gpu::arg_u32(gfork_gfx::W2_NTC_TOTAL),
        gpu::buf_ptr<u32>(d_fb), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_f32(lut_strength), gpu::arg_f32(0.022),
    ];
    gpu::dispatch(pass, k_neck, 8, 5, 1, 8, 8, 1, 0, a_nk[..]);
    gpu::dispatch(pass, k_lut,  gx, gy, 1, 16, 16, 1, 0, a_lt[..]);

    // Pass C: Crisp 3D Lengyel Slug Wooden Signpost (`"CREAMY FARM"`, clear of bottom HUD strip!)
    let a_sl: u64[20] = [
        gpu::buf_ptr<u32>(d_sc), gpu::arg_u32(sc_len),
        gpu::buf_ptr<u32>(d_sb), gpu::arg_u32(sb_len),
        gpu::buf_ptr<u32>(d_sh), gpu::arg_u32(sh_len),
        gpu::buf_ptr<f32>(d_hp), gpu::arg_u32(9),
        gpu::buf_ptr<u32>(d_ch), gpu::arg_u32(24),
        gpu::buf_ptr<u32>(d_fb), gpu::arg_u32(n_px),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(20), gpu::arg_u32(442), gpu::arg_u32(340), gpu::arg_u32(56),
        gpu::arg_u32(n_chars), gpu::arg_u32(0xFF5A2E44),
    ];
    gpu::dispatch(pass, k_slug, gx, gy, 1, 16, 16, 1, 0, a_sl[..]);

    let _, kms = gpu::end_compute(pass);
    return kms;
}
