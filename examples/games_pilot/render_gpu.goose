// SECTOR-09: QUAKE III ARENA-CLASS ANALYTIC PBR RAY-TRACED `#gpu::kernel` (`gpu_bundle` PTX + SPIR-V)
// Ground-up zero-voxel-artifact renderer:
//   - 100% smooth floating-point analytic Q3 cathedral/courtyard architecture (fluted columns, angled ramps,
//     beveled ashlar stone walls, steel catwalks, vaulted skylight trusses, jump pads, mirrors, CSG blast craters)
//   - Real Cook-Torrance GGX PBR + distance-band-limited bump normals + analytic sun shadow rays + 4 warm sconces
//     + real-time dynamic point lights from every flying rocket & explosion + noise-free analytic AO
//   - 2x Rotated-Grid Sub-Pixel Anti-Aliasing (RGSS) on main camera rays (zero jagged edges / shimmer!)
//   - True 3D camera-space ray-traced Q3 4-Round Rotary Rocket Launcher centered-right & aligned with every shot!
//   - Smooth articulated 3D armored gladiator bots with glowing visors, ground shadows & angled sponsor backpacks
// (`examples/games_pilot/render_gpu.goose`)
namespace render_gpu;

import std, math, gpu;
import world;
import gsim;

const SCENE_F_LEN: i64 = 384; // 1.5 KiB uniform SSBO (core + quads + bots + rockets/dirs + explosions + craters + pickups)
const CCTV_W:      i64 = 240;
const CCTV_H:      i64 = 135;

// ---- 1-Cycle Hardware GPU SFU Math Wrappers (PTX 6.0 SFU & Vulkan SPIR-V 1.3 GLSL.std.450) ----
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

@z3::opaque
pure fn f_fbm2(px: f32, pz: f32) -> f32 {
    return f_noise2(px, pz) * 0.58
         + f_noise2(px * 2.07 + 7.1, pz * 2.07 - 3.7) * 0.28
         + f_noise2(px * 4.21 - 2.3, pz * 4.21 + 5.9) * 0.14;
}

// ---- Exact Floating-Point Analytic Primitives (Zero Voxel Staircasing!) ----

// Slab ray-AABB intersection; returns entry `t > 0.02` (or `1e9` on miss).
@z3::opaque
pure fn hit_box_t(rox: f32, roy: f32, roz: f32, idx: f32, idy: f32, idz: f32,
                  x0: f32, y0: f32, z0: f32, x1: f32, y1: f32, z1: f32) -> f32 {
    let tx0 = (x0 - rox) * idx; let tx1 = (x1 - rox) * idx;
    let ty0 = (y0 - roy) * idy; let ty1 = (y1 - roy) * idy;
    let tz0 = (z0 - roz) * idz; let tz1 = (z1 - roz) * idz;
    let tmin = f_max(f_min(tx0, tx1), f_max(f_min(ty0, ty1), f_min(tz0, tz1)));
    let tmax = f_min(f_max(tx0, tx1), f_min(f_max(ty0, ty1), f_max(tz0, tz1)));
    if tmax < f_max(tmin, 0.02) { return 1.0e9; }
    return if tmin > 0.02 { tmin } else { tmax };
}

// Outward normal of an AABB at hit point `(hx, hy, hz)` — returns axis code: 0=-X,1=+X,2=-Y,3=+Y,4=-Z,5=+Z.
@z3::opaque
pure fn box_face_id(hx: f32, hy: f32, hz: f32,
                    x0: f32, y0: f32, z0: f32, x1: f32, y1: f32, z1: f32) -> i32 {
    var bd = f_abs(hx - x0); var fid: i32 = 0;
    let d1 = f_abs(hx - x1); if d1 < bd { bd = d1; fid = 1; }
    let d2 = f_abs(hy - y0); if d2 < bd { bd = d2; fid = 2; }
    let d3 = f_abs(hy - y1); if d3 < bd { bd = d3; fid = 3; }
    let d4 = f_abs(hz - z0); if d4 < bd { bd = d4; fid = 4; }
    let d5 = f_abs(hz - z1); if d5 < bd { fid = 5; }
    return fid;
}

@z3::opaque pure fn face_nx(fid: i32) -> f32 = if fid == 0 { -1.0 } else if fid == 1 { 1.0 } else { 0.0 };
@z3::opaque pure fn face_ny(fid: i32) -> f32 = if fid == 2 { -1.0 } else if fid == 3 { 1.0 } else { 0.0 };
@z3::opaque pure fn face_nz(fid: i32) -> f32 = if fid == 4 { -1.0 } else if fid == 5 { 1.0 } else { 0.0 };

// Unified axis-agnostic smooth cylinder intersector: radial offsets `(oa, ob)`, axial origin `oc`,
// ray components `(da, db, dc)`, axial bounds `[c0, c1]`, radius `rad`, near clip `tmin`.
@z3::opaque
pure fn hit_cyl_t(oa: f32, ob: f32, oc: f32, da: f32, db: f32, dc: f32,
                  c0: f32, c1: f32, rad: f32, tmin: f32) -> f32 {
    var best: f32 = 1.0e9;
    let a = da * da + db * db;
    if a > 1.0e-7 {
        let b = oa * da + ob * db;
        let c = oa * oa + ob * ob - rad * rad;
        let disc = b * b - a * c;
        if disc > 0.0 {
            let sd = f_sqrt(disc);
            let t0 = (-b - sd) / a;
            if t0 > tmin {
                let p = oc + dc * t0;
                if p >= c0 && p <= c1 { best = t0; }
            }
            if best > 1.0e8 {
                let t1 = (-b + sd) / a;
                if t1 > tmin {
                    let p = oc + dc * t1;
                    if p >= c0 && p <= c1 { best = t1; }
                }
            }
        }
    }
    if f_abs(dc) > 1.0e-5 {
        let tc0 = (c0 - oc) / dc;
        if tc0 > tmin && tc0 < best {
            let u = oa + da * tc0; let v = ob + db * tc0;
            if u * u + v * v <= rad * rad { best = tc0; }
        }
        let tc1 = (c1 - oc) / dc;
        if tc1 > tmin && tc1 < best {
            let u = oa + da * tc1; let v = ob + db * tc1;
            if u * u + v * v <= rad * rad { best = tc1; }
        }
    }
    return best;
}

// Smooth analytic sphere intersection (`t > 0.02`, or `1e9` on miss).
@z3::opaque
pure fn hit_sphere_t(rox: f32, roy: f32, roz: f32, rdx: f32, rdy: f32, rdz: f32,
                     cx: f32, cy: f32, cz: f32, r2: f32) -> f32 {
    let ox = rox - cx; let oy = roy - cy; let oz = roz - cz;
    let b = ox * rdx + oy * rdy + oz * rdz;
    let c = ox * ox + oy * oy + oz * oz - r2;
    let d = b * b - c;
    if d <= 0.0 { return 1.0e9; }
    let t = -b - f_sqrt(d);
    return if t > 0.02 { t } else { 1.0e9 };
}

// Smooth analytic inclined wedge/ramp inside `[x0..x1, y0..y1, z0..z1]`:
//   `dir=0`: rises +Z (`y(z0)=y0 -> y(z1)=y1`); `dir=1`: rises -Z; `dir=2`: rises -X; `dir=3`: rises +X.
@z3::opaque
pure fn hit_ramp_t(rox: f32, roy: f32, roz: f32, rdx: f32, rdy: f32, rdz: f32,
                   idx: f32, idy: f32, idz: f32,
                   x0: f32, y0: f32, z0: f32, x1: f32, y1: f32, z1: f32, dir: i32) -> f32 {
    let tx0 = (x0 - rox) * idx; let tx1 = (x1 - rox) * idx;
    let ty0 = (y0 - roy) * idy; let ty1 = (y1 - roy) * idy;
    let tz0 = (z0 - roz) * idz; let tz1 = (z1 - roz) * idz;
    var tmin = f_max(f_min(tx0, tx1), f_max(f_min(ty0, ty1), f_min(tz0, tz1)));
    var tmax = f_min(f_max(tx0, tx1), f_min(f_max(ty0, ty1), f_max(tz0, tz1)));
    if tmax < f_max(tmin, 0.02) { return 1.0e9; }
    // Slanted top plane: `p.y - y0 - slope * s <= 0`
    let dy_r = y1 - y0;
    var pnx: f32 = 0.0; let pny: f32 = 1.0; var pnz: f32 = 0.0; var p_off: f32 = 0.0;
    if dir == 0 {
        let sl = dy_r / (z1 - z0); pnz = -sl; p_off = roy - y0 - sl * (roz - z0);
    } else if dir == 1 {
        let sl = dy_r / (z1 - z0); pnz = sl;  p_off = roy - y0 - sl * (z1 - roz);
    } else if dir == 2 {
        let sl = dy_r / (x1 - x0); pnx = sl;  p_off = roy - y0 - sl * (x1 - rox);
    } else {
        let sl = dy_r / (x1 - x0); pnx = -sl; p_off = roy - y0 - sl * (rox - x0);
    }
    let denom = pnx * rdx + pny * rdy + pnz * rdz;
    if f_abs(denom) < 1.0e-6 {
        if p_off > 0.0 { return 1.0e9; }
    } else {
        let tp = -p_off / denom;
        if denom < 0.0 {
            if tp > tmin { tmin = tp; }
        } else {
            if tp < tmax { tmax = tp; }
        }
    }
    if tmax < f_max(tmin, 0.02) { return 1.0e9; }
    return if tmin > 0.02 { tmin } else { 1.0e9 };
}

// Smooth architectural floating Q3 centerpiece monolith + twin chrome gyroscopic rings at `(32, 16.5, 32)`.
@z3::opaque
pure fn sdf_atomic_cube(px: f32, py: f32, pz: f32, c_ang: f32, r_ang: f32) -> f32 {
    let lx = px - 32.0; let ly = py - 16.5; let lz = pz - 32.0;
    let cy = f_cos(c_ang); let sy = f_sin(c_ang);
    let rx = lx * cy - lz * sy;
    let rz = lx * sy + lz * cy;
    let ct: f32 = 0.9689; let st: f32 = 0.2474;
    let ry = ly * ct - rz * st;
    let rz2 = ly * st + rz * ct;
    let bx = f_abs(rx) - 3.0; let by = f_abs(ry) - 3.0; let bz = f_abs(rz2) - 3.0;
    let ox = f_max(bx, 0.0); let oy = f_max(by, 0.0); let oz = f_max(bz, 0.0);
    let d_cube = f_sqrt(ox * ox + oy * oy + oz * oz) + f_min(f_max(bx, f_max(by, bz)), 0.0) - 0.22;
    let slot_x = f_max(f_abs(ry) - 1.05, f_abs(rz2) - 1.05);
    let slot_z = f_max(f_abs(rx) - 1.05, f_abs(ry) - 1.05);
    let d_carved = f_max(d_cube, -f_min(slot_x, slot_z));
    let d_core = f_sqrt(lx * lx + ly * ly + lz * lz) - 2.35;
    let d_monolith = f_min(d_carved, d_core);

    let cr1 = f_cos(r_ang); let sr1 = f_sin(r_ang);
    let k1x = lx * cr1 - lz * sr1; let k1z = lx * sr1 + lz * cr1;
    let k1y = ly * 0.866 - k1z * 0.5; let k1z2 = ly * 0.5 + k1z * 0.866;
    let q1 = f_sqrt(k1x * k1x + k1z2 * k1z2) - 6.3;
    let d_ring1 = f_sqrt(q1 * q1 + k1y * k1y) - 0.30;

    let cr2 = f_cos(-r_ang * 0.72); let sr2 = f_sin(-r_ang * 0.72);
    let k2x = lx * cr2 - lz * sr2; let k2z = lx * sr2 + lz * cr2;
    let k2y = ly * 0.80 + k2x * 0.60; let k2x2 = -ly * 0.60 + k2x * 0.80;
    let q2 = f_sqrt(k2x2 * k2x2 + k2z * k2z) - 7.4;
    let d_ring2 = f_sqrt(q2 * q2 + k2y * k2y) - 0.24;

    return f_min(d_monolith, f_min(d_ring1, d_ring2));
}

// Fast analytic sun shadow ray against vaulted skylight roof, overhead steel beams, catwalks, galleries & 4 columns!
// Returns `0.0` (shadowed) or `1.0` (sunlit) — 100% noise-free architectural Quake III Arena sunlight shafts!
@z3::opaque
pure fn trace_sun_shadow(px: f32, py: f32, pz: f32, sdx: f32, sdy: f32, sdz: f32) -> f32 {
    let idx = 1.0 / sdx; let idy = 1.0 / sdy; let idz = 1.0 / sdz;
    // 1. Skylight perimeter roof overhangs (`y=30..32`, opening is `x in [10..54], z in [10..54]`)
    if py < 30.0 {
        let t_roof = (30.0 - py) * idy;
        if t_roof > 0.05 {
            let rx = px + sdx * t_roof; let rz = pz + sdz * t_roof;
            if rx < 10.0 || rx > 54.0 || rz < 10.0 || rz > 54.0 { return 0.0; }
            if (rx >= 22.0 && rx <= 24.0) || (rx >= 40.0 && rx <= 42.0) { return 0.0; }
        }
    }
    // 2. Upper catwalks (`y=13..14`)
    if py < 13.95 {
        if hit_box_t(px, py, pz, idx, idy, idz, 16.0, 13.0, 18.0, 22.0, 14.0, 46.0) < 60.0 { return 0.0; }
        if hit_box_t(px, py, pz, idx, idy, idz, 42.0, 13.0, 18.0, 48.0, 14.0, 46.0) < 60.0 { return 0.0; }
        if hit_box_t(px, py, pz, idx, idy, idz, 22.0, 13.0, 18.0, 42.0, 14.0, 22.0) < 60.0 { return 0.0; }
        if hit_box_t(px, py, pz, idx, idy, idz, 22.0, 13.0, 42.0, 42.0, 14.0, 46.0) < 60.0 { return 0.0; }
    }
    // 3. Mid-tier galleries (`y=6..7`)
    if py < 6.95 {
        if hit_box_t(px, py, pz, idx, idy, idz, 1.0, 6.0, 1.0, 63.0, 7.0, 10.0) < 40.0 { return 0.0; }
        if hit_box_t(px, py, pz, idx, idy, idz, 1.0, 6.0, 54.0, 63.0, 7.0, 63.0) < 40.0 { return 0.0; }
        if hit_box_t(px, py, pz, idx, idy, idz, 1.0, 6.0, 10.0, 10.0, 7.0, 54.0) < 40.0 { return 0.0; }
        if hit_box_t(px, py, pz, idx, idy, idz, 54.0, 6.0, 10.0, 63.0, 7.0, 54.0) < 40.0 { return 0.0; }
    }
    // 4. 4 Monumental fluted columns (`y=1..13`, `r=1.48`)
    if py < 13.0 {
        if hit_cyl_t(px - 21.5, pz - 21.5, py, sdx, sdz, sdy, 1.0, 13.0, 1.48, 0.02) < 55.0 { return 0.0; }
        if hit_cyl_t(px - 42.5, pz - 21.5, py, sdx, sdz, sdy, 1.0, 13.0, 1.48, 0.02) < 55.0 { return 0.0; }
        if hit_cyl_t(px - 21.5, pz - 42.5, py, sdx, sdz, sdy, 1.0, 13.0, 1.48, 0.02) < 55.0 { return 0.0; }
        if hit_cyl_t(px - 42.5, pz - 42.5, py, sdx, sdz, sdy, 1.0, 13.0, 1.48, 0.02) < 55.0 { return 0.0; }
    }
    return 1.0;
}

// Cook-Torrance GGX specular lobe scalar (`D * G / 4` approx, energy-conserving & artifact-free!)
@z3::opaque
pure fn ggx_spec(nx: f32, ny: f32, nz: f32, vx: f32, vy: f32, vz: f32,
                 lx: f32, ly: f32, lz: f32, rough: f32) -> f32 {
    let hx0 = vx + lx; let hy0 = vy + ly; let hz0 = vz + lz;
    let ih = f_rsqrt(hx0 * hx0 + hy0 * hy0 + hz0 * hz0);
    let ndh = f_max(0.0, nx * hx0 * ih + ny * hy0 * ih + nz * hz0 * ih);
    let ndl = f_max(0.0, nx * lx + ny * ly + nz * lz);
    let ndv = f_max(0.05, nx * vx + ny * vy + nz * vz);
    let a = f_max(0.08, rough * rough);
    let a2 = a * a;
    let denom = ndh * ndh * (a2 - 1.0) + 1.0;
    let d_term = a2 / (3.14159 * denom * denom + 1.0e-5);
    let vis = 0.25 / f_max(0.12, ndl * ndv + 0.18);
    return f_min(6.0, d_term * vis * ndl);
}

// Narkowicz ACES Filmic Tonemap + Fast sRGB OETF + Subtle Cinema Vignette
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
        let vx = (u_scr - 0.5) * 1.55;
        let vy = (v_scr - 0.5) * 1.10;
        let vig = 1.0 - f_clamp((vx * vx + vy * vy) * 0.24, 0.0, 0.22);
        r *= vig * 1.06; g *= vig * 1.06; b *= vig * 1.06;
    }
    let tr = lin_to_srgb(aces_film(r));
    let tg = lin_to_srgb(aces_film(g));
    let tb = lin_to_srgb(aces_film(b));
    let ir: u32 = (tr * 255.0) as! u32;
    let ig: u32 = (tg * 255.0) as! u32;
    let ib: u32 = (tb * 255.0) as! u32;
    return 0xFF000000 | (ir << 16) | (ig << 8) | ib;
}

// Noise-free smooth analytic ambient occlusion for Q3 cathedral geometry (zero stipple/flicker!)
@z3::opaque
pure fn arena_analytic_ao(px: f32, py: f32, pz: f32, ny: f32) -> f32 {
    var ao: f32 = 1.0;
    // Floor-wall & ceiling corner crease darkening
    let dw = f_min(f_min(px - 1.0, 63.0 - px), f_min(pz - 1.0, 63.0 - pz));
    let df = f_max(0.0, py - 1.0);
    if df < 2.2 {
        ao *= 0.72 + 0.28 * f_clamp(dw / 2.6, 0.0, 1.0);
    }
    if dw < 1.8 && f_abs(ny) > 0.5 {
        ao *= 0.76 + 0.24 * f_clamp(dw / 1.8, 0.0, 1.0);
    }
    // Under mid-gallery balcony overhang (`y < 6.2` near outer 10m walls)
    if py < 6.2 && dw < 10.5 {
        let under = f_clamp((10.5 - dw) / 4.0, 0.0, 1.0) * f_clamp((6.2 - py) / 2.2, 0.0, 1.0);
        ao *= 1.0 - under * 0.34;
    }
    // Under upper catwalk bridges (`y < 13.0`)
    if py < 13.2 && px > 15.5 && px < 48.5 && pz > 17.5 && pz < 46.5 {
        let on_cw = (px < 22.5 || px > 41.5 || pz < 22.5 || pz > 41.5);
        if on_cw {
            let h_u = f_clamp((13.2 - py) / 5.0, 0.0, 1.0);
            ao *= 1.0 - (1.0 - h_u) * 0.24;
        }
    }
    // Smooth contact darkening around the 4 fluted column pedestals on floor
    if df < 1.6 {
        let c0 = f_sqrt((px - 21.5) * (px - 21.5) + (pz - 21.5) * (pz - 21.5));
        let c1 = f_sqrt((px - 42.5) * (px - 42.5) + (pz - 21.5) * (pz - 21.5));
        let c2 = f_sqrt((px - 21.5) * (px - 21.5) + (pz - 42.5) * (pz - 42.5));
        let c3 = f_sqrt((px - 42.5) * (px - 42.5) + (pz - 42.5) * (pz - 42.5));
        let cm = f_min(f_min(c0, c1), f_min(c2, c3));
        if cm < 3.4 {
            ao *= 0.62 + 0.38 * f_clamp((cm - 1.55) / 1.85, 0.0, 1.0);
        }
    }
    // Subtle directional upward sky bias so downward-facing ceilings read darker than sunlit floors
    ao *= 0.84 + 0.16 * (0.5 + 0.5 * ny);
    return f_clamp(ao, 0.28, 1.0);
}

// ============================================================================
// Portable Dual-Pass `#gpu::kernel` (`gpu_bundle` -> CUDA PTX 6.0 + Vulkan SPIR-V 1.3!)
// ============================================================================
// todo: @clean `macro_grid`/`bricks` kept for 5-binary caller ABI compatibility while analytic PBR geometry runs.
#gpu::kernel(16, 16, 1, 32768, true)
fn k_render_arena(w: u32, h: u32,
                  macro_grid: const u32[:], bricks: const u32[:],
                  scene_f: const f32[:], cctv_in: const u32[:],
                  fb_out: distinct u32[:], gbuf_out: distinct u32[:]) {
    let x = gpu::gid_x();
    let y = gpu::gid_y();
    if x >= w || y >= h { return; }
    let pidx = y * w + x;
    if scene_f.len < 384 || macro_grid.len < 2048 || bricks.len < 16384 { return; }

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
    let n_wcraters: i32 = f_clamp(scene_f[319], 0.0, 8.0) as! i32;

    // Warm Golden Q3 Skylight Sun Direction (`normalize(0.42, 0.72, -0.55)`)
    let sun_dx: f32 = 0.4211; let sun_dy: f32 = 0.7219; let sun_dz: f32 = -0.5514;

    let wf = w as f32; let hf = h as f32;
    let aspect = wf / f_max(1.0, hf);
    let u_scr = (x + 0.5) / f_max(1.0, wf);
    let v_scr = (y + 0.5) / f_max(1.0, hf);

    // 2x Rotated-Grid Sub-Pixel Anti-Aliasing (RGSS) on main camera -> silky-smooth silhouettes, zero jagged edges!
    let n_aa: i32 = if is_cctv { 1 } else { 2 };
    var out_r: f32 = 0.0; var out_g: f32 = 0.0; var out_b: f32 = 0.0;
    var primary_surf: u32 = 0;
    var primary_fg: u32 = 0;
    var primary_u: f32 = 0.0;
    var primary_v: f32 = 0.0;
    var primary_t: f32 = 85.0;

    for aa in 0..n_aa {
        let jx: f32 = if n_aa == 1 { 0.0 } else if aa == 0 { -0.22 } else { 0.22 };
        let jy: f32 = if n_aa == 1 { 0.0 } else if aa == 0 { -0.32 } else { 0.32 };
        let us = (x + 0.5 + jx) / f_max(1.0, wf);
        let vs = (y + 0.5 + jy) / f_max(1.0, hf);
        let ndc_x = (us * 2.0 - 1.0) * aspect * fov_s;
        let ndc_y = (1.0 - vs * 2.0) * fov_s;

        var rox = cam_x; var roy = cam_y; var roz = cam_z;
        var rdx = fwd_x + rgt_x * ndc_x + up_x * ndc_y;
        var rdy = fwd_y + rgt_y * ndc_x + up_y * ndc_y;
        var rdz = fwd_z + rgt_z * ndc_x + up_z * ndc_y;
        let irlen = f_rsqrt(rdx * rdx + rdy * rdy + rdz * rdz);
        rdx *= irlen; rdy *= irlen; rdz *= irlen;

        var acc_r: f32 = 0.0; var acc_g: f32 = 0.0; var acc_b: f32 = 0.0;
        var thru: f32 = 1.0;
        var from_mirror: i32 = 0;
        var s_surf: u32 = 0; var s_fg: u32 = 0;
        var s_u: f32 = 0.0;  var s_v: f32 = 0.0; var s_t: f32 = 85.0;

        let max_bounces: i32 = if is_cctv { 1 } else { 2 };
        for bounce in 0..max_bounces {
            let idx: f32 = if f_abs(rdx) > 1.0e-5 { 1.0 / rdx } else if rdx >= 0.0 { 1.0e5 } else { -1.0e5 };
            let idy: f32 = if f_abs(rdy) > 1.0e-5 { 1.0 / rdy } else if rdy >= 0.0 { 1.0e5 } else { -1.0e5 };
            let idz: f32 = if f_abs(rdz) > 1.0e-5 { 1.0 / rdz } else if rdz >= 0.0 { 1.0e5 } else { -1.0e5 };

            var best_t: f32 = 92.0;
            // hit_kind: 0=sky, 1=arch_box/floor/ramp, 2=fluted_col, 3=quad_ad, 4=bot_body, 5=bot_back_ad,
            //           6=rocket, 7=frame/rebar/char, 8=centerpiece, 9=mirror, 10=pickup, 11=sconce_glow
            var hit_kind: i32 = 0;
            var hit_mat: u32 = 1; // 1=stone_wall, 2=floor, 3=bronze, 4=catwalk_steel, 5=col_stone, 6=crate, 7=jumppad, 8=ramp, 9=crater_char
            var hit_nx: f32 = 0.0; var hit_ny: f32 = 1.0; var hit_nz: f32 = 0.0;
            var hit_u: f32 = 0.0;  var hit_v: f32 = 0.0;
            var hit_id: u32 = 0;
            var hit_extra: f32 = 0.0;

            // ---- 1. Main Arena Floor (`y = 1.0`) & Outer Stone Walls (`x=1,63; z=1,63; y=1..30`) ----
            if rdy < -1.0e-5 {
                let tf = (1.0 - roy) * idy;
                if tf > 0.02 && tf < best_t {
                    let fx = rox + rdx * tf; let fz = roz + rdz * tf;
                    if fx >= 1.0 && fx <= 63.0 && fz >= 1.0 && fz <= 63.0 {
                        best_t = tf; hit_kind = 1; hit_mat = 2;
                        hit_nx = 0.0; hit_ny = 1.0; hit_nz = 0.0;
                    }
                }
            }
            // Outer stone walls (X=1, X=63, Z=1, Z=63)
            if rdx < -1.0e-5 {
                let tw = (1.0 - rox) * idx;
                if tw > 0.02 && tw < best_t {
                    let wy = roy + rdy * tw; let wz = roz + rdz * tw;
                    if wy >= 1.0 && wy <= 30.0 && wz >= 1.0 && wz <= 63.0 {
                        best_t = tw; hit_kind = 1; hit_mat = 1; hit_nx = 1.0; hit_ny = 0.0; hit_nz = 0.0;
                    }
                }
            } else if rdx > 1.0e-5 {
                let tw = (63.0 - rox) * idx;
                if tw > 0.02 && tw < best_t {
                    let wy = roy + rdy * tw; let wz = roz + rdz * tw;
                    if wy >= 1.0 && wy <= 30.0 && wz >= 1.0 && wz <= 63.0 {
                        best_t = tw; hit_kind = 1; hit_mat = 1; hit_nx = -1.0; hit_ny = 0.0; hit_nz = 0.0;
                    }
                }
            }
            if rdz < -1.0e-5 {
                let tw = (1.0 - roz) * idz;
                if tw > 0.02 && tw < best_t {
                    let wx = rox + rdx * tw; let wy = roy + rdy * tw;
                    if wy >= 1.0 && wy <= 30.0 && wx >= 1.0 && wx <= 63.0 {
                        best_t = tw; hit_kind = 1; hit_mat = 1; hit_nx = 0.0; hit_ny = 0.0; hit_nz = 1.0;
                    }
                }
            } else if rdz > 1.0e-5 {
                let tw = (63.0 - roz) * idz;
                if tw > 0.02 && tw < best_t {
                    let wx = rox + rdx * tw; let wy = roy + rdy * tw;
                    if wy >= 1.0 && wy <= 30.0 && wx >= 1.0 && wx <= 63.0 {
                        best_t = tw; hit_kind = 1; hit_mat = 1; hit_nx = 0.0; hit_ny = 0.0; hit_nz = -1.0;
                    }
                }
            }

            // ---- 2. Architectural Boxes with Fast Y-Band Culling (skips unreachable roof/catwalk/floor boxes!) ----
            for bi in 0..26 {
                if bi >= 1 && bi <= 6 && roy < 28.0 && rdy <= 0.02 { continue; }
                if bi >= 13 && bi <= 16 && ((roy > 14.2 && rdy >= 0.0) || (roy < 12.8 && rdy <= 0.0)) { continue; }
                if (bi == 0 || (bi >= 17 && bi <= 24)) && roy > 3.2 && rdy >= 0.0 { continue; }
                var x0: f32 = 0.0; var y0: f32 = 0.0; var z0: f32 = 0.0;
                var x1: f32 = 0.0; var y1: f32 = 0.0; var z1: f32 = 0.0;
                var bm: u32 = 1;
                if bi == 0 {
                    // Central combat dais (stepped pedestal)
                    x0 = 29.0; y0 = 1.0; z0 = 29.0; x1 = 35.0; y1 = 2.0; z1 = 35.0; bm = 3;
                } else if bi == 1 {
                    // Skylight roof N/S/W/E overhangs (`y=30..32`)
                    x0 = 0.0; y0 = 30.0; z0 = 0.0; x1 = 64.0; y1 = 32.0; z1 = 10.0; bm = 1;
                } else if bi == 2 {
                    x0 = 0.0; y0 = 30.0; z0 = 54.0; x1 = 64.0; y1 = 32.0; z1 = 64.0; bm = 1;
                } else if bi == 3 {
                    x0 = 0.0; y0 = 30.0; z0 = 10.0; x1 = 10.0; y1 = 32.0; z1 = 54.0; bm = 1;
                } else if bi == 4 {
                    x0 = 54.0; y0 = 30.0; z0 = 10.0; x1 = 64.0; y1 = 32.0; z1 = 54.0; bm = 1;
                } else if bi == 5 {
                    // Twin sculpted overhead steel skylight trusses
                    x0 = 22.0; y0 = 30.0; z0 = 10.0; x1 = 24.0; y1 = 31.2; z1 = 54.0; bm = 3;
                } else if bi == 6 {
                    x0 = 40.0; y0 = 30.0; z0 = 10.0; x1 = 42.0; y1 = 31.2; z1 = 54.0; bm = 3;
                } else if bi == 7 {
                    // Mid-tier stone galleries (`y=6..7`)
                    x0 = 1.0; y0 = 6.0; z0 = 1.0; x1 = 63.0; y1 = 7.0; z1 = 10.0; bm = 1;
                } else if bi == 8 {
                    x0 = 1.0; y0 = 6.0; z0 = 54.0; x1 = 63.0; y1 = 7.0; z1 = 63.0; bm = 1;
                } else if bi == 9 {
                    x0 = 1.0; y0 = 6.0; z0 = 10.0; x1 = 10.0; y1 = 7.0; z1 = 54.0; bm = 1;
                } else if bi == 10 {
                    x0 = 54.0; y0 = 6.0; z0 = 10.0; x1 = 63.0; y1 = 7.0; z1 = 54.0; bm = 1;
                } else if bi == 11 {
                    // Bronze gallery fascia trims
                    x0 = 10.0; y0 = 6.0; z0 = 10.0; x1 = 54.0; y1 = 7.0; z1 = 10.6; bm = 3;
                } else if bi == 12 {
                    x0 = 10.0; y0 = 6.0; z0 = 53.4; x1 = 54.0; y1 = 7.0; z1 = 54.0; bm = 3;
                } else if bi == 13 {
                    // Upper steel catwalks (`y=13..14`)
                    x0 = 16.0; y0 = 13.0; z0 = 18.0; x1 = 22.0; y1 = 14.0; z1 = 46.0; bm = 4;
                } else if bi == 14 {
                    x0 = 42.0; y0 = 13.0; z0 = 18.0; x1 = 48.0; y1 = 14.0; z1 = 46.0; bm = 4;
                } else if bi == 15 {
                    x0 = 22.0; y0 = 13.0; z0 = 18.0; x1 = 42.0; y1 = 14.0; z1 = 22.0; bm = 4;
                } else if bi == 16 {
                    x0 = 22.0; y0 = 13.0; z0 = 42.0; x1 = 42.0; y1 = 14.0; z1 = 46.0; bm = 4;
                } else if bi == 17 {
                    // 4 Q3 Jump Pad housings (`y=1.0..1.28`)
                    x0 = 12.0; y0 = 1.0; z0 = 12.0; x1 = 15.0; y1 = 1.28; z1 = 15.0; bm = 7;
                } else if bi == 18 {
                    x0 = 49.0; y0 = 1.0; z0 = 12.0; x1 = 52.0; y1 = 1.28; z1 = 15.0; bm = 7;
                } else if bi == 19 {
                    x0 = 12.0; y0 = 1.0; z0 = 49.0; x1 = 15.0; y1 = 1.28; z1 = 52.0; bm = 7;
                } else if bi == 20 {
                    x0 = 49.0; y0 = 1.0; z0 = 49.0; x1 = 52.0; y1 = 1.28; z1 = 52.0; bm = 7;
                } else if bi == 21 {
                    // 4 Armored tactical crates (CSG crater-destructible!)
                    x0 = 26.0; y0 = 1.0; z0 = 14.0; x1 = 29.0; y1 = 3.0; z1 = 17.0; bm = 6;
                } else if bi == 22 {
                    x0 = 35.0; y0 = 1.0; z0 = 47.0; x1 = 38.0; y1 = 3.0; z1 = 50.0; bm = 6;
                } else if bi == 23 {
                    x0 = 14.0; y0 = 1.0; z0 = 31.0; x1 = 17.0; y1 = 3.0; z1 = 34.0; bm = 6;
                } else if bi == 24 {
                    x0 = 47.0; y0 = 1.0; z0 = 30.0; x1 = 50.0; y1 = 3.0; z1 = 33.0; bm = 6;
                } else {
                    // East destructible cover pillar base plinth
                    x0 = 55.0; y0 = 7.0; z0 = 17.0; x1 = 57.0; y1 = 7.7; z1 = 19.0; bm = 3;
                }
                let tb = hit_box_t(rox, roy, roz, idx, idy, idz, x0, y0, z0, x1, y1, z1);
                if tb < best_t {
                    let hx = rox + rdx * tb; let hy = roy + rdy * tb; let hz = roz + rdz * tb;
                    var carved_out = false;
                    // Live CSG crater subtraction on destructible crates!
                    if bm == 6 && n_wcraters > 0 {
                        for ci in 0..8 {
                            if ci >= n_wcraters { break; }
                            let cb: i32 = 350 + (ci as! i32) * 4;
                            let cr = scene_f[cb + 3];
                            if cr <= 0.1 { continue; }
                            let dx = hx - scene_f[cb + 0]; let dy = hy - scene_f[cb + 1]; let dz = hz - scene_f[cb + 2];
                            if dx * dx + dy * dy + dz * dz < cr * cr { carved_out = true; break; }
                        }
                    }
                    if !carved_out {
                        best_t = tb; hit_kind = 1; hit_mat = bm;
                        let fid = box_face_id(hx, hy, hz, x0, y0, z0, x1, y1, z1);
                        hit_nx = face_nx(fid); hit_ny = face_ny(fid); hit_nz = face_nz(fid);
                    }
                }
            }

            // ---- 3. Four Smooth Analytic Inclined Ramps (ZERO Voxel Staircases!) ----
            for ri in 0..4 {
                var x0: f32 = 0.0; var z0: f32 = 0.0; var x1: f32 = 0.0; var z1: f32 = 0.0;
                var rdir: i32 = 0;
                if ri == 0 { x0 = 14.0; z0 = 46.0; x1 = 19.0; z1 = 52.0; rdir = 0; }
                else if ri == 1 { x0 = 45.0; z0 = 12.0; x1 = 50.0; z1 = 18.0; rdir = 1; }
                else if ri == 2 { x0 = 10.0; z0 = 18.0; x1 = 16.0; z1 = 23.0; rdir = 2; }
                else { x0 = 48.0; z0 = 41.0; x1 = 54.0; z1 = 46.0; rdir = 3; }
                let tr = hit_ramp_t(rox, roy, roz, rdx, rdy, rdz, idx, idy, idz, x0, 1.0, z0, x1, 7.0, z1, rdir);
                if tr < best_t {
                    best_t = tr; hit_kind = 1; hit_mat = 8;
                    let hx = rox + rdx * tr; let hy = roy + rdy * tr; let hz = roz + rdz * tr;
                    let on_side = f_abs(hx - x0) < 0.04 || f_abs(hx - x1) < 0.04 || f_abs(hz - z0) < 0.04 || f_abs(hz - z1) < 0.04;
                    if on_side && hy < 6.95 {
                        let fid = box_face_id(hx, hy, hz, x0, 1.0, z0, x1, 7.0, z1);
                        hit_nx = face_nx(fid); hit_ny = face_ny(fid); hit_nz = face_nz(fid);
                    } else {
                        // Exact outward normal of 45-deg smooth ramp slope (`normalize(slope, 1, 0)`)
                        hit_ny = 0.7071;
                        hit_nx = if rdir == 2 { 0.7071 } else if rdir == 3 { -0.7071 } else { 0.0 };
                        hit_nz = if rdir == 0 { -0.7071 } else if rdir == 1 { 0.7071 } else { 0.0 };
                    }
                }
            }

            // ---- 4. Perimeter Stone Pilasters & Sconces (O(1) Analytical Nearest-Pilaster Test per Wall!) ----
            for side in 0..4 {
                var wall_t: f32 = 1.0e9;
                if side == 0 && rdz < -1.0e-5 { wall_t = (1.5 - roz) * idz; }
                else if side == 1 && rdz > 1.0e-5 { wall_t = (62.5 - roz) * idz; }
                else if side == 2 && rdx < -1.0e-5 { wall_t = (1.5 - rox) * idx; }
                else if side == 3 && rdx > 1.0e-5 { wall_t = (62.5 - rox) * idx; }
                if wall_t <= 0.02 || wall_t >= best_t + 2.0 { continue; }
                let coord = if side < 2 { rox + rdx * wall_t } else { roz + rdz * wall_t };
                let pi_near: i32 = f_clamp(f_floor((coord - 2.9) / 12.0), 0.0, 4.0) as! i32;
                let rb: f32 = 8.0 + pi_near * 12.0;
                var px0: f32 = 0.0; var pz0: f32 = 0.0; var px1: f32 = 0.0; var pz1: f32 = 0.0;
                var sx: f32 = 0.0; var sz: f32 = 0.0;
                if side == 0 { px0 = rb; pz0 = 1.0; px1 = rb + 1.8; pz1 = 2.0; sx = rb + 0.9; sz = 2.15; }
                else if side == 1 { px0 = rb; pz0 = 62.0; px1 = rb + 1.8; pz1 = 63.0; sx = rb + 0.9; sz = 61.85; }
                else if side == 2 { px0 = 1.0; pz0 = rb; px1 = 2.0; pz1 = rb + 1.8; sx = 2.15; sz = rb + 0.9; }
                else { px0 = 62.0; pz0 = rb; px1 = 63.0; pz1 = rb + 1.8; sx = 61.85; sz = rb + 0.9; }
                let tp = hit_box_t(rox, roy, roz, idx, idy, idz, px0, 1.0, pz0, px1, 29.0, pz1);
                if tp < best_t {
                    best_t = tp; hit_kind = 1; hit_mat = 3;
                    let hx = rox + rdx * tp; let hy = roy + rdy * tp; let hz = roz + rdz * tp;
                    let fid = box_face_id(hx, hy, hz, px0, 1.0, pz0, px1, 29.0, pz1);
                    hit_nx = face_nx(fid); hit_ny = face_ny(fid); hit_nz = face_nz(fid);
                }
                if pi_near == 1 || pi_near == 3 {
                    let ts = hit_box_t(rox, roy, roz, idx, idy, idz, sx - 0.30, 8.8, sz - 0.30, sx + 0.30, 10.1, sz + 0.30);
                    if ts < best_t {
                        best_t = ts; hit_kind = 11; hit_mat = 3;
                        hit_nx = 0.0; hit_ny = 1.0; hit_nz = 0.0;
                    }
                }
            }

            // ---- 5. Five Monumental Fluted Stone Columns (Smooth Cylinders + Pedestals + Bronze Rings + CSG Craters!) ----
            for ci in 0..5 {
                let cx: f32 = if ci == 0 || ci == 2 { 21.5 } else if ci == 1 || ci == 3 { 42.5 } else { 56.0 };
                let cz: f32 = if ci == 0 || ci == 1 { 21.5 } else if ci == 2 || ci == 3 { 42.5 } else { 18.0 };
                let cy0: f32 = if ci < 4 { 1.0 } else { 7.0 };
                let cy1: f32 = 13.0;
                let crad: f32 = if ci < 4 { 1.44 } else { 0.95 };
                // Square stone pedestal & capital matching exact 3.0m collision bounds (`cx +/- 1.50`)
                if ci < 4 {
                    let t_ped = hit_box_t(rox, roy, roz, idx, idy, idz, cx - 1.50, 1.0, cz - 1.50, cx + 1.50, 2.0, cz + 1.50);
                    if t_ped < best_t {
                        best_t = t_ped; hit_kind = 1; hit_mat = 1;
                        let hx = rox + rdx * t_ped; let hy = roy + rdy * t_ped; let hz = roz + rdz * t_ped;
                        let fid = box_face_id(hx, hy, hz, cx - 1.50, 1.0, cz - 1.50, cx + 1.50, 2.0, cz + 1.50);
                        hit_nx = face_nx(fid); hit_ny = face_ny(fid); hit_nz = face_nz(fid);
                    }
                    let t_cap = hit_box_t(rox, roy, roz, idx, idy, idz, cx - 1.50, 12.2, cz - 1.50, cx + 1.50, 13.0, cz + 1.50);
                    if t_cap < best_t {
                        best_t = t_cap; hit_kind = 1; hit_mat = 3;
                        let hx = rox + rdx * t_cap; let hy = roy + rdy * t_cap; let hz = roz + rdz * t_cap;
                        let fid = box_face_id(hx, hy, hz, cx - 1.50, 12.2, cz - 1.50, cx + 1.50, 13.0, cz + 1.50);
                        hit_nx = face_nx(fid); hit_ny = face_ny(fid); hit_nz = face_nz(fid);
                    }
                }
                let tc = hit_cyl_t(rox - cx, roz - cz, roy, rdx, rdz, rdy, cy0, cy1, crad, 0.02);
                if tc < best_t {
                    let hx = rox + rdx * tc; let hy = roy + rdy * tc; let hz = roz + rdz * tc;
                    // Live CSG Spherical Blast Crater carving right into the smooth fluted stone column!
                    var cr_hit: i32 = -1;
                    if n_wcraters > 0 {
                        for wi in 0..8 {
                            if wi >= n_wcraters { break; }
                            let wb: i32 = 350 + (wi as! i32) * 4;
                            let wr = scene_f[wb + 3];
                            if wr <= 0.1 { continue; }
                            let dx = hx - scene_f[wb + 0]; let dy = hy - scene_f[wb + 1]; let dz = hz - scene_f[wb + 2];
                            if dx * dx + dy * dy + dz * dz < wr * wr { cr_hit = wi as! i32; break; }
                        }
                    }
                    if cr_hit < 0 {
                        best_t = tc; hit_kind = 2; hit_mat = 5;
                        if f_abs(hy - cy1) < 0.02 {
                            hit_nx = 0.0; hit_ny = 1.0; hit_nz = 0.0;
                        } else if f_abs(hy - cy0) < 0.02 {
                            hit_nx = 0.0; hit_ny = -1.0; hit_nz = 0.0;
                        } else {
                            let rx = hx - cx; let rz = hz - cz;
                            let ir = f_rsqrt(rx * rx + rz * rz);
                            hit_nx = rx * ir; hit_ny = 0.0; hit_nz = rz * ir;
                        }
                        hit_u = cx; hit_v = cz;
                    } else if cr_hit < 8 {
                        // Compute back wall of spherical blast crater inside the column (charred jagged stone cavity!)
                        let wb: i32 = 350 + cr_hit * 4;
                        let wx = scene_f[wb + 0]; let wy = scene_f[wb + 1]; let wz = scene_f[wb + 2]; let wr = scene_f[wb + 3];
                        let ox = rox - wx; let oy = roy - wy; let oz = roz - wz;
                        let b = ox * rdx + oy * rdy + oz * rdz;
                        let c = ox * ox + oy * oy + oz * oz - wr * wr;
                        let disc = b * b - c;
                        if disc > 0.0 {
                            let t_back = -b + f_sqrt(disc);
                            if t_back > tc && t_back < best_t {
                                let bx = rox + rdx * t_back; let by = roy + rdy * t_back; let bz = roz + rdz * t_back;
                                let dcx = bx - cx; let dcz = bz - cz;
                                if by >= cy0 && by <= cy1 && (dcx * dcx + dcz * dcz) <= crad * crad {
                                    best_t = t_back; hit_kind = 1; hit_mat = 9;
                                    let nx0 = wx - bx; let ny0 = wy - by; let nz0 = wz - bz;
                                    let in0 = f_rsqrt(nx0 * nx0 + ny0 * ny0 + nz0 * nz0);
                                    hit_nx = nx0 * in0; hit_ny = ny0 * in0; hit_nz = nz0 * in0;
                                }
                            }
                        }
                    }
                }
            }

            // ---- 6. Two Framed Planar Chrome Mirrors (`x=2.3` West & `x=61.7` East, `y=7..14`, `z=24..40`) ----
            for mi in 0..2 {
                let mx: f32 = if mi == 0 { 2.35 } else { 61.65 };
                let mnx: f32 = if mi == 0 { 1.0 } else { -1.0 };
                let denom = rdx * mnx;
                if denom < -1.0e-5 {
                    let tm = (mx - rox) / rdx;
                    if tm > 0.05 && tm < best_t {
                        let my = roy + rdy * tm; let mz = roz + rdz * tm;
                        if my >= 6.7 && my <= 14.35 && mz >= 23.65 && mz <= 40.35 {
                            let in_glass = my >= 7.05 && my <= 13.95 && mz >= 24.05 && mz <= 39.95;
                            best_t = tm;
                            hit_kind = if in_glass { 9 } else { 1 };
                            hit_mat = 3;
                            hit_nx = mnx; hit_ny = 0.0; hit_nz = 0.0;
                        }
                    }
                }
            }

            // ---- 7. Central Floating Q3 Monolith + Twin Chrome Gyroscopic Rings `(32, 16.5, 32)` ----
            {
                let ocx = rox - 32.0; let ocy = roy - 16.5; let ocz = roz - 32.0;
                let bb = ocx * rdx + ocy * rdy + ocz * rdz;
                let cc = ocx * ocx + ocy * ocy + ocz * ocz - 115.0;
                let dd = bb * bb - cc;
                if dd > 0.0 {
                    let sdd = f_sqrt(dd);
                    var ts = f_max(0.1, -bb - sdd);
                    let te = f_min(best_t, -bb + sdd);
                    if ts < te {
                        for _ in 0..36 {
                            let d = sdf_atomic_cube(rox + rdx * ts, roy + rdy * ts, roz + rdz * ts, c_ang, r_ang);
                            if d < 0.015 {
                                best_t = ts; hit_kind = 8;
                                let px = rox + rdx * ts; let py = roy + rdy * ts; let pz = roz + rdz * ts;
                                let eps: f32 = 0.025;
                                let gx = sdf_atomic_cube(px + eps, py, pz, c_ang, r_ang) - sdf_atomic_cube(px - eps, py, pz, c_ang, r_ang);
                                let gy = sdf_atomic_cube(px, py + eps, pz, c_ang, r_ang) - sdf_atomic_cube(px, py - eps, pz, c_ang, r_ang);
                                let gz = sdf_atomic_cube(px, py, pz + eps, c_ang, r_ang) - sdf_atomic_cube(px, py, pz - eps, c_ang, r_ang);
                                let ig = f_rsqrt(gx * gx + gy * gy + gz * gz);
                                hit_nx = gx * ig; hit_ny = gy * ig; hit_nz = gz * ig;
                                let rad2 = (px - 32.0) * (px - 32.0) + (py - 16.5) * (py - 16.5) + (pz - 32.0) * (pz - 32.0);
                                hit_extra = if rad2 < 7.2 { 1.0 } else if rad2 > 28.0 { 2.0 } else { 0.0 };
                                break;
                            }
                            ts += d;
                            if ts >= te { break; }
                        }
                    }
                }
            }

            // ---- 8. Five Framed Architectural Ad Billboards & Live CCTV Jumbotron + BannerCraters ----
            for qi in 0..5 {
                let b: i32 = 24 + (qi as! i32) * 14;
                let qcx = scene_f[b + 0]; let qcy = scene_f[b + 1]; let qcz = scene_f[b + 2];
                let qux = scene_f[b + 3]; let quy = scene_f[b + 4]; let quz = scene_f[b + 5];
                let qvx = scene_f[b + 6]; let qvy = scene_f[b + 7]; let qvz = scene_f[b + 8];
                let qnx = scene_f[b + 9]; let qny = scene_f[b + 10]; let qnz = scene_f[b + 11];
                let hw  = scene_f[b + 12]; let hh  = scene_f[b + 13];
                let denom = rdx * qnx + rdy * qny + rdz * qnz;
                if denom < -1.0e-5 {
                    let tq = ((qcx - rox) * qnx + (qcy - roy) * qny + (qcz - roz) * qnz) / denom;
                    if tq > 0.05 && tq < best_t {
                        let px = rox + rdx * tq - qcx;
                        let py = roy + rdy * tq - qcy;
                        let pz = roz + rdz * tq - qcz;
                        let lu = px * qux + py * quy + pz * quz;
                        let lv = px * qvx + py * qvy + pz * qvz;
                        let bdr: f32 = 0.36;
                        if f_abs(lu) <= hw + bdr && f_abs(lv) <= hh + bdr {
                            if f_abs(lu) > hw || f_abs(lv) > hh {
                                best_t = tq; hit_kind = 7; hit_mat = 3;
                                hit_nx = qnx; hit_ny = qny; hit_nz = qnz; hit_extra = 0.0;
                            } else {
                                // Check BannerCraters for 3D blasted rebar holes
                                var hole_type: i32 = 0; var hole_ember: f32 = 0.0;
                                if qi < 4 && n_bcraters > 0.5 {
                                    for ci in 0..8 {
                                        let cqid = scene_f[200 + ci * 6 + 0];
                                        if cqid >= -0.5 && f_abs(cqid - qi) < 0.25 {
                                            let du = lu - scene_f[200 + ci * 6 + 1]; let dv = lv - scene_f[200 + ci * 6 + 2];
                                            let rad = scene_f[200 + ci * 6 + 3]; let emb = scene_f[200 + ci * 6 + 4]; let sd = scene_f[200 + ci * 6 + 5];
                                            let ang = f_sin(du * 3.1 + sd) * 0.16 + f_cos(dv * 3.7 - sd) * 0.14;
                                            let dist = f_sqrt(du * du + dv * dv);
                                            let er = rad * (1.0 + ang);
                                            if dist < er * 0.84 {
                                                let rebar = (f_abs(f_fract(lu * 2.2) - 0.5) < 0.055) || (f_abs(f_fract(lv * 2.2) - 0.5) < 0.055);
                                                hole_type = if rebar { 3 } else { 1 };
                                                hole_ember = emb; break;
                                            } else if dist < er * 1.18 {
                                                hole_type = 2; hole_ember = emb; break;
                                            }
                                        }
                                    }
                                }
                                if hole_type == 0 {
                                    best_t = tq; hit_kind = 3; hit_id = (qi + 1) as! u32;
                                    hit_nx = qnx; hit_ny = qny; hit_nz = qnz;
                                    hit_u = f_clamp((lu / hw) * 0.5 + 0.5, 0.0, 0.999);
                                    hit_v = f_clamp(0.5 - (lv / hh) * 0.5, 0.0, 0.999);
                                } else if hole_type == 2 || hole_type == 3 {
                                    best_t = tq; hit_kind = 7; hit_nx = qnx; hit_ny = qny; hit_nz = qnz;
                                    hit_extra = if hole_type == 2 { 0.45 + hole_ember * 0.55 } else { 0.18 };
                                }
                            }
                        }
                    }
                }
            }

            // ---- 9. Smooth Articulated 3D Armored Arena Bots (Q3 Gladiator Silhouette + Glowing Visor + Back-Plate!) ----
            for bi in 0..6 {
                if bi >= n_bots_i { continue; }
                let b: i32 = if bi < 4 { 96 + (bi as! i32) * 10 } else { 256 + ((bi as! i32) - 4) * 10 };
                if b < 0 || b > 374 { continue; }
                if scene_f[b + 5] < 0.5 { continue; }
                let bx = scene_f[b + 0]; let by = scene_f[b + 1]; let bz = scene_f[b + 2];
                let fx = scene_f[b + 3]; let fz = scene_f[b + 4];
                let rx = fz; let rz = -fx;
                let bhurt = scene_f[b + 6];
                let bsurf = scene_f[b + 7] as! u32;
                let bphase = scene_f[b + 8];
                let stride = f_sin(bphase) * 0.24;

                // Fast bounding sphere cull (`r = 1.65 m`)
                let ocx = rox - bx; let ocy = roy - (by + 1.0); let ocz = roz - bz;
                let bb = ocx * rdx + ocy * rdy + ocz * rdz;
                let cc = ocx * ocx + ocy * ocy + ocz * ocz - 2.75;
                if bb * bb - cc > 0.0 {
                    // 9A. Sculpted armored Q3 gladiator torso (`y: 0.72..1.46, r=0.40` — encloses backpack cleanly!)
                    let t_tor = hit_cyl_t(rox - bx, roz - bz, roy, rdx, rdz, rdy, by + 0.72, by + 1.46, 0.40, 0.02);
                    if t_tor < best_t {
                        best_t = t_tor; hit_kind = 4; hit_id = bi as! u32;
                        let hx = rox + rdx * t_tor; let hy = roy + rdy * t_tor; let hz = roz + rdz * t_tor;
                        if hy > by + 1.43 {
                            hit_nx = 0.0; hit_ny = 1.0; hit_nz = 0.0;
                        } else if hy < by + 0.74 {
                            hit_nx = 0.0; hit_ny = -1.0; hit_nz = 0.0;
                        } else {
                            let ir = f_rsqrt((hx - bx) * (hx - bx) + (hz - bz) * (hz - bz));
                            hit_nx = (hx - bx) * ir; hit_ny = 0.0; hit_nz = (hz - bz) * ir;
                        }
                        hit_extra = bhurt; hit_u = 0.0; // body armor
                    }
                    // 9B. Curved helmet dome (`y + 1.66, r = 0.23`) with glowing amber-gold/ivory visor slit!
                    let t_hd = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, bx, by + 1.66, bz, 0.053);
                    if t_hd < best_t {
                        best_t = t_hd; hit_kind = 4; hit_id = bi as! u32;
                        let hx = rox + rdx * t_hd; let hy = roy + rdy * t_hd; let hz = roz + rdz * t_hd;
                        let nx0 = hx - bx; let ny0 = hy - (by + 1.66); let nz0 = hz - bz;
                        let in0 = f_rsqrt(nx0 * nx0 + ny0 * ny0 + nz0 * nz0);
                        hit_nx = nx0 * in0; hit_ny = ny0 * in0; hit_nz = nz0 * in0;
                        let fwd_dot = hit_nx * fx + hit_nz * fz;
                        let is_visor = fwd_dot > 0.42 && f_abs(ny0) < 0.065;
                        hit_u = if is_visor { 2.0 } else { 1.0 }; // 2.0 = bright visor, 1.0 = helmet
                        hit_extra = bhurt;
                    }
                    // 9C. Spherical armored shoulder pauldrons (L/R)
                    for si in 0..2 {
                        let sgn: f32 = if si == 0 { -1.0 } else { 1.0 };
                        let sx = bx + rx * (0.40 * sgn); let sy = by + 1.38; let sz = bz + rz * (0.40 * sgn);
                        let t_sh = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, sx, sy, sz, 0.036);
                        if t_sh < best_t {
                            best_t = t_sh; hit_kind = 4; hit_id = bi as! u32;
                            let hx = rox + rdx * t_sh; let hy = roy + rdy * t_sh; let hz = roz + rdz * t_sh;
                            let in0 = f_rsqrt((hx - sx) * (hx - sx) + (hy - sy) * (hy - sy) + (hz - sz) * (hz - sz));
                            hit_nx = (hx - sx) * in0; hit_ny = (hy - sy) * in0; hit_nz = (hz - sz) * in0;
                            hit_u = 3.0; hit_extra = bhurt; // faction shoulder trim
                        }
                    }
                    // 9D. Articulated striding armored legs (smooth cylinders)
                    for li in 0..2 {
                        let sgn: f32 = if li == 0 { -1.0 } else { 1.0 };
                        let lx = bx + rx * (0.17 * sgn) + fx * (stride * sgn);
                        let lz = bz + rz * (0.17 * sgn) + fz * (stride * sgn);
                        let t_lg = hit_cyl_t(rox - lx, roz - lz, roy, rdx, rdz, rdy, by, by + 0.76, 0.13, 0.02);
                        if t_lg < best_t {
                            best_t = t_lg; hit_kind = 4; hit_id = bi as! u32;
                            let hx = rox + rdx * t_lg; let hz = roz + rdz * t_lg;
                            let ir = f_rsqrt((hx - lx) * (hx - lx) + (hz - lz) * (hz - lz));
                            hit_nx = (hx - lx) * ir; hit_ny = 0.0; hit_nz = (hz - lz) * ir;
                            hit_u = 0.0; hit_extra = bhurt;
                        }
                    }
                    // 9E. Bot's miniature right-hand rocket launcher barrel
                    let wx = bx + rx * 0.44 + fx * 0.36; let wy = by + 1.15; let wz = bz + rz * 0.44 + fz * 0.36;
                    let t_wp = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, wx, wy, wz, 0.025);
                    if t_wp < best_t {
                        best_t = t_wp; hit_kind = 4; hit_id = bi as! u32;
                        hit_nx = fx * 0.958; hit_ny = 0.287; hit_nz = fz * 0.958; hit_u = 4.0; hit_extra = bhurt;
                    }
                    // 9F. Framed 12-deg Angled Sponsor Backpack Ad Plate (fitted cleanly within torso width!)
                    let bnx = -fx * 0.978; let bny: f32 = 0.208; let bnz = -fz * 0.978;
                    let bvx = fx * 0.208;  let bvy: f32 = 0.978; let bvz = fz * 0.208;
                    let pcx = bx - fx * 0.50; let pcy = by + 1.12; let pcz = bz - fz * 0.50;
                    let denom = rdx * bnx + rdy * bny + rdz * bnz;
                    if denom < -0.34 {
                        let tp = ((pcx - rox) * bnx + (pcy - roy) * bny + (pcz - roz) * bnz) / denom;
                        if tp > 0.05 && tp < best_t {
                            let dpx = rox + rdx * tp - pcx; let dpy = roy + rdy * tp - pcy; let dpz = roz + rdz * tp - pcz;
                            let lu = dpx * rx + dpz * rz;
                            let lv = dpx * bvx + dpy * bvy + dpz * bvz;
                            if f_abs(lu) <= 0.39 && f_abs(lv) <= 0.39 {
                                best_t = tp;
                                if f_abs(lu) > 0.33 || f_abs(lv) > 0.33 {
                                    hit_kind = 7; hit_mat = 3; hit_extra = 0.0;
                                } else {
                                    hit_kind = 5; hit_id = bsurf;
                                    hit_u = f_clamp((lu / 0.33) * 0.5 + 0.5, 0.0, 0.999);
                                    hit_v = f_clamp(0.5 - (lv / 0.33) * 0.5, 0.0, 0.999);
                                }
                                hit_nx = bnx; hit_ny = bny; hit_nz = bnz;
                            }
                        }
                    }
                }
            }

            // ---- 10. Sculpted Floating 3D Pickups (Medkit / Armor / Ammo) in Match Mode ----
            if show_pickups {
                for pk in 0..6 {
                    let pb: i32 = 276 + (pk as! i32) * 4;
                    let pkind = scene_f[pb + 3];
                    if pkind < 0.5 { continue; }
                    let px = scene_f[pb + 0];
                    let py = scene_f[pb + 1] + 0.22 + f_sin(time_s * 3.0 + pk) * 0.14;
                    let pz = scene_f[pb + 2];
                    let tp = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, px, py, pz, 0.14);
                    if tp < best_t {
                        best_t = tp; hit_kind = 10; hit_id = pkind as! u32;
                        let hx = rox + rdx * tp; let hy = roy + rdy * tp; let hz = roz + rdz * tp;
                        let in0 = f_rsqrt((hx - px) * (hx - px) + (hy - py) * (hy - py) + (hz - pz) * (hz - pz));
                        hit_nx = (hx - px) * in0; hit_ny = (hy - py) * in0; hit_nz = (hz - pz) * in0;
                    }
                }
            }

            // ---- 11. Oriented 3D Flying Rockets (Warhead + Blazing Nozzle + Exhaust Trail!) ----
            for ri in 0..10 {
                let b: i32 = if ri < 8 { 136 + (ri as! i32) * 4 } else { 301 + ((ri as! i32) - 8) * 4 };
                if b < 0 || b > 380 { continue; }
                if scene_f[b + 3] < 0.5 { continue; }
                let rkx = scene_f[b + 0]; let rky = scene_f[b + 1]; let rkz = scene_f[b + 2];
                let db: i32 = 320 + (ri as! i32) * 3;
                let rvx = scene_f[db + 0]; let rvy = scene_f[db + 1]; let rvz = scene_f[db + 2];
                // Crisp metallic warhead nose + compact fiery thruster nozzle (turbulent plume renders in step 16!)
                let trk = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, rkx, rky, rkz, 0.018);
                if trk < best_t {
                    best_t = trk; hit_kind = 6; hit_extra = 1.0;
                    hit_nx = -rdx; hit_ny = -rdy; hit_nz = -rdz;
                }
                let tr_fl = hit_sphere_t(rox, roy, roz, rdx, rdy, rdz, rkx - rvx * 0.22, rky - rvy * 0.22, rkz - rvz * 0.22, 0.014);
                if tr_fl < best_t {
                    best_t = tr_fl; hit_kind = 6; hit_extra = 2.0;
                    hit_nx = -rdx; hit_ny = -rdy; hit_nz = -rdz;
                }
            }

            // Record primary & 1-bounce mirror-reflected G-buffer metadata
            if bounce == 0 {
                s_t = best_t;
                if hit_kind == 3 || hit_kind == 5 {
                    s_surf = hit_id; s_fg = 0; s_u = hit_u; s_v = hit_v;
                } else if hit_kind == 9 {
                    s_surf = 0; s_fg = 0;
                } else {
                    s_surf = 0; s_fg = if hit_kind == 0 { 0 } else { 1 };
                }
            } else if from_mirror == 1 {
                if hit_kind == 3 || hit_kind == 5 {
                    s_surf = hit_id; s_fg = 0; s_u = hit_u; s_v = hit_v;
                } else {
                    s_surf = 0; s_fg = if hit_kind == 0 { 0 } else { 1 };
                }
            }

            // ---- 12. Sky Background Hit (Single FBM Evaluation across R, G, B!) ----
            if hit_kind == 0 {
                let sh = f_clamp(rdy, 0.0, 1.0);
                let omh2 = (1.0 - sh) * (1.0 - sh);
                let sd = f_max(0.0, rdx * sun_dx + rdy * sun_dy + rdz * sun_dz);
                let sd2 = sd * sd;
                let sd4 = sd2 * sd2;
                let sun_disk: f32 = if sd > 0.996 { 1.0 } else { 0.0 };
                let cu = rdx / (sh + 0.28) * 1.4 + time_s * 0.012;
                let cv = rdz / (sh + 0.28) * 1.4 - time_s * 0.008;
                let cl = f_clamp((f_fbm2(cu, cv) - 0.46) * 2.4, 0.0, 1.0) * f_clamp(sh * 3.5, 0.0, 1.0) * 0.65;
                let br = 0.30 * omh2 + 0.045 * sh + 0.055;
                let bg = 0.22 * omh2 + 0.075 * sh + 0.068;
                let bb = 0.17 * omh2 + 0.145 * sh + 0.105;
                acc_r += thru * (br + sd4 * 0.42 + sun_disk * 2.6 + cl * (0.24 + sd2 * 0.65 - br));
                acc_g += thru * (bg + sd4 * 0.28 + sun_disk * 2.0 + cl * (0.22 + sd2 * 0.45 - bg));
                acc_b += thru * (bb + sd4 * 0.14 + sun_disk * 1.35 + cl * (0.24 + sd2 * 0.26 - bb));
                break;
            }

            let hx = rox + rdx * best_t;
            let hy = roy + rdy * best_t;
            let hz = roz + rdz * best_t;
            let vx = -rdx; let vy = -rdy; let vz = -rdz;

            // ---- 13. True 1-Bounce Planar Mirror Reflection ----
            if hit_kind == 9 {
                let fres = 0.78 + 0.16 * (1.0 - f_abs(rdx));
                thru *= fres;
                from_mirror = 1;
                // Subtle cool architectural silvered glass tint
                acc_r += thru * 0.014; acc_g += thru * 0.018; acc_b += thru * 0.022;
                rox = hx + hit_nx * 0.05; roy = hy; roz = hz;
                rdx = -rdx;
                continue;
            }

            // ---- 14. Band-Limited PBR Surface Materials + Analytical Bump Normals ----
            var al_r: f32 = 0.36; var al_g: f32 = 0.35; var al_b: f32 = 0.33;
            var em_r: f32 = 0.0;  var em_g: f32 = 0.0;  var em_b: f32 = 0.0;
            var rough: f32 = 0.68;
            var metal: f32 = 0.0;
            var nx = hit_nx; var ny = hit_ny; var nz = hit_nz;
            let lod = f_clamp(1.0 - best_t * 0.020, 0.0, 1.0);
            let lod2 = lod * lod;

            if hit_kind == 1 || hit_kind == 2 {
                if hit_mat == 2 {
                    // Q3DM6 Weathered Basalt & Travertine Courtyard Floor: rich dark stone slabs + chisel micro-grain!
                    let tx = hx * 0.5; let tz = hz * 0.5;
                    let bx = f_floor(tx); let bz = f_floor(tz);
                    let fx = tx - bx; let fz = tz - bz;
                    let bvar = (f_hash2(bx, bz) - 0.5) * 0.055;
                    let checker: f32 = if ((bx as! i32 + bz as! i32) & 1) == 0 { 0.020 } else { -0.016 };
                    let grain = (f_fbm2(hx * 0.95, hz * 0.95) - 0.5) * 0.095 * lod;
                    let fine = (f_noise2(hx * 3.8, hz * 3.8) - 0.5) * 0.045 * lod2;
                    let grout: f32 = (if fx < 0.040 || fx > 0.960 || fz < 0.040 || fz > 0.960 { 1.0 } else { 0.0 }) * lod;
                    // Analytical slab bevel + micro-relief bump normals
                    let gx: f32 = ((if fx < 0.055 { -0.26 } else if fx > 0.945 { 0.26 } else { 0.0 }) + fine * 2.2) * lod2;
                    let gz: f32 = ((if fz < 0.055 { -0.26 } else if fz > 0.945 { 0.26 } else { 0.0 }) - fine * 2.2) * lod2;
                    nx += gx; nz += gz;
                    let in_n = f_rsqrt(nx * nx + ny * ny + nz * nz);
                    nx *= in_n; ny *= in_n; nz *= in_n;

                    al_r = 0.20 + checker + bvar + grain + fine - grout * 0.11;
                    al_g = 0.195 + checker + bvar + grain + fine - grout * 0.105;
                    al_b = 0.185 + checker + bvar * 0.8 + grain + fine - grout * 0.095;
                    rough = 0.42 + grout * 0.40 - grain * 1.4;
                    metal = 0.08;

                    // Recessed bronze arena compass ring around central plinth (`r in [6.0..7.5]`)
                    let cd = f_sqrt((hx - 32.0) * (hx - 32.0) + (hz - 32.0) * (hz - 32.0));
                    if cd >= 6.0 && cd <= 7.5 {
                        al_r = 0.34; al_g = 0.24; al_b = 0.12; rough = 0.28; metal = 0.82;
                        if cd >= 6.58 && cd <= 6.92 { em_r = 0.42; em_g = 0.21; em_b = 0.04; }
                    }
                    // Ground contact shadows directly under active bots!
                    for bi in 0..6 {
                        if bi >= n_bots_i { continue; }
                        let b: i32 = if bi < 4 { 96 + (bi as! i32) * 10 } else { 256 + ((bi as! i32) - 4) * 10 };
                        if b < 0 || b > 374 { continue; }
                        if scene_f[b + 5] < 0.5 { continue; }
                        let dyb = scene_f[b + 1] - 1.0;
                        if dyb < 3.5 {
                            let d2 = (hx - scene_f[b + 0]) * (hx - scene_f[b + 0]) + (hz - scene_f[b + 2]) * (hz - scene_f[b + 2]);
                            let sh = f_exp_neg(d2 * (1.8 / (1.0 + dyb * 0.5))) * 0.62 * f_clamp(1.0 - dyb * 0.25, 0.0, 1.0);
                            al_r *= (1.0 - sh); al_g *= (1.0 - sh); al_b *= (1.0 - sh);
                        }
                    }
                } else if hit_mat == 1 || hit_mat == 5 {
                    // Q3DM6 Weathered Cathedral Ashlar Stonework + Fluted Columns (rich warm-umber/slate relief!)
                    var u_m: f32 = 0.0; let v_m: f32 = hy;
                    if hit_kind == 2 {
                        let fl = f_sin(f_abs(hit_nx * 6.0) + f_abs(hit_nz * 6.0) + (hx - hit_u) * 5.2 - (hz - hit_v) * 5.2);
                        let fl_band: f32 = if hy > 2.2 && hy < 12.1 { 1.0 } else { 0.0 };
                        if f_abs(hy - 5.5) < 0.24 || f_abs(hy - 9.5) < 0.24 {
                            al_r = 0.36; al_g = 0.26; al_b = 0.13; rough = 0.26; metal = 0.88;
                        } else {
                            let stn = (f_fbm2(hx * 1.15, hy * 1.15) - 0.5) * 0.11 * lod;
                            let streak = (f_fbm2(hx * 2.2, hy * 0.25) - 0.5) * 0.055 * lod;
                            let flute_sh = fl * 0.048 * fl_band * lod;
                            al_r = 0.27 + stn + streak + flute_sh;
                            al_g = 0.25 + stn + streak + flute_sh;
                            al_b = 0.22 + stn + streak + flute_sh;
                            rough = 0.62 - stn * 1.2;
                            nx += (-hit_nz) * fl * 0.28 * fl_band * lod2;
                            nz += hit_nx * fl * 0.28 * fl_band * lod2;
                            let in_n = f_rsqrt(nx * nx + ny * ny + nz * nz);
                            nx *= in_n; ny *= in_n; nz *= in_n;
                        }
                    } else if f_abs(hit_ny) > 0.5 {
                        // Horizontal gallery decks & roof soffits: dark beveled stone paving slabs (never blown-out cream!)
                        let tx = hx * 0.5; let tz = hz * 0.5;
                        let bx = f_floor(tx); let bz = f_floor(tz);
                        let fx = tx - bx; let fz = tz - bz;
                        let bvar = (f_hash2(bx, bz) - 0.5) * 0.05;
                        let gr = (f_fbm2(hx * 0.9, hz * 0.9) - 0.5) * 0.08 * lod;
                        let grout: f32 = (if fx < 0.04 || fx > 0.96 || fz < 0.04 || fz > 0.96 { 1.0 } else { 0.0 }) * lod;
                        al_r = 0.21 + bvar + gr - grout * 0.10;
                        al_g = 0.20 + bvar + gr - grout * 0.095;
                        al_b = 0.185 + bvar + gr - grout * 0.09;
                        rough = 0.50 + grout * 0.35; metal = 0.06;
                    } else {
                        u_m = if f_abs(hit_nx) > 0.5 { hz } else { hx };
                        let row = f_floor(v_m * 0.75);
                        let stg: f32 = if ((row as! i32) & 1) == 0 { 0.0 } else { 0.5 };
                        let col = f_floor(u_m * 0.42 + stg);
                        let fu = f_fract(u_m * 0.42 + stg);
                        let fv = f_fract(v_m * 0.75);
                        let bvar = (f_hash2(col, row) - 0.5) * 0.075;
                        let mortar: f32 = (if fu < 0.038 || fu > 0.962 || fv < 0.052 || fv > 0.948 { 1.0 } else { 0.0 }) * lod;
                        let stn = (f_fbm2(u_m * 0.95, v_m * 0.95) - 0.5) * 0.095 * lod;
                        let streak = (f_fbm2(u_m * 1.6, v_m * 0.22) - 0.5) * 0.05 * lod;
                        let trim = f_abs(hy - 6.85) < 0.28 || f_abs(hy - 13.85) < 0.28 || f_abs(hy - 2.15) < 0.20;
                        if trim {
                            al_r = 0.24; al_g = 0.21; al_b = 0.18; rough = 0.48;
                        } else {
                            al_r = 0.265 + bvar + stn + streak - mortar * 0.135;
                            al_g = 0.248 + bvar + stn + streak - mortar * 0.125;
                            al_b = 0.225 + bvar * 0.8 + stn + streak - mortar * 0.11;
                            rough = 0.68 + mortar * 0.25;
                        }
                        let bv: f32 = (if fv < 0.065 { -0.30 } else if fv > 0.935 { 0.30 } else { 0.0 }) * lod2;
                        ny += bv;
                        let in_n = f_rsqrt(nx * nx + ny * ny + nz * nz);
                        nx *= in_n; ny *= in_n; nz *= in_n;
                    }
                } else if hit_mat == 3 {
                    // Brushed Antique Bronze / Gunmetal Structural Trim & Central Dais
                    let br = (f_fbm2(hx * 2.4 + hz * 2.4, hy * 4.5) - 0.5) * 0.065 * lod;
                    al_r = 0.31 + br; al_g = 0.235 + br; al_b = 0.135 + br;
                    rough = 0.28; metal = 0.86;
                    if hy >= 1.95 && hy <= 2.05 && f_abs(hx - 32.0) < 2.2 && f_abs(hz - 32.0) < 2.2 {
                        let d2 = (hx - 32.0) * (hx - 32.0) + (hz - 32.0) * (hz - 32.0);
                        if d2 < 3.6 {
                            let ring = f_sin(f_sqrt(d2) * 5.0 - time_s * 2.4) * 0.5 + 0.5;
                            em_r = 0.52 * ring; em_g = 0.26 * ring; em_b = 0.06 * ring;
                        }
                    }
                } else if hit_mat == 4 || hit_mat == 8 {
                    // Riveted Brushed Steel Catwalks & Non-Slip Ribbed Ramps
                    let seam: f32 = (if f_fract(hx * 0.5) < 0.045 || f_fract(hz * 0.5) < 0.045 { 1.0 } else { 0.0 }) * lod;
                    let gr = (f_fbm2(hx * 1.5, hz * 1.5) - 0.5) * 0.05 * lod;
                    let rib: f32 = if hit_mat == 8 { (if f_fract((hx + hz) * 3.0) < 0.30 { 0.035 } else { -0.025 }) * lod } else { 0.0 };
                    al_r = 0.20 + rib + gr - seam * 0.08;
                    al_g = 0.215 + rib + gr - seam * 0.08;
                    al_b = 0.24 + rib + gr - seam * 0.08;
                    rough = 0.34; metal = 0.80;
                } else if hit_mat == 6 {
                    // Armored Military Tactical Supply Crates (beveled gunmetal + olive X-brace!)
                    let fx = f_fract(hx * 0.3333); let fy = f_fract((hy - 1.0) * 0.5); let fz = f_fract(hz * 0.3333);
                    let edge = (fx < 0.10 || fx > 0.90 || fz < 0.10 || fz > 0.90 || fy < 0.12 || fy > 0.88);
                    if edge {
                        al_r = 0.22; al_g = 0.24; al_b = 0.26; rough = 0.34; metal = 0.82;
                    } else {
                        al_r = 0.24; al_g = 0.28; al_b = 0.22; rough = 0.52; metal = 0.25;
                    }
                } else if hit_mat == 7 {
                    // Authentic Q3 Jump Pad: bronze housing + pulsing kinetic warm amber-gold concentric rings!
                    let jcx: f32 = if hx < 32.0 { 13.5 } else { 50.5 };
                    let jcz: f32 = if hz < 32.0 { 13.5 } else { 50.5 };
                    let jr = f_sqrt((hx - jcx) * (hx - jcx) + (hz - jcz) * (hz - jcz));
                    if hit_ny > 0.5 && jr < 1.28 {
                        let pulse = f_sin(jr * 7.5 - time_s * 6.0) * 0.5 + 0.5;
                        al_r = 0.18; al_g = 0.14; al_b = 0.08; rough = 0.25; metal = 0.65;
                        em_r = 0.42 + pulse * 0.85; em_g = 0.26 + pulse * 0.48; em_b = 0.05 + pulse * 0.10;
                    } else {
                        al_r = 0.42; al_g = 0.32; al_b = 0.18; rough = 0.30; metal = 0.85;
                    }
                } else if hit_mat == 9 {
                    // Charred jagged blast crater cavity carved into stone column!
                    let ch = f_fbm2(hx * 3.5, hy * 3.5 + hz * 2.1);
                    al_r = 0.06 + ch * 0.05; al_g = 0.055 + ch * 0.04; al_b = 0.055 + ch * 0.04;
                    rough = 0.90;
                    if ch > 0.62 { em_r = 0.95; em_g = 0.32; em_b = 0.04; }
                }
            } else if hit_kind == 3 || hit_kind == 5 {
                // Clean Backlit Carrier Surface (Static Billboard / CCTV / Bot-Back Plate)
                if hit_kind == 3 && hit_id == 5 {
                    if !is_cctv {
                        let cx_p = f_clamp(hit_u * cctv_w_f, 0.0, f_max(0.0, cctv_w_f - 1.0)) as! u32;
                        let cy_p = f_clamp(hit_v * cctv_h_f, 0.0, f_max(0.0, cctv_h_f - 1.0)) as! u32;
                        let cidx = cy_p * (cctv_w_f as! u32) + cx_p;
                        if cidx < cctv_in.len {
                            let cpx = cctv_in[cidx];
                            let cr: f32 = ((cpx >> 16) & 255) / 255.0;
                            let cg: f32 = ((cpx >> 8) & 255) / 255.0;
                            let cb: f32 = (cpx & 255) / 255.0;
                            let sl: f32 = if (cy_p & 1) == 0 { 1.0 } else { 0.88 };
                            em_r = cr * cr * 0.88 * sl; em_g = cg * cg * 0.92 * sl; em_b = cb * cb * 0.94 * sl;
                        }
                    }
                    al_r = 0.02; al_g = 0.02; al_b = 0.02;
                } else {
                    let sid = if hit_kind == 5 { hit_id } else { hit_id - 1 };
                    let gn = f_noise2(hit_u * 8.0 + sid, hit_v * 5.0);
                    let t_off: f32 = if sid == 3 { time_s * 0.35 } else { 0.0 };
                    let is_lv = f_fract(hit_v * 18.0 + t_off) < 0.12;
                    let is_sm = f_fract(hit_u * 10.0) < 0.03;
                    let pr = f_max(0.01, (if sid >= 5 { 0.26 } else { 0.038 }) + gn * 0.012 + (if is_lv { -0.008 } else { 0.0 }));
                    let pg = f_max(0.01, (if sid >= 5 { 0.048 } else { 0.155 }) + gn * 0.014 + (if is_lv { -0.010 } else { 0.0 }));
                    let pb = f_max(0.01, (if sid >= 5 { 0.108 } else { 0.175 }) + gn * 0.015 + (if is_sm { -0.009 } else { 0.0 }));
                    // Internally backlit matte carrier panel (uniform chromaticity across oblique angles!)
                    em_r = pr * 1.08; em_g = pg * 1.08; em_b = pb * 1.08;
                    al_r = pr * 0.16; al_g = pg * 0.16; al_b = pb * 0.16;
                    rough = 0.55;
                }
            } else if hit_kind == 4 {
                // Smooth Articulated Q3 Armored Gladiator Bot
                let fi = hit_id % 3;
                if hit_u > 3.5 {
                    // Bot weapon
                    al_r = 0.14; al_g = 0.15; al_b = 0.17; rough = 0.30; metal = 0.88;
                } else if hit_u > 2.5 {
                    // Shoulder pauldron faction accent (weathered bronze / slate-steel / tactical olive — zero magenta bleed!)
                    al_r = if fi == 0 { 0.48 } else if fi == 1 { 0.24 } else { 0.28 };
                    al_g = if fi == 0 { 0.34 } else if fi == 1 { 0.32 } else { 0.34 };
                    al_b = if fi == 0 { 0.16 } else if fi == 1 { 0.40 } else { 0.22 };
                    rough = 0.32; metal = 0.68;
                } else if hit_u > 1.5 {
                    // Glowing Warm Amber-Gold / Tactical Helmet Visor (high readability, zero cyan carrier overlap!)
                    al_r = 0.10; al_g = 0.10; al_b = 0.10; rough = 0.12; metal = 0.4;
                    em_r = if fi == 1 { 0.95 } else { 1.40 };
                    em_g = if fi == 1 { 0.88 } else { 0.78 };
                    em_b = if fi == 1 { 0.72 } else { 0.18 };
                } else if hit_u > 0.5 {
                    // Smooth Helmet Dome
                    al_r = 0.22; al_g = 0.24; al_b = 0.27; rough = 0.28; metal = 0.76;
                } else {
                    // Gunmetal Combat Armor Torso & Greaves
                    al_r = 0.20; al_g = 0.22; al_b = 0.25; rough = 0.36; metal = 0.74;
                }
                if hit_extra > 0.02 { em_r += hit_extra * 1.4; em_g += hit_extra * 0.3; }
            } else if hit_kind == 6 {
                // Flying 3D Rocket Warhead / Blazing Exhaust Core
                if hit_extra > 1.5 {
                    al_r = 0.1; al_g = 0.1; al_b = 0.1;
                    em_r = 3.8; em_g = 1.65; em_b = 0.38;
                } else {
                    al_r = 0.48; al_g = 0.42; al_b = 0.32; rough = 0.26; metal = 0.85;
                    em_r = 0.65; em_g = 0.28; em_b = 0.06;
                }
            } else if hit_kind == 7 {
                // Beveled Gunmetal Billboard Frame / Blasted Rebar / Charred Rim
                al_r = 0.14; al_g = 0.15; al_b = 0.17; rough = 0.38; metal = 0.80;
                if hit_extra > 0.35 {
                    em_r = hit_extra * 1.5; em_g = hit_extra * 0.42; em_b = hit_extra * 0.06;
                }
            } else if hit_kind == 8 {
                // Central Floating Q3 Monolith + Twin Chrome Gyroscopic Rings
                if hit_extra > 1.5 {
                    al_r = 0.68; al_g = 0.66; al_b = 0.62; rough = 0.16; metal = 0.94;
                } else if hit_extra > 0.5 {
                    al_r = 0.46; al_g = 0.32; al_b = 0.16; rough = 0.24; metal = 0.86;
                    em_r = 0.75; em_g = 0.38; em_b = 0.10;
                } else {
                    al_r = 0.18; al_g = 0.20; al_b = 0.23; rough = 0.28; metal = 0.88;
                }
            } else if hit_kind == 10 {
                // Sculpted Floating 3D Pickups (HP emerald-white, Armor gold, Ammo olive-brass)
                if hit_id == 1 {
                    al_r = 0.82; al_g = 0.86; al_b = 0.84; rough = 0.22;
                    em_r = 0.10; em_g = 0.95; em_b = 0.42;
                } else if hit_id == 2 {
                    al_r = 0.72; al_g = 0.52; al_b = 0.20; rough = 0.22; metal = 0.88;
                    em_r = 0.65; em_g = 0.40; em_b = 0.08;
                } else {
                    al_r = 0.34; al_g = 0.38; al_b = 0.24; rough = 0.35; metal = 0.45;
                    em_r = 0.55; em_g = 0.38; em_b = 0.12;
                }
            } else if hit_kind == 11 {
                // Glowing Warm Arena Wall Sconce Lantern Glass
                al_r = 0.2; al_g = 0.18; al_b = 0.12;
                em_r = 2.6; em_g = 1.55; em_b = 0.62;
            }

            // ---- 15. Physically-Based Multi-Light Shading (Sun + Shadow Ray + 4 Sconces + Rocket Lights + Analytic AO!) ----
            let ao = arena_analytic_ao(hx, hy, hz, ny);
            let f0_r = 0.04 + (al_r - 0.04) * metal;
            let f0_g = 0.04 + (al_g - 0.04) * metal;
            let f0_b = 0.04 + (al_b - 0.04) * metal;
            let kd = 1.0 - metal * 0.85;

            // 15A. Deep Cool Cathedral Twilight Sky Hemisphere Fill + Ground Bounce
            let hemi = 0.5 + 0.5 * ny;
            var lit_r = (0.10 + hemi * 0.13) * al_r * kd * ao;
            var lit_g = (0.11 + hemi * 0.18) * al_g * kd * ao;
            var lit_b = (0.14 + hemi * 0.29) * al_b * kd * ao;
            if metal > 0.15 {
                let rfl_y = f_clamp(2.0 * (nx * vx + ny * vy + nz * vz) * ny - vy, 0.0, 1.0);
                let env_k = metal * (1.0 - rough * 0.65) * ao * 0.32;
                lit_r += (0.22 * (1.0 - rfl_y) + 0.08) * f0_r * env_k;
                lit_g += (0.18 * (1.0 - rfl_y) + 0.11) * f0_g * env_k;
                lit_b += (0.16 * (1.0 - rfl_y) + 0.20) * f0_b * env_k;
            }

            // 15B. Warm Golden Skylight Sun + Real Analytical Shadow Ray!
            let ndl_s = nx * sun_dx + ny * sun_dy + nz * sun_dz;
            if ndl_s > 0.001 && hit_kind != 3 && hit_kind != 5 {
                let vis = trace_sun_shadow(hx + nx * 0.05, hy + ny * 0.05, hz + nz * 0.05, sun_dx, sun_dy, sun_dz);
                if vis > 0.5 {
                    let sp = ggx_spec(nx, ny, nz, vx, vy, vz, sun_dx, sun_dy, sun_dz, rough);
                    lit_r += (al_r * kd * ndl_s + f0_r * sp) * 1.72;
                    lit_g += (al_g * kd * ndl_s + f0_g * sp) * 1.28;
                    lit_b += (al_b * kd * ndl_s + f0_b * sp) * 0.84;
                }
            }

            // 15C. 4 Warm Amber Wall Sconces (rich Q3DM6 warm interior contrast!)
            for li in 0..4 {
                let lx: f32 = if li == 0 { 11.0 } else if li == 1 { 53.0 } else { 32.0 };
                let lz: f32 = if li == 2 { 11.0 } else if li == 3 { 53.0 } else { 32.0 };
                let ly: f32 = 9.5;
                let dx = lx - hx; let dy = ly - hy; let dz = lz - hz;
                let d2 = dx * dx + dy * dy + dz * dz;
                if d2 < 900.0 {
                    let id = f_rsqrt(d2);
                    let ndl = f_max(0.0, nx * dx * id + ny * dy * id + nz * dz * id);
                    if ndl > 0.001 {
                        let att = 1.0 / (1.0 + d2 * 0.015);
                        let sp = ggx_spec(nx, ny, nz, vx, vy, vz, dx * id, dy * id, dz * id, rough);
                        lit_r += (al_r * kd * ndl + f0_r * sp) * (1.65 * att);
                        lit_g += (al_g * kd * ndl + f0_g * sp) * (0.90 * att);
                        lit_b += (al_b * kd * ndl + f0_b * sp) * (0.34 * att);
                    }
                }
            }

            // 15D. Real-Time Dynamic Fiery Point Lights from Flying Rockets & Explosions!
            for ri in 0..10 {
                let b: i32 = if ri < 8 { 136 + (ri as! i32) * 4 } else { 301 + ((ri as! i32) - 8) * 4 };
                if b < 0 || b > 380 { continue; }
                if scene_f[b + 3] < 0.5 { continue; }
                let dx = scene_f[b + 0] - hx; let dy = scene_f[b + 1] - hy; let dz = scene_f[b + 2] - hz;
                let d2 = dx * dx + dy * dy + dz * dz;
                if d2 < 144.0 {
                    let id = f_rsqrt(d2);
                    let ndl = f_max(0.0, nx * dx * id + ny * dy * id + nz * dz * id);
                    let att = 1.0 / (0.65 + d2 * 0.14);
                    let sp = ggx_spec(nx, ny, nz, vx, vy, vz, dx * id, dy * id, dz * id, rough);
                    lit_r += (al_r * kd * ndl + f0_r * sp) * (3.6 * att);
                    lit_g += (al_g * kd * ndl + f0_g * sp) * (1.55 * att);
                    lit_b += (al_b * kd * ndl + f0_b * sp) * (0.40 * att);
                }
            }
            for ei in 0..6 {
                let eb: i32 = 168 + (ei as! i32) * 5;
                let ein = scene_f[eb + 4];
                if ein < 0.02 { continue; }
                let dx = scene_f[eb + 0] - hx; let dy = scene_f[eb + 1] - hy; let dz = scene_f[eb + 2] - hz;
                let d2 = dx * dx + dy * dy + dz * dz;
                if d2 < 324.0 {
                    let id = f_rsqrt(d2);
                    let ndl = f_max(0.0, nx * dx * id + ny * dy * id + nz * dz * id);
                    let att = ein / (0.8 + d2 * 0.06);
                    lit_r += al_r * kd * ndl * (7.5 * att);
                    lit_g += al_g * kd * ndl * (3.2 * att);
                    lit_b += al_b * kd * ndl * (0.85 * att);
                }
            }

            var sr = lit_r + em_r; var sg = lit_g + em_g; var sb = lit_b + em_b;

            // Crisp atmospheric aerial perspective (clean Q3 depth cue without washing out distant ads!)
            let fog = 1.0 - f_exp_neg(best_t * 0.0060);
            sr = sr + (0.11 - sr) * fog;
            sg = sg + (0.12 - sg) * fog;
            sb = sb + (0.15 - sb) * fog;

            // ---- 16. Turbulent Volumetric Rocket Plasma Plumes & Fireball Explosions (Depth-Tested!) ----
            for ri in 0..10 {
                let b: i32 = if ri < 8 { 136 + (ri as! i32) * 4 } else { 301 + ((ri as! i32) - 8) * 4 };
                if b < 0 || b > 380 { continue; }
                if scene_f[b + 3] < 0.5 { continue; }
                let rkx = scene_f[b + 0]; let rky = scene_f[b + 1]; let rkz = scene_f[b + 2];
                let db: i32 = 320 + (ri as! i32) * 3;
                let rvx = scene_f[db + 0]; let rvy = scene_f[db + 1]; let rvz = scene_f[db + 2];
                for pf in 0..3 {
                    let lag: f32 = 0.22 + pf * 0.58;
                    let cx = rkx - rvx * lag; let cy = rky - rvy * lag; let cz = rkz - rvz * lag;
                    let ox = cx - rox; let oy = cy - roy; let oz = cz - roz;
                    let proj = ox * rdx + oy * rdy + oz * rdz;
                    if proj > 0.15 && proj < best_t {
                        let px = ox - rdx * proj; let py = oy - rdy * proj; let pz = oz - rdz * proj;
                        let turb = f_fbm2(px * 4.5 + time_s * 9.0, py * 4.5 - pz * 4.5) * 0.34;
                        let rad: f32 = (if pf == 0 { f_min(0.20, 0.055 + proj * 0.028) } else { f_min(0.32 + pf * 0.14, 0.09 + proj * 0.05) }) * (0.82 + turb);
                        let d2 = px * px + py * py + pz * pz;
                        if d2 < rad * rad {
                            let f = 1.0 - f_sqrt(d2) / rad;
                            if pf == 0 {
                                let hot = f * f;
                                sr += hot * 2.6; sg += hot * f * 1.25; sb += hot * hot * 0.32;
                            } else {
                                let a = f * f * (0.58 - pf * 0.12);
                                sr = sr * (1.0 - a) + (0.09 + f * 0.12) * a;
                                sg = sg * (1.0 - a) + (0.08 + f * 0.06) * a;
                                sb = sb * (1.0 - a) + 0.08 * a;
                                if bounce == 0 && a > 0.42 { s_fg = 1; s_surf = 0; }
                            }
                        }
                    }
                }
            }
            for ei in 0..6 {
                let eb: i32 = 168 + (ei as! i32) * 5;
                let ein = scene_f[eb + 4];
                if ein < 0.02 { continue; }
                let ex = scene_f[eb + 0]; let ey = scene_f[eb + 1]; let ez = scene_f[eb + 2];
                let erad = scene_f[eb + 3];
                let ox = ex - rox; let oy = ey - roy; let oz = ez - roz;
                let proj = ox * rdx + oy * rdy + oz * rdz;
                if proj > 0.2 && proj < best_t + 1.5 {
                    let px = ox - rdx * proj; let py = oy - rdy * proj; let pz = oz - rdz * proj;
                    let turb = f_fbm2(px * 2.2 + time_s * 5.0, py * 2.2 + pz * 2.2);
                    let d = f_sqrt(px * px + py * py + pz * pz);
                    let er_eff = erad * (0.76 + turb * 0.44);
                    if d < er_eff {
                        let f = 1.0 - d / er_eff;
                        let core = f * f * ein * (0.7 + turb * 0.6);
                        let smk = f_clamp((1.0 - ein * 0.8) * f * 0.90, 0.0, 0.78);
                        sr = sr * (1.0 - smk) + 0.05 * smk + core * 4.8;
                        sg = sg * (1.0 - smk) + 0.05 * smk + core * 1.75;
                        sb = sb * (1.0 - smk) + 0.06 * smk + core * 0.32;
                        if bounce == 0 && (core > 0.55 || smk > 0.55) { s_fg = 1; s_surf = 0; }
                    }
                }
            }

            acc_r += thru * sr; acc_g += thru * sg; acc_b += thru * sb;
            break;
        }

        // ---- 17. TRUE 3D CAMERA-SPACE RAY-TRACED Q3 ROCKET LAUNCHER VIEWMODEL (Centered-Right & Muzzle-Aligned!) ----
        if !is_cctv {
            // Camera-space ray `(0, 0, 0) -> normalize(ndc_x, ndc_y, 1.0)`
            let ilv = f_rsqrt(ndc_x * ndc_x + ndc_y * ndc_y + 1.0);
            let vdx = ndc_x * ilv; let vdy = ndc_y * ilv; let vdz = ilv;

            // Only evaluate 3D weapon rays in the lower-right-center bounding cone (instant skip on 80% of screen!)
            if us > 0.48 && vs > 0.44 {
                // Weapon coordinate frame: natural Q3 lower-right-center stance pointing straight toward crosshair!
                // Muzzle tip sits at camera-space `(+0.16, -0.17, +0.86)` matching `gsim::sim_step` exact rocket spawn!
                let rec_z = recoil * 0.095;
                let rec_p = recoil * 0.055;
                let rel_sin = f_sin(f_clamp(w_rel_a, 0.0, 1.0) * 3.14159);
                let rel_drop = rel_sin * 0.16;
                let rel_roll = rel_sin * 0.42;
                let bx0 = 0.195 + bob_x * 0.008;
                let by0 = -0.225 + bob_y * 0.007 - rel_drop + w_sway_y * 0.25;
                let bz0 = 0.43 - rec_z;

                // Transform camera ray into weapon-local space (subtle -4.8 deg inward yaw, +5.0 deg upward pitch!)
                let wyaw: f32 = -0.086;
                let wpitch: f32 = 0.088 + rec_p;
                let cyw = f_cos(wyaw); let syw = f_sin(wyaw);
                let cpw = f_cos(wpitch); let spw = f_sin(wpitch);
                let crw = f_cos(rel_roll); let srw = f_sin(rel_roll);

                // Ray origin relative to weapon pivot `(bx0, by0, bz0)`
                let ox0 = -bx0; let oy0 = -by0; let oz0 = -bz0;
                // Rotate by yaw, pitch, roll
                let ox1 = ox0 * cyw - oz0 * syw; let oz1 = ox0 * syw + oz0 * cyw;
                let oy2 = oy0 * cpw - oz1 * spw; let oz2 = oy0 * spw + oz1 * cpw;
                let wox = ox1 * crw + oy2 * srw; let woy = -ox1 * srw + oy2 * crw; let woz = oz2;

                let dx1 = vdx * cyw - vdz * syw; let dz1 = vdx * syw + vdz * cyw;
                let dy2 = vdy * cpw - dz1 * spw; let dz2 = vdy * spw + dz1 * cpw;
                let wdx = dx1 * crw + dy2 * srw; let wdy = -dx1 * srw + dy2 * crw; let wdz = dz2;

                let iwx: f32 = if f_abs(wdx) > 1.0e-5 { 1.0 / wdx } else { 1.0e5 };
                let iwy: f32 = if f_abs(wdy) > 1.0e-5 { 1.0 / wdy } else { 1.0e5 };
                let iwz: f32 = if f_abs(wdz) > 1.0e-5 { 1.0 / wdz } else { 1.0e5 };

                var wt: f32 = 2.0;
                var wpart: i32 = 0; // 1=titanium barrel, 2=muzzle brake/bore, 3=breech receiver, 4=drum housing, 5=brass warhead, 6=sight
                var wnx: f32 = 0.0; var wny: f32 = 1.0; var wnz: f32 = 0.0;
                var whx: f32 = 0.0; var why: f32 = 0.0; var whz: f32 = 0.0;

                // 17A. Heavy cylindrical titanium main barrel (`z: 0.02..0.44, r=0.044`)
                let tb1 = hit_cyl_t(wox, woy - 0.015, woz, wdx, wdy, wdz, 0.02, 0.44, 0.044, 0.01);
                if tb1 < wt {
                    wt = tb1; wpart = 1;
                    whx = wox + wdx * tb1; why = woy + wdy * tb1; whz = woz + wdz * tb1;
                    if f_abs(whz - 0.44) < 0.004 {
                        wnx = 0.0; wny = 0.0; wnz = 1.0;
                    } else {
                        let ir = f_rsqrt(whx * whx + (why - 0.015) * (why - 0.015));
                        wnx = whx * ir; wny = (why - 0.015) * ir; wnz = 0.0;
                    }
                }
                // 17B. Flared machined muzzle brake (`z: 0.37..0.46, r=0.054`)
                let tb2 = hit_cyl_t(wox, woy - 0.015, woz, wdx, wdy, wdz, 0.37, 0.46, 0.054, 0.01);
                if tb2 < wt {
                    wt = tb2; wpart = 2;
                    whx = wox + wdx * tb2; why = woy + wdy * tb2; whz = woz + wdz * tb2;
                    if f_abs(whz - 0.46) < 0.004 {
                        wnx = 0.0; wny = 0.0; wnz = 1.0;
                    } else if f_abs(whz - 0.37) < 0.004 {
                        wnx = 0.0; wny = 0.0; wnz = -1.0;
                    } else {
                        let ir = f_rsqrt(whx * whx + (why - 0.015) * (why - 0.015));
                        wnx = whx * ir; wny = (why - 0.015) * ir; wnz = 0.0;
                    }
                }
                // 17C. Sculpted cylindrical rear breech housing (replaces boxy block!) + lower grip rail
                let trec = hit_cyl_t(wox, woy + 0.004, woz, wdx, wdy, wdz, -0.24, 0.09, 0.060, 0.01);
                if trec < wt {
                    wt = trec; wpart = 3;
                    whx = wox + wdx * trec; why = woy + wdy * trec; whz = woz + wdz * trec;
                    if f_abs(whz - 0.09) < 0.004 {
                        wnx = 0.0; wny = 0.0; wnz = 1.0;
                    } else if f_abs(whz + 0.24) < 0.004 {
                        wnx = 0.0; wny = 0.0; wnz = -1.0;
                    } else {
                        let ir = f_rsqrt(whx * whx + (why + 0.004) * (why + 0.004));
                        wnx = whx * ir; wny = (why + 0.004) * ir; wnz = 0.0;
                    }
                }
                // 17D. Upper ventilated optical rail + Sleek Reflex Sight Housing
                let trail = hit_box_t(wox, woy, woz, iwx, iwy, iwz, -0.018, 0.048, -0.10, 0.018, 0.068, 0.26);
                if trail < wt {
                    wt = trail; wpart = 6;
                    whx = wox + wdx * trail; why = woy + wdy * trail; whz = woz + wdz * trail;
                    let fid = box_face_id(whx, why, whz, -0.018, 0.048, -0.10, 0.018, 0.068, 0.26);
                    wnx = face_nx(fid); wny = face_ny(fid); wnz = face_nz(fid);
                }
                // 17E. Exposed 4-Round Rotating Rotary Cylinder Drum (`z: 0.11..0.21`) + 4 gleaming brass/olive rockets!
                let tdr = hit_cyl_t(wox, woy + 0.016, woz, wdx, wdy, wdz, 0.11, 0.21, 0.062, 0.01);
                if tdr < wt {
                    let hx = wox + wdx * tdr; let hy = woy + wdy * tdr; let hz = woz + wdz * tdr;
                    wt = tdr; wpart = 4; whx = hx; why = hy; whz = hz;
                    if f_abs(hz - 0.21) < 0.004 {
                        wnx = 0.0; wny = 0.0; wnz = 1.0;
                    } else if f_abs(hz - 0.11) < 0.004 {
                        wnx = 0.0; wny = 0.0; wnz = -1.0;
                    } else {
                        let ir = f_rsqrt(hx * hx + (hy + 0.016) * (hy + 0.016));
                        wnx = hx * ir; wny = (hy + 0.016) * ir; wnz = 0.0;
                    }
                }
                for ch in 0..4 {
                    if ch >= p_clip_i { continue; }
                    let ang = w_drum + ch * 1.570796 + 0.52;
                    let cx_r = f_cos(ang) * 0.046;
                    let cy_r = -0.016 + f_sin(ang) * 0.046;
                    let tr_ch = hit_cyl_t(wox - cx_r, woy - cy_r, woz, wdx, wdy, wdz, 0.07, 0.27, 0.023, 0.01);
                    if tr_ch < wt {
                        wt = tr_ch; wpart = 5;
                        whx = wox + wdx * tr_ch; why = woy + wdy * tr_ch; whz = woz + wdz * tr_ch;
                        if f_abs(whz - 0.27) < 0.004 {
                            wnx = 0.0; wny = 0.0; wnz = 1.0;
                        } else if f_abs(whz - 0.07) < 0.004 {
                            wnx = 0.0; wny = 0.0; wnz = -1.0;
                        } else {
                            let ir = f_rsqrt((whx - cx_r) * (whx - cx_r) + (why - cy_r) * (why - cy_r));
                            wnx = (whx - cx_r) * ir; wny = (why - cy_r) * ir; wnz = 0.0;
                        }
                    }
                }

                // Shade 3D ray-traced weapon with full metallic PBR + synchronized muzzle flash lighting!
                if wpart > 0 {
                    var wr: f32 = 0.24; var wg: f32 = 0.26; var wb: f32 = 0.29;
                    var wrough: f32 = 0.30; var wmet: f32 = 0.85;
                    var wem_r: f32 = 0.0; var wem_g: f32 = 0.0; var wem_b: f32 = 0.0;
                    if wpart == 1 {
                        // Machined barrel cooling rings + warm heat glow!
                        let ring = f_fract(whz * 28.0) < 0.24;
                        wr = if ring { 0.14 } else { 0.28 };
                        wg = if ring { 0.15 } else { 0.30 };
                        wb = if ring { 0.17 } else { 0.33 };
                        wrough = if ring { 0.45 } else { 0.26 };
                        if ring && whz > 0.24 && w_heat > 0.05 {
                            wem_r = w_heat * 0.65; wem_g = w_heat * 0.20; wem_b = w_heat * 0.03;
                        }
                    } else if wpart == 2 {
                        // Flared muzzle brake with slotted ports
                        let slot = f_fract(whz * 32.0) < 0.32 && f_abs(why - 0.015) < 0.025;
                        wr = if slot { 0.06 } else { 0.19 };
                        wg = if slot { 0.06 } else { 0.20 };
                        wb = if slot { 0.07 } else { 0.22 };
                        if slot && (recoil > 0.25 || w_heat > 0.15) {
                            let gl = f_max(recoil, w_heat * 0.6);
                            wem_r = gl * 1.4; wem_g = gl * 0.55; wem_b = gl * 0.10;
                        }
                    } else if wpart == 3 {
                        // Matte dark anodized breech receiver + machined bevel highlight
                        wr = 0.15; wg = 0.16; wb = 0.18; wrough = 0.40; wmet = 0.72;
                    } else if wpart == 4 {
                        // Rotary cylinder drum shroud (brushed gunmetal steel)
                        wr = 0.22; wg = 0.23; wb = 0.25; wrough = 0.32; wmet = 0.86;
                    } else if wpart == 5 {
                        // Loaded brass casing & olive-drab rocket warhead!
                        let tip = whz > 0.21;
                        wr = if tip { 0.30 } else { 0.62 };
                        wg = if tip { 0.34 } else { 0.46 };
                        wb = if tip { 0.20 } else { 0.18 };
                        wrough = if tip { 0.44 } else { 0.22 }; wmet = if tip { 0.35 } else { 0.90 };
                    } else {
                        // Top rail & glowing amber sight pip
                        wr = 0.12; wg = 0.13; wb = 0.15; wrough = 0.36;
                        if f_abs(whx) < 0.005 && wny > 0.5 && whz > 0.20 {
                            wem_r = 1.2; wem_g = 0.72; wem_b = 0.18;
                        }
                    }
                    // Key light (arena overhead + warm forward fill + live muzzle flash bounce onto barrel!)
                    let k1 = f_max(0.0, wnx * 0.42 + wny * 0.78 - wnz * 0.45);
                    let k2 = f_max(0.0, -wnx * 0.65 + wny * 0.35 + wnz * 0.65);
                    let sp1 = ggx_spec(wnx, wny, wnz, -wdx, -wdy, -wdz, 0.42, 0.78, -0.45, wrough);
                    let fl_k = f_clamp((recoil - 0.30) * 2.2, 0.0, 1.4) * f_max(0.15, wnz * 0.6 + wny * 0.4 + 0.35);
                    let kd_w = 1.0 - wmet * 0.75;
                    acc_r = (0.16 + k1 * 1.15 + k2 * 0.32) * wr * kd_w + wr * sp1 * 0.95 + wem_r + wr * fl_k * 1.85;
                    acc_g = (0.17 + k1 * 0.98 + k2 * 0.35) * wg * kd_w + wg * sp1 * 0.80 + wem_g + wg * fl_k * 0.82;
                    acc_b = (0.20 + k1 * 0.78 + k2 * 0.42) * wb * kd_w + wb * sp1 * 0.62 + wem_b + wb * fl_k * 0.22;
                    s_fg = 1; s_surf = 0;
                }

                // 17F. Synchronized Sculpted Starburst Muzzle Flash right at Barrel Tip `(0, 0.015, 0.50)`!
                if recoil > 0.56 {
                    let fl_str = f_clamp((recoil - 0.56) / 0.36, 0.0, 1.0);
                    let mx: f32 = 0.0; let my: f32 = 0.015; let mz: f32 = 0.50;
                    let ox = mx - wox; let oy = my - woy; let oz = mz - woz;
                    let proj = ox * wdx + oy * wdy + oz * wdz;
                    if proj > 0.2 && proj < wt + 0.05 {
                        let px = ox - wdx * proj; let py = oy - wdy * proj; let pz = oz - wdz * proj;
                        let d = f_sqrt(px * px + py * py + pz * pz);
                        let lobe = 0.65 + 0.55 * f_abs(f_sin(px * 38.0 + py * 24.0 + time_s * 18.0));
                        let rad: f32 = (0.052 + fl_str * 0.042) * lobe;
                        if d < rad {
                            let f = (1.0 - d / rad) * fl_str;
                            acc_r += f * f * 3.2; acc_g += f * f * 1.35; acc_b += f * f * 0.28;
                            if f > 0.78 { s_fg = 1; s_surf = 0; }
                        }
                    }
                }
            }
        }

        if aa == 0 {
            out_r = acc_r; out_g = acc_g; out_b = acc_b;
            primary_surf = s_surf; primary_fg = s_fg;
            primary_u = s_u; primary_v = s_v; primary_t = s_t;
        } else if primary_surf == s_surf {
            out_r = (out_r + acc_r) * 0.5;
            out_g = (out_g + acc_g) * 0.5;
            out_b = (out_b + acc_b) * 0.5;
        }
    }
    var acc_r = out_r;
    var acc_g = out_g;
    var acc_b = out_b;

    // ---- 18. Crisp Lower-Left Tactical HUD & Crosshair (Main Camera Only) ----
    if !is_cctv {
        let in_hud = u_scr >= 0.020 && u_scr <= 0.245 && v_scr >= 0.800 && v_scr <= 0.964
                  && ((u_scr - 0.215) + (0.830 - v_scr) < 0.0);
        if in_hud {
            let on_bdr = u_scr < 0.023 || u_scr > 0.242 || v_scr < 0.804 || v_scr > 0.960
                      || ((u_scr - 0.215) + (0.830 - v_scr) > -0.005);
            acc_r = acc_r * 0.18 + 0.012;
            acc_g = acc_g * 0.18 + 0.016;
            acc_b = acc_b * 0.18 + 0.020;
            if on_bdr { acc_r = 0.28; acc_g = 0.21; acc_b = 0.12; }
            if v_scr >= 0.824 && v_scr <= 0.852 {
                let hdx = f_abs(u_scr - 0.037); let hdy = f_abs(v_scr - 0.838);
                if u_scr >= 0.030 && u_scr <= 0.044 && (hdx < 0.0025 || hdy < 0.004) {
                    acc_r = 0.62; acc_g = 0.68; acc_b = 0.68;
                } else if u_scr >= 0.054 && u_scr <= 0.220 {
                    let f = (u_scr - 0.054) / 0.166;
                    if f_fract(f * 10.0) < 0.80 {
                        if f <= p_hp {
                            let low = p_hp < 0.35;
                            acc_r = if low { 0.75 } else { 0.56 };
                            acc_g = if low { 0.14 } else { 0.64 };
                            acc_b = if low { 0.10 } else { 0.64 };
                        } else { acc_r = 0.04; acc_g = 0.048; acc_b = 0.055; }
                    }
                }
            }
            if v_scr >= 0.870 && v_scr <= 0.896 {
                if u_scr >= 0.031 && u_scr <= 0.043 && v_scr >= 0.873 && v_scr <= 0.893 {
                    acc_r = 0.68; acc_g = 0.40; acc_b = 0.12;
                } else if u_scr >= 0.054 && u_scr <= 0.220 {
                    let f = (u_scr - 0.054) / 0.166;
                    if f_fract(f * 10.0) < 0.80 {
                        if f <= p_armor { acc_r = 0.68; acc_g = 0.40; acc_b = 0.12; }
                        else { acc_r = 0.04; acc_g = 0.045; acc_b = 0.05; }
                    }
                }
            }
            if v_scr >= 0.916 && v_scr <= 0.942 && u_scr >= 0.054 && u_scr <= 0.220 {
                let f = (u_scr - 0.054) / 0.166;
                let a_norm = f_clamp(p_ammo / 24.0, 0.0, 1.0);
                if v_scr <= 0.933 {
                    if f_fract(f * 6.0) < 0.72 {
                        if f <= a_norm { acc_r = 0.60; acc_g = 0.42; acc_b = 0.16; }
                        else { acc_r = 0.04; acc_g = 0.04; acc_b = 0.045; }
                    }
                } else if v_scr >= 0.937 && f <= p_reload {
                    acc_r = 0.46; acc_g = 0.34; acc_b = 0.14;
                }
            }
            primary_fg = 1; primary_surf = 0;
        }

        // Crisp razor-thin Q3 Tactical Crosshair + Hit-Confirm + Damage Vignette
        let cdx = f_abs(u_scr - 0.5) * wf;
        let cdy = f_abs(v_scr - 0.5) * hf;
        let on_xh = (cdx < 0.85 && cdy > 3.5 && cdy < 10.5) || (cdy < 0.85 && cdx > 3.5 && cdx < 10.5);
        let on_xh_out = (cdx < 1.35 && cdy > 3.0 && cdy < 11.0) || (cdy < 1.35 && cdx > 3.0 && cdx < 11.0);
        let on_hitx = p_hitc > 0.02 && cdx > 4.0 && cdx < 12.0 && f_abs(cdx - cdy) < 1.4;
        if on_hitx {
            acc_r = 0.95; acc_g = 0.70; acc_b = 0.28; primary_fg = 1; primary_surf = 0;
        } else if on_xh {
            acc_r = 0.82; acc_g = 0.78; acc_b = 0.66; primary_fg = 1; primary_surf = 0;
        } else if on_xh_out {
            acc_r *= 0.25; acc_g *= 0.25; acc_b *= 0.25; primary_fg = 1; primary_surf = 0;
        }
        if p_hurt > 0.01 {
            let ex_v = f_abs(u_scr - 0.5) * 2.0; let ey_v = f_abs(v_scr - 0.5) * 2.0;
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

// Packs camera, HUD telemetry, static quads, 6 bots, 10 rockets + directions, 6 explosions, 8 banner craters & 8 world craters!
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
    let cr = if is_cctv { 1.0 as f32 } else { cos(st.player.cam_roll) };
    let sr = if is_cctv { 0.0 as f32 } else { sin(st.player.cam_roll) };
    let rx = rx0 * cr + ux0 * sr; let ry = ry0 * cr + uy0 * sr; let rz = rz0 * cr + uz0 * sr;
    let ux = ux0 * cr - rx0 * sr; let uy = uy0 * cr - ry0 * sr; let uz = uz0 * cr - rz0 * sr;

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
        scene_f[b + 3] = sin(bt.yaw); scene_f[b + 4] = cos(bt.yaw);
        scene_f[b + 5] = if bt.alive && bi < st.active_bots { 1.0 } else { 0.0 };
        scene_f[b + 6] = bt.hurt_t; scene_f[b + 7] = 6 + bi;
        scene_f[b + 8] = bt.bob_phase; scene_f[b + 9] = bt.recoil;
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
        let inv_v = f_rsqrt(r.vx * r.vx + r.vy * r.vy + r.vz * r.vz);
        let db = 320 + ri * 3;
        scene_f[db + 0] = r.vx * inv_v;
        scene_f[db + 1] = r.vy * inv_v;
        scene_f[db + 2] = r.vz * inv_v;
    }
    for ei in 0..6 {
        let e = st.explosions[ei];
        let b = 168 + ei * 5;
        scene_f[b + 0] = e.px; scene_f[b + 1] = e.py; scene_f[b + 2] = e.pz;
        let prog = if e.active { e.age / e.max_age } else { 1.0 };
        scene_f[b + 3] = 0.6 + prog * 3.8;
        scene_f[b + 4] = if e.active { 1.0 - prog } else { 0.0 };
    }
    var nc: i64 = 0;
    for ci in 0..8 {
        let cr = w.banner_craters[ci];
        let b = 200 + ci * 6;
        if cr.active {
            scene_f[b + 0] = cr.quad_id; scene_f[b + 1] = cr.lu; scene_f[b + 2] = cr.lv;
            scene_f[b + 3] = cr.rad; scene_f[b + 4] = cr.ember; scene_f[b + 5] = cr.seed;
            nc += 1;
        } else {
            scene_f[b + 0] = -1.0;
        }
    }
    scene_f[199] = nc;
    var nwc: i64 = 0;
    for wi in 0..8 {
        let wc = w.world_craters[wi];
        let wb = 350 + wi * 4;
        if wc.active {
            scene_f[wb + 0] = wc.cx; scene_f[wb + 1] = wc.cy; scene_f[wb + 2] = wc.cz; scene_f[wb + 3] = wc.rad;
            nwc += 1;
        }
    }
    scene_f[319] = nwc;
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

// Unpacks GPU G-buffer into per-instance GT labels, quantized surface UVs, and FG occluder mask.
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
    // Split up to 3 disjoint horizontal copies per `sid` (e.g. West Mirror + Direct + East Mirror)
    // whenever separated by `> 90 px` AND sharing overlapping surface UVs (so crater splits stay 1 instance!)
    var sp_n:  i64[10] = [0; 10];
    var sp_x0: i64[10] = [10000; 10]; var sp_x1: i64[10] = [10000; 10];
    var sp_i0: u16[10] = [0; 10];     var sp_i1: u16[10] = [0; 10];
    var any_cand = false;
    for sid in 1..10 {
        if sid == 5 { continue; }
        let base = sid * w;
        var last_x: i64 = -1;
        for x in 0..w {
            if col_seen[base + x] != 0 {
                if last_x >= 0 && (x - last_x) > 90 {
                    if sp_n[sid] == 0 {
                        sp_x0[sid] = (last_x + x) / 2; sp_n[sid] = 1; any_cand = true;
                    } else if sp_n[sid] == 1 {
                        sp_x1[sid] = (last_x + x) / 2; sp_n[sid] = 2; any_cand = true;
                    }
                }
                last_x = x;
            }
        }
    }
    if !any_cand { return; }
    var u_lo: i64[30] = [255; 30]; var u_hi: i64[30] = [0; 30];
    for i in 0..gbuf.len {
        let g: i64 = gt_inst[i];
        if g > 0 && g < 10 && sp_n[g] > 0 {
            let x = i % w;
            let seg: i64 = if x < sp_x0[g] { 0 } else if x < sp_x1[g] { 1 } else { 2 };
            let k = g * 3 + seg;
            let u: i64 = gt_u8[i];
            if u < u_lo[k] { u_lo[k] = u; }
            if u > u_hi[k] { u_hi[k] = u; }
        }
    }
    var next_id: u16 = 10;
    var any_split = false;
    for sid in 1..10 {
        if sp_n[sid] == 0 { continue; }
        let k0 = sid * 3;
        let ov01 = min(u_hi[k0], u_hi[k0 + 1]) - max(u_lo[k0], u_lo[k0 + 1]);
        if sp_n[sid] == 1 {
            if ov01 >= 38 && next_id < 16 {
                sp_i0[sid] = next_id; next_id += 1; any_split = true;
            } else { sp_n[sid] = 0; sp_x0[sid] = 10000; }
        } else {
            let ov12 = min(u_hi[k0 + 1], u_hi[k0 + 2]) - max(u_lo[k0 + 1], u_lo[k0 + 2]);
            let ov02 = min(u_hi[k0], u_hi[k0 + 2]) - max(u_lo[k0], u_lo[k0 + 2]);
            var keep0 = ov01 >= 38;
            var keep1 = ov12 >= 38;
            if !keep0 && !keep1 && ov02 >= 38 { keep1 = true; }
            if keep0 && next_id < 16 { sp_i0[sid] = next_id; next_id += 1; } else { keep0 = false; sp_x0[sid] = 10000; }
            if keep1 && next_id < 16 { sp_i1[sid] = next_id; next_id += 1; } else { keep1 = false; sp_x1[sid] = 10000; }
            if keep0 || keep1 { any_split = true; } else { sp_n[sid] = 0; }
        }
    }
    if !any_split { return; }
    for i in 0..gbuf.len {
        let g: i64 = gt_inst[i];
        if g > 0 && g < 10 && sp_n[g] > 0 {
            let x = i % w;
            if x >= sp_x1[g] { gt_inst[i] = sp_i1[g]; }
            else if x >= sp_x0[g] { gt_inst[i] = sp_i0[g]; }
        }
    }
}

// ============================================================================
// Canonical Multi-GPU Open, World Upload & 2-Pass CCTV+Main Dispatch Helpers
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
