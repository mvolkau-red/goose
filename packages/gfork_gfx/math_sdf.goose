// Portable `#gpu::kernel`-Callable Procedural Math, 2D/3D SDFs, Procedural Noise,
// Nyquist-Gated FBM, Toksvig Roughness, Cel Shading & Compact Octahedral G-Buffer Packing
// (`packages/gfork_gfx/math_sdf.goose`)
namespace gfork_gfx;

import math;

pure inline fn f_min(a: f32, b: f32) -> f32 = if a < b { a } else { b };
pure inline fn f_max(a: f32, b: f32) -> f32 = if a > b { a } else { b };
pure inline fn f_abs(a: f32) -> f32 = if a < 0.0 { -a } else { a };
// NaN-safe clamp: `f_clamp(NaN, lo, hi) == lo` (since `NaN > lo` is false -> returns `lo`, then `lo < hi` -> `lo`).
pure inline fn f_clamp(x: f32, lo: f32, hi: f32) -> f32 = f_min(f_max(x, lo), hi);
pure inline fn f_clamp01(x: f32) -> f32 = f_clamp(x, 0.0, 1.0);
pure inline fn f_mix(a: f32, b: f32, t: f32) -> f32 = a + (b - a) * t;
pure inline fn f_pow2(x: f32) -> f32 = x * x;
pure inline fn f_pow3(x: f32) -> f32 = x * x * x;
pure inline fn f_pow4(x: f32) -> f32 { let s = x * x; return s * s; }
pure inline fn f_pow8(x: f32) -> f32 { let s = x * x; let q = s * s; return q * q; }
pure inline fn f_pow16(x: f32) -> f32 { let s = x * x; let q = s * s; let o = q * q; return o * o; }
pure inline fn f_pow32(x: f32) -> f32 { let o = f_pow16(x); return o * o; }

// Pure GPU-safe `atan2` (no extern call; max error < 0.004 rad across full [-pi, pi])
pure inline fn f_atan2(y: f32, x: f32) -> f32 {
    let ax = f_abs(x);
    let ay = f_abs(y);
    let mx = f_max(ax, ay);
    if mx < 1.0e-6 { return 0.0; }
    let mn = f_min(ax, ay);
    let a = mn / mx;
    let s = a * a;
    var r = ((-0.0464964749 * s + 0.15931422) * s - 0.327622764) * s * a + a;
    if ay > ax { r = 1.5707963 - r; }
    if x < 0.0 { r = 3.14159265 - r; }
    return if y < 0.0 { -r } else { r };
}

// Pure GPU-safe `asin` (Abramowitz & Stegun 4.4.45; max error < 1.5e-5)
pure inline fn f_asin(x_in: f32) -> f32 {
    let x = f_clamp(x_in, -1.0, 1.0);
    let a = f_abs(x);
    let r = 1.5707963 - sqrt(f_max(0.0, 1.0 - a)) * (1.5707288 + a * (-0.2121144 + a * (0.0742610 - 0.0187293 * a)));
    return if x < 0.0 { -r } else { r };
}

pure inline fn px_r(p: u32) -> f32 = ((p >> 16) & 255) * (1.0 / 255.0);
pure inline fn px_g(p: u32) -> f32 = ((p >> 8)  & 255) * (1.0 / 255.0);
pure inline fn px_b(p: u32) -> f32 = (p & 255) * (1.0 / 255.0);

pure inline fn f_fract(x: f32) -> f32 = x - floor(x);

pure inline fn f_smoothstep(e0: f32, e1: f32, x: f32) -> f32 {
    let d = e1 - e0;
    let ad = f_abs(d);
    let sd = if ad < 1.0e-5 { if d < 0.0 { -1.0e-5 } else { 1.0e-5 } } else { d };
    let t = f_clamp01((x - e0) / sd);
    return t * t * (3.0 - 2.0 * t);
}

// IQ polynomial smooth minimum (`k > 0`) & smooth maximum for organic SDF blending.
pure inline fn f_smin(a: f32, b: f32, k: f32) -> f32 {
    let kk = f_max(k, 1.0e-5);
    let h = f_max(kk - f_abs(a - b), 0.0) / kk;
    return f_min(a, b) - h * h * kk * 0.25;
}

pure inline fn f_smax(a: f32, b: f32, k: f32) -> f32 = -f_smin(-a, -b, k);

// Shared 1-step Secant root refinement for raymarchers (sub-voxel silhouette snapping, zero register bloat)
pure inline fn secant_snap(t_prev: f32, d_prev: f32, t: f32, d: f32) -> f32 {
    let dn = d_prev - d;
    return if dn > 1.0e-4 && d_prev > 0.0 { f_clamp(t_prev + (t - t_prev) * d_prev / dn, t_prev, t) } else { t };
}

// 2D Analytic SDFs (AA HUDs, reticles, decals, UI badges)
pure inline fn sd_box2d(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = f_abs(px) - bx + r;
    let qy = f_abs(py) - by + r;
    let ox = f_max(qx, 0.0);
    let oy = f_max(qy, 0.0);
    return sqrt(ox * ox + oy * oy) + f_min(f_max(qx, qy), 0.0) - r;
}

pure inline fn sd_seg2d(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax; let pay = py - ay;
    let bax = bx - ax; let bay = by - ay;
    let h = f_clamp01((pax * bax + pay * bay) / f_max(bax * bax + bay * bay, 1.0e-6));
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    return sqrt(dx * dx + dy * dy);
}

// 3D Analytic SDFs (articulated characters, props, foliage puffs, weapons)
pure inline fn sd_sphere(px: f32, py: f32, pz: f32, r: f32) -> f32 =
    sqrt(px * px + py * py + pz * pz) - r;

pure inline fn sd_capsule(px: f32, py: f32, pz: f32,
                          ax: f32, ay: f32, az: f32,
                          bx: f32, by: f32, bz: f32, r: f32) -> f32 {
    let pax = px - ax; let pay = py - ay; let paz = pz - az;
    let bax = bx - ax; let bay = by - ay; let baz = bz - az;
    let h = f_clamp01((pax * bax + pay * bay + paz * baz) / f_max(bax * bax + bay * bay + baz * baz, 1.0e-6));
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    let dz = paz - baz * h;
    return sqrt(dx * dx + dy * dy + dz * dz) - r;
}

pure inline fn sd_ellipsoid(px: f32, py: f32, pz: f32, rx: f32, ry: f32, rz: f32) -> f32 {
    let rx_c = f_max(rx, 1.0e-4);
    let ry_c = f_max(ry, 1.0e-4);
    let rz_c = f_max(rz, 1.0e-4);
    let irx = 1.0 / rx_c;
    let iry = 1.0 / ry_c;
    let irz = 1.0 / rz_c;
    let q0x = px * irx; let q0y = py * iry; let q0z = pz * irz;
    let k0 = sqrt(q0x * q0x + q0y * q0y + q0z * q0z);
    let q1x = q0x * irx; let q1y = q0y * iry; let q1z = q0z * irz;
    let k1 = sqrt(q1x * q1x + q1y * q1y + q1z * q1z);
    if k1 < 1.0e-7 { return -f_min(rx_c, f_min(ry_c, rz_c)); }
    return k0 * (k0 - 1.0) / k1;
}

pure inline fn sd_round_box(px: f32, py: f32, pz: f32, bx: f32, by: f32, bz: f32, r: f32) -> f32 {
    let qx = f_abs(px) - bx + r;
    let qy = f_abs(py) - by + r;
    let qz = f_abs(pz) - bz + r;
    let ox = f_max(qx, 0.0);
    let oy = f_max(qy, 0.0);
    let oz = f_max(qz, 0.0);
    return sqrt(ox * ox + oy * oy + oz * oz) + f_min(f_max(qx, f_max(qy, qz)), 0.0) - r;
}

// Fast GPU-safe hash & value noise (sin-free integer/rational mix for deterministic SPIR-V/PTX parity)
pure inline fn hash21(x: f32, y: f32) -> f32 {
    let px = f_fract(x * 0.1031);
    let py = f_fract(y * 0.1030);
    let pz = f_fract(x * 0.0973);
    let d = px * (py + 33.33) + py * (pz + 33.33) + pz * (px + 33.33);
    return f_fract((px + d + py + d) * (pz + d));
}

pure inline fn hash31(x: f32, y: f32, z: f32) -> f32 {
    let px = f_fract(x * 0.1031);
    let py = f_fract(y * 0.1030);
    let pz = f_fract(z * 0.0973);
    let d = px * (py + 33.33) + py * (pz + 33.33) + pz * (px + 33.33);
    return f_fract(((px + d) + (py + d)) * (pz + d));
}

pure inline fn vnoise2(x: f32, y: f32) -> f32 {
    let ix = floor(x); let iy = floor(y);
    let fx = x - ix; let fy = y - iy;
    let ux = fx * fx * (3.0 - 2.0 * fx);
    let uy = fy * fy * (3.0 - 2.0 * fy);
    let a = hash21(ix,       iy);
    let b = hash21(ix + 1.0, iy);
    let c = hash21(ix,       iy + 1.0);
    let d = hash21(ix + 1.0, iy + 1.0);
    return f_mix(f_mix(a, b, ux), f_mix(c, d, ux), uy);
}

pure inline fn vnoise3(x: f32, y: f32, z: f32) -> f32 {
    let ix = floor(x); let iy = floor(y); let iz = floor(z);
    let fx = x - ix; let fy = y - iy; let fz = z - iz;
    let ux = fx * fx * (3.0 - 2.0 * fx);
    let uy = fy * fy * (3.0 - 2.0 * fy);
    let uz = fz * fz * (3.0 - 2.0 * fz);
    let n000 = hash31(ix,       iy,       iz);
    let n100 = hash31(ix + 1.0, iy,       iz);
    let n010 = hash31(ix,       iy + 1.0, iz);
    let n110 = hash31(ix + 1.0, iy + 1.0, iz);
    let n001 = hash31(ix,       iy,       iz + 1.0);
    let n101 = hash31(ix + 1.0, iy,       iz + 1.0);
    let n011 = hash31(ix,       iy + 1.0, iz + 1.0);
    let n111 = hash31(ix + 1.0, iy + 1.0, iz + 1.0);
    let z0 = f_mix(f_mix(n000, n100, ux), f_mix(n010, n110, ux), uy);
    let z1 = f_mix(f_mix(n001, n101, ux), f_mix(n011, n111, ux), uy);
    return f_mix(z0, z1, uz);
}

pure inline fn fbm2(x: f32, y: f32) -> f32 {
    let a = vnoise2(x, y) * 0.52;
    let b = vnoise2(x * 2.03 + 17.1, y * 2.03 + 9.4) * 0.28;
    let c = vnoise2(x * 4.07 + 31.7, y * 4.07 + 43.2) * 0.14;
    let d = vnoise2(x * 8.11 + 59.3, y * 8.11 + 21.8) * 0.06;
    return a + b + c + d;
}

// Clean-room Olano & Baker (2010) scale-gated band-limiting weight (`0` when feature width `w <= px`, `1` when `w >= 3*px`)
pure inline fn band_keep(w: f32, px: f32) -> f32 =
    f_smoothstep(1.0, 3.0, w / f_max(px, 1.0e-6));

// Scale-gated 3-octave 2D FBM with nested early-out warp skip (`0` ALU on sub-pixel octaves!)
pure inline fn fbm2_px(x: f32, y: f32, px: f32, base_f: f32) -> f32 {
    let inv_f: f32 = 1.0 / f_max(base_f, 1.0e-5);
    var acc: f32 = 0.5;
    let w1 = band_keep(inv_f, px);
    if w1 > 0.01 {
        acc += (vnoise2(x, y) - 0.5) * 0.56 * w1;
        let w2 = band_keep(inv_f * 0.4926, px);
        if w2 > 0.01 {
            acc += (vnoise2(x * 2.03 + 11.7, y * 2.03 + 5.3) - 0.5) * 0.28 * w2;
            let w3 = band_keep(inv_f * 0.2445, px);
            if w3 > 0.01 { acc += (vnoise2(x * 4.09 + 29.1, y * 4.09 + 19.7) - 0.5) * 0.16 * w3; }
        }
    }
    return acc;
}

// Scale-gated 3-octave 3D FBM with nested early-out warp skip (UV-free solid materials!)
pure inline fn fbm3_px(x: f32, y: f32, z: f32, px: f32, base_f: f32) -> f32 {
    let inv_f: f32 = 1.0 / f_max(base_f, 1.0e-5);
    var acc: f32 = 0.5;
    let w1 = band_keep(inv_f, px);
    if w1 > 0.01 {
        acc += (vnoise3(x, y, z) - 0.5) * 0.54 * w1;
        let w2 = band_keep(inv_f * 0.4950, px);
        if w2 > 0.01 {
            acc += (vnoise3(x * 2.02 + 13.7, y * 2.02 + 7.3, z * 2.02 + 19.1) - 0.5) * 0.28 * w2;
            let w3 = band_keep(inv_f * 0.2469, px);
            if w3 > 0.01 { acc += (vnoise3(x * 4.05 + 29.4, y * 4.05 + 41.2, z * 4.05 + 11.8) - 0.5) * 0.18 * w3; }
        }
    }
    return acc;
}

// Clean-room LEADR / Toksvig normal-variance-to-GGX-roughness folding (`(1 - keep^2) * slope_var` -> `alpha^2 = r0^4`)
pure inline fn leadr_rough_fold(r0: f32, slope_var: f32, keep: f32) -> f32 {
    let a2 = r0 * r0 * r0 * r0;
    let k = f_clamp01(keep);
    let lost = f_max(slope_var, 0.0) * (1.0 - k * k);
    return sqrt(sqrt(f_clamp(a2 + lost, 0.002, 0.96)));
}

pure inline fn toksvig_rough(r0: f32, slope_var: f32) -> f32 =
    leadr_rough_fold(r0, slope_var, 0.0);

// Distance-blended hash-cell micro-glint sparkle (crisp close up, 0 Nyquist shimmer for `px >= cell`!)
pure inline fn micro_glint_spark(wx: f32, wy: f32, wz: f32,
                                 hx: f32, hy: f32, hz: f32, px: f32, cell: f32) -> f32 {
    let k = band_keep(cell, px);
    if k <= 0.01 { return 0.0; }
    let inv_c: f32 = 1.0 / f_max(cell, 1.0e-4);
    let ix = floor(wx * inv_c); let iy = floor(wy * inv_c); let iz = floor(wz * inv_c);
    let gx = hash31(ix, iy, iz) - 0.5;
    let gy = hash31(ix + 17.3, iy + 5.1, iz + 11.7) - 0.5;
    let gz = hash31(ix + 31.1, iy + 23.7, iz + 7.9) - 0.5;
    let inv_g = 1.0 / f_max(sqrt(gx * gx + gy * gy + gz * gz), 1.0e-4);
    let align = f_clamp01((gx * hx + gy * hy + gz * hz) * inv_g);
    return f_pow16(align) * k;
}

// Clean-room 1-pass UV-free 3D stratified solid band (`[-1..1]`, 0 extra SSBOs, 0 finite-diff Voronoi, SIMD16-lean!)
// Smoothly warps 3D layers so carved `CLAY_OP_SUB` craters & CSG stone cliffs auto-expose organic marbled interiors.
pure inline fn strata_solid_band(wx: f32, wy: f32, wz: f32, px: f32) -> f32 {
    let k_st = band_keep(0.24, px);
    if k_st <= 0.01 { return 0.0; }
    let w1 = sin(wx * 1.15 + wz * 0.85) * cos(wz * 1.35 - wx * 0.70);
    let w2 = sin(wx * 2.40 - wy * 1.10 + wz * 1.90) * 0.45;
    return sin(wy * 5.8 + (w1 + w2) * 1.65 + wx * 0.25 - wz * 0.20) * k_st;
}

// Wet / syrup glaze puddle roughness flattening (`wet_film > micro_h` smoothly flattens roughness -> `0.04`!)
pure inline fn strata_wet_rough(base_rough: f32, micro_h: f32, wet_film: f32) -> f32 {
    let sub = f_smoothstep(micro_h - 0.06, micro_h + 0.06, wet_film);
    return f_mix(base_rough, 0.04, sub);
}

// 3-band Makoto Shinkai / Studio Ghibli cel-shading light ramp (never harsh aliasing, never muddy!)
pure inline fn cel_band3(ndotl: f32) -> f32 {
    let b1 = f_smoothstep(-0.08, 0.06, ndotl);
    let b2 = f_smoothstep(0.42, 0.56, ndotl);
    return 0.18 + 0.44 * b1 + 0.38 * b2;
}

// Compact BGRA8 (`0xFFRRGGBB`) pixel packing & unpacking
pure inline fn pack_bgra_f32(r: f32, g: f32, b: f32) -> u32 {
    let ri = f_clamp(r * 255.0 + 0.5, 0.0, 255.0) as! u32;
    let gi = f_clamp(g * 255.0 + 0.5, 0.0, 255.0) as! u32;
    let bi = f_clamp(b * 255.0 + 0.5, 0.0, 255.0) as! u32;
    return 0xFF000000 | (ri << 16) | (gi << 8) | bi;
}

// Compact 32-bit G-Buffer packer for Pass 1 -> Pass 2 anime outlines & depth-occluded lens flare:
//   bits  0..15: quantized depth (`0..65535`, range `0..160 m`, `65535 = sky`)
//   bits 16..20: octahedral normal X (`0..31`)
//   bits 21..25: octahedral normal Y (`0..31`)
//   bits 26..31: outline entity/material ID (`0..63`, `0 = sky/water/no-outline`)
pure inline fn pack_gbuf_anime(depth: f32, nx: f32, ny: f32, nz: f32, oid: u32) -> u32 {
    let d16 = f_clamp(depth * (65534.0 / 160.0), 0.0, 65535.0) as! u32;
    let l1 = f_max(f_abs(nx) + f_abs(ny) + f_abs(nz), 1.0e-5);
    var ox = nx / l1;
    var oy = ny / l1;
    if nz < 0.0 {
        let sx: f32 = if ox >= 0.0 { 1.0 } else { -1.0 };
        let sy: f32 = if oy >= 0.0 { 1.0 } else { -1.0 };
        let tx = (1.0 - f_abs(oy)) * sx;
        let ty = (1.0 - f_abs(ox)) * sy;
        ox = tx; oy = ty;
    }
    let qx = f_clamp((ox * 0.5 + 0.5) * 31.0 + 0.5, 0.0, 31.0) as! u32;
    let qy = f_clamp((oy * 0.5 + 0.5) * 31.0 + 0.5, 0.0, 31.0) as! u32;
    return (d16 & 65535) | ((qx & 31) << 16) | ((qy & 31) << 21) | ((oid & 63) << 26);
}

// Interleaved Gradient Noise (Jimenez 2014 — 0 textures, 0 temporal ghosting, ideal for A-Trous blur!)
pure inline fn ign_noise(px: f32, py: f32) -> f32 =
    f_fract(52.9829189 * f_fract(0.06711056 * px + 0.00583715 * py));

// Pack 4 normalized `[0..1]` floats into `RGBA8` (`(a<<24)|(r<<16)|(g<<8)|b`)
pure inline fn pack_rgba8(r: f32, g: f32, b: f32, a: f32) -> u32 {
    let ri = f_clamp(r * 255.0 + 0.5, 0.0, 255.0) as! u32;
    let gi = f_clamp(g * 255.0 + 0.5, 0.0, 255.0) as! u32;
    let bi = f_clamp(b * 255.0 + 0.5, 0.0, 255.0) as! u32;
    let ai = f_clamp(a * 255.0 + 0.5, 0.0, 255.0) as! u32;
    return (ai << 24) | (ri << 16) | (gi << 8) | bi;
}

// Exact inverse of `pack_gbuf_anime` 5+5-bit octahedral normal (1 `sqrt` per normal instead of 3!)
pure inline fn unpack_gbuf_oct_x(aux: u32) -> f32 = ((aux >> 16) & 31) * (2.0 / 31.0) - 1.0;
pure inline fn unpack_gbuf_oct_y(aux: u32) -> f32 = ((aux >> 21) & 31) * (2.0 / 31.0) - 1.0;
pure inline fn oct_unfold_x(ox: f32, oy: f32, oz: f32) -> f32 =
    if oz < 0.0 { (1.0 - f_abs(oy)) * (if ox >= 0.0 { 1.0 } else { -1.0 }) } else { ox };
pure inline fn oct_unfold_y(ox: f32, oy: f32, oz: f32) -> f32 =
    if oz < 0.0 { (1.0 - f_abs(ox)) * (if oy >= 0.0 { 1.0 } else { -1.0 }) } else { oy };

// Single-`sqrt` dot product between unit normal `(cnx,cny,cnz)` and packed `pack_gbuf_anime` normal in `aux`!
pure inline fn oct_dot_aux(cnx: f32, cny: f32, cnz: f32, aux: u32) -> f32 {
    let ox: f32 = unpack_gbuf_oct_x(aux);
    let oy: f32 = unpack_gbuf_oct_y(aux);
    let oz: f32 = 1.0 - f_abs(ox) - f_abs(oy);
    let rx: f32 = oct_unfold_x(ox, oy, oz);
    let ry: f32 = oct_unfold_y(ox, oy, oz);
    let inv: f32 = 1.0 / f_max(sqrt(rx * rx + ry * ry + oz * oz), 1.0e-5);
    return f_clamp01((cnx * rx + cny * ry + cnz * oz) * inv);
}

// Shared analytic ray-sphere entry distance (`< 0.0` on miss, `0.02` when inside)
pure inline fn hit_sphere_t0(ox: f32, oy: f32, oz: f32, dx: f32, dy: f32, dz: f32,
                             cx: f32, cy: f32, cz: f32, r: f32) -> f32 {
    let lx = ox - cx; let ly = oy - cy; let lz = oz - cz;
    let b = lx * dx + ly * dy + lz * dz;
    let c = lx * lx + ly * ly + lz * lz - r * r;
    let disc = b * b - c;
    if disc < 0.0 { return -1.0; }
    let s = sqrt(disc);
    let t0 = -b - s;
    if t0 > 0.02 { return t0; }
    let t1 = -b + s;
    return if t1 > 0.02 { 0.02 } else { -1.0 };
}

// Shared equirectangular sky-dome (`el in [-0.10, pi/2]`) scalar UV, nearest-index & bilinear BGRA helpers
pure inline fn sky_eq_fx(rdx: f32, rdz: f32, sky_w: i64) -> f32 =
    f_fract(f_atan2(rdx, -rdz) * (0.5 / 3.14159265) + 1.5) * (sky_w - 1);

pure inline fn sky_eq_fy(rdy: f32, sky_h: i64) -> f32 =
    f_clamp01((f_asin(f_clamp(rdy, -0.999, 0.999)) + 0.10) / 1.6707963) * (sky_h - 1);

pure inline fn sky_idx_clamp(ix: u32, iy: u32, sky_w: i64, sky_h: i64) -> u32 {
    if sky_w <= 0 || sky_h <= 0 || sky_w > 16384 || sky_h > 16384 { return 0; }
    return (if iy < (sky_h as! u32) { iy } else { (sky_h - 1) as! u32 }) * (sky_w as! u32) + (ix % (sky_w as! u32));
}

pure inline fn sky_eq_idx(rdx: f32, rdy: f32, rdz: f32, sky_w: i64, sky_h: i64) -> u32 {
    if sky_w <= 0 || sky_h <= 0 || sky_w > 16384 || sky_h > 16384 { return 0; }
    let ix = f_clamp(floor(sky_eq_fx(rdx, rdz, sky_w)), 0.0, sky_w - 1) as! u32;
    let iy = f_clamp(floor(sky_eq_fy(rdy, sky_h)), 0.0, sky_h - 1) as! u32;
    return sky_idx_clamp(ix, iy, sky_w, sky_h);
}

pure inline fn sky_bilerp_bgra(p00: u32, p10: u32, p01: u32, p11: u32, tx: f32, ty: f32) -> u32 {
    let r = f_mix(f_mix(px_r(p00), px_r(p10), tx), f_mix(px_r(p01), px_r(p11), tx), ty);
    let g = f_mix(f_mix(px_g(p00), px_g(p10), tx), f_mix(px_g(p01), px_g(p11), tx), ty);
    let b = f_mix(f_mix(px_b(p00), px_b(p10), tx), f_mix(px_b(p01), px_b(p11), tx), ty);
    return pack_bgra_f32(r, g, b);
}

// Shared `-Z`-forward camera basis packer (`out[0..12] = [pos, fwd, rgt, up]`) for outdoor pilots!
fn pack_cam_basis(out: f32[:], cam_x: f32, cam_y: f32, cam_z: f32, yaw: f32, pitch: f32) {
    if out.len < 12 { return; }
    if !(f_abs(cam_x) <= 1.0e7 && f_abs(cam_y) <= 1.0e7 && f_abs(cam_z) <= 1.0e7 && f_abs(yaw) <= 1.0e7 && f_abs(pitch) <= 1.0e7) { return; }
    let cp = cos(pitch); let sp = sin(pitch);
    let sy = sin(yaw);   let cy = cos(yaw);
    out[0] = cam_x;      out[1] = cam_y; out[2] = cam_z;
    out[3] = sy * cp;    out[4] = sp;    out[5] = -cy * cp;
    out[6] = cy;         out[7] = 0.0;   out[8] = sy;
    out[9] = -sy * sp;   out[10] = cp;   out[11] = cy * sp;
}

#assert !effects<pack_cam_basis>().has(Alloc) && !effects<pack_cam_basis>().has(Blocking);
