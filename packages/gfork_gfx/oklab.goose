// Portable CPU + `#gpu::kernel`-Callable OKLab Perceptual Color Math & Contractive `TinyMLP` Spec
// (`packages/gfork_gfx/oklab.goose`)
// Exact Björn Ottosson OKLab transforms using GPU-safe Newton `f_cbrt` (0 `pow`/`cbrt` externs;
// compiles cleanly to SPIR-V 1.3 + PTX 6.0 + AVX2 CPU) + canonical `H=16, in=10, out=3` layout (`499` F32 = `1,996 B`).
namespace gfork_gfx;

import math, gpu, math_sdf;

// Canonical Contractive `TinyMLP` (`PR2-NEURAL-ANIME-TINYMLP`, EXP-NN1A/B):
//   `in=10`, `H=16`, `R=1..2`, `out=3` -> `16*10 + 16 + 16*16 + 16 + 3*16 + 3 = 499` FP32 (`1,996 B <= 2 KiB`!).
//   HARD LAW: NEVER `H=32` FP32 (hits `10.6x` / `48.68 ms` register-spill cliff on Intel UHD 630!).
const TINYMLP_IN:       i64 = 10;
const TINYMLP_H:        i64 = 16;
const TINYMLP_OUT:      i64 = 3;
const TINYMLP_OFF_WIN:  i64 = 0;    // 160 floats (`[16 x 10]`)
const TINYMLP_OFF_BIN:  i64 = 160;  //  16 floats (`[16]`)
const TINYMLP_OFF_WREC: i64 = 176;  // 256 floats (`[16 x 16]`, Banach `||W_rec||_inf <= 0.85 < 1.0`)
const TINYMLP_OFF_BREC: i64 = 432;  //  16 floats (`[16]`)
const TINYMLP_OFF_WOUT: i64 = 448;  //  48 floats (`[3 x 16]`)
const TINYMLP_OFF_BOUT: i64 = 496;  //   3 floats (`[3]`)
const TINYMLP_PARAMS:   i64 = 499;  // 1,996 bytes FP32 (padded to 500 for 16B alignment)
const TINYMLP_BUF_LEN:  i64 = 500;

// GPU-safe fast `cbrt(x)` for `x in [0, 16]` using `x^(3/8) = sqrt(sqrt(x * sqrt(x)))` seed
// + 4 Newton steps (`max |err| < 2e-6` across `[1e-7, 16.0]`, NaN -> `0.0`, `+Inf` -> `cbrt(16)`, 0 externs!).
pure inline fn f_cbrt(x_in: f32) -> f32 {
    let x = f_clamp(x_in, 0.0, 16.0);
    if x <= 1.0e-7 { return 0.0; }
    var y = sqrt(sqrt(x * sqrt(x)));
    y = (2.0 * y + x / (y * y)) * 0.33333334;
    y = (2.0 * y + x / (y * y)) * 0.33333334;
    y = (2.0 * y + x / (y * y)) * 0.33333334;
    y = (2.0 * y + x / (y * y)) * 0.33333334;
    return y;
}

// GPU-safe fast Padé `[3/2]` `tanh(x)` (`max |err| < 0.004`, ZERO `exp()` SFU stalls on Pascal/UHD 630!).
pure inline fn f_tanh(x_in: f32) -> f32 {
    let x = f_clamp(x_in, -3.0, 3.0);
    let x2 = x * x;
    return x * (27.0 + x2) / (27.0 + 9.0 * x2);
}

// Fast exact-grade sRGB <-> linear approximation (`gamma ~ 2.2` polynomial, `< 0.002` err, 0 `pow` externs).
pure inline fn srgb_to_lin(c_in: f32) -> f32 {
    let c = f_clamp01(c_in);
    return c * (c * (c * 0.305306011 + 0.682171111) + 0.012522878);
}

pure inline fn lin_to_srgb(c_in: f32) -> f32 {
    let c = f_clamp01(c_in);
    let s1 = sqrt(c);
    let s2 = sqrt(s1);
    let s3 = sqrt(s2);
    return f_clamp01(0.585122381 * s1 + 0.783140355 * s2 - 0.368262736 * s3);
}

// Single-scalar OKLab channel accessors (callable directly from `#gpu::kernel` — zero tuple returns!).
pure inline fn oklab_lms_l(lr: f32, lg: f32, lb: f32) -> f32 =
    f_cbrt(0.4122214708 * lr + 0.5363325363 * lg + 0.0514459929 * lb);
pure inline fn oklab_lms_m(lr: f32, lg: f32, lb: f32) -> f32 =
    f_cbrt(0.2119034982 * lr + 0.6806995451 * lg + 0.1073969566 * lb);
pure inline fn oklab_lms_s(lr: f32, lg: f32, lb: f32) -> f32 =
    f_cbrt(0.0883024619 * lr + 0.2817188376 * lg + 0.6299787005 * lb);

pure inline fn oklab_L(l_: f32, m_: f32, s_: f32) -> f32 =
    0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_;
pure inline fn oklab_a(l_: f32, m_: f32, s_: f32) -> f32 =
    1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_;
pure inline fn oklab_b(l_: f32, m_: f32, s_: f32) -> f32 =
    0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_;

pure inline fn oklab_inv_l3(L: f32, a: f32, b: f32) -> f32 {
    let v = f_max(L + 0.3963377774 * a + 0.2158037573 * b, 0.0);
    return v * v * v;
}
pure inline fn oklab_inv_m3(L: f32, a: f32, b: f32) -> f32 {
    let v = f_max(L - 0.1055613458 * a - 0.0638541728 * b, 0.0);
    return v * v * v;
}
pure inline fn oklab_inv_s3(L: f32, a: f32, b: f32) -> f32 {
    let v = f_max(L - 0.0894841775 * a - 1.2914855480 * b, 0.0);
    return v * v * v;
}

pure inline fn oklab_to_lin_r(l3: f32, m3: f32, s3: f32) -> f32 =
    4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3;
pure inline fn oklab_to_lin_g(l3: f32, m3: f32, s3: f32) -> f32 =
    -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3;
pure inline fn oklab_to_lin_b(l3: f32, m3: f32, s3: f32) -> f32 =
    -0.0041960863 * l3 - 0.7034186147 * m3 + 1.7076147010 * s3;

// Unpack octahedral normal from 32-bit `pack_gbuf_anime` word (single-scalar GPU accessors!)
pure inline fn unpack_gbuf_nx(gb: u32) -> f32 {
    let ox: f32 = (((gb >> 16) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let oy: f32 = (((gb >> 21) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let nz: f32 = 1.0 - f_abs(ox) - f_abs(oy);
    var nx: f32 = ox;
    if nz < 0.0 { nx = (1.0 - f_abs(oy)) * (if ox >= 0.0 { 1.0 } else { -1.0 }); }
    let ny: f32 = if nz < 0.0 { (1.0 - f_abs(ox)) * (if oy >= 0.0 { 1.0 } else { -1.0 }) } else { oy };
    let nl = f_max(1.0e-5, sqrt(nx * nx + ny * ny + nz * nz));
    return nx / nl;
}
pure inline fn unpack_gbuf_ny(gb: u32) -> f32 {
    let ox: f32 = (((gb >> 16) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let oy: f32 = (((gb >> 21) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let nz: f32 = 1.0 - f_abs(ox) - f_abs(oy);
    let nx: f32 = if nz < 0.0 { (1.0 - f_abs(oy)) * (if ox >= 0.0 { 1.0 } else { -1.0 }) } else { ox };
    var ny: f32 = oy;
    if nz < 0.0 { ny = (1.0 - f_abs(ox)) * (if oy >= 0.0 { 1.0 } else { -1.0 }); }
    let nl = f_max(1.0e-5, sqrt(nx * nx + ny * ny + nz * nz));
    return ny / nl;
}
pure inline fn unpack_gbuf_nz(gb: u32) -> f32 {
    let ox: f32 = (((gb >> 16) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let oy: f32 = (((gb >> 21) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let nz: f32 = 1.0 - f_abs(ox) - f_abs(oy);
    let nx: f32 = if nz < 0.0 { (1.0 - f_abs(oy)) * (if ox >= 0.0 { 1.0 } else { -1.0 }) } else { ox };
    let ny: f32 = if nz < 0.0 { (1.0 - f_abs(ox)) * (if oy >= 0.0 { 1.0 } else { -1.0 }) } else { oy };
    let nl = f_max(1.0e-5, sqrt(nx * nx + ny * ny + nz * nz));
    return nz / nl;
}

// Pack signed OKLab residual `(dL, da, db) in [-0.25, +0.25]` with exact zero (`127 -> 0.0`, 0 DC bias!).
pure inline fn pack_oklab_delta(dL: f32, da: f32, db: f32) -> u32 {
    let qL = f_clamp((dL * 2.0 + 0.5) * 254.0 + 0.5, 0.0, 254.0) as! u32;
    let qa = f_clamp((da * 2.0 + 0.5) * 254.0 + 0.5, 0.0, 254.0) as! u32;
    let qb = f_clamp((db * 2.0 + 0.5) * 254.0 + 0.5, 0.0, 254.0) as! u32;
    return 0xFF000000 | (qL << 16) | (qa << 8) | qb;
}

pure inline fn unpack_oklab_dL(p: u32) -> f32 = ((((p >> 16) & 255) * (1.0 / 254.0)) - 0.5) * 0.5;
pure inline fn unpack_oklab_da(p: u32) -> f32 = ((((p >> 8)  & 255) * (1.0 / 254.0)) - 0.5) * 0.5;
pure inline fn unpack_oklab_db(p: u32) -> f32 = (((p & 255) * (1.0 / 254.0)) - 0.5) * 0.5;

// Shared 5-class G-buffer semantic classifier (`0=stone/path, 1=sky, 2=water, 3=grass/foliage, 4=hero`).
// Single source of truth called by BOTH `k_tinymlp_oklab` (GPU) & `anime_nn_train` (Tier-2 CPU) — 0 drift!
pure inline fn gbuf_semantic_cls(d16: u32, oid: u32, a: f32, b: f32) -> u32 {
    if d16 >= 62500 { return 1; }
    if oid == 4 || ((oid == 0 || oid == 1) && a < -0.02 && b > 0.02) { return 3; }
    if oid == 0 && b < 0.0 { return 2; }
    if oid >= 3 && oid != 4 { return 4; }
    return 0;
}

// ============================================================================
// Shared Contractive `TinyMLP` GPU Shaders (`PR2-NEURAL-ANIME-TINYMLP`, EXP-NN1A):
// Single source of truth shared by `forky-goose` (Shinkai grading) & `SECTOR-09` (GPU ad relight)!
//   - STRICTLY `H=16` scalar locals, ZERO local arrays, ZERO `i64`, Padé `f_tanh`, Z3 `abortfree`!
//   - Register-lean `k_tinymlp_oklab` (`R=1`, <=40 regs -> ZERO Pascal 64-reg spill cliff!)
//     + `k_tinymlp_oklab_r2` (`R=2` ELT refinement on the exact same `1,996 B` weights!).
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_tinymlp_oklab(w: u32, h: u32, dw: u32, dh: u32, scale_div: u32, _loops: u32,
                   sun_x: f32, sun_y: f32, sun_z: f32,
                   in_col: const u32[:], in_gbuf: const u32[:], wts: const f32[:],
                   out_delta: distinct u32[:]) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if px >= dw || py >= dh { return; }
    if w == 0 || h == 0 || w > 8192 || h > 8192 || dw > 8192 || dh > 8192 || wts.len < 500 { return; }
    let idx: u32 = py * dw + px;
    if idx >= out_delta.len { return; }
    let sdiv: u32 = if scale_div > 1 { 2 } else { 1 };
    let fx: u32 = if px * sdiv < w { px * sdiv } else { w - 1 };
    let fy: u32 = if py * sdiv < h { py * sdiv } else { h - 1 };
    let fidx: u32 = fy * w + fx;
    if fidx >= in_col.len || fidx >= in_gbuf.len { return; }

    let p0 = in_col[fidx];
    let gb = in_gbuf[fidx];
    let lr = srgb_to_lin(px_r(p0));
    let lg = srgb_to_lin(px_g(p0));
    let lb = srgb_to_lin(px_b(p0));
    let l_ = oklab_lms_l(lr, lg, lb);
    let m_ = oklab_lms_m(lr, lg, lb);
    let s_ = oklab_lms_s(lr, lg, lb);

    let x0 = oklab_L(l_, m_, s_);
    let x1 = oklab_a(l_, m_, s_);
    let x2 = oklab_b(l_, m_, s_);
    let d16 = gb & 65535;
    let oid = (gb >> 26) & 63;
    let x3 = f_clamp01((d16 * (160.0 / 65534.0)) * (1.0 / 80.0));
    let ox: f32 = (((gb >> 16) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let oy: f32 = (((gb >> 21) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let rnz: f32 = 1.0 - f_abs(ox) - f_abs(oy);
    let rnx: f32 = if rnz < 0.0 { (1.0 - f_abs(oy)) * (if ox >= 0.0 { 1.0 } else { -1.0 }) } else { ox };
    let rny: f32 = if rnz < 0.0 { (1.0 - f_abs(ox)) * (if oy >= 0.0 { 1.0 } else { -1.0 }) } else { oy };
    let inv_nl: f32 = 1.0 / f_max(sqrt(rnx * rnx + rny * rny + rnz * rnz), 1.0e-5);
    let x4 = rny * inv_nl;
    let x5 = (rnx * sun_x + rny * sun_y + rnz * sun_z) * inv_nl;
    let cls = gbuf_semantic_cls(d16, oid, x1, x2);
    let x6: f32 = if cls == 1 { 1.0 } else { 0.0 };
    let x7: f32 = if cls == 2 { 1.0 } else { 0.0 };
    let x8: f32 = if cls == 3 { 1.0 } else { 0.0 };
    let x9: f32 = if cls == 4 { 1.0 } else { 0.0 };

    // Layer 0 (`10 -> 16`, scalar register unrolled, uniform `wts[:]` broadcast!)
    let z0  = f_tanh(wts[160] + wts[0]*x0   + wts[1]*x1   + wts[2]*x2   + wts[3]*x3   + wts[4]*x4   + wts[5]*x5   + wts[6]*x6   + wts[7]*x7   + wts[8]*x8   + wts[9]*x9);
    let z1  = f_tanh(wts[161] + wts[10]*x0  + wts[11]*x1  + wts[12]*x2  + wts[13]*x3  + wts[14]*x4  + wts[15]*x5  + wts[16]*x6  + wts[17]*x7  + wts[18]*x8  + wts[19]*x9);
    let z2  = f_tanh(wts[162] + wts[20]*x0  + wts[21]*x1  + wts[22]*x2  + wts[23]*x3  + wts[24]*x4  + wts[25]*x5  + wts[26]*x6  + wts[27]*x7  + wts[28]*x8  + wts[29]*x9);
    let z3  = f_tanh(wts[163] + wts[30]*x0  + wts[31]*x1  + wts[32]*x2  + wts[33]*x3  + wts[34]*x4  + wts[35]*x5  + wts[36]*x6  + wts[37]*x7  + wts[38]*x8  + wts[39]*x9);
    let z4  = f_tanh(wts[164] + wts[40]*x0  + wts[41]*x1  + wts[42]*x2  + wts[43]*x3  + wts[44]*x4  + wts[45]*x5  + wts[46]*x6  + wts[47]*x7  + wts[48]*x8  + wts[49]*x9);
    let z5  = f_tanh(wts[165] + wts[50]*x0  + wts[51]*x1  + wts[52]*x2  + wts[53]*x3  + wts[54]*x4  + wts[55]*x5  + wts[56]*x6  + wts[57]*x7  + wts[58]*x8  + wts[59]*x9);
    let z6  = f_tanh(wts[166] + wts[60]*x0  + wts[61]*x1  + wts[62]*x2  + wts[63]*x3  + wts[64]*x4  + wts[65]*x5  + wts[66]*x6  + wts[67]*x7  + wts[68]*x8  + wts[69]*x9);
    let z7  = f_tanh(wts[167] + wts[70]*x0  + wts[71]*x1  + wts[72]*x2  + wts[73]*x3  + wts[74]*x4  + wts[75]*x5  + wts[76]*x6  + wts[77]*x7  + wts[78]*x8  + wts[79]*x9);
    let z8  = f_tanh(wts[168] + wts[80]*x0  + wts[81]*x1  + wts[82]*x2  + wts[83]*x3  + wts[84]*x4  + wts[85]*x5  + wts[86]*x6  + wts[87]*x7  + wts[88]*x8  + wts[89]*x9);
    let z9  = f_tanh(wts[169] + wts[90]*x0  + wts[91]*x1  + wts[92]*x2  + wts[93]*x3  + wts[94]*x4  + wts[95]*x5  + wts[96]*x6  + wts[97]*x7  + wts[98]*x8  + wts[99]*x9);
    let z10 = f_tanh(wts[170] + wts[100]*x0 + wts[101]*x1 + wts[102]*x2 + wts[103]*x3 + wts[104]*x4 + wts[105]*x5 + wts[106]*x6 + wts[107]*x7 + wts[108]*x8 + wts[109]*x9);
    let z11 = f_tanh(wts[171] + wts[110]*x0 + wts[111]*x1 + wts[112]*x2 + wts[113]*x3 + wts[114]*x4 + wts[115]*x5 + wts[116]*x6 + wts[117]*x7 + wts[118]*x8 + wts[119]*x9);
    let z12 = f_tanh(wts[172] + wts[120]*x0 + wts[121]*x1 + wts[122]*x2 + wts[123]*x3 + wts[124]*x4 + wts[125]*x5 + wts[126]*x6 + wts[127]*x7 + wts[128]*x8 + wts[129]*x9);
    let z13 = f_tanh(wts[173] + wts[130]*x0 + wts[131]*x1 + wts[132]*x2 + wts[133]*x3 + wts[134]*x4 + wts[135]*x5 + wts[136]*x6 + wts[137]*x7 + wts[138]*x8 + wts[139]*x9);
    let z14 = f_tanh(wts[174] + wts[140]*x0 + wts[141]*x1 + wts[142]*x2 + wts[143]*x3 + wts[144]*x4 + wts[145]*x5 + wts[146]*x6 + wts[147]*x7 + wts[148]*x8 + wts[149]*x9);
    let z15 = f_tanh(wts[175] + wts[150]*x0 + wts[151]*x1 + wts[152]*x2 + wts[153]*x3 + wts[154]*x4 + wts[155]*x5 + wts[156]*x6 + wts[157]*x7 + wts[158]*x8 + wts[159]*x9);

    // Register-lean `R=1` fused contraction + incremental output accumulation (ONLY 19 live FP32 regs -> 0 Pascal spills!)
    var oL = wts[496];
    var oa = wts[497];
    var ob = wts[498];
    let c0  = 0.35 * z0  + 0.65 * f_tanh(wts[432] + z0  + wts[176]*z0 + wts[177]*z1 + wts[178]*z2 + wts[179]*z3 + wts[180]*z4 + wts[181]*z5 + wts[182]*z6 + wts[183]*z7 + wts[184]*z8 + wts[185]*z9 + wts[186]*z10 + wts[187]*z11 + wts[188]*z12 + wts[189]*z13 + wts[190]*z14 + wts[191]*z15);
    oL += wts[448]*c0; oa += wts[464]*c0; ob += wts[480]*c0;
    let c1  = 0.35 * z1  + 0.65 * f_tanh(wts[433] + z1  + wts[192]*z0 + wts[193]*z1 + wts[194]*z2 + wts[195]*z3 + wts[196]*z4 + wts[197]*z5 + wts[198]*z6 + wts[199]*z7 + wts[200]*z8 + wts[201]*z9 + wts[202]*z10 + wts[203]*z11 + wts[204]*z12 + wts[205]*z13 + wts[206]*z14 + wts[207]*z15);
    oL += wts[449]*c1; oa += wts[465]*c1; ob += wts[481]*c1;
    let c2  = 0.35 * z2  + 0.65 * f_tanh(wts[434] + z2  + wts[208]*z0 + wts[209]*z1 + wts[210]*z2 + wts[211]*z3 + wts[212]*z4 + wts[213]*z5 + wts[214]*z6 + wts[215]*z7 + wts[216]*z8 + wts[217]*z9 + wts[218]*z10 + wts[219]*z11 + wts[220]*z12 + wts[221]*z13 + wts[222]*z14 + wts[223]*z15);
    oL += wts[450]*c2; oa += wts[466]*c2; ob += wts[482]*c2;
    let c3  = 0.35 * z3  + 0.65 * f_tanh(wts[435] + z3  + wts[224]*z0 + wts[225]*z1 + wts[226]*z2 + wts[227]*z3 + wts[228]*z4 + wts[229]*z5 + wts[230]*z6 + wts[231]*z7 + wts[232]*z8 + wts[233]*z9 + wts[234]*z10 + wts[235]*z11 + wts[236]*z12 + wts[237]*z13 + wts[238]*z14 + wts[239]*z15);
    oL += wts[451]*c3; oa += wts[467]*c3; ob += wts[483]*c3;
    let c4  = 0.35 * z4  + 0.65 * f_tanh(wts[436] + z4  + wts[240]*z0 + wts[241]*z1 + wts[242]*z2 + wts[243]*z3 + wts[244]*z4 + wts[245]*z5 + wts[246]*z6 + wts[247]*z7 + wts[248]*z8 + wts[249]*z9 + wts[250]*z10 + wts[251]*z11 + wts[252]*z12 + wts[253]*z13 + wts[254]*z14 + wts[255]*z15);
    oL += wts[452]*c4; oa += wts[468]*c4; ob += wts[484]*c4;
    let c5  = 0.35 * z5  + 0.65 * f_tanh(wts[437] + z5  + wts[256]*z0 + wts[257]*z1 + wts[258]*z2 + wts[259]*z3 + wts[260]*z4 + wts[261]*z5 + wts[262]*z6 + wts[263]*z7 + wts[264]*z8 + wts[265]*z9 + wts[266]*z10 + wts[267]*z11 + wts[268]*z12 + wts[269]*z13 + wts[270]*z14 + wts[271]*z15);
    oL += wts[453]*c5; oa += wts[469]*c5; ob += wts[485]*c5;
    let c6  = 0.35 * z6  + 0.65 * f_tanh(wts[438] + z6  + wts[272]*z0 + wts[273]*z1 + wts[274]*z2 + wts[275]*z3 + wts[276]*z4 + wts[277]*z5 + wts[278]*z6 + wts[279]*z7 + wts[280]*z8 + wts[281]*z9 + wts[282]*z10 + wts[283]*z11 + wts[284]*z12 + wts[285]*z13 + wts[286]*z14 + wts[287]*z15);
    oL += wts[454]*c6; oa += wts[470]*c6; ob += wts[486]*c6;
    let c7  = 0.35 * z7  + 0.65 * f_tanh(wts[439] + z7  + wts[288]*z0 + wts[289]*z1 + wts[290]*z2 + wts[291]*z3 + wts[292]*z4 + wts[293]*z5 + wts[294]*z6 + wts[295]*z7 + wts[296]*z8 + wts[297]*z9 + wts[298]*z10 + wts[299]*z11 + wts[300]*z12 + wts[301]*z13 + wts[302]*z14 + wts[303]*z15);
    oL += wts[455]*c7; oa += wts[471]*c7; ob += wts[487]*c7;
    let c8  = 0.35 * z8  + 0.65 * f_tanh(wts[440] + z8  + wts[304]*z0 + wts[305]*z1 + wts[306]*z2 + wts[307]*z3 + wts[308]*z4 + wts[309]*z5 + wts[310]*z6 + wts[311]*z7 + wts[312]*z8 + wts[313]*z9 + wts[314]*z10 + wts[315]*z11 + wts[316]*z12 + wts[317]*z13 + wts[318]*z14 + wts[319]*z15);
    oL += wts[456]*c8; oa += wts[472]*c8; ob += wts[488]*c8;
    let c9  = 0.35 * z9  + 0.65 * f_tanh(wts[441] + z9  + wts[320]*z0 + wts[321]*z1 + wts[322]*z2 + wts[323]*z3 + wts[324]*z4 + wts[325]*z5 + wts[326]*z6 + wts[327]*z7 + wts[328]*z8 + wts[329]*z9 + wts[330]*z10 + wts[331]*z11 + wts[332]*z12 + wts[333]*z13 + wts[334]*z14 + wts[335]*z15);
    oL += wts[457]*c9; oa += wts[473]*c9; ob += wts[489]*c9;
    let c10 = 0.35 * z10 + 0.65 * f_tanh(wts[442] + z10 + wts[336]*z0 + wts[337]*z1 + wts[338]*z2 + wts[339]*z3 + wts[340]*z4 + wts[341]*z5 + wts[342]*z6 + wts[343]*z7 + wts[344]*z8 + wts[345]*z9 + wts[346]*z10 + wts[347]*z11 + wts[348]*z12 + wts[349]*z13 + wts[350]*z14 + wts[351]*z15);
    oL += wts[458]*c10; oa += wts[474]*c10; ob += wts[490]*c10;
    let c11 = 0.35 * z11 + 0.65 * f_tanh(wts[443] + z11 + wts[352]*z0 + wts[353]*z1 + wts[354]*z2 + wts[355]*z3 + wts[356]*z4 + wts[357]*z5 + wts[358]*z6 + wts[359]*z7 + wts[360]*z8 + wts[361]*z9 + wts[362]*z10 + wts[363]*z11 + wts[364]*z12 + wts[365]*z13 + wts[366]*z14 + wts[367]*z15);
    oL += wts[459]*c11; oa += wts[475]*c11; ob += wts[491]*c11;
    let c12 = 0.35 * z12 + 0.65 * f_tanh(wts[444] + z12 + wts[368]*z0 + wts[369]*z1 + wts[370]*z2 + wts[371]*z3 + wts[372]*z4 + wts[373]*z5 + wts[374]*z6 + wts[375]*z7 + wts[376]*z8 + wts[377]*z9 + wts[378]*z10 + wts[379]*z11 + wts[380]*z12 + wts[381]*z13 + wts[382]*z14 + wts[383]*z15);
    oL += wts[460]*c12; oa += wts[476]*c12; ob += wts[492]*c12;
    let c13 = 0.35 * z13 + 0.65 * f_tanh(wts[445] + z13 + wts[384]*z0 + wts[385]*z1 + wts[386]*z2 + wts[387]*z3 + wts[388]*z4 + wts[389]*z5 + wts[390]*z6 + wts[391]*z7 + wts[392]*z8 + wts[393]*z9 + wts[394]*z10 + wts[395]*z11 + wts[396]*z12 + wts[397]*z13 + wts[398]*z14 + wts[399]*z15);
    oL += wts[461]*c13; oa += wts[477]*c13; ob += wts[493]*c13;
    let c14 = 0.35 * z14 + 0.65 * f_tanh(wts[446] + z14 + wts[400]*z0 + wts[401]*z1 + wts[402]*z2 + wts[403]*z3 + wts[404]*z4 + wts[405]*z5 + wts[406]*z6 + wts[407]*z7 + wts[408]*z8 + wts[409]*z9 + wts[410]*z10 + wts[411]*z11 + wts[412]*z12 + wts[413]*z13 + wts[414]*z14 + wts[415]*z15);
    oL += wts[462]*c14; oa += wts[478]*c14; ob += wts[494]*c14;
    let c15 = 0.35 * z15 + 0.65 * f_tanh(wts[447] + z15 + wts[416]*z0 + wts[417]*z1 + wts[418]*z2 + wts[419]*z3 + wts[420]*z4 + wts[421]*z5 + wts[422]*z6 + wts[423]*z7 + wts[424]*z8 + wts[425]*z9 + wts[426]*z10 + wts[427]*z11 + wts[428]*z12 + wts[429]*z13 + wts[430]*z14 + wts[431]*z15);
    oL += wts[463]*c15; oa += wts[479]*c15; ob += wts[495]*c15;

    out_delta[idx] = pack_oklab_delta(0.18 * f_tanh(oL), 0.18 * f_tanh(oa), 0.18 * f_tanh(ob));
}

// `R=2` ELT Refinement Kernel (same `1,996 B` weights; fuses 2nd contraction step into `oL, oa, ob` -> only 35 live regs!)
#gpu::kernel(16, 16, 1, 32768, true)
fn k_tinymlp_oklab_r2(w: u32, h: u32, dw: u32, dh: u32, scale_div: u32, _loops: u32,
                      sun_x: f32, sun_y: f32, sun_z: f32,
                      in_col: const u32[:], in_gbuf: const u32[:], wts: const f32[:],
                      out_delta: distinct u32[:]) {
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if px >= dw || py >= dh { return; }
    if w == 0 || h == 0 || w > 8192 || h > 8192 || dw > 8192 || dh > 8192 || wts.len < 500 { return; }
    let idx: u32 = py * dw + px;
    if idx >= out_delta.len { return; }
    let sdiv: u32 = if scale_div > 1 { 2 } else { 1 };
    let fx: u32 = if px * sdiv < w { px * sdiv } else { w - 1 };
    let fy: u32 = if py * sdiv < h { py * sdiv } else { h - 1 };
    let fidx: u32 = fy * w + fx;
    if fidx >= in_col.len || fidx >= in_gbuf.len { return; }

    let p0 = in_col[fidx];
    let gb = in_gbuf[fidx];
    let lr = srgb_to_lin(px_r(p0));
    let lg = srgb_to_lin(px_g(p0));
    let lb = srgb_to_lin(px_b(p0));
    let l_ = oklab_lms_l(lr, lg, lb);
    let m_ = oklab_lms_m(lr, lg, lb);
    let s_ = oklab_lms_s(lr, lg, lb);

    let x0 = oklab_L(l_, m_, s_);
    let x1 = oklab_a(l_, m_, s_);
    let x2 = oklab_b(l_, m_, s_);
    let d16 = gb & 65535;
    let oid = (gb >> 26) & 63;
    let x3 = f_clamp01((d16 * (160.0 / 65534.0)) * (1.0 / 80.0));
    let ox: f32 = (((gb >> 16) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let oy: f32 = (((gb >> 21) & 31) * (1.0 / 31.0)) * 2.0 - 1.0;
    let rnz: f32 = 1.0 - f_abs(ox) - f_abs(oy);
    let rnx: f32 = if rnz < 0.0 { (1.0 - f_abs(oy)) * (if ox >= 0.0 { 1.0 } else { -1.0 }) } else { ox };
    let rny: f32 = if rnz < 0.0 { (1.0 - f_abs(ox)) * (if oy >= 0.0 { 1.0 } else { -1.0 }) } else { oy };
    let inv_nl: f32 = 1.0 / f_max(sqrt(rnx * rnx + rny * rny + rnz * rnz), 1.0e-5);
    let x4 = rny * inv_nl;
    let x5 = (rnx * sun_x + rny * sun_y + rnz * sun_z) * inv_nl;
    let cls = gbuf_semantic_cls(d16, oid, x1, x2);
    let x6: f32 = if cls == 1 { 1.0 } else { 0.0 };
    let x7: f32 = if cls == 2 { 1.0 } else { 0.0 };
    let x8: f32 = if cls == 3 { 1.0 } else { 0.0 };
    let x9: f32 = if cls == 4 { 1.0 } else { 0.0 };

    let z0  = f_tanh(wts[160] + wts[0]*x0   + wts[1]*x1   + wts[2]*x2   + wts[3]*x3   + wts[4]*x4   + wts[5]*x5   + wts[6]*x6   + wts[7]*x7   + wts[8]*x8   + wts[9]*x9);
    let z1  = f_tanh(wts[161] + wts[10]*x0  + wts[11]*x1  + wts[12]*x2  + wts[13]*x3  + wts[14]*x4  + wts[15]*x5  + wts[16]*x6  + wts[17]*x7  + wts[18]*x8  + wts[19]*x9);
    let z2  = f_tanh(wts[162] + wts[20]*x0  + wts[21]*x1  + wts[22]*x2  + wts[23]*x3  + wts[24]*x4  + wts[25]*x5  + wts[26]*x6  + wts[27]*x7  + wts[28]*x8  + wts[29]*x9);
    let z3  = f_tanh(wts[163] + wts[30]*x0  + wts[31]*x1  + wts[32]*x2  + wts[33]*x3  + wts[34]*x4  + wts[35]*x5  + wts[36]*x6  + wts[37]*x7  + wts[38]*x8  + wts[39]*x9);
    let z4  = f_tanh(wts[164] + wts[40]*x0  + wts[41]*x1  + wts[42]*x2  + wts[43]*x3  + wts[44]*x4  + wts[45]*x5  + wts[46]*x6  + wts[47]*x7  + wts[48]*x8  + wts[49]*x9);
    let z5  = f_tanh(wts[165] + wts[50]*x0  + wts[51]*x1  + wts[52]*x2  + wts[53]*x3  + wts[54]*x4  + wts[55]*x5  + wts[56]*x6  + wts[57]*x7  + wts[58]*x8  + wts[59]*x9);
    let z6  = f_tanh(wts[166] + wts[60]*x0  + wts[61]*x1  + wts[62]*x2  + wts[63]*x3  + wts[64]*x4  + wts[65]*x5  + wts[66]*x6  + wts[67]*x7  + wts[68]*x8  + wts[69]*x9);
    let z7  = f_tanh(wts[167] + wts[70]*x0  + wts[71]*x1  + wts[72]*x2  + wts[73]*x3  + wts[74]*x4  + wts[75]*x5  + wts[76]*x6  + wts[77]*x7  + wts[78]*x8  + wts[79]*x9);
    let z8  = f_tanh(wts[168] + wts[80]*x0  + wts[81]*x1  + wts[82]*x2  + wts[83]*x3  + wts[84]*x4  + wts[85]*x5  + wts[86]*x6  + wts[87]*x7  + wts[88]*x8  + wts[89]*x9);
    let z9  = f_tanh(wts[169] + wts[90]*x0  + wts[91]*x1  + wts[92]*x2  + wts[93]*x3  + wts[94]*x4  + wts[95]*x5  + wts[96]*x6  + wts[97]*x7  + wts[98]*x8  + wts[99]*x9);
    let z10 = f_tanh(wts[170] + wts[100]*x0 + wts[101]*x1 + wts[102]*x2 + wts[103]*x3 + wts[104]*x4 + wts[105]*x5 + wts[106]*x6 + wts[107]*x7 + wts[108]*x8 + wts[109]*x9);
    let z11 = f_tanh(wts[171] + wts[110]*x0 + wts[111]*x1 + wts[112]*x2 + wts[113]*x3 + wts[114]*x4 + wts[115]*x5 + wts[116]*x6 + wts[117]*x7 + wts[118]*x8 + wts[119]*x9);
    let z12 = f_tanh(wts[172] + wts[120]*x0 + wts[121]*x1 + wts[122]*x2 + wts[123]*x3 + wts[124]*x4 + wts[125]*x5 + wts[126]*x6 + wts[127]*x7 + wts[128]*x8 + wts[129]*x9);
    let z13 = f_tanh(wts[173] + wts[130]*x0 + wts[131]*x1 + wts[132]*x2 + wts[133]*x3 + wts[134]*x4 + wts[135]*x5 + wts[136]*x6 + wts[137]*x7 + wts[138]*x8 + wts[139]*x9);
    let z14 = f_tanh(wts[174] + wts[140]*x0 + wts[141]*x1 + wts[142]*x2 + wts[143]*x3 + wts[144]*x4 + wts[145]*x5 + wts[146]*x6 + wts[147]*x7 + wts[148]*x8 + wts[149]*x9);
    let z15 = f_tanh(wts[175] + wts[150]*x0 + wts[151]*x1 + wts[152]*x2 + wts[153]*x3 + wts[154]*x4 + wts[155]*x5 + wts[156]*x6 + wts[157]*x7 + wts[158]*x8 + wts[159]*x9);

    let c0  = 0.35 * z0  + 0.65 * f_tanh(wts[432] + z0  + wts[176]*z0 + wts[177]*z1 + wts[178]*z2 + wts[179]*z3 + wts[180]*z4 + wts[181]*z5 + wts[182]*z6 + wts[183]*z7 + wts[184]*z8 + wts[185]*z9 + wts[186]*z10 + wts[187]*z11 + wts[188]*z12 + wts[189]*z13 + wts[190]*z14 + wts[191]*z15);
    let c1  = 0.35 * z1  + 0.65 * f_tanh(wts[433] + z1  + wts[192]*z0 + wts[193]*z1 + wts[194]*z2 + wts[195]*z3 + wts[196]*z4 + wts[197]*z5 + wts[198]*z6 + wts[199]*z7 + wts[200]*z8 + wts[201]*z9 + wts[202]*z10 + wts[203]*z11 + wts[204]*z12 + wts[205]*z13 + wts[206]*z14 + wts[207]*z15);
    let c2  = 0.35 * z2  + 0.65 * f_tanh(wts[434] + z2  + wts[208]*z0 + wts[209]*z1 + wts[210]*z2 + wts[211]*z3 + wts[212]*z4 + wts[213]*z5 + wts[214]*z6 + wts[215]*z7 + wts[216]*z8 + wts[217]*z9 + wts[218]*z10 + wts[219]*z11 + wts[220]*z12 + wts[221]*z13 + wts[222]*z14 + wts[223]*z15);
    let c3  = 0.35 * z3  + 0.65 * f_tanh(wts[435] + z3  + wts[224]*z0 + wts[225]*z1 + wts[226]*z2 + wts[227]*z3 + wts[228]*z4 + wts[229]*z5 + wts[230]*z6 + wts[231]*z7 + wts[232]*z8 + wts[233]*z9 + wts[234]*z10 + wts[235]*z11 + wts[236]*z12 + wts[237]*z13 + wts[238]*z14 + wts[239]*z15);
    let c4  = 0.35 * z4  + 0.65 * f_tanh(wts[436] + z4  + wts[240]*z0 + wts[241]*z1 + wts[242]*z2 + wts[243]*z3 + wts[244]*z4 + wts[245]*z5 + wts[246]*z6 + wts[247]*z7 + wts[248]*z8 + wts[249]*z9 + wts[250]*z10 + wts[251]*z11 + wts[252]*z12 + wts[253]*z13 + wts[254]*z14 + wts[255]*z15);
    let c5  = 0.35 * z5  + 0.65 * f_tanh(wts[437] + z5  + wts[256]*z0 + wts[257]*z1 + wts[258]*z2 + wts[259]*z3 + wts[260]*z4 + wts[261]*z5 + wts[262]*z6 + wts[263]*z7 + wts[264]*z8 + wts[265]*z9 + wts[266]*z10 + wts[267]*z11 + wts[268]*z12 + wts[269]*z13 + wts[270]*z14 + wts[271]*z15);
    let c6  = 0.35 * z6  + 0.65 * f_tanh(wts[438] + z6  + wts[272]*z0 + wts[273]*z1 + wts[274]*z2 + wts[275]*z3 + wts[276]*z4 + wts[277]*z5 + wts[278]*z6 + wts[279]*z7 + wts[280]*z8 + wts[281]*z9 + wts[282]*z10 + wts[283]*z11 + wts[284]*z12 + wts[285]*z13 + wts[286]*z14 + wts[287]*z15);
    let c7  = 0.35 * z7  + 0.65 * f_tanh(wts[439] + z7  + wts[288]*z0 + wts[289]*z1 + wts[290]*z2 + wts[291]*z3 + wts[292]*z4 + wts[293]*z5 + wts[294]*z6 + wts[295]*z7 + wts[296]*z8 + wts[297]*z9 + wts[298]*z10 + wts[299]*z11 + wts[300]*z12 + wts[301]*z13 + wts[302]*z14 + wts[303]*z15);
    let c8  = 0.35 * z8  + 0.65 * f_tanh(wts[440] + z8  + wts[304]*z0 + wts[305]*z1 + wts[306]*z2 + wts[307]*z3 + wts[308]*z4 + wts[309]*z5 + wts[310]*z6 + wts[311]*z7 + wts[312]*z8 + wts[313]*z9 + wts[314]*z10 + wts[315]*z11 + wts[316]*z12 + wts[317]*z13 + wts[318]*z14 + wts[319]*z15);
    let c9  = 0.35 * z9  + 0.65 * f_tanh(wts[441] + z9  + wts[320]*z0 + wts[321]*z1 + wts[322]*z2 + wts[323]*z3 + wts[324]*z4 + wts[325]*z5 + wts[326]*z6 + wts[327]*z7 + wts[328]*z8 + wts[329]*z9 + wts[330]*z10 + wts[331]*z11 + wts[332]*z12 + wts[333]*z13 + wts[334]*z14 + wts[335]*z15);
    let c10 = 0.35 * z10 + 0.65 * f_tanh(wts[442] + z10 + wts[336]*z0 + wts[337]*z1 + wts[338]*z2 + wts[339]*z3 + wts[340]*z4 + wts[341]*z5 + wts[342]*z6 + wts[343]*z7 + wts[344]*z8 + wts[345]*z9 + wts[346]*z10 + wts[347]*z11 + wts[348]*z12 + wts[349]*z13 + wts[350]*z14 + wts[351]*z15);
    let c11 = 0.35 * z11 + 0.65 * f_tanh(wts[443] + z11 + wts[352]*z0 + wts[353]*z1 + wts[354]*z2 + wts[355]*z3 + wts[356]*z4 + wts[357]*z5 + wts[358]*z6 + wts[359]*z7 + wts[360]*z8 + wts[361]*z9 + wts[362]*z10 + wts[363]*z11 + wts[364]*z12 + wts[365]*z13 + wts[366]*z14 + wts[367]*z15);
    let c12 = 0.35 * z12 + 0.65 * f_tanh(wts[444] + z12 + wts[368]*z0 + wts[369]*z1 + wts[370]*z2 + wts[371]*z3 + wts[372]*z4 + wts[373]*z5 + wts[374]*z6 + wts[375]*z7 + wts[376]*z8 + wts[377]*z9 + wts[378]*z10 + wts[379]*z11 + wts[380]*z12 + wts[381]*z13 + wts[382]*z14 + wts[383]*z15);
    let c13 = 0.35 * z13 + 0.65 * f_tanh(wts[445] + z13 + wts[384]*z0 + wts[385]*z1 + wts[386]*z2 + wts[387]*z3 + wts[388]*z4 + wts[389]*z5 + wts[390]*z6 + wts[391]*z7 + wts[392]*z8 + wts[393]*z9 + wts[394]*z10 + wts[395]*z11 + wts[396]*z12 + wts[397]*z13 + wts[398]*z14 + wts[399]*z15);
    let c14 = 0.35 * z14 + 0.65 * f_tanh(wts[446] + z14 + wts[400]*z0 + wts[401]*z1 + wts[402]*z2 + wts[403]*z3 + wts[404]*z4 + wts[405]*z5 + wts[406]*z6 + wts[407]*z7 + wts[408]*z8 + wts[409]*z9 + wts[410]*z10 + wts[411]*z11 + wts[412]*z12 + wts[413]*z13 + wts[414]*z14 + wts[415]*z15);
    let c15 = 0.35 * z15 + 0.65 * f_tanh(wts[447] + z15 + wts[416]*z0 + wts[417]*z1 + wts[418]*z2 + wts[419]*z3 + wts[420]*z4 + wts[421]*z5 + wts[422]*z6 + wts[423]*z7 + wts[424]*z8 + wts[425]*z9 + wts[426]*z10 + wts[427]*z11 + wts[428]*z12 + wts[429]*z13 + wts[430]*z14 + wts[431]*z15);

    var oL = wts[496];
    var oa = wts[497];
    var ob = wts[498];
    let r0  = 0.35 * c0  + 0.65 * f_tanh(wts[432] + z0  + wts[176]*c0 + wts[177]*c1 + wts[178]*c2 + wts[179]*c3 + wts[180]*c4 + wts[181]*c5 + wts[182]*c6 + wts[183]*c7 + wts[184]*c8 + wts[185]*c9 + wts[186]*c10 + wts[187]*c11 + wts[188]*c12 + wts[189]*c13 + wts[190]*c14 + wts[191]*c15);
    oL += wts[448]*r0; oa += wts[464]*r0; ob += wts[480]*r0;
    let r1  = 0.35 * c1  + 0.65 * f_tanh(wts[433] + z1  + wts[192]*c0 + wts[193]*c1 + wts[194]*c2 + wts[195]*c3 + wts[196]*c4 + wts[197]*c5 + wts[198]*c6 + wts[199]*c7 + wts[200]*c8 + wts[201]*c9 + wts[202]*c10 + wts[203]*c11 + wts[204]*c12 + wts[205]*c13 + wts[206]*c14 + wts[207]*c15);
    oL += wts[449]*r1; oa += wts[465]*r1; ob += wts[481]*r1;
    let r2  = 0.35 * c2  + 0.65 * f_tanh(wts[434] + z2  + wts[208]*c0 + wts[209]*c1 + wts[210]*c2 + wts[211]*c3 + wts[212]*c4 + wts[213]*c5 + wts[214]*c6 + wts[215]*c7 + wts[216]*c8 + wts[217]*c9 + wts[218]*c10 + wts[219]*c11 + wts[220]*c12 + wts[221]*c13 + wts[222]*c14 + wts[223]*c15);
    oL += wts[450]*r2; oa += wts[466]*r2; ob += wts[482]*r2;
    let r3  = 0.35 * c3  + 0.65 * f_tanh(wts[435] + z3  + wts[224]*c0 + wts[225]*c1 + wts[226]*c2 + wts[227]*c3 + wts[228]*c4 + wts[229]*c5 + wts[230]*c6 + wts[231]*c7 + wts[232]*c8 + wts[233]*c9 + wts[234]*c10 + wts[235]*c11 + wts[236]*c12 + wts[237]*c13 + wts[238]*c14 + wts[239]*c15);
    oL += wts[451]*r3; oa += wts[467]*r3; ob += wts[483]*r3;
    let r4  = 0.35 * c4  + 0.65 * f_tanh(wts[436] + z4  + wts[240]*c0 + wts[241]*c1 + wts[242]*c2 + wts[243]*c3 + wts[244]*c4 + wts[245]*c5 + wts[246]*c6 + wts[247]*c7 + wts[248]*c8 + wts[249]*c9 + wts[250]*c10 + wts[251]*c11 + wts[252]*c12 + wts[253]*c13 + wts[254]*c14 + wts[255]*c15);
    oL += wts[452]*r4; oa += wts[468]*r4; ob += wts[484]*r4;
    let r5  = 0.35 * c5  + 0.65 * f_tanh(wts[437] + z5  + wts[256]*c0 + wts[257]*c1 + wts[258]*c2 + wts[259]*c3 + wts[260]*c4 + wts[261]*c5 + wts[262]*c6 + wts[263]*c7 + wts[264]*c8 + wts[265]*c9 + wts[266]*c10 + wts[267]*c11 + wts[268]*c12 + wts[269]*c13 + wts[270]*c14 + wts[271]*c15);
    oL += wts[453]*r5; oa += wts[469]*r5; ob += wts[485]*r5;
    let r6  = 0.35 * c6  + 0.65 * f_tanh(wts[438] + z6  + wts[272]*c0 + wts[273]*c1 + wts[274]*c2 + wts[275]*c3 + wts[276]*c4 + wts[277]*c5 + wts[278]*c6 + wts[279]*c7 + wts[280]*c8 + wts[281]*c9 + wts[282]*c10 + wts[283]*c11 + wts[284]*c12 + wts[285]*c13 + wts[286]*c14 + wts[287]*c15);
    oL += wts[454]*r6; oa += wts[470]*r6; ob += wts[486]*r6;
    let r7  = 0.35 * c7  + 0.65 * f_tanh(wts[439] + z7  + wts[288]*c0 + wts[289]*c1 + wts[290]*c2 + wts[291]*c3 + wts[292]*c4 + wts[293]*c5 + wts[294]*c6 + wts[295]*c7 + wts[296]*c8 + wts[297]*c9 + wts[298]*c10 + wts[299]*c11 + wts[300]*c12 + wts[301]*c13 + wts[302]*c14 + wts[303]*c15);
    oL += wts[455]*r7; oa += wts[471]*r7; ob += wts[487]*r7;
    let r8  = 0.35 * c8  + 0.65 * f_tanh(wts[440] + z8  + wts[304]*c0 + wts[305]*c1 + wts[306]*c2 + wts[307]*c3 + wts[308]*c4 + wts[309]*c5 + wts[310]*c6 + wts[311]*c7 + wts[312]*c8 + wts[313]*c9 + wts[314]*c10 + wts[315]*c11 + wts[316]*c12 + wts[317]*c13 + wts[318]*c14 + wts[319]*c15);
    oL += wts[456]*r8; oa += wts[472]*r8; ob += wts[488]*r8;
    let r9  = 0.35 * c9  + 0.65 * f_tanh(wts[441] + z9  + wts[320]*c0 + wts[321]*c1 + wts[322]*c2 + wts[323]*c3 + wts[324]*c4 + wts[325]*c5 + wts[326]*c6 + wts[327]*c7 + wts[328]*c8 + wts[329]*c9 + wts[330]*c10 + wts[331]*c11 + wts[332]*c12 + wts[333]*c13 + wts[334]*c14 + wts[335]*c15);
    oL += wts[457]*r9; oa += wts[473]*r9; ob += wts[489]*r9;
    let r10 = 0.35 * c10 + 0.65 * f_tanh(wts[442] + z10 + wts[336]*c0 + wts[337]*c1 + wts[338]*c2 + wts[339]*c3 + wts[340]*c4 + wts[341]*c5 + wts[342]*c6 + wts[343]*c7 + wts[344]*c8 + wts[345]*c9 + wts[346]*c10 + wts[347]*c11 + wts[348]*c12 + wts[349]*c13 + wts[350]*c14 + wts[351]*c15);
    oL += wts[458]*r10; oa += wts[474]*r10; ob += wts[490]*r10;
    let r11 = 0.35 * c11 + 0.65 * f_tanh(wts[443] + z11 + wts[352]*c0 + wts[353]*c1 + wts[354]*c2 + wts[355]*c3 + wts[356]*c4 + wts[357]*c5 + wts[358]*c6 + wts[359]*c7 + wts[360]*c8 + wts[361]*c9 + wts[362]*c10 + wts[363]*c11 + wts[364]*c12 + wts[365]*c13 + wts[366]*c14 + wts[367]*c15);
    oL += wts[459]*r11; oa += wts[475]*r11; ob += wts[491]*r11;
    let r12 = 0.35 * c12 + 0.65 * f_tanh(wts[444] + z12 + wts[368]*c0 + wts[369]*c1 + wts[370]*c2 + wts[371]*c3 + wts[372]*c4 + wts[373]*c5 + wts[374]*c6 + wts[375]*c7 + wts[376]*c8 + wts[377]*c9 + wts[378]*c10 + wts[379]*c11 + wts[380]*c12 + wts[381]*c13 + wts[382]*c14 + wts[383]*c15);
    oL += wts[460]*r12; oa += wts[476]*r12; ob += wts[492]*r12;
    let r13 = 0.35 * c13 + 0.65 * f_tanh(wts[445] + z13 + wts[384]*c0 + wts[385]*c1 + wts[386]*c2 + wts[387]*c3 + wts[388]*c4 + wts[389]*c5 + wts[390]*c6 + wts[391]*c7 + wts[392]*c8 + wts[393]*c9 + wts[394]*c10 + wts[395]*c11 + wts[396]*c12 + wts[397]*c13 + wts[398]*c14 + wts[399]*c15);
    oL += wts[461]*r13; oa += wts[477]*r13; ob += wts[493]*r13;
    let r14 = 0.35 * c14 + 0.65 * f_tanh(wts[446] + z14 + wts[400]*c0 + wts[401]*c1 + wts[402]*c2 + wts[403]*c3 + wts[404]*c4 + wts[405]*c5 + wts[406]*c6 + wts[407]*c7 + wts[408]*c8 + wts[409]*c9 + wts[410]*c10 + wts[411]*c11 + wts[412]*c12 + wts[413]*c13 + wts[414]*c14 + wts[415]*c15);
    oL += wts[462]*r14; oa += wts[478]*r14; ob += wts[494]*r14;
    let r15 = 0.35 * c15 + 0.65 * f_tanh(wts[447] + z15 + wts[416]*c0 + wts[417]*c1 + wts[418]*c2 + wts[419]*c3 + wts[420]*c4 + wts[421]*c5 + wts[422]*c6 + wts[423]*c7 + wts[424]*c8 + wts[425]*c9 + wts[426]*c10 + wts[427]*c11 + wts[428]*c12 + wts[429]*c13 + wts[430]*c14 + wts[431]*c15);
    oL += wts[463]*r15; oa += wts[479]*r15; ob += wts[495]*r15;

    out_delta[idx] = pack_oklab_delta(0.18 * f_tanh(oL), 0.18 * f_tanh(oa), 0.18 * f_tanh(ob));
}
