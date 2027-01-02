// FORKY-GOOSE: 4-Pass Pure-Gfork Procedural + Contractive TinyMLP Shinkai Anime GPU Renderer
// (`examples/forky_goose/render_gpu.goose`)
//   Pass 0 (`k_bake_shinkai_sky`):       Startup-baked 1536x576 Perlin-Worley volumetric cumulonimbus sky dome.
//   Pass 1 (`k_render_forky_scene`):     Full-res heightfield + turquoise coral lagoon + mirror rain puddles + Ghibli
//                                        puff trees + articulated 3D geese + gleaming silver forks -> 8 B/px G-buf.
//   Pass 1.5 (`gfork_gfx::k_tinymlp_oklab`): Shared H=16 (`1,996 B`, Banach < 1.0) contractive Shinkai OKLab residual!
//   Pass 2 (`k_post_anime`):             Edge-aware bilateral TinyMLP OKLab grading + bloom + silhouette cobalt ink
//                                        outlines + depth-occluded Shinkai sun starburst & lens flare + 2D SDF HUD!
namespace render_gpu;

import std, math, gpu;
import gfork_gfx from "../../packages/gfork_gfx";
import gfork_ui from "../../packages/gfork_ui";
import gfork_win from "../../packages/gfork_win";
import world;
import sim;

// Folded from `shinkai_weights.goose` (`PR2-NEURAL-ANIME-TINYMLP`, 499 FP32 params = 1,996 B, Banach ||W_rec||_inf < 1.0)
const SHINKAI_BANACH_NORM: f64 = 0.8500000047497464;
const SHINKAI_BASE_RMSE:   f64 = 0.013362843273891612;
const SHINKAI_R1_RMSE:     f64 = 0.003751185328996721;
const SHINKAI_R2_RMSE:     f64 = 0.003644288288875472;
const SHINKAI_TRAIN_MS:    f64 = 307.4037;
const SHINKAI_BLAKE3_HEX:  const u8[:] = "ad2b15f2c80a2e62f68003e18f83039dfaf8c86732a7222a699456e2e2a5239c";

const SHINKAI_TINYMLP_WTS: f32[500] = [
    -2.65004843e-1, 1.81227867e-2, -1.26225010e-1, 2.28039157e-2, -2.77559087e-2, 7.11142421e-1, -6.21507287e-1, 5.15670218e-2,
    8.30576196e-2, 2.53931545e-2, -1.70988366e-1, 3.88943553e-1, -3.51506501e-1, -2.04542443e-1, 1.67810358e-2, -9.49395895e-2,
    1.43526584e-1, 1.33082539e-1, 2.11176023e-1, -1.64708912e-1, 2.98434519e-3, -1.05335852e-2, 6.65885285e-2, 6.71392903e-2,
    7.98026547e-2, 4.99258600e-2, -1.01121984e-1, -6.31416887e-2, -1.44229189e-1, -7.55356401e-2, 1.38704196e-1, 1.01499461e-1,
    2.74196625e-1, 1.78436100e-1, -1.46154100e-2, 1.66657567e-2, -2.69463062e-2, -9.39798802e-2, 7.57947341e-2, -2.32234206e-2,
    -4.46584880e-1, -6.86327666e-2, -1.39218616e-0, -8.77173468e-2, 1.71338546e-3, -3.06690842e-1, -1.07257497e-0, 2.24643946e-1,
    3.04382414e-1, 3.07784472e-2, -1.76969115e-2, -8.85482728e-2, 1.30288064e-1, 8.17032456e-2, 1.66126743e-1, 1.42633513e-1,
    -1.42896831e-1, -7.57509470e-2, -2.13661000e-1, -1.45541683e-1, 3.61674577e-1, -3.34967852e-1, 8.48869160e-2, -1.89699337e-1,
    -6.03835583e-2, 8.07996318e-2, 6.25108406e-2, -6.96485713e-2, 1.87910020e-1, 4.23365712e-1, -1.46748066e-1, -9.28136170e-1,
    3.96999195e-2, 1.88552553e-3, 4.64659324e-3, -2.77516723e-1, 1.08251743e-1, 3.73832881e-2, 3.27371992e-2, -3.35541785e-1,
    1.10915996e-1, -4.59179021e-2, -1.12321806e+0, 2.26449333e-2, -3.80876623e-2, 3.39183152e-1, 8.10565650e-1, -3.52312066e-2,
    -1.17184110e-1, -2.24910565e-2, 3.54422666e-2, -1.52408984e-2, 6.00666046e-1, -3.04033428e-1, -5.30660003e-2, 1.79281622e-1,
    2.35087156e-1, -1.78332716e-1, -1.92431703e-1, -5.21333888e-2, -3.02148372e-1, -6.42509609e-2, 2.29779899e-1, -5.62938809e-1,
    -3.91843682e-3, 1.59438979e-3, 5.42384803e-1, 4.93529588e-1, 4.08534825e-1, 3.63616556e-1, 2.75159597e-1, 2.17505753e-1,
    5.20316303e-1, 1.74784079e-1, -3.01823374e-2, 3.01171951e-2, -2.21503124e-1, -2.41137072e-1, 3.07408646e-2, -2.13299356e-2,
    9.06714872e-2, -2.96356715e-3, 3.70075628e-2, 1.01747632e-1, 4.70380634e-1, -1.52658567e-1, 2.23502502e-1, 3.60140018e-2,
    8.32490399e-2, 1.17681317e-1, -9.56719089e-3, -1.06030954e-2, 3.51660140e-2, 5.40651046e-2, 7.71369040e-2, 3.84382121e-2,
    -8.31213817e-2, -4.33498397e-2, -1.17206328e-1, -6.83306232e-2, 1.02627752e-2, -2.62714773e-1, -3.29290092e-1, 2.85919439e-2,
    4.74292897e-2, 4.09619331e-1, -2.81338394e-1, -4.12215991e-3, 2.90302873e-1, 3.13610166e-1, 1.47000819e-1, -1.84287786e-1,
    2.00129852e-1, 1.02725223e-1, -1.06671073e-1, 7.22298846e-2, -4.02282216e-2, -1.14800818e-1, -4.67789397e-2, 5.45803681e-2,
    -2.45306537e-1, 3.22818458e-2, 3.62908803e-2, -5.42367063e-2, -4.12125215e-2, 8.35648086e-3, -6.00356273e-2, -3.86213362e-2,
    1.77557468e-1, -1.65485173e-1, -1.43714860e-1, -7.55998045e-2, 8.74206126e-2, 2.90683564e-2, 1.57470047e-1, -2.97148097e-2,
    2.90018827e-1, -1.77994557e-2, 2.04937980e-2, 9.99211683e-4, -4.57242690e-2, 4.93138842e-2, -9.77096781e-2, -9.16574150e-3,
    8.93717259e-2, -6.63667470e-2, -2.48018131e-2, -1.12065661e-3, -7.39726350e-2, 2.05342211e-2, 8.44409596e-3, -1.42192254e-2,
    2.82686036e-2, 1.48121938e-1, -4.49728817e-2, -2.01980267e-2, -1.97675619e-2, -9.08884257e-2, 1.02424538e-2, -4.38248329e-2,
    -1.39870932e-2, -3.87685075e-2, -1.29257971e-2, -5.63189648e-2, 3.74406599e-3, -3.92979756e-2, -6.73366487e-2, -6.05332591e-2,
    8.04086868e-3, -1.72641315e-2, 2.05484666e-2, -6.75534684e-5, 1.40197889e-3, 3.74505445e-2, -4.93649244e-2, -6.92045782e-3,
    1.39971497e-2, 4.89852019e-3, -5.67888618e-2, 8.13798420e-3, -1.51453186e-2, 1.79946646e-2, -1.90281542e-3, 5.05733490e-3,
    -6.81288540e-2, -2.62168385e-2, 3.68459523e-3, 4.49584275e-2, 4.27498296e-2, 1.35268839e-2, -2.92747486e-2, -6.41460763e-3,
    -2.49838959e-2, 1.28770880e-2, 4.20501791e-2, 6.61861822e-2, -3.83396586e-3, 1.07394136e-3, 3.73655790e-3, 1.48850968e-2,
    -4.98756282e-2, 5.87795042e-2, -1.87552571e-2, -3.80090028e-2, 2.08247468e-1, -5.62442727e-2, 2.99747428e-3, -4.86975610e-2,
    2.20607966e-2, -6.34945035e-2, -7.80926347e-2, -4.18195352e-2, -4.71961051e-2, -1.39379865e-2, 6.42973855e-2, -2.36016642e-2,
    5.69614172e-2, -2.73803025e-2, 3.37574817e-2, -8.92222335e-4, 1.18954564e-2, 7.11511895e-2, -8.03390071e-2, 1.38853425e-2,
    4.90069762e-2, 1.51425656e-2, -5.47461733e-2, 4.74650320e-3, -1.38562741e-2, 3.10643036e-2, 9.68910661e-3, 5.87752508e-3,
    -2.32861247e-2, -1.10391185e-1, 1.57847833e-2, 1.85284205e-2, -2.00137608e-2, 2.22035721e-2, 1.38008207e-1, 1.70579366e-2,
    -9.87927914e-2, 8.08926299e-2, 5.05083427e-2, 7.15292916e-2, 5.14743589e-2, 1.11029381e-2, 6.40248284e-2, 4.63732108e-2,
    -1.05380453e-1, -7.53815696e-2, 1.90494218e-4, -3.40312868e-2, 4.04340960e-2, 3.68258208e-2, 1.09425262e-2, 2.51625717e-1,
    -9.38006863e-3, 2.44736038e-2, 5.47424331e-2, -6.66302592e-2, -2.21341178e-2, 7.90506043e-3, 5.95895536e-2, 4.66890782e-2,
    1.79848865e-1, 2.94565260e-2, -7.05729378e-3, -1.66555159e-2, 3.35250050e-2, -2.30780933e-2, 6.84282109e-2, -1.25389695e-2,
    2.42691070e-1, 6.88012764e-2, -4.50091399e-2, -1.72193814e-2, 4.21291888e-2, -7.12819397e-3, -4.68929820e-2, 9.54029337e-3,
    -1.23649705e-2, -5.89555502e-2, 4.17393148e-2, 1.81418508e-2, -7.34979287e-2, 6.15770966e-2, -2.37237476e-2, 5.89942001e-2,
    -4.28636782e-2, 1.50559053e-1, 1.35435224e-1, 5.22678643e-2, -2.91354279e-3, 3.14519927e-2, -8.34811851e-2, -1.17629860e-3,
    5.06056799e-3, 3.18914130e-2, -7.32007176e-2, 5.36505459e-3, 1.81489140e-2, -9.13382918e-2, 7.60570690e-2, -9.80817433e-3,
    6.95874840e-2, -1.60710774e-2, 2.52997041e-1, -5.68765737e-2, 4.13838848e-2, -5.65887205e-2, 3.32880728e-2, -1.23369396e-2,
    -8.39297324e-2, -7.32646063e-2, 2.03101672e-2, 8.85870084e-2, 4.71766181e-2, 4.29549441e-2, -1.80981345e-2, -5.62862717e-2,
    -7.79660717e-2, 7.40095079e-2, 1.50884679e-2, 1.60700232e-1, -2.57081464e-2, 1.10299168e-2, -1.03210043e-2, 4.42620516e-2,
    -1.32682994e-1, 2.98193432e-2, 1.51871648e-2, -2.03864984e-2, -5.00048511e-2, 1.70114003e-2, -5.48422821e-2, 4.08225060e-2,
    6.34842813e-2, -2.56380619e-4, 7.74508119e-2, -2.98403520e-2, 9.76903662e-2, 1.52353123e-2, -3.25108059e-2, -4.66990955e-2,
    9.83207207e-3, -9.71767120e-3, 1.62900742e-2, -1.76952907e-3, -1.34197052e-3, 2.92332098e-2, -4.08782922e-2, -6.76458282e-3,
    1.61544438e-2, -2.30086478e-3, -5.30508235e-2, 2.71945912e-3, -9.61140636e-3, 1.44317988e-2, -5.37711196e-4, 2.18277867e-3,
    1.74261823e-1, 2.26279330e-2, -3.38716432e-2, -3.76921035e-2, -8.10624883e-2, -5.03657460e-2, 9.31358859e-2, -1.71768125e-2,
    -7.95567688e-3, -7.17642009e-2, -7.72277415e-2, -5.69643900e-2, -3.67416702e-2, -2.62113884e-2, 5.70969023e-2, 5.84358862e-3,
    -1.69871338e-2, -7.79457316e-2, 1.57753937e-2, 3.12908888e-2, 2.55273897e-2, 3.27279381e-2, 1.51058671e-3, 3.41505781e-2,
    -2.27106567e-2, 4.73324433e-2, 2.87536662e-2, 6.23604655e-2, -2.20453404e-2, 1.24288332e-2, 6.75665727e-3, 3.91412191e-2,
    -7.77456760e-2, -2.98935138e-2, 3.70071121e-2, 1.10885985e-2, -1.82440225e-2, 2.90481504e-2, -3.89412083e-2, -1.67515110e-2,
    1.09223969e-1, -6.25303760e-2, -6.08391687e-2, 9.98726580e-4, 4.90874462e-2, 2.98725907e-2, 6.56240806e-2, 7.69103470e-4,
    1.87000170e-1, -2.29438514e-1, 7.09506571e-2, 1.79041862e-1, 1.13260880e-1, 1.17918663e-1, -8.69296566e-2, 6.44612173e-3,
    1.52390271e-1, 3.59419659e-2, 2.67890930e-1, 3.02881151e-1, 3.39362994e-2, 4.83312272e-2, -2.68155426e-1, 1.25426009e-1,
    5.45265824e-2, -3.12044770e-1, 2.78742667e-2, -7.48352483e-2, 3.89198363e-2, 9.49645266e-2, 2.33003765e-1, 5.80732286e-1,
    4.03396524e-2, 3.48403119e-2, 7.15297973e-3, -1.49876028e-1, 1.22100320e-2, 1.61694437e-2, 1.72656283e-1, 1.59247845e-1,
    1.86259419e-1, -1.82342194e-2, -1.01868860e-1, 6.67944700e-2, 7.60265172e-1, -1.49991825e-1, 3.55180860e-1, -8.91479552e-2,
    7.37533569e-1, 4.15973276e-1, -3.06561083e-1, 6.74146935e-2, 2.48815611e-1, -9.18024927e-2, -3.22702825e-1, 1.08955465e-1,
    1.38525695e-1, 7.79913412e-3, -1.38753718e-2, 0.0,
];

const SKY_W:       i64 = 1536;
const SKY_H:       i64 = 576;
const SCENE_F_LEN: i64 = 512;
const SUN_X:       f32 = 0.625;
const SUN_Y:       f32 = 0.545;
const SUN_Z:       f32 = -0.558;
const FOV_S:       f32 = 0.76;

// Outline entity IDs stored in top 6 bits of `gbuf` (`0 = no ink outline`)
const OID_NONE:    u32 = 0;
const OID_CLIFF:   u32 = 1;
const OID_WOOD:    u32 = 2;
const OID_PAV:     u32 = 3;
const OID_TREE:    u32 = 4;
const OID_FORK:    u32 = 5;
const OID_PICKUP:  u32 = 6;
const OID_GOOSE_0: u32 = 10; // +bot_idx (10..16 for player/bots)

// ============================================================================
// 1. Shared GPU Math & Articulated Goose / Big-Fork SDF Primitives
//    (Terrain/bridge calls `world::terrain_h` & `world::bridge_deck_y` directly — 0 CPU/GPU duplication!)
// ============================================================================

// Fast 2x2x2 Jittered 3D Cellular Worley Puff (`1 - min_dist`, Nubis/Schneider billowing cumulus lobes, 0 grid dimples!)
pure inline fn cloud_worley3(px: f32, py: f32, pz: f32) -> f32 {
    let bx = floor(px - 0.5);
    let by = floor(py - 0.5);
    let bz = floor(pz - 0.5);
    let fx = px - bx;
    let fy = py - by;
    let fz = pz - bz;
    var md2: f32 = 4.0;
    for k in 0..8 {
        let ox: f32 = k & 1;
        let oy: f32 = (k >> 1) & 1;
        let oz: f32 = (k >> 2) & 1;
        let cx = bx + ox; let cy = by + oy; let cz = bz + oz;
        let rx = ox + 0.26 + 0.48 * gfork_gfx::hash31(cx, cy, cz);
        let ry = oy + 0.26 + 0.48 * gfork_gfx::hash31(cx + 17.3, cy + 31.7, cz + 11.1);
        let rz = oz + 0.26 + 0.48 * gfork_gfx::hash31(cx + 43.1, cy + 7.9,  cz + 29.3);
        let dx = fx - rx; let dy = fy - ry; let dz = fz - rz;
        let d2 = dx * dx + dy * dy + dz * dz;
        if d2 < md2 { md2 = d2; }
    }
    // `(0.5 + 0.26) * 1.32 = 1.0032 >= 1.0` -> mathematically 0.000 2x2x2 cell-boundary pop!
    return gfork_gfx::f_clamp01(1.0 - sqrt(md2) * 1.32);
}

// Perlin-Worley 3-Octave Cumulonimbus Billow Field (Schneider *Nubis* style: macro + mid + fine cumulus puffs, 0 waffle grid!)
pure inline fn cloud_pw_fbm(px: f32, py: f32, pz: f32) -> f32 {
    let w0 = cloud_worley3(px, py, pz);
    let x1 = (px * 0.80 - pz * 0.60) * 2.25 + 11.3;
    let y1 = (py * 0.86 + (px * 0.60 + pz * 0.80) * 0.51) * 2.25 + 5.7;
    let z1 = ((px * 0.60 + pz * 0.80) * 0.86 - py * 0.51) * 2.25 + 17.9;
    let w1 = cloud_worley3(x1, y1, z1);
    let x2 = (x1 * 0.80 - y1 * 0.60) * 2.18 + 23.1;
    let y2 = (x1 * 0.60 + y1 * 0.80) * 2.18 - 14.7;
    let z2 = z1 * 2.18 + 9.4;
    let w2 = cloud_worley3(x2, y2, z2);
    return w0 * 0.48 + w1 * 0.32 + w2 * 0.20;
}

// Macro Cumulonimbus Envelope SDF (shared by full volumetric density AND fast coarse sun-shadow march!)
pure inline fn cloud_macro_sdf(px: f32, py: f32, pz: f32) -> f32 {
    // Gentle horizontal wind-shear & convective lean (breaks spherical snowman symmetry!)
    let shear = (py - 8.0) * 0.08;
    let qx = px + shear;
    let qy = py;
    let qz = pz;

    // 1. Stately Makoto Shinkai summer cumulonimbus thunderhead (flat wide lower shelf + terraced rising turrets!)
    let shelf_l = gfork_gfx::sd_ellipsoid(qx + 4.5,  qy - 8.8,  qz + 38.5, 13.0, 3.8, 9.0);
    let shelf_r = gfork_gfx::sd_ellipsoid(qx - 11.5, qy - 9.4,  qz + 38.0, 11.5, 4.0, 8.5);
    let mid_c   = gfork_gfx::sd_ellipsoid(qx - 3.0,  qy - 15.8, qz + 38.0,  9.2, 6.4, 8.0);
    let mid_l   = gfork_gfx::sd_ellipsoid(qx + 5.2,  qy - 14.2, qz + 37.0,  6.5, 4.8, 6.2);
    let mid_r   = gfork_gfx::sd_ellipsoid(qx - 11.2, qy - 16.5, qz + 37.5,  6.4, 5.2, 6.0);
    let spire_1 = gfork_gfx::sd_ellipsoid(qx - 4.8,  qy - 23.2, qz + 38.5,  6.8, 6.2, 6.5);
    let spire_2 = gfork_gfx::sd_ellipsoid(qx - 1.2,  qy - 28.8, qz + 39.2,  4.9, 4.8, 4.9);
    let spire_3 = gfork_gfx::sd_ellipsoid(qx - 7.8,  qy - 27.0, qz + 38.5,  4.4, 4.2, 4.4);
    var d = gfork_gfx::f_smin(shelf_l, shelf_r, 3.2);
    d = gfork_gfx::f_smin(d, gfork_gfx::f_smin(mid_c, gfork_gfx::f_smin(mid_l, mid_r, 2.5), 2.8), 3.0);
    d = gfork_gfx::f_smin(d, gfork_gfx::f_smin(spire_1, gfork_gfx::f_smin(spire_2, spire_3, 2.2), 2.5), 2.6);

    // 2. Flanking coastal cumulus humilis islands (flat bases, crisp sunlit tops, wide cobalt sky around!)
    let isl_w0 = gfork_gfx::sd_ellipsoid(qx + 27.5, qy - 13.5, qz + 18.0, 8.8, 3.4, 6.2);
    let isl_w1 = gfork_gfx::sd_ellipsoid(qx + 30.8, qy - 17.6, qz + 19.2, 5.0, 3.6, 4.6);
    let isl_e0 = gfork_gfx::sd_ellipsoid(qx - 33.5, qy - 11.2, qz + 12.0, 9.2, 3.3, 6.2);
    let isl_e1 = gfork_gfx::sd_ellipsoid(qx - 36.2, qy - 15.2, qz + 13.2, 5.2, 3.6, 4.6);
    d = gfork_gfx::f_min(d, gfork_gfx::f_smin(isl_w0, isl_w1, 2.2));
    d = gfork_gfx::f_min(d, gfork_gfx::f_smin(isl_e0, isl_e1, 2.2));

    // 3. Low distant horizon cumulus bank circling the summer sea
    let rr = sqrt(px * px + pz * pz);
    let d_bank = gfork_gfx::f_max(gfork_gfx::f_abs(rr - 50.0) - 6.8, gfork_gfx::f_abs(qy - 5.2) - 2.3);
    d = gfork_gfx::f_smin(d, d_bank, 2.0);

    // 4. Subtle Hidden Gfork Sky Clue: organic 3-prong cumulus puff tucked high in eastern sky!
    let gx = px - 25.5; let gy = py - 17.5; let gz = pz + 14.5;
    if gfork_gfx::f_abs(gx) < 10.0 && gfork_gfx::f_abs(gy) < 10.0 && gfork_gfx::f_abs(gz) < 10.0 {
        let d_st = gfork_gfx::sd_capsule(gx, gy, gz, 0.0, -4.5, 0.0, 0.0, -0.5, 0.0, 1.40);
        let d_br = gfork_gfx::sd_capsule(gx, gy, gz, -2.8, -0.5, 0.0, 2.8, -0.5, 0.0, 1.30);
        let d_p1 = gfork_gfx::sd_capsule(gx, gy, gz, -2.8, -0.5, 0.0, -2.8, 3.8, 0.0, 1.20);
        let d_p2 = gfork_gfx::sd_capsule(gx, gy, gz,  0.0, -0.5, 0.0,  0.0, 4.3, 0.0, 1.20);
        let d_p3 = gfork_gfx::sd_capsule(gx, gy, gz,  2.8, -0.5, 0.0,  2.8, 3.8, 0.0, 1.20);
        d = gfork_gfx::f_smin(d, gfork_gfx::f_min(d_st, gfork_gfx::f_min(d_br, gfork_gfx::f_min(d_p1, gfork_gfx::f_min(d_p2, d_p3)))), 0.9);
    }
    return d;
}

pure inline fn cloud_density_sky_at(px: f32, py: f32, pz: f32, d: f32) -> f32 {
    if py < 2.6 || py > 38.0 || d > 3.6 { return 0.0; }
    let base_flat = gfork_gfx::f_smoothstep(3.4, 6.8, py);
    // Deep opaque cloud core saturates smoothstep to `1.0` regardless of `pw` -> early-out skips 16-24 hashes!
    if d < -1.1 { return base_flat; }
    let pw = cloud_pw_fbm(px * 0.155 + 2.3, py * 0.165 - 1.1, pz * 0.155 + 4.7);
    // Unclamped lower `shape` vanishes smoothly before `d = 3.6` (0 detached air bubbles, 0 cliff!)
    let shape = gfork_gfx::f_min((-d + 2.5) * 0.25, 1.0);
    let erode = (1.0 - pw) * 0.78;
    return gfork_gfx::f_smoothstep(0.16, 0.36, shape + 0.30 - erode) * base_flat;
}

// Fast coarse density for volumetric sun-shadow marching (1 Worley tap -> 4x faster startup sky bake!)
pure inline fn cloud_density_shadow(px: f32, py: f32, pz: f32) -> f32 {
    if py < 2.6 || py > 38.0 { return 0.0; }
    let d = cloud_macro_sdf(px, py, pz);
    if d > 3.0 { return 0.0; }
    let base_flat = gfork_gfx::f_smoothstep(3.4, 7.2, py);
    if d < -1.4 { return base_flat; }
    let w0 = cloud_worley3(px * 0.155 + 2.3, py * 0.165 - 1.1, pz * 0.155 + 4.7);
    let shape = gfork_gfx::f_min((-d + 2.2) * 0.24, 1.0);
    return gfork_gfx::f_smoothstep(0.14, 0.48, shape + 0.22 - (1.0 - w0) * 0.58) * base_flat;
}

// ============================================================================
// PASS 0 KERNEL: Startup-Baked Perlin-Worley Volumetric Makoto Shinkai Sky Panorama
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_bake_shinkai_sky(sky_out: distinct u32[:], sky_w: u32, sky_h: u32) {
    if sky_w == 0 || sky_h == 0 || sky_w > 8192 || sky_h > 8192 { return; }
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if px >= sky_w || py >= sky_h { return; }
    let idx = py * sky_w + px;
    if idx >= sky_out.len { return; }

    let u: f32 = (px + 0.5) / sky_w;
    let v: f32 = (py + 0.5) / sky_h;
    let az: f32 = (u * 2.0 - 1.0) * 3.14159265;
    let el: f32 = -0.10 + v * 1.6707963;
    let ce = cos(el);
    let rdx = sin(az) * ce;
    let rdy = sin(el);
    let rdz = -cos(az) * ce;

    // Blazing summer sun in clear electric-blue sky (matches Pass 1 & Pass 2!)
    let sx: f32 = SUN_X; let sy: f32 = SUN_Y; let sz: f32 = SUN_Z;
    let sun_dot = gfork_gfx::f_clamp01(rdx * sx + rdy * sy + rdz * sz);

    // Rich Makoto Shinkai Electric Cobalt-Ultramarine Zenith -> Radiant Cerulean -> Pale Cyan Horizon
    let y01 = gfork_gfx::f_clamp01(rdy);
    let inv_y = 1.0 - y01;
    let horizon_mix = inv_y * inv_y * inv_y;
    let zen_mix = gfork_gfx::f_smoothstep(0.14, 0.84, y01);
    var sr = gfork_gfx::f_mix(0.08, 0.025, zen_mix);
    var sg = gfork_gfx::f_mix(0.42, 0.165, zen_mix);
    var sb = gfork_gfx::f_mix(0.94, 0.680, zen_mix);
    sr = gfork_gfx::f_mix(sr, 0.56, horizon_mix * 0.90);
    sg = gfork_gfx::f_mix(sg, 0.87, horizon_mix * 0.92);
    sb = gfork_gfx::f_mix(sb, 1.00, horizon_mix * 0.95);

    // Crisp sun atmospheric glow & dazzling white core disc
    let sun_halo = gfork_gfx::f_pow8(sun_dot) * 0.30 + gfork_gfx::f_pow32(sun_dot) * 0.62;
    let sun_disc = gfork_gfx::f_smoothstep(0.9968, 0.9994, sun_dot) * 1.25;
    sr += sun_halo * 0.78 + sun_disc * 1.12;
    sg += sun_halo * 0.84 + sun_disc * 1.10;
    sb += sun_halo * 0.74 + sun_disc * 0.98;

    // Sweeping high-altitude diagonal anime cirrus wisps (screenshots 1 & 4!)
    if rdy > 0.06 {
        let cu = rdx / (rdy + 0.18);
        let cv = rdz / (rdy + 0.18);
        let c_rot_x = cu * 0.80 + cv * 0.60;
        let c_rot_y = -cu * 0.60 + cv * 0.80;
        let cn = gfork_gfx::fbm2(c_rot_x * 1.45 + 3.2, c_rot_y * 5.4 - 1.1);
        let cn2 = gfork_gfx::vnoise2(c_rot_x * 3.4 + cn * 2.4, c_rot_y * 10.5);
        let cirrus = gfork_gfx::f_smoothstep(0.62, 0.86, cn * 0.62 + cn2 * 0.38)
                   * gfork_gfx::f_smoothstep(0.06, 0.25, rdy)
                   * (1.0 - gfork_gfx::f_smoothstep(0.74, 0.96, rdy)) * 0.58;
        sr = gfork_gfx::f_mix(sr, 0.98, cirrus);
        sg = gfork_gfx::f_mix(sg, 0.99, cirrus);
        sb = gfork_gfx::f_mix(sb, 1.02, cirrus);
    }

    // Adaptive 56-Step Perlin-Worley Volumetric Shinkai Cumulonimbus March (baked ONCE -> 0.000 ms/frame!)
    if rdy > 0.012 {
        let cos_th = rdx * sx + rdy * sy + rdz * sz;
        let hg_d = gfork_gfx::f_max(1.32 - 1.14 * cos_th, 0.18);
        let hg_phase = 0.78 + (0.22 / (hg_d * sqrt(hg_d))) * 0.32;
        let ign = gfork_gfx::ign_noise(px, py);
        var t: f32 = 15.0 + ign * 0.72;
        var acc_r: f32 = 0.0;
        var acc_g: f32 = 0.0;
        var acc_b: f32 = 0.0;
        var trans: f32 = 1.0;

        for _ in 0..56 {
            let cx = rdx * t;
            let cy = rdy * t + 1.0;
            let cz = rdz * t;
            let dm = cloud_macro_sdf(cx, cy, cz);
            if dm > 3.6 {
                // Conservative empty-space leap stopping cleanly at cloud envelope `dm == 3.6` (0 overshoot!)
                t += gfork_gfx::f_max((dm - 3.6) * 0.85, 0.62);
                if t > 68.0 { break; }
                continue;
            }
            let dt: f32 = 0.62;
            let dens = cloud_density_sky_at(cx, cy, cz, dm);
            if dens > 0.01 {
                // Rolled 4-tap directional sun + 1-tap zenith sky-light optical depth (lean SPIR-V/PTX!)
                var tau_acc: f32 = 0.0;
                for si in 0..4 {
                    let sd: f32 = if si == 0 { 0.85 } else if si == 1 { 2.2 } else if si == 2 { 4.8 } else { 9.0 };
                    let sw: f32 = if si == 0 { 1.2 } else if si == 1 { 1.9 } else if si == 2 { 2.8 } else { 3.6 };
                    tau_acc += cloud_density_shadow(cx + sx * sd, cy + sy * sd, cz + sz * sd) * sw;
                }
                let tau_sun = tau_acc * 0.30;
                // Zenith sky-dome illumination (lights upper puff tops & terraces even on the shadow side!)
                let top_occ = cloud_density_shadow(cx, cy + 1.8, cz);
                let sky_top = exp(-top_occ * 1.45);

                // Dual-octave multi-scattering + crisp local puff crevice relief (Schneider *Nubis* + Shinkai palette!)
                let beer = gfork_gfx::f_max(exp(-tau_sun * 1.65), exp(-tau_sun * 0.32) * 0.46);
                let powder = 0.58 + 0.42 * (1.0 - exp(-dens * 3.2));
                let alt_h = gfork_gfx::f_smoothstep(4.5, 28.0, cy);
                let lit = gfork_gfx::f_clamp01(beer * powder * hg_phase * 0.80 + sky_top * (0.18 + 0.20 * alt_h));

                // Painterly 3-stop Makoto Shinkai cumulus shading (rich cobalt belly -> soft periwinkle mid -> crisp cream-white crown!)
                let b1 = gfork_gfx::f_smoothstep(0.18, 0.44, lit);
                let b2 = gfork_gfx::f_smoothstep(0.42, 0.72, lit);
                var cr = gfork_gfx::f_mix(0.30, 0.64, b1);
                var cg = gfork_gfx::f_mix(0.46, 0.76, b1);
                var cb = gfork_gfx::f_mix(0.78, 0.93, b1);
                cr = gfork_gfx::f_mix(cr, 1.02, b2);
                cg = gfork_gfx::f_mix(cg, 1.01, b2);
                cb = gfork_gfx::f_mix(cb, 0.97, b2);

                // Subtle silver-lining on thin sunlit wisps without blowing out highlights
                let rim = gfork_gfx::f_pow4(sun_dot) * (1.0 - dens) * 0.14;
                cr += rim; cg += rim * 0.98; cb += rim * 0.90;

                let step_t = exp(-dens * dt * 1.48);
                let contrib = trans * (1.0 - step_t);
                acc_r += contrib * cr;
                acc_g += contrib * cg;
                acc_b += contrib * cb;
                trans *= step_t;
                if trans < 0.015 { break; }
            }
            t += dt;
            if t > 68.0 { break; }
        }
        let cov = (1.0 - trans) * gfork_gfx::f_smoothstep(0.012, 0.09, rdy);
        if cov > 0.002 {
            let inv_a = 1.0 / gfork_gfx::f_max(1.0 - trans, 1.0e-4);
            let aer = 1.0 - gfork_gfx::f_smoothstep(0.02, 0.15, rdy);
            let cr_f = gfork_gfx::f_mix(acc_r * inv_a, 0.66, aer * 0.34);
            let cg_f = gfork_gfx::f_mix(acc_g * inv_a, 0.88, aer * 0.34);
            let cb_f = gfork_gfx::f_mix(acc_b * inv_a, 1.00, aer * 0.30);
            sr = gfork_gfx::f_mix(sr, cr_f, cov);
            sg = gfork_gfx::f_mix(sg, cg_f, cov);
            sb = gfork_gfx::f_mix(sb, cb_f, cov);
        }
    }

    sky_out[idx] = gfork_gfx::pack_bgra_f32(sr, sg, sb);
}

// Sculpted Japanese Coastal Timber Hipped-Pyramid Pavilion Roof SDF (7 overlapping cedar shingle tiers +
// exposed ridge beam + 4 diagonal corner hip rafters + under-eave timber tie-beams!)
pure inline fn eval_pav_roof_beam_dist(lx: f32, by: f32, lz: f32) -> f32 {
    let ax = gfork_gfx::f_abs(lx);
    let az = gfork_gfx::f_abs(lz);
    let d_ridge = gfork_gfx::sd_round_box(lx, by - (world::PAV_ROOF_Y + 2.27), lz, world::PAV_RIDGE_X + 0.24, 0.13, 0.14, 0.03);
    let d_hip = gfork_gfx::sd_capsule(ax, by, az,
        world::PAV_RIDGE_X, world::PAV_ROOF_Y + 2.22, 0.0,
        world::PAV_ROOF_EX + 0.02, world::PAV_ROOF_Y + 0.08, world::PAV_ROOF_EZ + 0.02, 0.12);
    // Solid dark-walnut perimeter eave fascia trim (eliminates thin eave shimmer & closes corner gap!)
    let d_fas_x = gfork_gfx::sd_round_box(lx, by - (world::PAV_ROOF_Y + 0.04), az - (world::PAV_ROOF_EZ - 0.08),
                                          world::PAV_ROOF_EX, 0.14, 0.12, 0.02);
    let d_fas_z = gfork_gfx::sd_round_box(ax - (world::PAV_ROOF_EX - 0.08), by - (world::PAV_ROOF_Y + 0.04), lz,
                                          0.12, 0.14, world::PAV_ROOF_EZ, 0.02);
    let d_tie_x = gfork_gfx::sd_round_box(lx, by - (world::PAV_ROOF_Y - 0.08), az - (world::PAV_HZ - 0.35),
                                          world::PAV_HX - 0.15, 0.12, 0.12, 0.02);
    let d_tie_z = gfork_gfx::sd_round_box(ax - (world::PAV_HX - 0.35), by - (world::PAV_ROOF_Y - 0.08), lz,
                                          0.12, 0.12, world::PAV_HZ - 0.15, 0.02);
    return gfork_gfx::f_min(gfork_gfx::f_min(d_ridge, d_hip),
                            gfork_gfx::f_min(gfork_gfx::f_min(d_fas_x, d_fas_z), gfork_gfx::f_min(d_tie_x, d_tie_z)));
}

pure inline fn eval_pav_roof_shell_dist(lx: f32, by: f32, lz: f32) -> f32 {
    let ax = gfork_gfx::f_abs(lx);
    let az = gfork_gfx::f_abs(lz);
    let u = world::pav_roof_u(lx, lz);
    let step_u = gfork_gfx::f_fract(u * 7.0);
    // Real 3D downhill-overlapping cedar shingle course ledges (`step_u` rises toward lower butt edge!)
    let lip = step_u * 0.075 * gfork_gfx::f_smoothstep(0.03, 0.12, u) * gfork_gfx::f_smoothstep(0.99, 0.92, u);
    let y_top = world::pav_roof_y(lx, lz) + lip;
    let d_foot = gfork_gfx::f_max(ax - world::PAV_ROOF_EX, az - world::PAV_ROOF_EZ);
    return gfork_gfx::f_max(d_foot, gfork_gfx::f_abs(by - (y_top - 0.18)) - 0.18) * 0.76;
}

pure inline fn eval_pav_roof_dist(lx: f32, by: f32, lz: f32) -> f32 =
    gfork_gfx::f_min(eval_pav_roof_shell_dist(lx, by, lz), eval_pav_roof_beam_dist(lx, by, lz));

// ============================================================================
// 2. Sculpted Articulated 3D SDF Geese (White & Gray) + Big 4-Tine Silver Fork!
// ============================================================================
pure inline fn eval_goose_dist(lx: f32, ly: f32, lz: f32,
                               gait: f32, flap: f32, honk: f32) -> f32 {
    let bob = sin(gait * 2.0) * 0.035;
    let sway = cos(gait) * 0.04;
    let bx = lx - sway;
    let by = ly - bob;

    let d_body = gfork_gfx::sd_ellipsoid(bx, by - 0.48, lz + 0.05, 0.30, 0.27, 0.46);
    let d_tail = gfork_gfx::sd_capsule(bx, by, lz, 0.0, 0.50, -0.34, 0.0, 0.66, -0.58, 0.11);
    var d_plum = gfork_gfx::f_smin(d_body, d_tail, 0.12);

    let crane = honk * 0.24;
    let n2y: f32 = 0.94 - honk * 0.06; let n2z: f32 = 0.32 + crane * 0.55;
    let n3y: f32 = 1.24 - honk * 0.08; let n3z: f32 = 0.28 + crane;
    let d_neck1 = gfork_gfx::sd_capsule(bx, by, lz, 0.0, 0.62, 0.24, 0.0, n2y, n2z, 0.105);
    let d_neck2 = gfork_gfx::sd_capsule(bx, by, lz, 0.0, n2y, n2z, 0.0, n3y, n3z, 0.092);
    let d_head  = gfork_gfx::sd_ellipsoid(bx, by - (n3y + 0.04), lz - (n3z + 0.04), 0.125, 0.115, 0.15);
    d_plum = gfork_gfx::f_smin(d_plum, gfork_gfx::f_smin(d_neck1, gfork_gfx::f_smin(d_neck2, d_head, 0.06), 0.07), 0.09);

    let fl_ang = 0.22 + flap * 0.85 + sin(gait * 2.0) * 0.08;
    let wy = 0.54 + fl_ang * 0.42;
    let wx = 0.32 + fl_ang * 0.44;
    let ax = gfork_gfx::f_abs(bx);
    let d_wing = gfork_gfx::sd_capsule(ax, by, lz, 0.24, 0.52, 0.06, wx, wy, -0.14, 0.095);
    let d_w2   = gfork_gfx::sd_capsule(ax, by, lz, wx * 0.85, wy - 0.02, -0.04, wx + 0.18, wy + fl_ang * 0.18, -0.26, 0.068);
    d_plum = gfork_gfx::f_smin(d_plum, gfork_gfx::f_smin(d_wing, d_w2, 0.06), 0.06);

    let jaw = honk * 0.075;
    let b_top = gfork_gfx::sd_capsule(bx, by, lz, 0.0, n3y + 0.03, n3z + 0.15, 0.0, n3y + 0.01 + jaw * 0.4, n3z + 0.35, 0.052);
    let b_bot = gfork_gfx::sd_capsule(bx, by, lz, 0.0, n3y - 0.02, n3z + 0.14, 0.0, n3y - 0.04 - jaw,       n3z + 0.32, 0.042);
    let d_bill = gfork_gfx::f_min(b_top, b_bot);

    let d_eye = gfork_gfx::sd_sphere(ax - 0.095, by - (n3y + 0.065), lz - (n3z + 0.105), 0.032);

    let step_l = sin(gait) * 0.16;
    let lift_l = gfork_gfx::f_max(cos(gait), 0.0) * 0.09;
    let step_r = -step_l;
    let lift_r = gfork_gfx::f_max(-cos(gait), 0.0) * 0.09;
    let d_legl = gfork_gfx::sd_capsule(lx, ly, lz, -0.14, 0.28, -0.02, -0.15, 0.05 + lift_l, step_l, 0.042);
    let d_ftl  = gfork_gfx::sd_ellipsoid(lx + 0.15, ly - (0.035 + lift_l), lz - (step_l + 0.08), 0.11, 0.032, 0.13);
    let d_legr = gfork_gfx::sd_capsule(lx, ly, lz,  0.14, 0.28, -0.02,  0.15, 0.05 + lift_r, step_r, 0.042);
    let d_ftr  = gfork_gfx::sd_ellipsoid(lx - 0.15, ly - (0.035 + lift_r), lz - (step_r + 0.08), 0.11, 0.032, 0.13);
    let d_feet = gfork_gfx::f_min(gfork_gfx::f_min(d_legl, d_ftl), gfork_gfx::f_min(d_legr, d_ftr));

    // Carried gleaming silver fork held alongside the right wing!
    let fk_x = lx - 0.34;
    let fk_y = ly - (0.58 + bob);
    let fk_z = lz - 0.12;
    let d_fh = gfork_gfx::sd_capsule(fk_x, fk_y, fk_z, 0.0, 0.0, -0.42, 0.0, 0.0, 0.18, 0.028);
    let d_fb = gfork_gfx::sd_round_box(fk_x, fk_y, fk_z - 0.22, 0.095, 0.024, 0.06, 0.015);
    let d_t1 = gfork_gfx::sd_capsule(fk_x, fk_y, fk_z, -0.075, 0.0, 0.22, -0.075, 0.025, 0.56, 0.015);
    let d_t2 = gfork_gfx::sd_capsule(fk_x, fk_y, fk_z, -0.025, 0.0, 0.22, -0.025, 0.025, 0.58, 0.015);
    let d_t3 = gfork_gfx::sd_capsule(fk_x, fk_y, fk_z,  0.025, 0.0, 0.22,  0.025, 0.025, 0.58, 0.015);
    let d_t4 = gfork_gfx::sd_capsule(fk_x, fk_y, fk_z,  0.075, 0.0, 0.22,  0.075, 0.025, 0.56, 0.015);
    let d_cf = gfork_gfx::f_min(gfork_gfx::f_min(d_fh, d_fb), gfork_gfx::f_min(gfork_gfx::f_min(d_t1, d_t2), gfork_gfx::f_min(d_t3, d_t4)));

    return gfork_gfx::f_min(gfork_gfx::f_min(d_plum, d_bill), gfork_gfx::f_min(d_eye, gfork_gfx::f_min(d_feet, d_cf)));
}

// Material classifier evaluated ONCE on goose hit (keeps inner march super fast!)
pure inline fn eval_goose_mat(lx: f32, ly: f32, lz: f32,
                              gait: f32, flap: f32, honk: f32) -> i32 {
    let bob = sin(gait * 2.0) * 0.035;
    let sway = cos(gait) * 0.04;
    let bx = lx - sway; let by = ly - bob;
    let ax = gfork_gfx::f_abs(bx);
    let crane = honk * 0.24;
    let n3y: f32 = 1.24 - honk * 0.08; let n3z: f32 = 0.28 + crane;
    if gfork_gfx::sd_sphere(ax - 0.095, by - (n3y + 0.065), lz - (n3z + 0.105), 0.038) < 0.012 { return 3; }
    let jaw = honk * 0.075;
    let b_top = gfork_gfx::sd_capsule(bx, by, lz, 0.0, n3y + 0.03, n3z + 0.15, 0.0, n3y + 0.01 + jaw * 0.4, n3z + 0.35, 0.056);
    let b_bot = gfork_gfx::sd_capsule(bx, by, lz, 0.0, n3y - 0.02, n3z + 0.14, 0.0, n3y - 0.04 - jaw,       n3z + 0.32, 0.046);
    if gfork_gfx::f_min(b_top, b_bot) < 0.012 { return 2; }
    if ly < 0.29 { return 2; } // Orange webbed feet & ankles
    let fk_x = lx - 0.34; let fk_y = ly - (0.58 + bob); let fk_z = lz - 0.12;
    if gfork_gfx::f_abs(fk_x) < 0.14 && gfork_gfx::f_abs(fk_y) < 0.09 && fk_z > -0.46 && fk_z < 0.62 { return 5; }
    if ax > 0.42 + flap * 0.10 { return 4; }
    return 1;
}

// Iconic Big 4-Tine Gleaming Stainless-Steel Dinner Fork SDF (+Z = tines, ~1.18 m long!)
pure inline fn eval_big_fork_local(lx: f32, ly: f32, lz: f32) -> f32 {
    let d_pommel = gfork_gfx::sd_ellipsoid(lx, ly, lz + 0.56, 0.058, 0.022, 0.12);
    let d_handle = gfork_gfx::sd_capsule(lx, ly, lz, 0.0, 0.0, -0.54, 0.0, -0.015, 0.12, 0.028);
    let d_sh     = gfork_gfx::sd_round_box(lx, ly + 0.015, lz - 0.17, 0.115, 0.022, 0.075, 0.016);
    let d_t1 = gfork_gfx::sd_capsule(lx, ly, lz, -0.092, -0.015, 0.20, -0.092, 0.032, 0.60, 0.016);
    let d_t2 = gfork_gfx::sd_capsule(lx, ly, lz, -0.031, -0.018, 0.20, -0.031, 0.035, 0.63, 0.016);
    let d_t3 = gfork_gfx::sd_capsule(lx, ly, lz,  0.031, -0.018, 0.20,  0.031, 0.035, 0.63, 0.016);
    let d_t4 = gfork_gfx::sd_capsule(lx, ly, lz,  0.092, -0.015, 0.20,  0.092, 0.032, 0.60, 0.016);
    let d_tines = gfork_gfx::f_min(gfork_gfx::f_min(d_t1, d_t2), gfork_gfx::f_min(d_t3, d_t4));
    return gfork_gfx::f_min(gfork_gfx::f_smin(gfork_gfx::f_min(d_pommel, d_handle), d_sh, 0.03), d_tines);
}

// Single-scalar bounding AABB entry helper (`< 0.0` on miss; ray-sphere uses shared `gfork_gfx::hit_sphere_t0`)
pure inline fn hit_aabb_t0(ox: f32, oy: f32, oz: f32, dx: f32, dy: f32, dz: f32,
                           bmin_x: f32, bmin_y: f32, bmin_z: f32,
                           bmax_x: f32, bmax_y: f32, bmax_z: f32) -> f32 {
    let idx = if gfork_gfx::f_abs(dx) < 1.0e-6 { 1.0e6 } else { 1.0 / dx };
    let idy = if gfork_gfx::f_abs(dy) < 1.0e-6 { 1.0e6 } else { 1.0 / dy };
    let idz = if gfork_gfx::f_abs(dz) < 1.0e-6 { 1.0e6 } else { 1.0 / dz };
    let tx0 = (bmin_x - ox) * idx; let tx1 = (bmax_x - ox) * idx;
    let ty0 = (bmin_y - oy) * idy; let ty1 = (bmax_y - oy) * idy;
    let tz0 = (bmin_z - oz) * idz; let tz1 = (bmax_z - oz) * idz;
    let t0 = gfork_gfx::f_max(gfork_gfx::f_min(tx0, tx1), gfork_gfx::f_max(gfork_gfx::f_min(ty0, ty1), gfork_gfx::f_min(tz0, tz1)));
    let t1 = gfork_gfx::f_min(gfork_gfx::f_max(tx0, tx1), gfork_gfx::f_min(gfork_gfx::f_max(ty0, ty1), gfork_gfx::f_max(tz0, tz1)));
    if t1 < t0 || t1 < 0.02 { return -1.0; }
    return gfork_gfx::f_max(t0, 0.02);
}

// Fast scalar tree-canopy shadow contribution helper
pure inline fn tree_shadow_hit(px: f32, py: f32, pz: f32,
                               sx: f32, sy: f32, sz: f32,
                               tx: f32, ty: f32, tz: f32, cr: f32) -> f32 {
    let rx = tx - px; let ry = ty - py; let rz = tz - pz;
    let proj = rx * sx + ry * sy + rz * sz;
    if proj <= 0.2 { return 1.0; }
    let cx = rx - sx * proj; let cy = ry - sy * proj; let cz = rz - sz * proj;
    let d = sqrt(cx * cx + cy * cy + cz * cz);
    return gfork_gfx::f_smoothstep(cr * 0.55, cr * 1.18, d) * 0.72 + 0.28;
}

// Single-scalar never-grey Makoto Shinkai / Ghibli cel-shader returning packed BGRA8 (`u32`)
pure inline fn shade_anime_bgra(ar: f32, ag: f32, ab: f32,
                                nx: f32, ny: f32, nz: f32,
                                rdx: f32, rdy: f32, rdz: f32,
                                sx: f32, sy: f32, sz: f32,
                                shad: f32, rim_str: f32) -> u32 {
    let ndotl = nx * sx + ny * sy + nz * sz;
    let cel = gfork_gfx::cel_band3(ndotl * shad);
    let lr = gfork_gfx::f_mix(0.32, 1.12, cel);
    let lg = gfork_gfx::f_mix(0.47, 1.06, cel);
    let lb = gfork_gfx::f_mix(0.84, 0.94, cel);
    let sky_f = (ny * 0.5 + 0.5) * 0.14;
    let ndotv = gfork_gfx::f_clamp01(-(nx * rdx + ny * rdy + nz * rdz));
    let rim = gfork_gfx::f_pow3(1.0 - ndotv) * gfork_gfx::f_smoothstep(-0.15, 0.45, ndotl * 0.6 + 0.4) * rim_str;
    return gfork_gfx::pack_bgra_f32(
        ar * (lr + sky_f * 0.45) + rim * 1.05,
        ag * (lg + sky_f * 0.78) + rim * 1.02,
        ab * (lb + sky_f * 1.10) + rim * 0.88);
}

// ============================================================================
// PASS 1 KERNEL: Full-Res Coastal Summer Anime Sanctuary + Geese + Big Forks
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_render_forky_scene(w: u32, h: u32,
                        sky_tex: const u32[:],
                        scene_f: const f32[:],
                        out_col: distinct u32[:],
                        out_gbuf: distinct u32[:]) {
    if w == 0 || h == 0 || w > 8192 || h > 8192 { return; }
    let px_i = gpu::gid_x();
    let py_i = gpu::gid_y();
    if px_i >= w || py_i >= h { return; }
    let idx = py_i * w + px_i;
    if idx >= out_col.len || idx >= out_gbuf.len || scene_f.len < 512 || sky_tex.len < SKY_W * SKY_H { return; }

    let cam_x = scene_f[0];  let cam_y = scene_f[1];  let cam_z = scene_f[2];
    let fwd_x = scene_f[3];  let fwd_y = scene_f[4];  let fwd_z = scene_f[5];
    let rgt_x = scene_f[6];  let rgt_y = scene_f[7];  let rgt_z = scene_f[8];
    let up_x  = scene_f[9];  let up_y  = scene_f[10]; let up_z  = scene_f[11];
    let sim_t = scene_f[12];
    let throw_a = scene_f[17];
    let third_p = scene_f[21];

    let wf: f32 = w;
    let hf: f32 = h;
    let aspect = wf / hf;
    let fov_s: f32 = FOV_S;
    let sx_u = ((px_i + 0.5) / wf) * 2.0 - 1.0;
    let sy_u = 1.0 - ((py_i + 0.5) / hf) * 2.0;

    let rx0 = fwd_x + rgt_x * (sx_u * aspect * fov_s) + up_x * (sy_u * fov_s);
    let ry0 = fwd_y + rgt_y * (sx_u * aspect * fov_s) + up_y * (sy_u * fov_s);
    let rz0 = fwd_z + rgt_z * (sx_u * aspect * fov_s) + up_z * (sy_u * fov_s);
    let rl = gfork_gfx::f_max(sqrt(rx0 * rx0 + ry0 * ry0 + rz0 * rz0), 1.0e-5);
    let rdx = rx0 / rl; let rdy = ry0 / rl; let rdz = rz0 / rl;

    let sun_x: f32 = SUN_X; let sun_y: f32 = SUN_Y; let sun_z: f32 = SUN_Z;

    let sfx0 = gfork_gfx::sky_eq_fx(rdx, rdz, SKY_W); let sfy0 = gfork_gfx::sky_eq_fy(rdy, SKY_H);
    let sx0 = gfork_gfx::f_clamp(floor(sfx0), 0.0, SKY_W - 1) as! u32;
    let sy0 = gfork_gfx::f_clamp(floor(sfy0), 0.0, SKY_H - 1) as! u32;
    let si00 = gfork_gfx::sky_idx_clamp(sx0, sy0, SKY_W, SKY_H);     let si10 = gfork_gfx::sky_idx_clamp(sx0 + 1, sy0, SKY_W, SKY_H);
    let si01 = gfork_gfx::sky_idx_clamp(sx0, sy0 + 1, SKY_W, SKY_H); let si11 = gfork_gfx::sky_idx_clamp(sx0 + 1, sy0 + 1, SKY_W, SKY_H);
    let sky_p = gfork_gfx::sky_bilerp_bgra(
        if si00 < sky_tex.len { sky_tex[si00] } else { 0xFF4090FF },
        if si10 < sky_tex.len { sky_tex[si10] } else { 0xFF4090FF },
        if si01 < sky_tex.len { sky_tex[si01] } else { 0xFF4090FF },
        if si11 < sky_tex.len { sky_tex[si11] } else { 0xFF4090FF },
        sfx0 - floor(sfx0), sfy0 - floor(sfy0));
    var cr = gfork_gfx::px_r(sky_p);
    var cg = gfork_gfx::px_g(sky_p);
    var cb = gfork_gfx::px_b(sky_p);
    var best_t: f32 = 160.0;
    var best_nx: f32 = 0.0; var best_ny: f32 = 1.0; var best_nz: f32 = 0.0;
    var best_oid: u32 = OID_NONE;
    var hit_kind: i32 = 0; // 0=sky, 1=terrain, 2=pav/bridge, 3=trunk, 4=canopy, 5=goose, 6=fork, 7=pickup
    var hit_mat: i32 = 0;
    var hit_sub: i32 = 0;
    var hit_ex: f32 = 0.0; var hit_ey: f32 = 0.0; var hit_ez: f32 = 0.0;

    // A. Adaptive Heightfield Terrain March (60 steps + 4-step bisection -> 0 grazing hill dropouts!)
    if rdy < 0.28 {
        var t_prev: f32 = 0.35;
        var t_cur: f32 = 0.35;
        var hit_ter = false;
        for st in 0..60 {
            let hx = cam_x + rdx * t_cur;
            let hy = cam_y + rdy * t_cur;
            let hz = cam_z + rdz * t_cur;
            let th = world::terrain_h(hx, hz);
            if hy <= th {
                var lo = t_prev; var hi = t_cur;
                for bi in 0..4 {
                    let mid = (lo + hi) * 0.5;
                    let mh = world::terrain_h(cam_x + rdx * mid, cam_z + rdz * mid);
                    if (cam_y + rdy * mid) <= mh { hi = mid; } else { lo = mid; }
                }
                best_t = hi;
                hit_ter = true;
                break;
            }
            t_prev = t_cur;
            let step = gfork_gfx::f_clamp((hy - th) * 0.40 + t_cur * 0.022, 0.20, 4.0);
            t_cur += step;
            if t_cur > 148.0 { break; }
        }
        if hit_ter {
            let hx = cam_x + rdx * best_t;
            let hz = cam_z + rdz * best_t;
            let eps: f32 = 0.12;
            var h0: f32 = 0.0; var h1: f32 = 0.0; var h2: f32 = 0.0; var h3: f32 = 0.0;
            for k in 0..4 {
                let ox: f32 = if k == 0 { -eps } else if k == 1 { eps } else { 0.0 };
                let oz: f32 = if k == 2 { -eps } else if k == 3 { eps } else { 0.0 };
                let hv = world::terrain_h(hx + ox, hz + oz);
                if k == 0 { h0 = hv; } else if k == 1 { h1 = hv; } else if k == 2 { h2 = hv; } else { h3 = hv; }
            }
            let tnx = h0 - h1; let tny = 2.0 * eps; let tnz = h2 - h3;
            let nl = sqrt(tnx * tnx + tny * tny + tnz * tnz);
            best_nx = tnx / nl; best_ny = tny / nl; best_nz = tnz / nl;
            hit_kind = 1;
            best_oid = if best_ny < 0.78 { OID_CLIFF } else { OID_NONE };
        }
    }

    // B1. Sculpted Timber Summer Coastal Pavilion
    let p_t0 = hit_aabb_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz,
        world::PAV_CX - world::PAV_HX, world::PAV_FLOOR_Y - 0.55, world::PAV_CZ - world::PAV_HZ,
        world::PAV_CX + world::PAV_HX, world::PAV_FLOOR_Y, world::PAV_CZ + world::PAV_HZ);
    if p_t0 > 0.0 && p_t0 < best_t {
        let hx = cam_x + rdx * p_t0 - world::PAV_CX;
        let hy = cam_y + rdy * p_t0 - (world::PAV_FLOOR_Y - 0.275);
        let hz = cam_z + rdz * p_t0 - world::PAV_CZ;
        best_t = p_t0;
        if gfork_gfx::f_abs(hy) / 0.275 > gfork_gfx::f_max(gfork_gfx::f_abs(hx) / world::PAV_HX, gfork_gfx::f_abs(hz) / world::PAV_HZ) {
            best_nx = 0.0; best_ny = if hy > 0.0 { 1.0 } else { -1.0 }; best_nz = 0.0;
        } else if gfork_gfx::f_abs(hx) / world::PAV_HX > gfork_gfx::f_abs(hz) / world::PAV_HZ {
            best_nx = if hx > 0.0 { 1.0 } else { -1.0 }; best_ny = 0.0; best_nz = 0.0;
        } else {
            best_nx = 0.0; best_ny = 0.0; best_nz = if hz > 0.0 { 1.0 } else { -1.0 };
        }
        hit_kind = 2; hit_mat = 1; best_oid = OID_PAV;
    }
    for pi in 0..4 {
        let px_c = world::PAV_CX + (if (pi & 1) == 0 { -(world::PAV_HX - 0.35) } else { world::PAV_HX - 0.35 });
        let pz_c = world::PAV_CZ + (if pi < 2 { -(world::PAV_HZ - 0.35) } else { world::PAV_HZ - 0.35 });
        let ct0 = hit_aabb_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz,
            px_c - 0.20, world::PAV_FLOOR_Y, pz_c - 0.20,
            px_c + 0.20, world::PAV_ROOF_Y, pz_c + 0.20);
        if ct0 > 0.0 && ct0 < best_t {
            let hx = cam_x + rdx * ct0 - px_c;
            let hz = cam_z + rdz * ct0 - pz_c;
            best_t = ct0;
            if gfork_gfx::f_abs(hx) > gfork_gfx::f_abs(hz) {
                best_nx = if hx > 0.0 { 1.0 } else { -1.0 }; best_ny = 0.0; best_nz = 0.0;
            } else {
                best_nx = 0.0; best_ny = 0.0; best_nz = if hz > 0.0 { 1.0 } else { -1.0 };
            }
            hit_kind = 2; hit_mat = 2; best_oid = OID_WOOD;
        }
    }
    // Sculpted Japanese coastal timber hipped-pyramid roof (7 overlapping cedar shingle escalations + hip rafters!)
    let rf_a0 = hit_aabb_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz,
        world::PAV_CX - world::PAV_ROOF_EX - 0.25, world::PAV_ROOF_Y - 0.26, world::PAV_CZ - world::PAV_ROOF_EZ - 0.25,
        world::PAV_CX + world::PAV_ROOF_EX + 0.25, world::PAV_ROOF_Y + 2.55, world::PAV_CZ + world::PAV_ROOF_EZ + 0.25);
    if rf_a0 > 0.0 && rf_a0 < best_t {
        var tr = rf_a0;
        var tr_prev = rf_a0; var dr_prev: f32 = 1.0;
        for _ in 0..40 {
            if tr >= best_t || tr > rf_a0 + 13.5 { break; }
            let rx_p = cam_x + rdx * tr - world::PAV_CX;
            let ry_p = cam_y + rdy * tr;
            let rz_p = cam_z + rdz * tr - world::PAV_CZ;
            let dr = eval_pav_roof_dist(rx_p, ry_p, rz_p);
            if dr < 0.014 {
                best_t = gfork_gfx::secant_snap(tr_prev, dr_prev, tr, dr);
                let hrx = cam_x + rdx * best_t - world::PAV_CX;
                let hry = cam_y + rdy * best_t;
                let hrz = cam_z + rdz * best_t - world::PAV_CZ;
                let d_sh0 = eval_pav_roof_shell_dist(hrx, hry, hrz);
                let d_bm0 = eval_pav_roof_beam_dist(hrx, hry, hrz);
                let dr0 = gfork_gfx::f_min(d_sh0, d_bm0);
                let ep: f32 = 0.022;
                var nx_r: f32 = 0.0; var ny_r: f32 = 1.0; var nz_r: f32 = 0.0;
                for k in 0..3 {
                    let ox: f32 = if k == 0 { ep } else { 0.0 };
                    let oy: f32 = if k == 1 { ep } else { 0.0 };
                    let oz: f32 = if k == 2 { ep } else { 0.0 };
                    let dv = eval_pav_roof_dist(hrx + ox, hry + oy, hrz + oz) - dr0;
                    if k == 0 { nx_r = dv; } else if k == 1 { ny_r = dv; } else { nz_r = dv; }
                }
                let nl = gfork_gfx::f_max(sqrt(nx_r * nx_r + ny_r * ny_r + nz_r * nz_r), 1.0e-5);
                best_nx = nx_r / nl; best_ny = ny_r / nl; best_nz = nz_r / nl;
                hit_kind = 2;
                hit_mat = if d_bm0 <= d_sh0 + 0.015 { 4 } else { 3 };
                best_oid = OID_PAV;
                break;
            }
            tr_prev = tr; dr_prev = dr;
            tr += gfork_gfx::f_max(dr * 0.88, 0.024 + tr * 0.002);
        }
    }

    // B2. Wooden Arch Lagoon Footbridge (52-step adaptive march + Secant snap + smooth 3D timber normals -> 0 bridge holes!)
    let ba0 = hit_aabb_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz,
        world::BRG_X0 - 0.5, -1.5, world::BRG_CZ - world::BRG_HZ - 0.25,
        world::BRG_X1 + 0.5,  3.6, world::BRG_CZ + world::BRG_HZ + 0.25);
    if ba0 > 0.0 && ba0 < best_t {
        var tb = ba0;
        var tb_prev = ba0; var db_prev: f32 = 1.0;
        for bs in 0..52 {
            if tb >= best_t || tb > ba0 + 18.0 { break; }
            let bx = cam_x + rdx * tb;
            let by = cam_y + rdy * tb;
            let bz = cam_z + rdz * tb;
            let deck_y = world::bridge_deck_y(bx);
            let rz_abs = gfork_gfx::f_abs(bz - world::BRG_CZ);
            let d_deck = gfork_gfx::sd_round_box(bx - 17.0, by - (deck_y - 0.14), bz - world::BRG_CZ,
                                                 5.9, 0.15, world::BRG_HZ, 0.04);
            let d_rail = gfork_gfx::sd_round_box(bx - 17.0, by - (deck_y + 0.72),
                                                 rz_abs - (world::BRG_HZ - 0.09),
                                                 5.9, 0.08, 0.07, 0.02);
            // Repeating vertical timber posts & lagoon pilings every 2.4 m!
            let post_x = gfork_gfx::f_fract((bx - world::BRG_X0) / 2.4) * 2.4 - 1.2;
            let in_span = bx >= world::BRG_X0 - 0.1 && bx <= world::BRG_X1 + 0.1;
            let d_post = if in_span {
                gfork_gfx::sd_round_box(post_x, by - (deck_y - 0.35), rz_abs - (world::BRG_HZ - 0.11),
                                        0.10, 1.18, 0.10, 0.02)
            } else { 9.0 };
            let d_b = gfork_gfx::f_min(gfork_gfx::f_min(d_deck, d_rail), d_post);
            if d_b < 0.018 {
                best_t = gfork_gfx::secant_snap(tb_prev, db_prev, tb, d_b);
                let s_dx = world::bridge_deck_y(bx + 0.20) - deck_y;
                if d_deck <= d_rail && d_deck <= d_post {
                    let nl = 1.0 / sqrt(s_dx * s_dx + 0.04);
                    best_nx = -s_dx * nl; best_ny = 0.20 * nl; best_nz = 0.0;
                } else {
                    let side_z: f32 = if bz > world::BRG_CZ { 1.0 } else { -1.0 };
                    best_nx = if d_post < d_rail { (if post_x > 0.0 { 0.72 } else { -0.72 }) } else { 0.0 };
                    best_ny = 0.38; best_nz = side_z * 0.62;
                    let nl = 1.0 / sqrt(best_nx * best_nx + best_ny * best_ny + best_nz * best_nz);
                    best_nx *= nl; best_ny *= nl; best_nz *= nl;
                }
                hit_kind = 2; hit_mat = 2; best_oid = OID_WOOD;
                break;
            }
            tb_prev = tb; db_prev = d_b;
            tb += gfork_gfx::f_max(d_b * 0.88, 0.032 + tb * 0.0025);
        }
    }

    // C. 5 Lush Studio Ghibli "Spherical-Normal Puff" Trees + Hidden 4-Tine Branch Clue
    for ti in 0..5 {
        let tb: u32 = (32 + ti * 6) as! u32;
        let tx = scene_f[tb];
        let tgy = scene_f[tb + 1];
        let tz = scene_f[tb + 2];
        let th = gfork_gfx::f_max(scene_f[tb + 3], 0.25);
        let cr_t = scene_f[tb + 4];
        let is_clue = scene_f[tb + 5] > 1.0;
        let can_y = tgy + th + 0.55;

        let st0 = gfork_gfx::hit_sphere_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz, tx, tgy + th * 0.68, tz, cr_t + 2.6);
        if st0 < 0.0 || st0 >= best_t { continue; }
        let st_max = st0 + (cr_t + 2.6) * 2.05;
        var tt = st0;
        var tt_prev = st0; var dt_prev: f32 = 1.0;
        for ms in 0..34 {
            if tt >= st_max || tt >= best_t { break; }
            let px = cam_x + rdx * tt;
            let py = cam_y + rdy * tt;
            let pz = cam_z + rdz * tt;
            var d_tr = gfork_gfx::sd_capsule(px, py, pz, tx, tgy - 0.3, tz, tx, tgy + th + 0.1, tz,
                                             0.38 - 0.12 * gfork_gfx::f_clamp01((py - tgy) / th));
            if is_clue {
                let by0 = tgy + th - 1.15;
                let d_bar = gfork_gfx::sd_capsule(px, py, pz, tx - 1.55, by0, tz, tx + 1.55, by0, tz, 0.13);
                let d_b1  = gfork_gfx::sd_capsule(px, py, pz, tx - 1.55, by0, tz, tx - 1.65, by0 + 1.55, tz, 0.11);
                let d_b2  = gfork_gfx::sd_capsule(px, py, pz, tx - 0.52, by0, tz, tx - 0.52, by0 + 1.65, tz, 0.11);
                let d_b3  = gfork_gfx::sd_capsule(px, py, pz, tx + 0.52, by0, tz, tx + 0.52, by0 + 1.65, tz, 0.11);
                let d_b4  = gfork_gfx::sd_capsule(px, py, pz, tx + 1.55, by0, tz, tx + 1.65, by0 + 1.55, tz, 0.11);
                let d_fb  = gfork_gfx::f_min(d_bar, gfork_gfx::f_min(gfork_gfx::f_min(d_b1, d_b2), gfork_gfx::f_min(d_b3, d_b4)));
                d_tr = gfork_gfx::f_smin(d_tr, d_fb, 0.15);
            }
            let wind = sin(sim_t * 1.9 + tx * 0.4 + py * 0.5) * 0.12;
            let qx = px - (tx + wind); let qy = py - can_y; let qz = pz - tz;
            let d_c0 = gfork_gfx::sd_sphere(qx, qy - 0.45, qz, cr_t * 0.72);
            let d_c1 = gfork_gfx::sd_sphere(qx - cr_t * 0.56, qy + 0.15, qz - cr_t * 0.24, cr_t * 0.54);
            let d_c2 = gfork_gfx::sd_sphere(qx + cr_t * 0.58, qy + 0.10, qz + cr_t * 0.26, cr_t * 0.56);
            let d_c3 = gfork_gfx::sd_sphere(qx - cr_t * 0.22, qy + 0.22, qz + cr_t * 0.54, cr_t * 0.52);
            let d_c4 = gfork_gfx::sd_sphere(qx + cr_t * 0.24, qy - 0.12, qz - cr_t * 0.52, cr_t * 0.52);
            let d_c5 = gfork_gfx::sd_sphere(qx + cr_t * 0.12, qy - cr_t * 0.48, qz + cr_t * 0.08, cr_t * 0.48);
            var d_can = gfork_gfx::f_smin(gfork_gfx::f_smin(d_c0, d_c5, 0.35),
                        gfork_gfx::f_smin(gfork_gfx::f_smin(d_c1, d_c2, 0.32),
                                          gfork_gfx::f_smin(d_c3, d_c4, 0.32), 0.32), 0.35);
            // Painterly scalloped Ghibli leaf-clump displacement
            d_can -= (gfork_gfx::vnoise3(qx * 1.75, qy * 1.75, qz * 1.75) - 0.48) * 0.46;

            let d_all = gfork_gfx::f_min(d_tr, d_can);
            if d_all < 0.025 {
                best_t = gfork_gfx::secant_snap(tt_prev, dt_prev, tt, d_all);
                best_oid = OID_TREE;
                if d_tr < d_can {
                    hit_kind = 3;
                    let nl = gfork_gfx::f_max(sqrt((px - tx) * (px - tx) + (pz - tz) * (pz - tz)), 0.001);
                    best_nx = (px - tx) / nl; best_ny = 0.12; best_nz = (pz - tz) / nl;
                } else {
                    hit_kind = 4; hit_sub = ti as! i32;
                    let nl = gfork_gfx::f_max(sqrt(qx * qx + (qy + 0.45) * (qy + 0.45) + qz * qz), 0.001);
                    best_nx = qx / nl; best_ny = (qy + 0.45) / nl; best_nz = qz / nl;
                }
                break;
            }
            tt_prev = tt; dt_prev = d_all;
            tt += gfork_gfx::f_max(d_all * 0.72, 0.055);
        }
    }

    // D. Sculpted Articulated 3D Geese (6 AI White/Gray Geese + 3rd-Person Player White Goose!)
    for gi in 0..7 {
        if gi == 6 && third_p <= 0.5 { break; }
        var gx: f32 = 0.0; var gy: f32 = 0.0; var gz: f32 = 0.0;
        var gyaw: f32 = 0.0; var ggait: f32 = 0.0; var gflap: f32 = 0.0;
        var ghonk: f32 = 0.0; var gflash: f32 = 0.0; var gplum: i32 = 0;
        if gi == 6 {
            gx = scene_f[25]; gy = scene_f[26]; gz = scene_f[27];
            gyaw = scene_f[28]; ggait = scene_f[29]; gflap = scene_f[30];
            ghonk = scene_f[18]; gflash = scene_f[20]; gplum = 0;
        } else {
            let gb: u32 = (122 + gi * 12) as! u32;
            if scene_f[gb] < 0.5 { continue; }
            gplum = if scene_f[gb + 1] > 0.5 { 1 } else { 0 };
            gx = scene_f[gb + 2]; gy = scene_f[gb + 3]; gz = scene_f[gb + 4];
            gyaw = scene_f[gb + 5]; ggait = scene_f[gb + 6]; gflap = scene_f[gb + 7];
            ghonk = scene_f[gb + 8]; gflash = gfork_gfx::f_max(scene_f[gb + 9], scene_f[gb + 11] * 2.4);
        }

        let sg0 = gfork_gfx::hit_sphere_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz, gx, gy + 0.72, gz, 1.32);
        if sg0 < 0.0 || sg0 >= best_t { continue; }
        let sg_max = sg0 + 2.7;
        let cy = cos(gyaw); let sy = sin(gyaw);
        var tg = sg0;
        var tg_prev = sg0; var dg_prev: f32 = 1.0;
        for ms in 0..32 {
            if tg >= sg_max || tg >= best_t { break; }
            let wx = cam_x + rdx * tg - gx;
            let wy = cam_y + rdy * tg - gy;
            let wz = cam_z + rdz * tg - gz;
            let lx =  wx * cy + wz * sy;
            let lz =  wx * sy - wz * cy;
            let dg = eval_goose_dist(lx, wy, lz, ggait, gflap, ghonk);
            if dg < 0.014 {
                best_t = gfork_gfx::secant_snap(tg_prev, dg_prev, tg, dg);
                let e: f32 = 0.012;
                var lnx: f32 = 0.0; var lny: f32 = 0.0; var lnz: f32 = 0.0;
                for k in 0..3 {
                    let ox: f32 = if k == 0 { e } else { 0.0 };
                    let oy: f32 = if k == 1 { e } else { 0.0 };
                    let oz: f32 = if k == 2 { e } else { 0.0 };
                    let dv = eval_goose_dist(lx + ox, wy + oy, lz + oz, ggait, gflap, ghonk) - dg;
                    if k == 0 { lnx = dv; } else if k == 1 { lny = dv; } else { lnz = dv; }
                }
                let wnx =  lnx * cy + lnz * sy;
                let wnz =  lnx * sy - lnz * cy;
                let nl = gfork_gfx::f_max(sqrt(wnx * wnx + lny * lny + wnz * wnz), 1.0e-5);
                best_nx = wnx / nl; best_ny = lny / nl; best_nz = wnz / nl;
                hit_kind = 5;
                hit_mat = eval_goose_mat(lx, wy, lz, ggait, gflap, ghonk);
                hit_sub = gplum;
                hit_ex = gflash; hit_ey = wy; hit_ez = lx;
                best_oid = OID_GOOSE_0 + (gi as! u32);
                break;
            }
            tg_prev = tg; dg_prev = dg;
            tg += gfork_gfx::f_max(dg * 0.85, 0.018);
        }
    }

    // E1+E2. Unified Big Gleaming 4-Tine Silver Forks (12 Flying + 15 Stuck Quivering = 27 unified slots!)
    // Packed identically at `scene_f[194 + fi * 8]`: `[active, x, y, z, dx, dy, dz, twang]`
    for fi in 0..27 {
        let fb: u32 = (194 + fi * 8) as! u32;
        if scene_f[fb] < 0.5 { continue; }
        let fx = scene_f[fb + 1]; let fy = scene_f[fb + 2]; let fz = scene_f[fb + 3];
        var fdx = scene_f[fb + 4]; var fdy = scene_f[fb + 5]; var fdz = scene_f[fb + 6];
        let twang = scene_f[fb + 7];
        if twang > 0.01 {
            let wob = sin(sim_t * 46.0 + fi * 2.1) * twang * 0.14;
            fdx += wob; fdz -= wob * 0.7;
            let fl = gfork_gfx::f_max(sqrt(fdx * fdx + fdy * fdy + fdz * fdz), 1.0e-4);
            fdx /= fl; fdy /= fl; fdz /= fl;
        }
        let sf0 = gfork_gfx::hit_sphere_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz, fx, fy, fz, 0.88);
        if sf0 < 0.0 || sf0 >= best_t { continue; }
        let sf_max = sf0 + 1.8;
        let hl = sqrt(fdx * fdx + fdz * fdz);
        var rx_f: f32 = 1.0; var rz_f: f32 = 0.0;
        var ux_f: f32 = 0.0; var uy_f: f32 = 0.0; var uz_f: f32 = if fdy < 0.0 { 1.0 } else { -1.0 };
        if hl > 1.0e-4 {
            rx_f = -fdz / hl; rz_f = fdx / hl;
            ux_f = -fdy * rz_f; uy_f = hl; uz_f = fdy * rx_f;
        }
        var tf = sf0;
        for ms in 0..18 {
            if tf >= sf_max || tf >= best_t { break; }
            let wx = cam_x + rdx * tf - fx;
            let wy = cam_y + rdy * tf - fy;
            let wz = cam_z + rdz * tf - fz;
            let lx = wx * rx_f + wz * rz_f;
            let ly = wx * ux_f + wy * uy_f + wz * uz_f;
            let lz = wx * fdx  + wy * fdy  + wz * fdz;
            let df = eval_big_fork_local(lx, ly, lz);
            if df < 0.012 {
                let e: f32 = 0.008;
                var gx_n: f32 = 0.0; var gy_n: f32 = 0.0; var gz_n: f32 = 0.0;
                for k in 0..3 {
                    let ox: f32 = if k == 0 { e } else { 0.0 };
                    let oy: f32 = if k == 1 { e } else { 0.0 };
                    let oz: f32 = if k == 2 { e } else { 0.0 };
                    let dv = eval_big_fork_local(lx + ox, ly + oy, lz + oz) - df;
                    if k == 0 { gx_n = dv; } else if k == 1 { gy_n = dv; } else { gz_n = dv; }
                }
                let wnx = gx_n * rx_f + gy_n * ux_f + gz_n * fdx;
                let wny = gy_n * uy_f + gz_n * fdy;
                let wnz = gx_n * rz_f + gy_n * uz_f + gz_n * fdz;
                let nl = gfork_gfx::f_max(sqrt(wnx * wnx + wny * wny + wnz * wnz), 1.0e-5);
                best_t = tf; best_nx = wnx / nl; best_ny = wny / nl; best_nz = wnz / nl;
                hit_kind = 6; best_oid = OID_FORK;
                break;
            }
            tf += gfork_gfx::f_max(df * 0.85, 0.018);
        }
    }

    // E3. Floating Summer Pickups
    for pi in 0..6 {
        let pb: u32 = (92 + pi * 5) as! u32;
        if scene_f[pb + 4] < 0.5 { continue; }
        let px_p = scene_f[pb];
        let py_p = scene_f[pb + 1] + sin(sim_t * 3.1 + pi) * 0.14;
        let pz_p = scene_f[pb + 2];
        let sp0 = gfork_gfx::hit_sphere_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz, px_p, py_p, pz_p, 0.34);
        if sp0 > 0.0 && sp0 < best_t {
            let hx = cam_x + rdx * sp0 - px_p;
            let hy = cam_y + rdy * sp0 - py_p;
            let hz = cam_z + rdz * sp0 - pz_p;
            let nl = gfork_gfx::f_max(sqrt(hx * hx + hy * hy + hz * hz), 1.0e-4);
            best_t = sp0; best_nx = hx / nl; best_ny = hy / nl; best_nz = hz / nl;
            let pk_v = scene_f[pb + 3];
            hit_kind = 7;
            hit_mat = if pk_v > 1.5 { 2 } else if pk_v > 0.5 { 1 } else { 0 };
            best_oid = OID_PICKUP;
        }
    }

    // F. Shade Primary Solid Hit
    if hit_kind > 0 {
        let hx = cam_x + rdx * best_t;
        let hy = cam_y + rdy * best_t;
        let hz = cam_z + rdz * best_t;
        let px_foot = best_t * (fov_s * 2.0 / hf);
        var shad: f32 = 1.0;
        for ti in 0..5 {
            let tb: u32 = (32 + ti * 6) as! u32;
            shad = gfork_gfx::f_min(shad, tree_shadow_hit(hx, hy + 0.08, hz, sun_x, sun_y, sun_z,
                scene_f[tb], scene_f[tb + 1] + scene_f[tb + 3] + 0.55, scene_f[tb + 2], scene_f[tb + 4] * 0.92));
        }
        if hy + 0.08 < world::PAV_ROOF_Y - 0.1 {
            let t_roof = (world::PAV_ROOF_Y - (hy + 0.08)) / sun_y;
            if t_roof > 0.1 && t_roof < 18.0 {
                let dp = gfork_gfx::f_max(gfork_gfx::f_abs(hx + sun_x * t_roof - world::PAV_CX) - world::PAV_ROOF_EX,
                                          gfork_gfx::f_abs(hz + sun_z * t_roof - world::PAV_CZ) - world::PAV_ROOF_EZ);
                shad = gfork_gfx::f_min(shad, gfork_gfx::f_smoothstep(-0.35, 0.35, dp) * 0.72 + 0.28);
            }
        }
        // Smooth terrain sun penumbra (eliminates harsh binary hillside shadow cutoffs!)
        let dh_sun = world::terrain_h(hx + sun_x * 2.4, hz + sun_z * 2.4) - (hy + 0.08 + sun_y * 2.4);
        shad *= 1.0 - gfork_gfx::f_smoothstep(-0.35, 0.55, dh_sun) * 0.55;
        // Soft grounded goose contact-shadow puddles & directional drop shadows (grounds all 7 geese on grass/sand!)
        if hit_kind != 5 {
            for gi in 0..7 {
                if gi == 6 && third_p <= 0.5 { break; }
                var gsx: f32 = 0.0; var gsy: f32 = 0.0; var gsz: f32 = 0.0;
                if gi == 6 { gsx = scene_f[25]; gsy = scene_f[26]; gsz = scene_f[27]; }
                else {
                    let gb: u32 = (122 + gi * 12) as! u32;
                    if scene_f[gb] < 0.5 { continue; }
                    gsx = scene_f[gb + 2]; gsy = scene_f[gb + 3]; gsz = scene_f[gb + 4];
                }
                let cdy = (gsy + 0.25) - hy;
                if cdy > -0.35 && cdy < 3.4 {
                    let cdx = hx - (gsx - sun_x * gfork_gfx::f_max(cdy, 0.0) * 0.55);
                    let cdz = hz - (gsz - sun_z * gfork_gfx::f_max(cdy, 0.0) * 0.55);
                    let pr = 0.72 + gfork_gfx::f_max(cdy, 0.0) * 0.28;
                    let r2 = cdx * cdx + cdz * cdz;
                    if r2 < pr * pr {
                        let rad = gfork_gfx::f_smoothstep(0.0, pr * pr, r2);
                        let hf_g = gfork_gfx::f_smoothstep(3.2, 0.0, gfork_gfx::f_max(cdy, 0.0))
                                 * gfork_gfx::f_smoothstep(-0.35, 0.05, cdy);
                        shad = gfork_gfx::f_min(shad, gfork_gfx::f_mix(1.0, gfork_gfx::f_mix(0.36, 1.0, rad), hf_g));
                    }
                }
            }
        }

        if hit_kind == 1 {
            let lane_dx = hx - world::lane_center_x(hz);
            let on_lane = gfork_gfx::f_abs(lane_dx) < 2.25 && gfork_gfx::f_abs(hz) < 13.5 && hy > 1.75;
            var pud_w: f32 = 0.0;
            var pud_clue = false;
            var pud_cx: f32 = 0.0; var pud_cz: f32 = 0.0;
            for pi in 0..5 {
                let pb: u32 = (62 + pi * 6) as! u32;
                let pdx = (hx - scene_f[pb]) / gfork_gfx::f_max(scene_f[pb + 3], 0.1);
                let pdz = (hz - scene_f[pb + 2]) / gfork_gfx::f_max(scene_f[pb + 4], 0.1);
                let edge_n = (gfork_gfx::vnoise2(hx * 0.85, hz * 0.85) - 0.5) * 0.34
                           + (gfork_gfx::vnoise2(hx * 2.1, hz * 2.1) - 0.5) * 0.14;
                let d_p = pdx * pdx + pdz * pdz + edge_n;
                if d_p < 1.05 && gfork_gfx::f_abs(hy - scene_f[pb + 1]) < 0.24 {
                    pud_w = 1.0 - gfork_gfx::f_smoothstep(0.68, 1.02, d_p);
                    pud_clue = scene_f[pb + 5] > 0.5;
                    pud_cx = scene_f[pb]; pud_cz = scene_f[pb + 2];
                    break;
                }
            }

            let on_rail = on_lane && gfork_gfx::f_abs(gfork_gfx::f_abs(lane_dx) - 0.82) < 0.075;
            if pud_w > 0.02 && !on_rail {
                // MAKOTO SHINKAI MIRROR RAIN PUDDLE (feathered wet roadbed edge + sky reflection + ripples!)
                var rnx: f32 = 0.0; var rnz: f32 = 0.0;
                var rip_foam: f32 = 0.0;
                for ri in 0..12 {
                    let rb: u32 = (458 + ri * 4) as! u32;
                    let rage = scene_f[rb + 2];
                    if rage < 0.0 { continue; }
                    let dxr = hx - scene_f[rb];
                    let dzr = hz - scene_f[rb + 1];
                    let dr = sqrt(dxr * dxr + dzr * dzr);
                    let r_front = rage * 1.45 * scene_f[rb + 3];
                    let ring_d = gfork_gfx::f_abs(dr - r_front);
                    if ring_d < 0.42 && dr > 0.02 {
                        let fade = (1.0 - rage / 2.2) * (1.0 - gfork_gfx::f_smoothstep(0.0, 0.42, ring_d));
                        let wv = sin((dr - r_front) * 28.0) * fade;
                        rnx += (dxr / dr) * wv * 0.14;
                        rnz += (dzr / dr) * wv * 0.14;
                        rip_foam += gfork_gfx::f_smoothstep(0.55, 0.92, sin((dr - r_front) * 28.0)) * fade * 0.65;
                    }
                }
                let rfl_x = rdx + rnx;
                let rfl_y = gfork_gfx::f_abs(rdy) + 0.04;
                let rfl_z = rdz + rnz;
                let rfl_l = sqrt(rfl_x * rfl_x + rfl_y * rfl_y + rfl_z * rfl_z);
                let pfx = gfork_gfx::sky_eq_fx(rfl_x / rfl_l, rfl_z / rfl_l, SKY_W); let pfy = gfork_gfx::sky_eq_fy(rfl_y / rfl_l, SKY_H);
                let px0 = gfork_gfx::f_clamp(floor(pfx), 0.0, SKY_W - 1) as! u32;
                let py0 = gfork_gfx::f_clamp(floor(pfy), 0.0, SKY_H - 1) as! u32;
                let pi00 = gfork_gfx::sky_idx_clamp(px0, py0, SKY_W, SKY_H);     let pi10 = gfork_gfx::sky_idx_clamp(px0 + 1, py0, SKY_W, SKY_H);
                let pi01 = gfork_gfx::sky_idx_clamp(px0, py0 + 1, SKY_W, SKY_H); let pi11 = gfork_gfx::sky_idx_clamp(px0 + 1, py0 + 1, SKY_W, SKY_H);
                let rp = gfork_gfx::sky_bilerp_bgra(
                    if pi00 < sky_tex.len { sky_tex[pi00] } else { 0xFF4090FF },
                    if pi10 < sky_tex.len { sky_tex[pi10] } else { 0xFF4090FF },
                    if pi01 < sky_tex.len { sky_tex[pi01] } else { 0xFF4090FF },
                    if pi11 < sky_tex.len { sky_tex[pi11] } else { 0xFF4090FF },
                    pfx - floor(pfx), pfy - floor(pfy));
                var rr = gfork_gfx::px_r(rp);
                var rg = gfork_gfx::px_g(rp);
                var rb = gfork_gfx::px_b(rp);
                if pud_clue {
                    let ux = (hx - pud_cx) * 0.85;
                    let uz = (hz - pud_cz) * 0.85;
                    let d_st = gfork_gfx::sd_seg2d(ux, uz, 0.0, -0.75, 0.0, 0.0);
                    let d_br = gfork_gfx::sd_seg2d(ux, uz, -0.52, 0.0, 0.52, 0.0);
                    let d_t1 = gfork_gfx::sd_seg2d(ux, uz, -0.52, 0.0, -0.52, 0.68);
                    let d_t2 = gfork_gfx::sd_seg2d(ux, uz, -0.17, 0.0, -0.17, 0.72);
                    let d_t3 = gfork_gfx::sd_seg2d(ux, uz,  0.17, 0.0,  0.17, 0.72);
                    let d_t4 = gfork_gfx::sd_seg2d(ux, uz,  0.52, 0.0,  0.52, 0.68);
                    let d_rune = gfork_gfx::f_min(gfork_gfx::f_min(d_st, d_br),
                                                  gfork_gfx::f_min(gfork_gfx::f_min(d_t1, d_t2), gfork_gfx::f_min(d_t3, d_t4)));
                    let rune_g = (1.0 - gfork_gfx::f_smoothstep(0.03, 0.11, d_rune)) * 0.36;
                    rr += rune_g * 0.55; rg += rune_g * 0.92; rb += rune_g * 1.15;
                }
                let f1 = 1.0 - gfork_gfx::f_clamp01(-rdy);
                let fres = 0.64 + 0.34 * f1 * f1 * sqrt(f1);
                let pr_c = gfork_gfx::f_mix(0.14, rr * 1.08, fres) + rip_foam * 0.72;
                let pg_c = gfork_gfx::f_mix(0.22, rg * 1.08, fres) + rip_foam * 0.85;
                let pb_c = gfork_gfx::f_mix(0.36, rb * 1.10, fres) + rip_foam * 0.96;
                // Damp dark wet-stone border transitioning cleanly into mirror water!
                let wet_r: f32 = if on_lane { 0.24 } else { 0.12 };
                let wet_g: f32 = if on_lane { 0.25 } else { 0.30 };
                let wet_b: f32 = if on_lane { 0.30 } else { 0.24 };
                cr = gfork_gfx::f_mix(wet_r, pr_c, pud_w);
                cg = gfork_gfx::f_mix(wet_g, pg_c, pud_w);
                cb = gfork_gfx::f_mix(wet_b, pb_c, pud_w);
            } else if on_lane {
                let rail_d = gfork_gfx::f_abs(gfork_gfx::f_abs(lane_dx) - 0.82);
                let slp_p = gfork_gfx::f_fract(hz * 1.25);
                var ar: f32 = 0.58; var ag: f32 = 0.54; var ab: f32 = 0.44;
                if rail_d < 0.075 {
                    let sp = gfork_gfx::f_pow8(gfork_gfx::f_clamp01((sun_y - rdy) * 0.5)) * 0.65;
                    ar = 0.72 + sp; ag = 0.78 + sp; ab = 0.86 + sp;
                } else if gfork_gfx::f_abs(lane_dx) < 1.28 && slp_p < 0.36 {
                    let grain = gfork_gfx::fbm2_px(hx * 6.0, hz * 2.0, px_foot, 3.0);
                    ar = 0.48 + grain * 0.14; ag = 0.34 + grain * 0.10; ab = 0.22 + grain * 0.06;
                } else {
                    let g_n = gfork_gfx::fbm2_px(hx * 2.4, hz * 2.4, px_foot, 2.4);
                    let clover = gfork_gfx::f_smoothstep(1.15, 2.15, gfork_gfx::f_abs(lane_dx)) * g_n;
                    ar = gfork_gfx::f_mix(0.56 + g_n * 0.14, 0.24, clover);
                    ag = gfork_gfx::f_mix(0.52 + g_n * 0.12, 0.66, clover);
                    ab = gfork_gfx::f_mix(0.43 + g_n * 0.08, 0.20, clover);
                }
                let sp = shade_anime_bgra(ar, ag, ab, best_nx, best_ny, best_nz, rdx, rdy, rdz, sun_x, sun_y, sun_z, shad, 0.14);
                cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
            } else if hy < 0.42 {
                let sn = gfork_gfx::fbm2_px(hx * 1.2, hz * 1.2, px_foot, 1.2);
                let rock_m = gfork_gfx::f_smoothstep(0.60, 0.76, sn);
                let sp = shade_anime_bgra(gfork_gfx::f_mix(0.94, 0.48, rock_m),
                                          gfork_gfx::f_mix(0.84, 0.54, rock_m),
                                          gfork_gfx::f_mix(0.62, 0.46, rock_m),
                                          best_nx, best_ny, best_nz, rdx, rdy, rdz, sun_x, sun_y, sun_z, shad, 0.10);
                cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
            } else if best_ny < 0.76 {
                let st_n = gfork_gfx::fbm2_px(hx * 0.8 + hz * 0.8, hy * 1.8, px_foot, 1.4);
                let strata_c = gfork_gfx::strata_solid_band(hx, hy, hz, px_foot) * 0.065;
                let sp = shade_anime_bgra(0.42 + st_n * 0.16 + strata_c, 0.44 + st_n * 0.14 + strata_c * 0.8, 0.46 + st_n * 0.12 + strata_c * 0.5,
                                          best_nx, best_ny, best_nz, rdx, rdy, rdz, sun_x, sun_y, sun_z, shad, 0.18);
                cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
            } else {
                // LUSH STUDIO GHIBLI SUMMER MEADOW + DIRECTIONAL GRASS STROKES + CLUSTERED WILDFLOWERS!
                let wind_w = sin(hx * 0.24 + hz * 0.18 - sim_t * 2.4) * 0.5 + 0.5;
                let gn = gfork_gfx::fbm2_px(hx * 0.36, hz * 0.36, px_foot, 0.36);
                let blade = gfork_gfx::fbm2_px(hx * 1.9 + wind_w * 0.35, hz * 4.2, px_foot, 2.2);
                let patch = gfork_gfx::f_clamp01(gn * 0.52 + wind_w * 0.28 + blade * 0.20);
                // Rich Japanese coastal summer greens (from screenshots 1, 2, 3 — lush, NEVER neon!)
                var ar = gfork_gfx::f_mix(0.10, 0.34, patch);
                var ag = gfork_gfx::f_mix(0.42, 0.68, patch);
                var ab = gfork_gfx::f_mix(0.14, 0.18, patch);

                // Delicate clustered wildflowers (daisies, buttercups, poppies, bluebells — Nyquist-safe!)
                let fl_fade = 1.0 - gfork_gfx::f_smoothstep(0.032, 0.10, px_foot);
                if fl_fade > 0.02 {
                    let fx_c = floor(hx * 3.1);
                    let fz_c = floor(hz * 3.1);
                    let fh = gfork_gfx::hash21(fx_c, fz_c);
                    // Group wildflowers into organic meadow patches instead of uniform confetti!
                    if fh > 0.66 && gn > 0.44 {
                        let ox = gfork_gfx::hash21(fx_c + 11.3, fz_c + 5.7) * 0.56 + 0.22;
                        let oz = gfork_gfx::hash21(fx_c + 27.1, fz_c + 19.4) * 0.56 + 0.22;
                        let dx_f = (hx * 3.1 - fx_c) - ox;
                        let dz_f = (hz * 3.1 - fz_c) - oz;
                        let pet = (1.0 - gfork_gfx::f_smoothstep(0.055, 0.125, sqrt(dx_f * dx_f + dz_f * dz_f))) * fl_fade;
                        if pet > 0.01 {
                            let fk = gfork_gfx::hash21(fx_c + 71.0, fz_c + 43.0);
                            var fr: f32 = 1.00; var fg: f32 = 0.98; var fb: f32 = 0.88; // Cream daisy
                            if fk > 0.72 { fr = 1.00; fg = 0.85; fb = 0.20; }          // Sun buttercup
                            else if fk > 0.50 { fr = 0.96; fg = 0.36; fb = 0.30; }     // Summer poppy
                            else if fk > 0.30 { fr = 0.42; fg = 0.72; fb = 1.00; }     // Coastal bluebell
                            ar = gfork_gfx::f_mix(ar, fr, pet);
                            ag = gfork_gfx::f_mix(ag, fg, pet);
                            ab = gfork_gfx::f_mix(ab, fb, pet);
                        }
                    }
                }
                let sp = shade_anime_bgra(ar, ag, ab, best_nx, best_ny, best_nz, rdx, rdy, rdz, sun_x, sun_y, sun_z, shad, 0.14);
                cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
            }
        } else if hit_kind == 2 {
            var ar: f32 = 0.88; var ag: f32 = 0.84; var ab: f32 = 0.76;
            var r_shad = shad;
            if hit_mat == 2 {
                let g = gfork_gfx::fbm2_px(hx * 3.0 + hz * 3.0, hy * 3.0, px_foot, 2.2);
                ar = 0.56 + g * 0.12; ag = 0.36 + g * 0.08; ab = 0.22 + g * 0.05;
            } else if hit_mat == 3 || hit_mat == 4 {
                // Sculpted cedar-shingle hipped roof & dark structural hip rafters with true 3D self-shadowing!
                let rlx = hx - world::PAV_CX;
                let rlz = hz - world::PAV_CZ;
                var self_sh: f32 = 1.0;
                for si in 0..2 {
                    let sd: f32 = if si == 0 { 0.28 } else { 0.75 };
                    let lo_s: f32 = if si == 0 { -0.04 } else { -0.06 };
                    let hi_s: f32 = if si == 0 {  0.10 } else {  0.18 };
                    let sv = eval_pav_roof_dist(rlx + sun_x * sd, hy + sun_y * sd, rlz + sun_z * sd);
                    self_sh = gfork_gfx::f_min(self_sh, gfork_gfx::f_smoothstep(lo_s, hi_s, sv));
                }
                r_shad = gfork_gfx::f_min(r_shad, 0.32 + 0.68 * self_sh);
                let grain = gfork_gfx::fbm2_px(rlx * 2.4 + rlz * 2.4, hy * 5.0, px_foot, 2.6);
                if hit_mat == 3 {
                    let u_r = world::pav_roof_u(rlx, rlz);
                    let tier_f = gfork_gfx::f_fract(u_r * 7.0);
                    let sh_keep = gfork_gfx::band_keep(0.14, px_foot);
                    let tier_ao = gfork_gfx::f_mix(0.86, gfork_gfx::f_smoothstep(0.0, 0.22, tier_f) * 0.42 + 0.58, sh_keep);
                    let tier_hi = gfork_gfx::f_smoothstep(0.84, 0.98, tier_f) * 0.16 * sh_keep;
                    let seam_keep = gfork_gfx::band_keep(0.12, px_foot);
                    let plank_seam = gfork_gfx::f_mix(1.0, gfork_gfx::f_smoothstep(0.0, 0.10, gfork_gfx::f_abs(gfork_gfx::f_fract((rlx + rlz) * 2.1) - 0.5)), seam_keep);
                    let under_eave = gfork_gfx::f_smoothstep(-0.20, 0.15, best_ny);
                    let facet_sun = gfork_gfx::f_clamp01(best_nx * sun_x + best_ny * sun_y + best_nz * sun_z);
                    let w_mul = tier_ao * (0.82 + 0.18 * plank_seam) * (0.44 + 0.56 * under_eave);
                    ar = (0.74 + grain * 0.16 + tier_hi + facet_sun * 0.14) * w_mul;
                    ag = (0.45 + grain * 0.12 + tier_hi * 0.8 + facet_sun * 0.10) * w_mul;
                    ab = (0.25 + grain * 0.08 + tier_hi * 0.5) * w_mul;
                } else {
                    ar = 0.34 + grain * 0.10;
                    ag = 0.21 + grain * 0.07;
                    ab = 0.13 + grain * 0.05;
                }
            }
            let sp = shade_anime_bgra(ar, ag, ab, best_nx, best_ny, best_nz, rdx, rdy, rdz, sun_x, sun_y, sun_z, r_shad, 0.24);
            cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
        } else if hit_kind == 3 {
            let bn = gfork_gfx::fbm2_px(hx * 4.0 + hz * 4.0, hy * 2.0, px_foot, 2.5);
            let sp = shade_anime_bgra(0.40 + bn * 0.12, 0.28 + bn * 0.08, 0.20 + bn * 0.06,
                                      best_nx, best_ny, best_nz, rdx, rdy, rdz, sun_x, sun_y, sun_z, shad, 0.14);
            cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
        } else if hit_kind == 4 {
            // Studio Ghibli Spherical-Normal Puff Foliage: 4-band painted leaf clusters + subtle per-tree hue shift!
            let hs_f: f32 = hit_sub;
            let t_hue = (hs_f - 2.0) * 0.025;
            let ln1 = gfork_gfx::vnoise3(hx * 2.2, hy * 2.2, hz * 2.2);
            let ln2 = gfork_gfx::vnoise3(hx * 4.8 + 7.1, hy * 4.8, hz * 4.8 - 3.3);
            let leaf_clump = ln1 * 0.65 + ln2 * 0.35;
            let ndl = best_nx * sun_x + best_ny * sun_y + best_nz * sun_z + (leaf_clump - 0.5) * 0.42;
            let b1 = gfork_gfx::f_smoothstep(-0.18, 0.02, ndl);
            let b2 = gfork_gfx::f_smoothstep(0.24, 0.42, ndl);
            let b3 = gfork_gfx::f_smoothstep(0.62, 0.76, ndl);
            var lr = gfork_gfx::f_mix(0.06, 0.13 + t_hue, b1);
            var lg = gfork_gfx::f_mix(0.28, 0.50 + t_hue * 0.5, b1);
            var lb = gfork_gfx::f_mix(0.36, 0.30 - t_hue, b1);
            lr = gfork_gfx::f_mix(lr, 0.30, b2);
            lg = gfork_gfx::f_mix(lg, 0.74, b2);
            lb = gfork_gfx::f_mix(lb, 0.24, b2);
            lr = gfork_gfx::f_mix(lr, 0.62, b3);
            lg = gfork_gfx::f_mix(lg, 0.90, b3);
            lb = gfork_gfx::f_mix(lb, 0.28, b3);
            let back = gfork_gfx::f_pow3(gfork_gfx::f_clamp01(rdx * sun_x + rdy * sun_y + rdz * sun_z)) * 0.32;
            cr = lr + back * 0.65; cg = lg + back * 0.85; cb = lb + back * 0.18;
        } else if hit_kind == 5 {
            var ar: f32 = 0.99; var ag: f32 = 0.98; var ab: f32 = 0.95;
            if hit_sub == 1 {
                ar = 0.54; ag = 0.58; ab = 0.64;
                if hit_ey > 1.12 && gfork_gfx::f_abs(hit_ez) > 0.05 { ar = 0.95; ag = 0.95; ab = 0.94; }
                if hit_mat == 4 { ar = 0.26; ag = 0.30; ab = 0.36; }
            } else if hit_mat == 4 {
                ar = 0.92; ag = 0.94; ab = 0.98;
            }
            if hit_mat == 2 { ar = 1.00; ag = 0.52; ab = 0.10; }
            else if hit_mat == 3 { ar = 0.06; ag = 0.08; ab = 0.14; }
            if hit_mat == 5 {
                let dn = rdx * best_nx + rdy * best_ny + rdz * best_nz;
                let rx_m = rdx - 2.0 * dn * best_nx;
                let ry_m = gfork_gfx::f_max(rdy - 2.0 * dn * best_ny, 0.05);
                let rz_m = rdz - 2.0 * dn * best_nz;
                let mi = gfork_gfx::sky_eq_idx(rx_m, ry_m, rz_m, SKY_W, SKY_H);
                let rp = if mi < sky_tex.len { sky_tex[mi] } else { 0xFF88CCFF };
                cr = gfork_gfx::px_r(rp) * 0.82 + 0.25;
                cg = gfork_gfx::px_g(rp) * 0.85 + 0.26;
                cb = gfork_gfx::px_b(rp) * 0.90 + 0.28;
            } else {
                let sp = shade_anime_bgra(ar, ag, ab, best_nx, best_ny, best_nz, rdx, rdy, rdz, sun_x, sun_y, sun_z, 0.88 + shad * 0.12, 0.38);
                cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
                // Bright snow-white feather subsurface bounce so white geese gleam clearly against slate-gray geese!
                if hit_sub == 0 && (hit_mat == 1 || hit_mat == 4) {
                    cr = gfork_gfx::f_clamp01(cr * 0.78 + 0.26);
                    cg = gfork_gfx::f_clamp01(cg * 0.80 + 0.25);
                    cb = gfork_gfx::f_clamp01(cb * 0.82 + 0.22);
                }
                if hit_mat == 3 { cr += 0.35; cg += 0.35; cb += 0.38; }
                if hit_ex > 0.05 {
                    cr = gfork_gfx::f_mix(cr, 1.15, hit_ex * 0.65);
                    cg = gfork_gfx::f_mix(cg, 0.92, hit_ex * 0.65);
                    cb = gfork_gfx::f_mix(cb, 0.45, hit_ex * 0.65);
                }
            }
        } else if hit_kind == 6 {
            let dn = rdx * best_nx + rdy * best_ny + rdz * best_nz;
            let rfl_x = rdx - 2.0 * dn * best_nx;
            let rfl_y = gfork_gfx::f_max(rdy - 2.0 * dn * best_ny, 0.04);
            let rfl_z = rdz - 2.0 * dn * best_nz;
            let fi_s = gfork_gfx::sky_eq_idx(rfl_x, rfl_y, rfl_z, SKY_W, SKY_H);
            let rp = if fi_s < sky_tex.len { sky_tex[fi_s] } else { 0xFF88CCFF };
            let spec = gfork_gfx::f_pow16(gfork_gfx::f_clamp01(rfl_x * sun_x + rfl_y * sun_y + rfl_z * sun_z));
            let cel = gfork_gfx::cel_band3(best_nx * sun_x + best_ny * sun_y + best_nz * sun_z);
            cr = gfork_gfx::f_mix(0.36, 0.96, cel) * 0.48 + gfork_gfx::px_r(rp) * 0.56 + spec * 1.1;
            cg = gfork_gfx::f_mix(0.46, 0.98, cel) * 0.48 + gfork_gfx::px_g(rp) * 0.58 + spec * 1.1;
            cb = gfork_gfx::f_mix(0.64, 1.02, cel) * 0.48 + gfork_gfx::px_b(rp) * 0.62 + spec * 1.0;
        } else if hit_kind == 7 {
            var ar: f32 = 1.00; var ag: f32 = 0.80; var ab: f32 = 0.24;
            if hit_mat == 1 { ar = 0.40; ag = 0.86; ab = 1.00; }
            else if hit_mat == 2 { ar = 0.88; ag = 0.94; ab = 1.00; }
            let sp = shade_anime_bgra(ar, ag, ab, best_nx, best_ny, best_nz, rdx, rdy, rdz, sun_x, sun_y, sun_z, 1.0, 0.65);
            cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
        }

        let fog = 1.0 - exp(-best_t * 0.0085);
        cr = gfork_gfx::f_mix(cr, 0.58, fog * 0.58);
        cg = gfork_gfx::f_mix(cg, 0.84, fog * 0.58);
        cb = gfork_gfx::f_mix(cb, 1.00, fog * 0.58);
    }

    // G. Crystal-Clear Turquoise Coral Lagoon Water Plane (`y = 0.0`, screenshots 1 & 4!)
    if rdy < -0.002 && cam_y > world::WATER_Y {
        let tw = (world::WATER_Y - cam_y) / rdy;
        if tw > 0.1 && tw < best_t && tw < 150.0 {
            let wx = cam_x + rdx * tw;
            let wz = cam_z + rdz * tw;
            let bed_y = world::terrain_h(wx, wz);
            let water_d = gfork_gfx::f_max(world::WATER_Y - bed_y, 0.0);

            let px_w = tw * (fov_s * 2.0 / hf);
            // Foreshortened horizontal-plane footprint (`px_w / max(0.06, -rdy)`) eliminates distant grazing moire!
            let px_w_plane = px_w / gfork_gfx::f_max(-rdy, 0.06);
            let w_keep = gfork_gfx::band_keep(1.4, px_w_plane);
            var wnx = gfork_gfx::eval_water_ripple_nx(wx, wz, sim_t) * w_keep;
            var wnz = gfork_gfx::eval_water_ripple_nz(wx, wz, sim_t) * w_keep;
            var w_rip_foam: f32 = 0.0;
            for ri in 0..12 {
                let rb: u32 = (458 + ri * 4) as! u32;
                let rage = scene_f[rb + 2];
                if rage < 0.0 { continue; }
                let dxr = wx - scene_f[rb];
                let dzr = wz - scene_f[rb + 1];
                let dr = sqrt(dxr * dxr + dzr * dzr);
                let rf = rage * 1.65 * scene_f[rb + 3];
                let rd_f = gfork_gfx::f_abs(dr - rf);
                if rd_f < 0.55 && dr > 0.02 {
                    let fade = (1.0 - rage / 2.2) * (1.0 - gfork_gfx::f_smoothstep(0.0, 0.55, rd_f));
                    let s = sin((dr - rf) * 20.0) * fade;
                    wnx += (dxr / dr) * s * 0.18;
                    wnz += (dzr / dr) * s * 0.18;
                    w_rip_foam += gfork_gfx::f_smoothstep(0.5, 0.9, sin((dr - rf) * 20.0)) * fade * 0.7;
                }
            }
            let wnl = sqrt(wnx * wnx + 1.0 + wnz * wnz);
            wnx /= wnl; let wny = 1.0 / wnl; wnz /= wnl;

            let caust_fade = 1.0 - gfork_gfx::f_smoothstep(0.06, 0.22, px_w);
            let caust = if caust_fade > 0.02 && water_d < 3.4 {
                gfork_gfx::eval_water_caustic(wx, wz, sim_t) * caust_fade
            } else { 0.0 };
            let reef_p = gfork_gfx::fbm2_px(wx * 0.35, wz * 0.35, px_w, 0.35);
            let reef_m = gfork_gfx::f_smoothstep(0.52, 0.72, reef_p);
            let sand_r = gfork_gfx::f_mix(0.96, 0.26, reef_m) + caust * 0.42;
            let sand_g = gfork_gfx::f_mix(0.88, 0.72, reef_m) + caust * 0.48;
            let sand_b = gfork_gfx::f_mix(0.66, 0.56, reef_m) + caust * 0.35;

            // Beer-Lambert exponential transmittance
            let tr = exp(-water_d * 0.68);
            let tg = exp(-water_d * 0.20);
            let tb = exp(-water_d * 0.09);
            var wr = gfork_gfx::f_mix(0.04, sand_r, tr);
            var wg = gfork_gfx::f_mix(0.38, sand_g, tg);
            var wb = gfork_gfx::f_mix(0.78, sand_b, tb);
            let sh_glow = gfork_gfx::f_smoothstep(2.6, 0.15, water_d) * 0.24;
            wg += sh_glow * 0.85; wb += sh_glow * 0.95;

            let dn_w = rdx * wnx + rdy * wny + rdz * wnz;
            let rfl_x = rdx - 2.0 * dn_w * wnx;
            let rfl_y = gfork_gfx::f_max(rdy - 2.0 * dn_w * wny, 0.02);
            let rfl_z = rdz - 2.0 * dn_w * wnz;
            let wfx = gfork_gfx::sky_eq_fx(rfl_x, rfl_z, SKY_W); let wfy = gfork_gfx::sky_eq_fy(rfl_y, SKY_H);
            let wx0 = gfork_gfx::f_clamp(floor(wfx), 0.0, SKY_W - 1) as! u32;
            let wy0 = gfork_gfx::f_clamp(floor(wfy), 0.0, SKY_H - 1) as! u32;
            let wi00 = gfork_gfx::sky_idx_clamp(wx0, wy0, SKY_W, SKY_H);     let wi10 = gfork_gfx::sky_idx_clamp(wx0 + 1, wy0, SKY_W, SKY_H);
            let wi01 = gfork_gfx::sky_idx_clamp(wx0, wy0 + 1, SKY_W, SKY_H); let wi11 = gfork_gfx::sky_idx_clamp(wx0 + 1, wy0 + 1, SKY_W, SKY_H);
            let rp = gfork_gfx::sky_bilerp_bgra(
                if wi00 < sky_tex.len { sky_tex[wi00] } else { 0xFF4090FF },
                if wi10 < sky_tex.len { sky_tex[wi10] } else { 0xFF4090FF },
                if wi01 < sky_tex.len { sky_tex[wi01] } else { 0xFF4090FF },
                if wi11 < sky_tex.len { sky_tex[wi11] } else { 0xFF4090FF },
                wfx - floor(wfx), wfy - floor(wfy));
            let fres = 0.14 + 0.76 * gfork_gfx::f_pow3(1.0 - gfork_gfx::f_clamp01(-dn_w));
            wr = gfork_gfx::f_mix(wr, gfork_gfx::px_r(rp) * 1.04, fres);
            wg = gfork_gfx::f_mix(wg, gfork_gfx::px_g(rp) * 1.04, fres);
            wb = gfork_gfx::f_mix(wb, gfork_gfx::px_b(rp) * 1.06, fres);

            let lap = sin(water_d * 18.0 - sim_t * 3.4 + gfork_gfx::vnoise2(wx * 0.7, wz * 0.7) * 4.5);
            let shore_foam = gfork_gfx::f_smoothstep(0.55, 0.06, water_d)
                           * gfork_gfx::f_smoothstep(0.05, 0.45, lap + (0.35 - water_d));
            let foam = gfork_gfx::f_clamp01(shore_foam * 0.92 + w_rip_foam);
            wr = gfork_gfx::f_mix(wr, 1.02, foam);
            wg = gfork_gfx::f_mix(wg, 1.03, foam);
            wb = gfork_gfx::f_mix(wb, 1.04, foam);

            let sun_rfl = gfork_gfx::f_clamp01(rfl_x * sun_x + rfl_y * sun_y + rfl_z * sun_z);
            let glint_k = gfork_gfx::band_keep(0.42, px_w_plane);
            let glint_n = if glint_k > 0.01 { gfork_gfx::vnoise2(wx * 2.4 + sim_t * 0.8, wz * 2.4 - sim_t * 0.6) } else { 0.5 };
            let sparkle = gfork_gfx::f_pow16(sun_rfl) * gfork_gfx::f_smoothstep(0.62, 0.88, glint_n) * 1.8 * glint_k
                        + gfork_gfx::f_pow32(sun_rfl) * gfork_gfx::f_pow2(sun_rfl) * 1.2;
            wr += sparkle * 1.1; wg += sparkle * 1.06; wb += sparkle * 0.92;

            let fog_w = 1.0 - exp(-tw * 0.008);
            cr = gfork_gfx::f_mix(wr, 0.56, fog_w * 0.65);
            cg = gfork_gfx::f_mix(wg, 0.85, fog_w * 0.65);
            cb = gfork_gfx::f_mix(wb, 1.00, fog_w * 0.65);
            best_t = tw;
            best_nx = wnx; best_ny = wny; best_nz = wnz;
            best_oid = OID_NONE;
        }
    }

    // H1. Volumetric Fluttering Feather Bursts
    for fbi in 0..8 {
        let fb: u32 = (410 + fbi * 6) as! u32;
        if scene_f[fb] < 0.5 { continue; }
        let fx = scene_f[fb + 2]; let fy = scene_f[fb + 3]; let fz = scene_f[fb + 4];
        let age = scene_f[fb + 5];
        let rad = 0.35 + age * 1.55;
        let sf0 = gfork_gfx::hit_sphere_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz, fx, fy + age * 0.45, fz, rad);
        if sf0 > 0.0 && sf0 < best_t {
            let hx = cam_x + rdx * sf0 - fx;
            let hy = cam_y + rdy * sf0 - (fy + age * 0.45);
            let hz = cam_z + rdz * sf0 - fz;
            let fn_v = gfork_gfx::vnoise3(hx * 5.2 + sim_t * 2.5, hy * 5.2 - sim_t * 1.8, hz * 5.2);
            let fade = (1.0 - age / 1.35) * gfork_gfx::f_smoothstep(0.42, 0.72, fn_v);
            if fade > 0.05 {
                let is_gray = scene_f[fb + 1] > 0.5;
                let fr: f32 = if is_gray { 0.68 } else { 1.02 };
                let fg: f32 = if is_gray { 0.72 } else { 1.00 };
                let fbc: f32 = if is_gray { 0.78 } else { 0.96 };
                cr = gfork_gfx::f_mix(cr, fr, fade * 0.88);
                cg = gfork_gfx::f_mix(cg, fg, fade * 0.88);
                cb = gfork_gfx::f_mix(cb, fbc, fade * 0.88);
            }
        }
    }

    // H2. Expanding Comic Anime HONK Shockwave Ring
    if scene_f[506] > 0.5 {
        let hx_w = scene_f[507]; let hy_w = scene_f[508]; let hz_w = scene_f[509];
        let h_age = scene_f[510];
        let h_rad = 0.55 + h_age * 7.2;
        let sh0 = gfork_gfx::hit_sphere_t0(cam_x, cam_y, cam_z, rdx, rdy, rdz, hx_w, hy_w, hz_w, h_rad);
        if sh0 > 0.0 && sh0 < best_t {
            let px_h = cam_x + rdx * sh0 - hx_w;
            let py_h = cam_y + rdy * sh0 - hy_w;
            let pz_h = cam_z + rdz * sh0 - hz_w;
            let nl = gfork_gfx::f_max(sqrt(px_h * px_h + py_h * py_h + pz_h * pz_h), 1.0e-4);
            let rim_h = gfork_gfx::f_pow3(1.0 - gfork_gfx::f_abs((px_h * rdx + py_h * rdy + pz_h * rdz) / nl));
            let alpha = rim_h * (1.0 - h_age / 0.75) * 0.75;
            cr = gfork_gfx::f_mix(cr, 1.05, alpha);
            cg = gfork_gfx::f_mix(cg, 0.98, alpha);
            cb = gfork_gfx::f_mix(cb, 0.72, alpha);
        }
    }

    // I. 1st-Person Viewmodel: White Goose Wing + BIG GLEAMING 4-TINE SILVER FORK!
    if third_p < 0.5 && sx_u > -0.18 && sy_u < 0.36 {
        let vx0 = sx_u * aspect * fov_s;
        let vy0 = sy_u * fov_s;
        let vl = sqrt(vx0 * vx0 + vy0 * vy0 + 1.0);
        let vdx = vx0 / vl; let vdy = vy0 / vl; let vdz = 1.0 / vl;

        let rec_z = sin(throw_a * 3.14159) * 0.24 - throw_a * throw_a * 0.16;
        let rec_y = sin(throw_a * 3.14159) * 0.07;
        let fx0: f32 = 0.28 + cos(scene_f[29]) * 0.016;
        let fy0: f32 = -0.24 + gfork_gfx::f_abs(sin(scene_f[29])) * 0.022 + rec_y;
        let fz0: f32 = 0.78 + rec_z;

        var tv: f32 = 0.14;
        for vs in 0..24 {
            if tv > 1.65 { break; }
            let qx = vdx * tv - fx0;
            let qy = vdy * tv - fy0;
            let qz = vdz * tv - fz0;
            let cy_v: f32 = 0.971; let sy_v: f32 = -0.238;
            let lx0 = qx * cy_v - qz * sy_v;
            let lz0 = qx * sy_v + qz * cy_v;
            let cp_v: f32 = 0.987; let sp_v: f32 = 0.160;
            let ly1 = qy * cp_v - lz0 * sp_v;
            let lz1 = qy * sp_v + lz0 * cp_v;
            let d_fk = eval_big_fork_local(lx0 * 1.15, ly1 * 1.15, lz1 * 1.15) / 1.15;
            // Sculpted layered snow-white goose wingtip feathers gripping the gleaming fork!
            let d_w0 = gfork_gfx::sd_capsule(lx0, ly1, lz1, 0.06, -0.05, -0.18, 0.22, -0.11, -0.52, 0.055);
            let d_w1 = gfork_gfx::sd_capsule(lx0, ly1, lz1, 0.08, -0.08, -0.12, 0.28, -0.16, -0.44, 0.048);
            let d_w2 = gfork_gfx::sd_capsule(lx0, ly1, lz1, 0.05, -0.09, -0.05, 0.24, -0.19, -0.34, 0.042);
            let d_wg = gfork_gfx::f_smin(gfork_gfx::f_smin(d_w0, d_w1, 0.03), d_w2, 0.03);
            let d_vm = gfork_gfx::f_min(d_fk, d_wg);
            if d_vm < 0.004 {
                let e: f32 = 0.004;
                if d_fk < d_wg {
                    var gx_v: f32 = 0.0; var gy_v: f32 = 0.0; var gz_v: f32 = 0.0;
                    for k in 0..3 {
                        let ox: f32 = if k == 0 { e } else { 0.0 };
                        let oy: f32 = if k == 1 { e } else { 0.0 };
                        let oz: f32 = if k == 2 { e } else { 0.0 };
                        let dv = eval_big_fork_local((lx0 + ox) * 1.15, (ly1 + oy) * 1.15, (lz1 + oz) * 1.15) - d_fk * 1.15;
                        if k == 0 { gx_v = dv; } else if k == 1 { gy_v = dv; } else { gz_v = dv; }
                    }
                    let nl = gfork_gfx::f_max(sqrt(gx_v * gx_v + gy_v * gy_v + gz_v * gz_v), 1.0e-5);
                    let nx1 = gx_v / nl; let ny1 = gy_v / nl; let nz1 = gz_v / nl;
                    // Undo viewmodel pitch & yaw tilt before mapping to world-space chrome reflection normal!
                    let ny0 = ny1 * cp_v + nz1 * sp_v;
                    let nz0 = -ny1 * sp_v + nz1 * cp_v;
                    let vnx = nx1 * cy_v + nz0 * sy_v;
                    let vny = ny0;
                    let vnz = -nx1 * sy_v + nz0 * cy_v;
                    let wnx = rgt_x * vnx + up_x * vny + fwd_x * vnz;
                    let wny = rgt_y * vnx + up_y * vny + fwd_y * vnz;
                    let wnz = rgt_z * vnx + up_z * vny + fwd_z * vnz;
                    let dn = rdx * wnx + rdy * wny + rdz * wnz;
                    let rfl_x = rdx - 2.0 * dn * wnx;
                    let rfl_y = gfork_gfx::f_max(rdy - 2.0 * dn * wny, 0.06);
                    let rfl_z = rdz - 2.0 * dn * wnz;
                    let vmi = gfork_gfx::sky_eq_idx(rfl_x, rfl_y, rfl_z, SKY_W, SKY_H);
                    let rp = if vmi < sky_tex.len { sky_tex[vmi] } else { 0xFF88CCFF };
                    let spec = gfork_gfx::f_pow16(gfork_gfx::f_clamp01(rfl_x * sun_x + rfl_y * sun_y + rfl_z * sun_z));
                    let cel = gfork_gfx::cel_band3(wnx * sun_x + wny * sun_y + wnz * sun_z);
                    cr = gfork_gfx::f_mix(0.38, 0.98, cel) * 0.44 + gfork_gfx::px_r(rp) * 0.58 + spec * 1.25;
                    cg = gfork_gfx::f_mix(0.48, 1.00, cel) * 0.44 + gfork_gfx::px_g(rp) * 0.60 + spec * 1.25;
                    cb = gfork_gfx::f_mix(0.68, 1.04, cel) * 0.44 + gfork_gfx::px_b(rp) * 0.64 + spec * 1.10;
                    best_nx = wnx; best_ny = wny; best_nz = wnz;
                    best_oid = OID_FORK;
                } else {
                    let nl = gfork_gfx::f_max(sqrt((lx0 - 0.14) * (lx0 - 0.14) + (ly1 + 0.09) * (ly1 + 0.09) + (lz1 + 0.22) * (lz1 + 0.22)), 1.0e-4);
                    let nx1 = (lx0 - 0.14) / nl; let ny1 = (ly1 + 0.09) / nl; let nz1 = (lz1 + 0.22) / nl;
                    let ny0 = ny1 * cp_v + nz1 * sp_v;
                    let nz0 = -ny1 * sp_v + nz1 * cp_v;
                    let vnx = nx1 * cy_v + nz0 * sy_v;
                    let vny = ny0;
                    let vnz = -nx1 * sy_v + nz0 * cy_v;
                    let wnx = rgt_x * vnx + up_x * vny + fwd_x * vnz;
                    let wny = rgt_y * vnx + up_y * vny + fwd_y * vnz;
                    let wnz = rgt_z * vnx + up_z * vny + fwd_z * vnz;
                    let sp = shade_anime_bgra(0.99, 0.98, 0.95, wnx, wny, wnz, rdx, rdy, rdz, sun_x, sun_y, sun_z, 1.0, 0.35);
                    cr = gfork_gfx::px_r(sp); cg = gfork_gfx::px_g(sp); cb = gfork_gfx::px_b(sp);
                    best_nx = wnx; best_ny = wny; best_nz = wnz;
                    best_oid = OID_GOOSE_0 + 6;
                }
                best_t = tv * 0.35;
                break;
            }
            tv += gfork_gfx::f_max(d_vm * 0.85, 0.012);
        }
    }

    out_col[idx]  = gfork_gfx::pack_bgra_f32(cr, cg, cb);
    out_gbuf[idx] = gfork_gfx::pack_gbuf_anime(best_t, best_nx, best_ny, best_nz, best_oid);
}

// ============================================================================
// PASS 2 KERNEL: Selective Cobalt-Indigo Anime Ink Outlines + Shinkai Sun Starburst
//                & Rainbow Chromatic Lens Flare + Edge-Aware Shared `gfork_gfx::k_tinymlp_oklab`
//                OKLab Grading + Anime Bloom + 2D SDF AA HUD!
// ============================================================================
#gpu::kernel(16, 16, 1, 32768, true)
fn k_post_anime(w: u32, h: u32, dw: u32, dh: u32,
                in_col: const u32[:],
                in_gbuf: const u32[:],
                in_delta: const u32[:],
                scene_f: const f32[:],
                out_fb: distinct u32[:]) {
    if w == 0 || h == 0 || w > 8192 || h > 8192 { return; }
    let px = gpu::gid_x();
    let py = gpu::gid_y();
    if px >= w || py >= h { return; }
    let idx = py * w + px;
    if idx >= in_col.len || idx >= in_gbuf.len || idx >= out_fb.len || scene_f.len < 512 { return; }

    let p0 = in_col[idx];
    var r = gfork_gfx::px_r(p0);
    var g = gfork_gfx::px_g(p0);
    var b = gfork_gfx::px_b(p0);
    let gb = in_gbuf[idx];
    let d_c: f32 = (gb & 65535) * (160.0 / 65534.0);
    let id_c = (gb >> 26) & 63;

    // 0. Edge-Aware Contractive TinyMLP OKLab Residual (applied BEFORE ink outlines & HDR starburst
    //    so HDR rays never clip in `srgb_to_lin` and cobalt ink lines stay razor crisp!)
    if scene_f[511] > 0.5 && dw > 0 && dh > 0 && dw <= 8192 && dh <= 8192 {
        let sdiv: u32 = if dw < w || dh < h { 2 } else { 1 };
        let hx0: u32 = if (px / sdiv) < dw { px / sdiv } else { dw - 1 };
        let hy0: u32 = if (py / sdiv) < dh { py / sdiv } else { dh - 1 };
        let hx1: u32 = if hx0 + 1 < dw { hx0 + 1 } else { hx0 };
        let hy1: u32 = if hy0 + 1 < dh { hy0 + 1 } else { hy0 };
        let di00: u32 = hy0 * dw + hx0;
        let di10: u32 = hy0 * dw + hx1;
        let di01: u32 = hy1 * dw + hx0;
        let di11: u32 = hy1 * dw + hx1;
        if di00 < in_delta.len && di10 < in_delta.len && di01 < in_delta.len && di11 < in_delta.len {
            let d00 = in_delta[di00];
            var dL = gfork_gfx::unpack_oklab_dL(d00);
            var da = gfork_gfx::unpack_oklab_da(d00);
            var db = gfork_gfx::unpack_oklab_db(d00);
            if sdiv > 1 {
                // 4-tap G-buffer edge-aware bilateral upsample verifying ALL 4 taps (incl. d00!) for 0 silhouette halo!
                let fx0 = if hx0 * 2 < w { hx0 * 2 } else { w - 1 };
                let fy0 = if hy0 * 2 < h { hy0 * 2 } else { h - 1 };
                let fx1 = if hx1 * 2 < w { hx1 * 2 } else { w - 1 };
                let fy1 = if hy1 * 2 < h { hy1 * 2 } else { h - 1 };
                var sL: f32 = 0.0; var sa: f32 = 0.0; var sb: f32 = 0.0; var wsum: f32 = 0.0;
                let g00_i = fy0 * w + fx0;
                if g00_i < in_gbuf.len {
                    let g00 = in_gbuf[g00_i];
                    let d00_v: f32 = (g00 & 65535) * (160.0 / 65534.0);
                    if ((g00 >> 26) & 63) == id_c && gfork_gfx::f_abs(d00_v - d_c) < 2.5 {
                        sL += dL; sa += da; sb += db; wsum += 1.0;
                    }
                }
                let g10_i = fy0 * w + fx1;
                if g10_i < in_gbuf.len {
                    let g10 = in_gbuf[g10_i];
                    let d10_v: f32 = (g10 & 65535) * (160.0 / 65534.0);
                    if ((g10 >> 26) & 63) == id_c && gfork_gfx::f_abs(d10_v - d_c) < 2.5 {
                        let p10 = in_delta[di10];
                        sL += gfork_gfx::unpack_oklab_dL(p10) * 0.6;
                        sa += gfork_gfx::unpack_oklab_da(p10) * 0.6;
                        sb += gfork_gfx::unpack_oklab_db(p10) * 0.6;
                        wsum += 0.6;
                    }
                }
                let g01_i = fy1 * w + fx0;
                if g01_i < in_gbuf.len {
                    let g01 = in_gbuf[g01_i];
                    let d01_v: f32 = (g01 & 65535) * (160.0 / 65534.0);
                    if ((g01 >> 26) & 63) == id_c && gfork_gfx::f_abs(d01_v - d_c) < 2.5 {
                        let p01 = in_delta[di01];
                        sL += gfork_gfx::unpack_oklab_dL(p01) * 0.6;
                        sa += gfork_gfx::unpack_oklab_da(p01) * 0.6;
                        sb += gfork_gfx::unpack_oklab_db(p01) * 0.6;
                        wsum += 0.6;
                    }
                }
                let g11_i = fy1 * w + fx1;
                if g11_i < in_gbuf.len {
                    let g11 = in_gbuf[g11_i];
                    let d11_v: f32 = (g11 & 65535) * (160.0 / 65534.0);
                    if ((g11 >> 26) & 63) == id_c && gfork_gfx::f_abs(d11_v - d_c) < 2.5 {
                        let p11 = in_delta[di11];
                        sL += gfork_gfx::unpack_oklab_dL(p11) * 0.36;
                        sa += gfork_gfx::unpack_oklab_da(p11) * 0.36;
                        sb += gfork_gfx::unpack_oklab_db(p11) * 0.36;
                        wsum += 0.36;
                    }
                }
                if wsum > 0.01 {
                    let iw = 1.0 / wsum;
                    dL = sL * iw; da = sa * iw; db = sb * iw;
                } else {
                    // Isolated 1-px silhouette pixel whose 2x2 taps all belong to another surface -> zero residual (0 halo!)
                    dL = 0.0; da = 0.0; db = 0.0;
                }
            }
            let lr = gfork_gfx::srgb_to_lin(r);
            let lg = gfork_gfx::srgb_to_lin(g);
            let lb = gfork_gfx::srgb_to_lin(b);
            let l_ = gfork_gfx::oklab_lms_l(lr, lg, lb);
            let m_ = gfork_gfx::oklab_lms_m(lr, lg, lb);
            let s_ = gfork_gfx::oklab_lms_s(lr, lg, lb);
            let L_n = gfork_gfx::f_clamp(gfork_gfx::oklab_L(l_, m_, s_) + dL, 0.0, 1.0);
            let a_n = gfork_gfx::oklab_a(l_, m_, s_) + da;
            let b_n = gfork_gfx::oklab_b(l_, m_, s_) + db;
            let l3 = gfork_gfx::oklab_inv_l3(L_n, a_n, b_n);
            let m3 = gfork_gfx::oklab_inv_m3(L_n, a_n, b_n);
            let s3 = gfork_gfx::oklab_inv_s3(L_n, a_n, b_n);
            r = gfork_gfx::lin_to_srgb(gfork_gfx::oklab_to_lin_r(l3, m3, s3));
            g = gfork_gfx::lin_to_srgb(gfork_gfx::oklab_to_lin_g(l3, m3, s3));
            b = gfork_gfx::lin_to_srgb(gfork_gfx::oklab_to_lin_b(l3, m3, s3));
        }
    }

    // 1. Lightweight 5-tap anime sky/highlight bloom
    let xm = if px > 1 { px - 2 } else { 0 };
    let xp = if px + 2 < w { px + 2 } else { w - 1 };
    let ym = if py > 1 { py - 2 } else { 0 };
    let yp = if py + 2 < h { py + 2 } else { h - 1 };
    let i_l = py * w + xm; let i_r = py * w + xp;
    let i_u = ym * w + px; let i_d = yp * w + px;
    if i_l < in_col.len && i_r < in_col.len && i_u < in_col.len && i_d < in_col.len {
        let pl = in_col[i_l]; let pr = in_col[i_r];
        let pu = in_col[i_u]; let pd = in_col[i_d];
        let avg_r = (gfork_gfx::px_r(pl) + gfork_gfx::px_r(pr) + gfork_gfx::px_r(pu) + gfork_gfx::px_r(pd)) * 0.25;
        let avg_g = (gfork_gfx::px_g(pl) + gfork_gfx::px_g(pr) + gfork_gfx::px_g(pu) + gfork_gfx::px_g(pd)) * 0.25;
        let avg_b = (gfork_gfx::px_b(pl) + gfork_gfx::px_b(pr) + gfork_gfx::px_b(pu) + gfork_gfx::px_b(pd)) * 0.25;
        let lum = avg_r * 0.30 + avg_g * 0.59 + avg_b * 0.11;
        let blm = gfork_gfx::f_smoothstep(0.76, 1.0, lum) * 0.22;
        r += avg_r * blm; g += avg_g * blm; b += avg_b * blm;
    }

    // 2. Crisp Silhouette-Only Cobalt-Indigo Anime Ink Outlines (ZERO interior zebra bands!)
    if scene_f[22] > 0.5 && px > 0 && px + 1 < w && py > 0 && py + 1 < h {
        let igL = py * w + (px - 1);
        let igR = py * w + (px + 1);
        let igU = (py - 1) * w + px;
        let igD = (py + 1) * w + px;
        if igL < in_gbuf.len && igR < in_gbuf.len && igU < in_gbuf.len && igD < in_gbuf.len {
        let gL = in_gbuf[igL];
        let gR = in_gbuf[igR];
        let gU = in_gbuf[igU];
        let gD = in_gbuf[igD];
        let idL = (gL >> 26) & 63; let idR = (gR >> 26) & 63;
        let idU = (gU >> 26) & 63; let idD = (gD >> 26) & 63;
        if (id_c > 0) || (idL > 0) || (idR > 0) || (idU > 0) || (idD > 0) {
            let dL: f32 = (gL & 65535) * (160.0 / 65534.0);
            let dR: f32 = (gR & 65535) * (160.0 / 65534.0);
            let dU: f32 = (gU & 65535) * (160.0 / 65534.0);
            let dD: f32 = (gD & 65535) * (160.0 / 65534.0);
            let d_min = gfork_gfx::f_min(d_c, gfork_gfx::f_min(gfork_gfx::f_min(dL, dR), gfork_gfx::f_min(dU, dD)));
            let d_edge = (gfork_gfx::f_abs(dR - dL) + gfork_gfx::f_abs(dD - dU)) / gfork_gfx::f_max(d_min, 1.2);
            let id_edge: f32 = if id_c != idL || id_c != idR || id_c != idU || id_c != idD { 1.0 } else { 0.0 };
            let fade_d = 1.0 - gfork_gfx::f_smoothstep(20.0, 52.0, d_min);
            // Only outline genuine silhouette boundaries (depth jump or entity transition) — silky smooth cel interiors!
            let edge = gfork_gfx::f_clamp01(gfork_gfx::f_max(
                gfork_gfx::f_smoothstep(0.24, 0.52, d_edge),
                id_edge * 0.72)) * fade_d;
            if edge > 0.02 {
                r = gfork_gfx::f_mix(r, 0.11, edge * 0.72);
                g = gfork_gfx::f_mix(g, 0.19, edge * 0.72);
                b = gfork_gfx::f_mix(b, 0.40, edge * 0.72);
            }
        }
        }
    }

    // 3. Depth-Occluded Makoto Shinkai Sun Starburst + Diagonal Rainbow Chromatic Lens Flare!
    let sun_sx = scene_f[31];
    let sun_sy = scene_f[24];
    if sun_sx > -1.4 && sun_sx < 1.4 && sun_sy > -1.2 && sun_sy < 1.4 {
        let spx = gfork_gfx::f_clamp((sun_sx * 0.5 + 0.5) * w, 0.0, w - 1) as! u32;
        let spy = gfork_gfx::f_clamp((0.5 - sun_sy * 0.5) * h, 0.0, h - 1) as! u32;
        let s_idx = spy * w + spx;
        let sun_vis = if s_idx < in_gbuf.len { ((in_gbuf[s_idx] & 65535) > 56000) } else { true };
        if sun_vis {
            let wf: f32 = w; let hf: f32 = h;
            let asp = wf / hf;
            let ux = ((px + 0.5) / wf) * 2.0 - 1.0;
            let uy = 1.0 - ((py + 0.5) / hf) * 2.0;
            let dx = (ux - sun_sx) * asp;
            let dy = uy - sun_sy;
            let dist = sqrt(dx * dx + dy * dy);
            let ang = gfork_gfx::f_atan2(dy, dx);
            let ca = gfork_gfx::f_abs(cos(ang * 3.0));
            let rays = gfork_gfx::f_pow16(ca) * exp(-dist * 4.8) * 0.88
                     + exp(-dist * 12.0) * 0.95
                     + exp(-dist * 2.4) * 0.24;
            r += rays * 1.08; g += rays * 1.02; b += rays * 0.88;

            for fi in 0..3 {
                let t_f: f32 = if fi == 0 { 0.42 } else if fi == 1 { -0.22 } else { -0.68 };
                let rad_f: f32 = if fi == 0 { 0.055 } else if fi == 1 { 0.095 } else { 0.068 };
                let fx_o = sun_sx * t_f;
                let fy_o = sun_sy * t_f;
                let d_o = sqrt(((ux - fx_o) * asp) * ((ux - fx_o) * asp) + (uy - fy_o) * (uy - fy_o));
                let disc = (1.0 - gfork_gfx::f_smoothstep(rad_f * 0.65, rad_f, d_o)) * 0.20;
                let ring = (1.0 - gfork_gfx::f_smoothstep(0.0, rad_f * 0.35, gfork_gfx::f_abs(d_o - rad_f * 0.88))) * 0.22;
                let fl = disc + ring;
                if fi == 0 { r += fl * 0.95; g += fl * 0.55; b += fl * 0.95; }
                else if fi == 1 { r += fl * 0.45; g += fl * 0.92; b += fl * 1.05; }
                else { r += fl * 1.05; g += fl * 0.88; b += fl * 0.42; }
            }
        }
    }

    // 4. Vibrant Makoto Shinkai Summer Anime Color Grading
    let lum2 = r * 0.299 + g * 0.587 + b * 0.114;
    let sat: f32 = 1.18;
    r = gfork_gfx::f_clamp01(lum2 + (r - lum2) * sat);
    g = gfork_gfx::f_clamp01(lum2 + (g - lum2) * sat);
    b = gfork_gfx::f_clamp01(lum2 + (b - lum2) * sat);
    r = gfork_gfx::f_mix(r, r * r * (3.0 - 2.0 * r), 0.22);
    g = gfork_gfx::f_mix(g, g * g * (3.0 - 2.0 * g), 0.22);
    b = gfork_gfx::f_mix(b, b * b * (3.0 - 2.0 * b), 0.20);

    let dmg = scene_f[20];
    if dmg > 0.01 {
        let ux: f32 = ((px + 0.5) / w) * 2.0 - 1.0;
        let uy: f32 = ((py + 0.5) / h) * 2.0 - 1.0;
        let vig = gfork_gfx::f_smoothstep(0.55, 1.35, sqrt(ux * ux + uy * uy)) * dmg * 0.55;
        r = gfork_gfx::f_mix(r, 1.0, vig);
        g = gfork_gfx::f_mix(g, 0.35, vig);
        b = gfork_gfx::f_mix(b, 0.28, vig);
    }

    // 5. 2D SDF Anti-Aliased Summer Anime HUD & Crosshair
    let wf: f32 = w; let hf: f32 = h;
    let pxf: f32 = px + 0.5;
    let pyf: f32 = py + 0.5;
    let hx0 = wf * 0.025; let hy0 = hf * 0.815;
    let hw = wf * 0.235;  let hh = hf * 0.150;
    let d_panel = gfork_gfx::sd_box2d(pxf - (hx0 + hw * 0.5), pyf - (hy0 + hh * 0.5), hw * 0.5, hh * 0.5, hf * 0.016);
    if d_panel < 2.0 {
        let pa = 1.0 - gfork_gfx::f_smoothstep(-0.7, 0.9, d_panel);
        let brd = (1.0 - gfork_gfx::f_smoothstep(0.0, 1.6, gfork_gfx::f_abs(d_panel))) * 0.92;
        r = gfork_gfx::f_mix(r, 0.09, pa * 0.68);
        g = gfork_gfx::f_mix(g, 0.21, pa * 0.68);
        b = gfork_gfx::f_mix(b, 0.42, pa * 0.68);
        r = gfork_gfx::f_mix(r, 0.72, brd);
        g = gfork_gfx::f_mix(g, 0.92, brd);
        b = gfork_gfx::f_mix(b, 1.00, brd);

        let php_n = scene_f[13] * 0.1;
        let bx0 = hx0 + hw * 0.08;
        let bw = hw * 0.84;
        let pip_w = bw / 10.0;
        let rx_hp = pxf - bx0;
        let ry_hp = pyf - (hy0 + hh * 0.27);
        if rx_hp >= 0.0 && rx_hp < bw && gfork_gfx::f_abs(ry_hp) < hh * 0.14 {
            let pi = floor(rx_hp / pip_w);
            let lx = rx_hp - (pi + 0.5) * pip_w;
            let dp = gfork_gfx::sd_box2d(lx, ry_hp, pip_w * 0.36, hh * 0.095, 2.0);
            let a_p = 1.0 - gfork_gfx::f_smoothstep(-0.6, 0.7, dp);
            let lit = pi < php_n;
            r = gfork_gfx::f_mix(r, if lit { 1.00 } else { 0.22 }, a_p);
            g = gfork_gfx::f_mix(g, if lit { 0.97 } else { 0.34 }, a_p);
            b = gfork_gfx::f_mix(b, if lit { 0.88 } else { 0.52 }, a_p);
        }

        let sh_n = scene_f[14] * 0.08;
        let pip_ws = bw / 8.0;
        let ry_sh = pyf - (hy0 + hh * 0.53);
        if rx_hp >= 0.0 && rx_hp < bw && gfork_gfx::f_abs(ry_sh) < hh * 0.12 {
            let pi = floor(rx_hp / pip_ws);
            let lx = rx_hp - (pi + 0.5) * pip_ws;
            let dp = gfork_gfx::sd_box2d(lx, ry_sh, pip_ws * 0.36, hh * 0.075, 2.0);
            let a_p = 1.0 - gfork_gfx::f_smoothstep(-0.6, 0.7, dp);
            let lit = pi < sh_n;
            r = gfork_gfx::f_mix(r, if lit { 0.38 } else { 0.16 }, a_p);
            g = gfork_gfx::f_mix(g, if lit { 0.90 } else { 0.30 }, a_p);
            b = gfork_gfx::f_mix(b, if lit { 1.00 } else { 0.48 }, a_p);
        }

        let ammo_n = scene_f[15];
        let ry_am = pyf - (hy0 + hh * 0.77);
        if rx_hp >= 0.0 && rx_hp < bw && gfork_gfx::f_abs(ry_am) < hh * 0.12 {
            let pi = floor(rx_hp / pip_ws);
            let lx = rx_hp - (pi + 0.5) * pip_ws;
            let dp = gfork_gfx::sd_box2d(lx, ry_am, pip_ws * 0.34, hh * 0.070, 1.8);
            let a_p = 1.0 - gfork_gfx::f_smoothstep(-0.6, 0.7, dp);
            let lit = pi < ammo_n;
            r = gfork_gfx::f_mix(r, if lit { 1.00 } else { 0.22 }, a_p);
            g = gfork_gfx::f_mix(g, if lit { 0.84 } else { 0.30 }, a_p);
            b = gfork_gfx::f_mix(b, if lit { 0.38 } else { 0.44 }, a_p);
        }
        // Reload hairline bar along bottom of HUD badge when scooping fresh forks
        let rel = scene_f[16];
        if rel > 0.01 && rx_hp >= 0.0 && rx_hp < bw * (1.0 - gfork_gfx::f_clamp01(rel / 0.75))
           && gfork_gfx::f_abs(pyf - (hy0 + hh * 0.91)) < 1.8 {
            r = 1.0; g = 0.94; b = 0.56;
        }
    }

    let cx = pxf - wf * 0.5;
    let cy = pyf - hf * 0.5;
    let ar_x = gfork_gfx::f_abs(cx);
    let ar_y = gfork_gfx::f_abs(cy);
    if ar_x < 18.0 && ar_y < 18.0 {
        let d_h = gfork_gfx::sd_seg2d(ar_x, ar_y, 4.5, 0.0, 10.5, 0.0) - 0.85;
        let d_v = gfork_gfx::sd_seg2d(ar_x, ar_y, 0.0, 4.5, 0.0, 10.5) - 0.85;
        let d_dot = sqrt(cx * cx + cy * cy) - 1.35;
        let d_ret = gfork_gfx::f_min(d_dot, gfork_gfx::f_min(d_h, d_v));
        let a_out = 1.0 - gfork_gfx::f_smoothstep(0.0, 1.4, d_ret - 0.9);
        let a_in  = 1.0 - gfork_gfx::f_smoothstep(-0.6, 0.65, d_ret);
        r = gfork_gfx::f_mix(r, 0.10, a_out * 0.72);
        g = gfork_gfx::f_mix(g, 0.18, a_out * 0.72);
        b = gfork_gfx::f_mix(b, 0.36, a_out * 0.72);
        r = gfork_gfx::f_mix(r, 1.00, a_in);
        g = gfork_gfx::f_mix(g, 0.99, a_in);
        b = gfork_gfx::f_mix(b, 0.94, a_in);

        let hc = scene_f[19];
        if hc > 0.05 {
            let d_x = gfork_gfx::sd_seg2d(ar_x, ar_y, 4.0, 4.0, 12.0, 12.0) - 1.1;
            let a_x = (1.0 - gfork_gfx::f_smoothstep(-0.6, 0.7, d_x)) * hc;
            r = gfork_gfx::f_mix(r, 1.00, a_x);
            g = gfork_gfx::f_mix(g, 0.82, a_x);
            b = gfork_gfx::f_mix(b, 0.22, a_x);
        }
    }

    out_fb[idx] = gfork_gfx::pack_bgra_f32(r, g, b);
}

// ============================================================================
// 3. Host Uniform Packing & Multi-Pass Dispatch
// ============================================================================
fn pack_uniforms(st: const sim::ForkySim&, aspect: f32, out: f32[:]) {
    if out.len < SCENE_F_LEN { return; }
    for i in 0..SCENE_F_LEN { out[i] = 0.0; }
    for ri in 0..12 { out[458 + ri * 4 + 2] = -1.0; }

    gfork_gfx::pack_cam_basis(out, st.px, st.py + 1.18, st.pz, st.pyaw, st.ppitch);
    let fwd_x = out[3]; let fwd_y = out[4]; let fwd_z = out[5];
    let rgt_x = out[6]; let rgt_y = out[7]; let rgt_z = out[8];
    let up_x  = out[9]; let up_y  = out[10]; let up_z = out[11];
    if st.third_person {
        out[0] = st.px - fwd_x * 4.35 + rgt_x * 0.55;
        out[2] = st.pz - fwd_z * 4.35 + rgt_z * 0.55;
        out[1] = max(world::terrain_h(out[0], out[2]) + 0.65, st.py + 2.05 - fwd_y * 2.2);
    }

    let sun_x: f32 = SUN_X; let sun_y: f32 = SUN_Y; let sun_z: f32 = SUN_Z;
    let sz_c = sun_x * fwd_x + sun_y * fwd_y + sun_z * fwd_z;
    var sun_sx: f32 = -2.0;
    var sun_sy: f32 = -2.0;
    if sz_c > 0.08 {
        let sx_c = sun_x * rgt_x + sun_y * rgt_y + sun_z * rgt_z;
        let sy_c = sun_x * up_x  + sun_y * up_y  + sun_z * up_z;
        sun_sx = (sx_c / sz_c) / (aspect * FOV_S);
        sun_sy = (sy_c / sz_c) / FOV_S;
    }

    out[12] = st.sim_time;
    out[13] = st.php;
    out[14] = st.pshield;
    out[15] = st.ammo;
    out[16] = st.reload_t;
    out[17] = st.throw_anim;
    out[18] = st.honk_t;
    out[19] = st.hit_confirm;
    out[20] = st.dmg_flash;
    out[21] = if st.third_person { 1.0 } else { 0.0 };
    out[22] = if st.outlines_on  { 1.0 } else { 0.0 };
    out[23] = st.clues_found;
    out[24] = sun_sy;
    out[25] = st.px; out[26] = st.py; out[27] = st.pz;
    out[28] = st.pyaw; out[29] = st.gait_phase; out[30] = st.wing_flap;
    out[31] = sun_sx;

    for i in 0..5 {
        let b = 32 + i * 6;
        let tr = st.trees[i];
        out[b] = tr.x; out[b + 1] = world::terrain_h(tr.x, tr.z); out[b + 2] = tr.z;
        out[b + 3] = tr.trunk_h; out[b + 4] = tr.canopy_r;
        out[b + 5] = if tr.is_clue { 2.0 } else { 0.0 };
    }
    for i in 0..5 {
        let b = 62 + i * 6;
        let pd = st.puddles[i];
        out[b] = pd.x; out[b + 1] = pd.y; out[b + 2] = pd.z;
        out[b + 3] = pd.rx; out[b + 4] = pd.rz;
        out[b + 5] = if pd.is_clue { 1.0 } else { 0.0 };
    }
    for i in 0..6 {
        let b = 92 + i * 5;
        let pk = st.pickups[i];
        out[b] = pk.x; out[b + 1] = pk.y; out[b + 2] = pk.z;
        out[b + 3] = pk.kind;
        out[b + 4] = if st.pickup_cd[i] <= 0.0 { 1.0 } else { 0.0 };
    }
    for i in 0..6 {
        let b = 122 + i * 12;
        let bt = st.bots[i];
        out[b]     = if bt.alive { 1.0 } else { 0.0 };
        out[b + 1] = bt.plumage;
        out[b + 2] = bt.x; out[b + 3] = bt.y; out[b + 4] = bt.z;
        out[b + 5] = bt.yaw; out[b + 6] = bt.gait_phase; out[b + 7] = bt.wing_flap;
        out[b + 8] = bt.honk_t; out[b + 9] = bt.hit_flash; out[b + 10] = bt.hp; out[b + 11] = bt.windup_t;
    }
    // Unified 27-slot fork table `[active, cx, cy, cz, dx, dy, dz, twang]` (0..11 flying, 12..26 stuck)
    for i in 0..12 {
        let b = 194 + i * 8;
        let fk = st.forks[i];
        if fk.active {
            let vl = max(0.001, sqrt(fk.vx * fk.vx + fk.vy * fk.vy + fk.vz * fk.vz));
            out[b] = 1.0;
            out[b + 1] = fk.x; out[b + 2] = fk.y; out[b + 3] = fk.z;
            out[b + 4] = fk.vx / vl; out[b + 5] = fk.vy / vl; out[b + 6] = fk.vz / vl;
            out[b + 7] = 0.0;
        }
    }
    var s_out: i64 = 0;
    for i in 0..sim::MAX_STUCK {
        if s_out >= 15 { break; }
        let idx = (st.stuck_cursor + sim::MAX_STUCK - 1 - i) % sim::MAX_STUCK;
        let sf = st.stuck[idx];
        if sf.active {
            let b = 290 + s_out * 8;
            out[b] = 1.0;
            out[b + 1] = sf.x - sf.dx * 0.36;
            out[b + 2] = sf.y - sf.dy * 0.36;
            out[b + 3] = sf.z - sf.dz * 0.36;
            out[b + 4] = sf.dx; out[b + 5] = sf.dy; out[b + 6] = sf.dz;
            out[b + 7] = sf.twang;
            s_out += 1;
        }
    }
    var f_out: i64 = 0;
    for i in 0..sim::MAX_FEATHERS {
        if f_out >= 8 { break; }
        let idx = (st.feather_cur + sim::MAX_FEATHERS - 1 - i) % sim::MAX_FEATHERS;
        let fb = st.feathers[idx];
        if fb.active {
            let b = 410 + f_out * 6;
            out[b] = 1.0; out[b + 1] = fb.plumage;
            out[b + 2] = fb.x; out[b + 3] = fb.y; out[b + 4] = fb.z;
            out[b + 5] = fb.age;
            f_out += 1;
        }
    }
    var r_out: i64 = 0;
    for i in 0..sim::MAX_RIPPLES {
        if r_out >= 12 { break; }
        let idx = (st.ripple_cur + sim::MAX_RIPPLES - 1 - i) % sim::MAX_RIPPLES;
        let rp = st.ripples[idx];
        if rp.active {
            let b = 458 + r_out * 4;
            out[b] = rp.x; out[b + 1] = rp.z; out[b + 2] = rp.age; out[b + 3] = rp.scale;
            r_out += 1;
        }
    }
    for i in 0..sim::MAX_HONKS {
        let idx = (st.honk_cur + sim::MAX_HONKS - 1 - i) % sim::MAX_HONKS;
        let hw = st.honks[idx];
        if hw.active {
            out[506] = 1.0; out[507] = hw.x; out[508] = hw.y; out[509] = hw.z; out[510] = hw.age;
            break;
        }
    }
    out[511] = st.nn_mode;
}

fn dispatch_forky_frame(ctx: const gpu::DeviceContext&,
                        k_scene: const gpu::Kernel&, k_nn1: const gpu::Kernel&, k_nn2: const gpu::Kernel&,
                        k_post: const gpu::Kernel&,
                        d_sky: const gpu::GpuBuf<u32>&, d_scene: const gpu::GpuBuf<f32>&,
                        d_col: const gpu::GpuBuf<u32>&, d_gbuf: const gpu::GpuBuf<u32>&,
                        d_wts: const gpu::GpuBuf<f32>&, d_delta: const gpu::GpuBuf<u32>&,
                        d_fb: const gpu::GpuBuf<u32>&,
                        st: const sim::ForkySim&, w: i64, h: i64, nn_scale_div: i64,
                        scene_f: f32[:], host_fb: u32[:]) -> f32, f32 {
    if w <= 0 || h <= 0 || scene_f.len < SCENE_F_LEN || host_fb.len < w * h { return 0.0, 0.0; }
    let wf: f32 = w;
    let hf: f32 = h;
    pack_uniforms(st, wf / hf, scene_f);
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);

    let n_px = (w * h) as! u32;
    let gx = ((w + 15) / 16) as! u32;
    let gy = ((h + 15) / 16) as! u32;
    let a1: u64[10] = [
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::buf_ptr<u32>(d_sky),   gpu::arg_u32((SKY_W * SKY_H) as! u32),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_col),   gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_gbuf),  gpu::arg_u32(n_px),
    ];
    var p1 = gpu::begin_compute(ctx);
    gpu::dispatch(p1, k_scene, gx, gy, 1, 16, 16, 1, 0, a1[..]);
    let _, ms1 = gpu::end_compute(p1);

    // Pass 1.5: Contractive Shinkai `TinyMLP` (`H=16, <=2 KiB`, register-lean `R=1` or `R=2` ELT LOD!)
    let sdiv: i64 = if nn_scale_div <= 1 { 1 } else { 2 };
    let dw: i64 = (w + sdiv - 1) / sdiv;
    let dh: i64 = (h + sdiv - 1) / sdiv;
    let n_dpx = (dw * dh) as! u32;
    var ms_nn: f32 = 0.0;
    if st.nn_mode > 0 {
        let loops_u: u32 = if st.nn_mode >= 2 { 2 } else { 1 };
        let ann: u64[17] = [
            gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
            gpu::arg_u32(dw as! u32), gpu::arg_u32(dh as! u32),
            gpu::arg_u32(sdiv as! u32), gpu::arg_u32(loops_u),
            gpu::arg_f32(SUN_X), gpu::arg_f32(SUN_Y), gpu::arg_f32(SUN_Z),
            gpu::buf_ptr<u32>(d_col),   gpu::arg_u32(n_px),
            gpu::buf_ptr<u32>(d_gbuf),  gpu::arg_u32(n_px),
            gpu::buf_ptr<f32>(d_wts),   gpu::arg_u32(gfork_gfx::TINYMLP_BUF_LEN as! u32),
            gpu::buf_ptr<u32>(d_delta), gpu::arg_u32(n_dpx),
        ];
        var pnn = gpu::begin_compute(ctx);
        if st.nn_mode >= 2 {
            gpu::dispatch(pnn, k_nn2, ((dw + 15) / 16) as! u32, ((dh + 15) / 16) as! u32, 1, 16, 16, 1, 0, ann[..]);
        } else {
            gpu::dispatch(pnn, k_nn1, ((dw + 15) / 16) as! u32, ((dh + 15) / 16) as! u32, 1, 16, 16, 1, 0, ann[..]);
        }
        let _, t_nn = gpu::end_compute(pnn);
        ms_nn = t_nn;
    }

    let a2: u64[14] = [
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(dw as! u32), gpu::arg_u32(dh as! u32),
        gpu::buf_ptr<u32>(d_col),   gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_gbuf),  gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_delta), gpu::arg_u32(n_dpx),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_fb),    gpu::arg_u32(n_px),
    ];
    var p2 = gpu::begin_compute(ctx);
    gpu::dispatch(p2, k_post, gx, gy, 1, 16, 16, 1, 0, a2[..]);
    let _, ms2 = gpu::end_compute(p2);

    gpu::readback_u32s(ctx, d_fb, host_fb);
    return ms1 + ms_nn + ms2, ms_nn;
}

// Single-readback Wave-2 Shinkai dispatch (`st.nn_mode == 3`): grades `d_col -> d_delta` BEFORE `k_post_anime`
// so raw `d_col` stays intact for `--dump-pairs`, 2D HUD/crosshair/outlines stay crisp, and only 1 PCIe readback runs!
fn dispatch_forky_frame_w2(ctx: const gpu::DeviceContext&,
                           k_scene: const gpu::Kernel&, k_neck: const gpu::Kernel&, k_lut9: const gpu::Kernel&,
                           k_post: const gpu::Kernel&,
                           d_sky: const gpu::GpuBuf<u32>&, d_scene: const gpu::GpuBuf<f32>&,
                           d_col: const gpu::GpuBuf<u32>&, d_gbuf: const gpu::GpuBuf<u32>&,
                           d_neck: const gpu::GpuBuf<u32>&, d_lut9: const gpu::GpuBuf<u32>&,
                           d_ntc64: const gpu::GpuBuf<u32>&, d_delta: const gpu::GpuBuf<u32>&,
                           d_fb: const gpu::GpuBuf<u32>&,
                           st: const sim::ForkySim&, w: i64, h: i64,
                           scene_f: f32[:], host_fb: u32[:]) -> f32, f32 {
    if w <= 0 || h <= 0 || scene_f.len < SCENE_F_LEN || host_fb.len < w * h { return 0.0, 0.0; }
    let wf: f32 = w;
    let hf: f32 = h;
    pack_uniforms(st, wf / hf, scene_f);
    scene_f[511] = 0.0; // Tell `k_post_anime` not to double-apply TinyMLP delta on top of Wave-2 LUT9!
    gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);

    let n_px = (w * h) as! u32;
    let gx = ((w + 15) / 16) as! u32;
    let gy = ((h + 15) / 16) as! u32;
    let a1: u64[10] = [
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::buf_ptr<u32>(d_sky),   gpu::arg_u32((SKY_W * SKY_H) as! u32),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_col),   gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_gbuf),  gpu::arg_u32(n_px),
    ];
    var p1 = gpu::begin_compute(ctx);
    gpu::dispatch(p1, k_scene, gx, gy, 1, 16, 16, 1, 0, a1[..]);
    let _, ms1 = gpu::end_compute(p1);

    let ms_w2 = gfork_gfx::dispatch_w2_shinkai_grade(
        ctx, k_neck, k_lut9, d_col, d_gbuf, d_neck, d_lut9, d_ntc64, d_delta, w, h, 0.85, 0.04) as! f32;

    let a2: u64[14] = [
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::arg_u32(w as! u32), gpu::arg_u32(h as! u32),
        gpu::buf_ptr<u32>(d_delta), gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_gbuf),  gpu::arg_u32(n_px),
        gpu::buf_ptr<u32>(d_delta), gpu::arg_u32(n_px),
        gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(SCENE_F_LEN as! u32),
        gpu::buf_ptr<u32>(d_fb),    gpu::arg_u32(n_px),
    ];
    var p2 = gpu::begin_compute(ctx);
    gpu::dispatch(p2, k_post, gx, gy, 1, 16, 16, 1, 0, a2[..]);
    let _, ms2 = gpu::end_compute(p2);

    gpu::readback_u32s(ctx, d_fb, host_fb);
    return ms1 + ms_w2 + ms2, ms_w2;
}
