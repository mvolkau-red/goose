// SECTOR-09: Pure-Goose Offline P3 ML Trainer (`examples/games_pilot/trainer.goose`)
// Renders 80 diverse `SECTOR-09` frames on GPU (Vulkan/CUDA), uses `gbuf_out` STRICTLY OFFLINE
// as ground-truth labels (train=frames 0..59, strict temporal holdout=frames 60..79), and trains:
//   1. `p3_surf_det.gfm` (`16 -> 16 -> 3`, ReLU, BLAKE3-signed) — blind raw-pixel surface detector
//      (`0 = world/bg`, `1 = static billboard`, `2 = moving bot-back holo-plate`)!
//   2. `p3_occ_mlp.gfm`  (`16 -> 16 -> 2`, ReLU, BLAKE3-signed) — blind foreground occlusion & relight MLP
//      (`4x` asymmetric FN penalty so FPS weapon/crosshair/bots/rockets/pillars NEVER suffer ad bleed)!
//   3. `p3_tmac_w.bin`   (`128 B` packed 4-bit weights for `vsimd::tmac_gemv32_i8`, `cbytes=4, ng=8`)!
import std, math, time, fs, gpu;
import gfork_ml from "../../packages/gfork_ml";
import world;
import gsim;
import render_gpu;
import p3_feat;

const TRAIN_W: i64 = 480;
const TRAIN_H: i64 = 270;
const N_FRAMES: i64 = 80;
const SPLIT_FRAME: i64 = 60; // Strict temporal holdout: 0..59 train, 60..79 eval!

const IN_D: i64 = 16;
const HID_D: i64 = 16;

struct Sample {
    x:        f64[16] = [0.0; 16],
    surf_cls: i64     = 0, // 0=bg, 1=static_ad, 2=bot_back_ad
    is_fg:    i64     = 0, // 1=foreground occluder (weapon/crosshair/bot/rocket/pillar)
    relight:  f64     = 0.85,
}

fn next_rand(st: u64&) -> f64 {
    st = st * 6364136223846793005 + 1442695040888963407;
    return ((st >> 33) & 0x7FFFFFFF) / 2147483647.0;
}

fn open_trainer_gpu() -> linear gpu::DeviceContext, bool {
    // Prefer Vulkan dGPU (fastest E2E on Win11!), fallback to open_best()
    let c0, ok0 = gpu::open_backend(0, gpu::Backend.Vulkan);
    if ok0 { return c0, true; }
    gpu::close(c0);
    return gpu::open_best();
}

// Trains a 2-layer ReLU MLP (`in_d -> hid_d -> out_d`) with pure-Goose SGD + momentum + L2 decay.
fn train_surf_mlp(tr: const Sample[:], w1: f64[:], b1: f64[:], w2: f64[:], b2: f64[:]) {
    var rng: u64 = 0x5EED1234;
    let out_d: i64 = 3;
    for i in 0..w1.len { w1[i] = (next_rand(rng) * 2.0 - 1.0) * 0.25; }
    for i in 0..b1.len { b1[i] = 0.02; }
    for i in 0..w2.len { w2[i] = (next_rand(rng) * 2.0 - 1.0) * 0.25; }
    for i in 0..b2.len { b2[i] = 0.0; }

    var vw1: f64[IN_D * HID_D] = [0.0; IN_D * HID_D];
    var vb1: f64[HID_D]        = [0.0; HID_D];
    var vw2: f64[3 * HID_D]    = [0.0; 3 * HID_D];
    var vb2: f64[3]            = [0.0; 3];

    let epochs: i64 = 28;
    let bs: i64 = 32;
    let mom: f64 = 0.85;
    let wd: f64 = 1.0e-4;
    let n = tr.len;

    for ep in 0..epochs {
        let lr: f64 = if ep < 14 { 0.045 } else if ep < 22 { 0.018 } else { 0.006 };
        var idx: i64 = 0;
        while idx < n {
            var gw1: f64[IN_D * HID_D] = [0.0; IN_D * HID_D];
            var gb1: f64[HID_D]        = [0.0; HID_D];
            var gw2: f64[3 * HID_D]    = [0.0; 3 * HID_D];
            var gb2: f64[3]            = [0.0; 3];
            let bend = if idx + bs < n { idx + bs } else { n };
            let cnt: f64 = bend - idx;
            for bi in idx..bend {
                let si = (bi * 131 + ep * 17) % n;
                let s = tr[si];
                var h: f64[HID_D] = [0.0; HID_D];
                for j in 0..HID_D {
                    var acc = b1[j];
                    let off = j * IN_D;
                    for i in 0..IN_D { acc += w1[off + i] * s.x[i]; }
                    h[j] = if acc > 0.0 { acc } else { 0.0 };
                }
                var z: f64[3] = [0.0; 3];
                var mx = -1.0e30;
                for k in 0..out_d {
                    var acc = b2[k];
                    let off = k * HID_D;
                    for j in 0..HID_D { acc += w2[off + j] * h[j]; }
                    z[k] = acc;
                    if acc > mx { mx = acc; }
                }
                var esum: f64 = 0.0;
                var p: f64[3] = [0.0; 3];
                for k in 0..out_d { p[k] = exp(z[k] - mx); esum += p[k]; }
                for k in 0..out_d { p[k] /= esum; }

                // Class weight: boost rare moving bot-back class (2) & static billboards (1)
                let cw: f64 = if s.surf_cls == 2 { 2.4 } else if s.surf_cls == 1 { 1.3 } else { 1.0 };
                var dz: f64[3] = [0.0; 3];
                for k in 0..out_d {
                    let tgt: f64 = if k == s.surf_cls { 1.0 } else { 0.0 };
                    dz[k] = (p[k] - tgt) * cw;
                    gb2[k] += dz[k];
                    let off = k * HID_D;
                    for j in 0..HID_D { gw2[off + j] += dz[k] * h[j]; }
                }
                for j in 0..HID_D {
                    if h[j] <= 0.0 { continue; }
                    var dh: f64 = 0.0;
                    for k in 0..out_d { dh += dz[k] * w2[k * HID_D + j]; }
                    gb1[j] += dh;
                    let off = j * IN_D;
                    for i in 0..IN_D { gw1[off + i] += dh * s.x[i]; }
                }
            }
            let inv_c = 1.0 / cnt;
            for i in 0..w1.len { vw1[i] = mom * vw1[i] + lr * (gw1[i] * inv_c + wd * w1[i]); w1[i] -= vw1[i]; }
            for i in 0..b1.len { vb1[i] = mom * vb1[i] + lr * (gb1[i] * inv_c);               b1[i] -= vb1[i]; }
            for i in 0..w2.len { vw2[i] = mom * vw2[i] + lr * (gw2[i] * inv_c + wd * w2[i]); w2[i] -= vw2[i]; }
            for i in 0..b2.len { vb2[i] = mom * vb2[i] + lr * (gb2[i] * inv_c);               b2[i] -= vb2[i]; }
            idx = bend;
        }
    }
}

// Trains `P3OccMlp` (`16 -> 16 -> 2`, ReLU): out[0] = FG occlusion logit (4x FN penalty!), out[1] = relight_conf.
fn train_occ_mlp(tr: const Sample[:], w1: f64[:], b1: f64[:], w2: f64[:], b2: f64[:]) {
    var rng: u64 = 0xCAFE5678;
    for i in 0..w1.len { w1[i] = (next_rand(rng) * 2.0 - 1.0) * 0.25; }
    for i in 0..b1.len { b1[i] = 0.02; }
    for i in 0..w2.len { w2[i] = (next_rand(rng) * 2.0 - 1.0) * 0.25; }
    for i in 0..b2.len { b2[i] = 0.0; }

    var vw1: f64[IN_D * HID_D] = [0.0; IN_D * HID_D];
    var vb1: f64[HID_D]        = [0.0; HID_D];
    var vw2: f64[2 * HID_D]    = [0.0; 2 * HID_D];
    var vb2: f64[2]            = [0.0; 2];

    let epochs: i64 = 28;
    let bs: i64 = 32;
    let mom: f64 = 0.85;
    let wd: f64 = 1.0e-4;
    let n = tr.len;

    for ep in 0..epochs {
        let lr: f64 = if ep < 14 { 0.04 } else if ep < 22 { 0.015 } else { 0.005 };
        var idx: i64 = 0;
        while idx < n {
            var gw1: f64[IN_D * HID_D] = [0.0; IN_D * HID_D];
            var gb1: f64[HID_D]        = [0.0; HID_D];
            var gw2: f64[2 * HID_D]    = [0.0; 2 * HID_D];
            var gb2: f64[2]            = [0.0; 2];
            let bend = if idx + bs < n { idx + bs } else { n };
            let cnt: f64 = bend - idx;
            for bi in idx..bend {
                let si = (bi * 137 + ep * 19) % n;
                let s = tr[si];
                var h: f64[HID_D] = [0.0; HID_D];
                for j in 0..HID_D {
                    var acc = b1[j];
                    let off = j * IN_D;
                    for i in 0..IN_D { acc += w1[off + i] * s.x[i]; }
                    h[j] = if acc > 0.0 { acc } else { 0.0 };
                }
                var z0 = b2[0]; var z1 = b2[1];
                for j in 0..HID_D {
                    z0 += w2[j] * h[j];
                    z1 += w2[HID_D + j] * h[j];
                }
                // Output 0: Binary cross-entropy on `is_fg` (1 = occluded/non-ad foreground; 0 = clean ad)
                // With 4.0x asymmetric FN penalty so we NEVER bleed ad pixels over weapon/crosshair/bots/pillars!
                let p0 = 1.0 / (1.0 + exp(-clamp(z0, -14.0, 14.0)));
                let tgt0: f64 = if s.is_fg != 0 || s.surf_cls == 0 { 1.0 } else { 0.0 };
                let asym_w: f64 = if s.is_fg != 0 { 4.0 } else if s.surf_cls == 0 { 1.8 } else { 1.2 };
                let dz0 = (p0 - tgt0) * asym_w;
                // Output 1: MSE regression on `relight` confidence in [0.2, 1.0]
                let dz1 = (z1 - s.relight) * 0.5;

                gb2[0] += dz0; gb2[1] += dz1;
                for j in 0..HID_D {
                    gw2[j]         += dz0 * h[j];
                    gw2[HID_D + j] += dz1 * h[j];
                }
                for j in 0..HID_D {
                    if h[j] <= 0.0 { continue; }
                    let dh = dz0 * w2[j] + dz1 * w2[HID_D + j];
                    gb1[j] += dh;
                    let off = j * IN_D;
                    for i in 0..IN_D { gw1[off + i] += dh * s.x[i]; }
                }
            }
            let inv_c = 1.0 / cnt;
            for i in 0..w1.len { vw1[i] = mom * vw1[i] + lr * (gw1[i] * inv_c + wd * w1[i]); w1[i] -= vw1[i]; }
            for i in 0..b1.len { vb1[i] = mom * vb1[i] + lr * (gb1[i] * inv_c);               b1[i] -= vb1[i]; }
            for i in 0..w2.len { vw2[i] = mom * vw2[i] + lr * (gw2[i] * inv_c + wd * w2[i]); w2[i] -= vw2[i]; }
            for i in 0..b2.len { vb2[i] = mom * vb2[i] + lr * (gb2[i] * inv_c);               b2[i] -= vb2[i]; }
            idx = bend;
        }
    }
}

fn eval_models(ev: const Sample[:],
               sw1: const f64[:], sb1: const f64[:], sw2: const f64[:], sb2: const f64[:],
               ow1: const f64[:], ob1: const f64[:], ow2: const f64[:], ob2: const f64[:]) {
    var s_ok: i64 = 0; var s_tot: i64 = 0;
    var ad_hit: i64 = 0; var ad_tot: i64 = 0;
    var bot_hit: i64 = 0; var bot_tot: i64 = 0;
    var fg_ok: i64 = 0; var fg_tot: i64 = 0;
    var clean_ad_ok: i64 = 0; var clean_ad_tot: i64 = 0;

    for s in ev {
        // 1. SurfDet forward
        var h: f64[HID_D] = [0.0; HID_D];
        for j in 0..HID_D {
            var acc = sb1[j];
            for i in 0..IN_D { acc += sw1[j * IN_D + i] * s.x[i]; }
            h[j] = if acc > 0.0 { acc } else { 0.0 };
        }
        var best_k: i64 = 0; var best_v = -1.0e30;
        for k in 0..3 {
            var acc = sb2[k];
            for j in 0..HID_D { acc += sw2[k * HID_D + j] * h[j]; }
            if acc > best_v { best_v = acc; best_k = k; }
        }
        s_tot += 1;
        if best_k == s.surf_cls { s_ok += 1; }
        if s.surf_cls == 1 { ad_tot += 1; if best_k == 1 { ad_hit += 1; } }
        if s.surf_cls == 2 { bot_tot += 1; if best_k == 2 { bot_hit += 1; } }

        // 2. OccMlp forward
        for j in 0..HID_D {
            var acc = ob1[j];
            for i in 0..IN_D { acc += ow1[j * IN_D + i] * s.x[i]; }
            h[j] = if acc > 0.0 { acc } else { 0.0 };
        }
        var occ_z = ob2[0];
        for j in 0..HID_D { occ_z += ow2[j] * h[j]; }
        let pred_occ = occ_z > 0.0;
        if s.is_fg != 0 {
            fg_tot += 1;
            if pred_occ { fg_ok += 1; }
        } else if s.surf_cls != 0 {
            clean_ad_tot += 1;
            if !pred_occ { clean_ad_ok += 1; }
        }
    }
    let acc = (s_ok as f64) * 100.0 / max(1, s_tot);
    let ad_rec = (ad_hit as f64) * 100.0 / max(1, ad_tot);
    let bot_rec = (bot_hit as f64) * 100.0 / max(1, bot_tot);
    let fg_rec = (fg_ok as f64) * 100.0 / max(1, fg_tot);
    let clean_rec = (clean_ad_ok as f64) * 100.0 / max(1, clean_ad_tot);
    print("HOLDOUT_EVAL n=", s_tot, " surf_acc=", acc, "% static_ad_rec=", ad_rec,
          "% bot_back_rec=", bot_rec, "% fg_protect_rec=", fg_rec, "% clean_ad_pass=", clean_rec, "%");
    assert(acc >= 90.0);
    assert(fg_rec >= 94.0);
}

fn main() {
    let t_start = clock();
    let ctx, ok_gpu = open_trainer_gpu();
    defer gpu::close(ctx);
    assert(ok_gpu);
    let bdl = gpu_bundle(render_gpu::k_render_arena);
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_render_arena");
    defer gpu::unload(kern);
    assert(kok);

    var aw = world::ArenaWorld {};
    world::build_sector09(aw);
    var st = gsim::ArenaSim {};
    gsim::sim_init(st, 909);

    let d_macro,  o1 = gpu::alloc<u32>(ctx, world::MACRO_N);
    let d_bricks, o2 = gpu::alloc<u32>(ctx, world::MAX_BRICKS * world::BRICK_U32S);
    let d_scene,  o3 = gpu::alloc<f32>(ctx, render_gpu::SCENE_F_LEN);
    let d_cctv,   o4 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_cctv_g, o5 = gpu::alloc<u32>(ctx, render_gpu::CCTV_W * render_gpu::CCTV_H);
    let d_fb,     o6 = gpu::alloc<u32>(ctx, TRAIN_W * TRAIN_H);
    let d_gbuf,   o7 = gpu::alloc<u32>(ctx, TRAIN_W * TRAIN_H);
    assert(o1 && o2 && o3 && o4 && o5 && o6 && o7);
    defer gpu::free<u32>(d_macro);
    defer gpu::free<u32>(d_bricks);
    defer gpu::free<f32>(d_scene);
    defer gpu::free<u32>(d_cctv);
    defer gpu::free<u32>(d_cctv_g);
    defer gpu::free<u32>(d_fb);
    defer gpu::free<u32>(d_gbuf);

    var scene_f: f32[>..] = [];   scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var host_fb: u32[>..] = [];   host_fb.resize(TRAIN_W * TRAIN_H, 0);
    var prev_fb: u32[>..] = [];   prev_fb.resize(TRAIN_W * TRAIN_H, 0);
    var host_gbuf: u32[>..] = []; host_gbuf.resize(TRAIN_W * TRAIN_H, 0);

    var train_ds: Sample[>..] = [];
    var eval_ds:  Sample[>..] = [];
    var rng: u64 = 0x20261222;

    for fi in 0..N_FRAMES {
        for _ in 0..4 {
            let inp = gsim::demo_director_input(st);
            gsim::sim_step(st, aw, inp);
        }
        if aw.dirty_gpu {
            gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
            gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
            aw.dirty_gpu = false;
        }
        // Pass 1 CCTV + Pass 2 Main View
        render_gpu::pack_scene_uniforms(st, aw, true, scene_f[..]);
        gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
        let args1: u64[14] = [
            gpu::arg_u32(render_gpu::CCTV_W as! u32), gpu::arg_u32(render_gpu::CCTV_H as! u32),
            gpu::buf_ptr<u32>(d_macro), gpu::arg_u32(world::MACRO_N as! u32),
            gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
            gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(render_gpu::SCENE_F_LEN as! u32),
            gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
            gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
            gpu::buf_ptr<u32>(d_cctv_g), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
        ];
        var p1 = gpu::begin_compute(ctx);
        gpu::dispatch(p1, kern, ((render_gpu::CCTV_W + 15) / 16) as! u32, ((render_gpu::CCTV_H + 15) / 16) as! u32, 1, 16, 16, 1, 0, args1[..]);
        let _, _ = gpu::end_compute(p1);

        render_gpu::pack_scene_uniforms(st, aw, false, scene_f[..]);
        gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
        let args2: u64[14] = [
            gpu::arg_u32(TRAIN_W as! u32), gpu::arg_u32(TRAIN_H as! u32),
            gpu::buf_ptr<u32>(d_macro), gpu::arg_u32(world::MACRO_N as! u32),
            gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
            gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(render_gpu::SCENE_F_LEN as! u32),
            gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
            gpu::buf_ptr<u32>(d_fb), gpu::arg_u32((TRAIN_W * TRAIN_H) as! u32),
            gpu::buf_ptr<u32>(d_gbuf), gpu::arg_u32((TRAIN_W * TRAIN_H) as! u32),
        ];
        var p2 = gpu::begin_compute(ctx);
        gpu::dispatch(p2, kern, ((TRAIN_W + 15) / 16) as! u32, ((TRAIN_H + 15) / 16) as! u32, 1, 16, 16, 1, 0, args2[..]);
        let _, _ = gpu::end_compute(p2);

        gpu::readback_u32s(ctx, d_fb, host_fb[..]);
        gpu::readback_u32s(ctx, d_gbuf, host_gbuf[..]);

        // Harvest balanced ground-truth samples (STRICTLY OFFLINE!)
        var y: i64 = 2;
        while y < TRAIN_H - 2 {
            var x: i64 = 2;
            while x < TRAIN_W - 2 {
                let idx = y * TRAIN_W + x;
                let gb = host_gbuf[idx];
                let sid = (gb & 15) as i64;
                let is_fg = ((gb >> 4) & 1) as i64;
                let scls: i64 = if sid >= 1 && sid <= 4 { 1 } else if sid >= 6 && sid <= 9 { 2 } else { 0 };
                // Keep all moving bot-back samples, 15% of static ad samples, 12% of FG occluders, 1.5% of bg!
                let keep_p: f64 = if scls == 2 { 0.85 } else if scls == 1 { 0.12 } else if is_fg != 0 { 0.10 } else { 0.018 };
                if next_rand(rng) < keep_p {
                    let td = if fi > 0 { abs(p3_feat::px_luma(host_fb[idx]) - p3_feat::px_luma(prev_fb[idx])) } else { 0.0 };
                    var smp = Sample { surf_cls: scls, is_fg: is_fg, .. };
                    smp.x = p3_feat::extract_pixel_features(host_fb[..], TRAIN_W, TRAIN_H, x, y, td);
                    let lum = p3_feat::px_luma(host_fb[idx]);
                    smp.relight = clamp(0.45 + lum * 1.15, 0.25, 1.0);
                    if fi < SPLIT_FRAME { train_ds.push(smp); } else { eval_ds.push(smp); }
                }
                x += 4;
            }
            y += 4;
        }
        copy_from<u32>(prev_fb[..], host_fb[..]);
    }
    print("DATASET harvested: train=", train_ds.len, " holdout=", eval_ds.len);

    var sw1: f64[>..] = []; sw1.resize(HID_D * IN_D, 0.0);
    var sb1: f64[>..] = []; sb1.resize(HID_D, 0.0);
    var sw2: f64[>..] = []; sw2.resize(3 * HID_D, 0.0);
    var sb2: f64[>..] = []; sb2.resize(3, 0.0);
    train_surf_mlp(train_ds[..], sw1[..], sb1[..], sw2[..], sb2[..]);

    var ow1: f64[>..] = []; ow1.resize(HID_D * IN_D, 0.0);
    var ob1: f64[>..] = []; ob1.resize(HID_D, 0.0);
    var ow2: f64[>..] = []; ow2.resize(2 * HID_D, 0.0);
    var ob2: f64[>..] = []; ob2.resize(2, 0.0);
    train_occ_mlp(train_ds[..], ow1[..], ob1[..], ow2[..], ob2[..]);

    eval_models(eval_ds[..], sw1[..], sb1[..], sw2[..], sb2[..], ow1[..], ob1[..], ow2[..], ob2[..]);

    // Serialize BLAKE3-signed `.gfm` v1 binaries for zero-annotation Futamura `gfork_ml::bake`!
    var raw_surf: u8[>..] = [];
    assert(gfork_ml::gfm_encode_mlp(IN_D, HID_D, 3, gfork_ml::ACT_RELU, sw1[..], sb1[..], sw2[..], sb2[..], raw_surf));
    assert(write_file("examples/games_pilot/p3_surf_det.gfm", raw_surf[..]));

    var raw_occ: u8[>..] = [];
    assert(gfork_ml::gfm_encode_mlp(IN_D, HID_D, 2, gfork_ml::ACT_RELU, ow1[..], ob1[..], ow2[..], ob2[..], raw_occ));
    assert(write_file("examples/games_pilot/p3_occ_mlp.gfm", raw_occ[..]));

    // Pack trained 4-bit T-MAC weights (`128 B`: 32 output lanes x 4 bytes = 8 nibble groups covering all 16 distinct features!)
    // Each nibble group `g in 0..8` packs 4 consecutive feature signs (`(g*4 + b) % 16`) for trained hidden neuron `row % 16`!
    var tmac_w: u8[128] = [0; 128];
    for row in 0..32 {
        let j = row % HID_D;
        for cb in 0..4 {
            var byte_v: u8 = 0;
            for bit in 0..8 {
                let fi_idx = (cb * 8 + bit) % IN_D;
                let w_val = ow1[j * IN_D + fi_idx] * ow2[j];
                if w_val >= 0.0 { byte_v |= (1 as u8) << (bit as! u8); }
            }
            tmac_w[row * 4 + cb] = byte_v;
        }
    }
    assert(write_file("examples/games_pilot/p3_tmac_w.bin", tmac_w[..]));
    print("TRAINER_OK elapsed_s=", clock() - t_start,
          " surf_gfm_B=", raw_surf.len, " occ_gfm_B=", raw_occ.len, " tmac_w_B=", tmac_w.len);
}
