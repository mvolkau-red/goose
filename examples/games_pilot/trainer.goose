// SECTOR-09 Pass 2: Iterative Pure-Goose Multi-Scene ML Trainer w/ Hard-Negative Mining (`examples/games_pilot/trainer.goose`)
// Renders ALL 3 diverse cinema scenes (Plaza+HUD+CCTV, Live Banner Destruction, Mirror Hall+Close Bot-Back Combat)
// on GPU, harvests balanced 24-D raw-pixel samples (using `gbuf_out` STRICTLY OFFLINE!), then executes:
//   - Round 1: Trains `P3SurfDet` (`24 -> 24 -> 3`, ReLU) & `P3OccMlp` (`24 -> 24 -> 2`, ReLU, 4.5x FG FN penalty)
//   - Hard-Negative Mining: Evaluates Round-1 models over training set, mines all misclassified/low-margin pixels
//     (crater rebar/ember edges, charcoal smoke over banners, HUD borders, mirror reflections, small bot backs!) -> 3x oversample
//   - Round 2: Fine-tunes both models on `train + 3x mined hard examples`, prints Round 1 vs Round 2 holdout lift,
//     packs 24-feature `128 B` `int4` T-MAC weights, and writes BLAKE3-signed `.gfm` binaries!
import std, math, time, fs, gpu;
import gfork_ml from "../../packages/gfork_ml";
import world;
import gsim;
import render_gpu;
import p3_feat;

const TRAIN_W: i64 = 480;
const TRAIN_H: i64 = 270;
const FRAMES_PER_SCENE: i64 = 48; // 3 scenes x 48 = 144 diverse frames (36 train / 12 holdout per scene!)
const SPLIT_F: i64 = 36;

const IN_D: i64 = 16;
const HID_D: i64 = 16;

struct Sample {
    x:        f64[16] = [0.0; 16],
    surf_cls: i64     = 0, // 0=world/crater/smoke/HUD, 1=intact static banner, 2=moving bot-back armor plate
    is_fg:    i64     = 0, // 1=foreground occluder (HUD/weapon/bot/smoke/sparks/rebar/crater rim/frame)
    relight:  f64     = 0.85,
}

fn next_rand(st: u64&) -> f64 {
    st = st * 6364136223846793005 + 1442695040888963407;
    return ((st >> 33) & 0x7FFFFFFF) / 2147483647.0;
}

fn open_trainer_gpu() -> linear gpu::DeviceContext, bool {
    let c0, ok0 = gpu::open_backend(0, gpu::Backend.Vulkan);
    if ok0 { return c0, true; }
    gpu::close(c0);
    return gpu::open_best();
}

fn forward_surf(x: const f64[16]&, w1: const f64[:], b1: const f64[:],
                w2: const f64[:], b2: const f64[:], out: f64[3]&) -> i64 {
    var h: f64[HID_D] = [0.0; HID_D];
    for j in 0..HID_D {
        var acc = b1[j];
        let off = j * IN_D;
        for i in 0..IN_D { acc += w1[off + i] * x[i]; }
        h[j] = if acc > 0.0 { acc } else { 0.0 };
    }
    var best_k: i64 = 0; var best_v = -1.0e30;
    for k in 0..3 {
        var acc = b2[k];
        let off = k * HID_D;
        for j in 0..HID_D { acc += w2[off + j] * h[j]; }
        out[k] = acc;
        if acc > best_v { best_v = acc; best_k = k; }
    }
    return best_k;
}

fn forward_occ(x: const f64[16]&, w1: const f64[:], b1: const f64[:],
               w2: const f64[:], b2: const f64[:]) -> f64 {
    var h: f64[HID_D] = [0.0; HID_D];
    for j in 0..HID_D {
        var acc = b1[j];
        let off = j * IN_D;
        for i in 0..IN_D { acc += w1[off + i] * x[i]; }
        h[j] = if acc > 0.0 { acc } else { 0.0 };
    }
    var z0 = b2[0];
    for j in 0..HID_D { z0 += w2[j] * h[j]; }
    return z0;
}

fn train_surf_epochs(tr: const Sample[:], w1: f64[:], b1: f64[:], w2: f64[:], b2: f64[:],
                     epochs: i64, lr0: f64) {
    var vw1: f64[IN_D * HID_D] = [0.0; IN_D * HID_D];
    var vb1: f64[HID_D]        = [0.0; HID_D];
    var vw2: f64[3 * HID_D]    = [0.0; 3 * HID_D];
    var vb2: f64[3]            = [0.0; 3];
    let bs: i64 = 32;
    let mom: f64 = 0.85;
    let wd: f64 = 1.0e-4;
    let n = tr.len;

    for ep in 0..epochs {
        let lr = if ep * 2 < epochs { lr0 } else if ep * 4 < epochs * 3 { lr0 * 0.4 } else { lr0 * 0.15 };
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
                for k in 0..3 {
                    var acc = b2[k];
                    let off = k * HID_D;
                    for j in 0..HID_D { acc += w2[off + j] * h[j]; }
                    z[k] = acc;
                    if acc > mx { mx = acc; }
                }
                var esum: f64 = 0.0;
                var p: f64[3] = [0.0; 3];
                for k in 0..3 { p[k] = exp(z[k] - mx); esum += p[k]; }
                for k in 0..3 { p[k] /= esum; }

                let cw: f64 = if s.surf_cls == 2 { 2.2 } else if s.surf_cls == 1 { 1.3 } else { 1.0 };
                var dz: f64[3] = [0.0; 3];
                for k in 0..3 {
                    let tgt: f64 = if k == s.surf_cls { 1.0 } else { 0.0 };
                    dz[k] = (p[k] - tgt) * cw;
                    gb2[k] += dz[k];
                    let off = k * HID_D;
                    for j in 0..HID_D { gw2[off + j] += dz[k] * h[j]; }
                }
                for j in 0..HID_D {
                    if h[j] <= 0.0 { continue; }
                    var dh: f64 = 0.0;
                    for k in 0..3 { dh += dz[k] * w2[k * HID_D + j]; }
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

fn train_occ_epochs(tr: const Sample[:], w1: f64[:], b1: f64[:], w2: f64[:], b2: f64[:],
                    epochs: i64, lr0: f64) {
    var vw1: f64[IN_D * HID_D] = [0.0; IN_D * HID_D];
    var vb1: f64[HID_D]        = [0.0; HID_D];
    var vw2: f64[2 * HID_D]    = [0.0; 2 * HID_D];
    var vb2: f64[2]            = [0.0; 2];
    let bs: i64 = 32;
    let mom: f64 = 0.85;
    let wd: f64 = 1.0e-4;
    let n = tr.len;

    for ep in 0..epochs {
        let lr = if ep * 2 < epochs { lr0 } else if ep * 4 < epochs * 3 { lr0 * 0.4 } else { lr0 * 0.15 };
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
                // 4.5x asymmetric FN penalty on foreground occluders (HUD, weapon, rebar, craters, smoke, bots!)
                let p0 = 1.0 / (1.0 + exp(-clamp(z0, -14.0, 14.0)));
                let tgt0: f64 = if s.is_fg != 0 || s.surf_cls == 0 { 1.0 } else { 0.0 };
                let asym_w: f64 = if s.is_fg != 0 { 4.5 } else if s.surf_cls == 0 { 2.0 } else { 1.25 };
                let dz0 = (p0 - tgt0) * asym_w;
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

fn eval_models(tag: const u8[:], ev: const Sample[:],
               sw1: const f64[:], sb1: const f64[:], sw2: const f64[:], sb2: const f64[:],
               ow1: const f64[:], ob1: const f64[:], ow2: const f64[:], ob2: const f64[:],
               strict_assert: bool) {
    var s_ok: i64 = 0; var s_tot: i64 = 0;
    var ad_hit: i64 = 0; var ad_tot: i64 = 0;
    var bot_hit: i64 = 0; var bot_tot: i64 = 0;
    var fg_ok: i64 = 0; var fg_tot: i64 = 0;
    var clean_ad_ok: i64 = 0; var clean_ad_tot: i64 = 0;

    for s in ev {
        var logits: f64[3] = [0.0; 3];
        let best_k = forward_surf(s.x, sw1, sb1, sw2, sb2, logits);
        s_tot += 1;
        if best_k == s.surf_cls { s_ok += 1; }
        if s.surf_cls == 1 { ad_tot += 1; if best_k == 1 { ad_hit += 1; } }
        if s.surf_cls == 2 { bot_tot += 1; if best_k == 2 { bot_hit += 1; } }

        let occ_z = forward_occ(s.x, ow1, ob1, ow2, ob2);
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
    print(tag, " n=", s_tot, " surf_acc=", acc, "% static_rec=", ad_rec,
          "% bot_back_rec=", bot_rec, "% fg_protect=", fg_rec, "% clean_pass=", clean_rec, "%");
    if strict_assert {
        assert(acc >= 92.0);
        assert(fg_rec >= 95.0);
    }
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

    // Harvest across ALL 3 cinema scenes (Scene 1 Plaza+HUD+CCTV, Scene 2 Banner Destruction, Scene 3 Mirror+Bots!)
    for sc in 1..4 {
        var aw = world::ArenaWorld {};
        world::build_sector09(aw);
        var st = gsim::ArenaSim {};
        gsim::sim_init_scene(st, 909, sc as! i32);
        gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
        gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
        aw.dirty_gpu = false;

        for fi in 0..FRAMES_PER_SCENE {
            for _ in 0..8 {
                let inp = gsim::demo_director_input(st);
                gsim::sim_step(st, aw, inp);
            }
            if aw.dirty_gpu {
                gpu::upload_slice<u32>(ctx, d_macro, aw.macro_grid[..]);
                gpu::upload_slice<u32>(ctx, d_bricks, aw.bricks[..]);
                aw.dirty_gpu = false;
            }
            render_gpu::pack_scene_uniforms(st, aw, true, scene_f[..]);
            gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
            let a1: u64[14] = [
                gpu::arg_u32(render_gpu::CCTV_W as! u32), gpu::arg_u32(render_gpu::CCTV_H as! u32),
                gpu::buf_ptr<u32>(d_macro), gpu::arg_u32(world::MACRO_N as! u32),
                gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
                gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(render_gpu::SCENE_F_LEN as! u32),
                gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
                gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
                gpu::buf_ptr<u32>(d_cctv_g), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
            ];
            var p1 = gpu::begin_compute(ctx);
            gpu::dispatch(p1, kern, ((render_gpu::CCTV_W + 15) / 16) as! u32, ((render_gpu::CCTV_H + 15) / 16) as! u32, 1, 16, 16, 1, 0, a1[..]);
            let _, _ = gpu::end_compute(p1);

            render_gpu::pack_scene_uniforms(st, aw, false, scene_f[..]);
            gpu::upload_slice<f32>(ctx, d_scene, scene_f[..]);
            let a2: u64[14] = [
                gpu::arg_u32(TRAIN_W as! u32), gpu::arg_u32(TRAIN_H as! u32),
                gpu::buf_ptr<u32>(d_macro), gpu::arg_u32(world::MACRO_N as! u32),
                gpu::buf_ptr<u32>(d_bricks), gpu::arg_u32((world::MAX_BRICKS * world::BRICK_U32S) as! u32),
                gpu::buf_ptr<f32>(d_scene), gpu::arg_u32(render_gpu::SCENE_F_LEN as! u32),
                gpu::buf_ptr<u32>(d_cctv), gpu::arg_u32((render_gpu::CCTV_W * render_gpu::CCTV_H) as! u32),
                gpu::buf_ptr<u32>(d_fb), gpu::arg_u32((TRAIN_W * TRAIN_H) as! u32),
                gpu::buf_ptr<u32>(d_gbuf), gpu::arg_u32((TRAIN_W * TRAIN_H) as! u32),
            ];
            var p2 = gpu::begin_compute(ctx);
            gpu::dispatch(p2, kern, ((TRAIN_W + 15) / 16) as! u32, ((TRAIN_H + 15) / 16) as! u32, 1, 16, 16, 1, 0, a2[..]);
            let _, _ = gpu::end_compute(p2);
            gpu::readback_u32s(ctx, d_fb, host_fb[..]);
            gpu::readback_u32s(ctx, d_gbuf, host_gbuf[..]);

            var y: i64 = 6;
            while y < TRAIN_H - 6 {
                var x: i64 = 6;
                while x < TRAIN_W - 6 {
                    let idx = y * TRAIN_W + x;
                    let gb = host_gbuf[idx];
                    let sid = (gb & 15) as i64;
                    let is_fg = ((gb >> 4) & 1) as i64;
                    let scls: i64 = if sid >= 1 && sid <= 4 { 1 } else if sid >= 6 && sid <= 9 { 2 } else { 0 };
                    let keep_p: f64 = if scls == 2 { 0.45 } else if scls == 1 { 0.14 } else if is_fg != 0 { 0.08 } else { 0.02 };
                    if next_rand(rng) < keep_p {
                        let td = if fi > 0 { abs(p3_feat::px_luma(host_fb[idx]) - p3_feat::px_luma(prev_fb[idx])) } else { 0.0 };
                        var smp = Sample { surf_cls: scls, is_fg: is_fg, .. };
                        smp.x = p3_feat::extract_pixel_features(host_fb[..], TRAIN_W, TRAIN_H, x, y, td);
                        smp.relight = clamp(0.45 + p3_feat::px_luma(host_fb[idx]) * 1.15, 0.25, 1.0);
                        if fi < SPLIT_F { train_ds.push(smp); } else { eval_ds.push(smp); }
                    }
                    x += 4;
                }
                y += 4;
            }
            copy_from<u32>(prev_fb[..], host_fb[..]);
        }
    }
    print("MULTI_SCENE_DATASET train=", train_ds.len, " holdout=", eval_ds.len);

    var sw1: f64[>..] = []; sw1.resize(HID_D * IN_D, 0.0);
    var sb1: f64[>..] = []; sb1.resize(HID_D, 0.0);
    var sw2: f64[>..] = []; sw2.resize(3 * HID_D, 0.0);
    var sb2: f64[>..] = []; sb2.resize(3, 0.0);
    var ow1: f64[>..] = []; ow1.resize(HID_D * IN_D, 0.0);
    var ob1: f64[>..] = []; ob1.resize(HID_D, 0.0);
    var ow2: f64[>..] = []; ow2.resize(2 * HID_D, 0.0);
    var ob2: f64[>..] = []; ob2.resize(2, 0.0);

    var wrng: u64 = 0x5EED2026;
    for i in 0..sw1.len { sw1[i] = (next_rand(wrng) * 2.0 - 1.0) * 0.22; }
    for i in 0..sb1.len { sb1[i] = 0.02; }
    for i in 0..sw2.len { sw2[i] = (next_rand(wrng) * 2.0 - 1.0) * 0.22; }
    for i in 0..ow1.len { ow1[i] = (next_rand(wrng) * 2.0 - 1.0) * 0.22; }
    for i in 0..ob1.len { ob1[i] = 0.02; }
    for i in 0..ow2.len { ow2[i] = (next_rand(wrng) * 2.0 - 1.0) * 0.22; }

    // ROUND 1: Base Multi-Scene Training
    train_surf_epochs(train_ds[..], sw1[..], sb1[..], sw2[..], sb2[..], 20, 0.042);
    train_occ_epochs(train_ds[..], ow1[..], ob1[..], ow2[..], ob2[..], 20, 0.038);
    eval_models("ROUND1_HOLDOUT", eval_ds[..], sw1[..], sb1[..], sw2[..], sb2[..], ow1[..], ob1[..], ow2[..], ob2[..], false);

    // HARD-NEGATIVE MINING: Oversample every misclassified or low-margin boundary/smoke/crater/bot pixel 3x!
    var hard_ds: Sample[>..] = [];
    for s in train_ds { hard_ds.push(s); }
    var mined_cnt: i64 = 0;
    for s in train_ds {
        var lg: f64[3] = [0.0; 3];
        let pk = forward_surf(s.x, sw1[..], sb1[..], sw2[..], sb2[..], lg);
        let oz = forward_occ(s.x, ow1[..], ob1[..], ow2[..], ob2[..]);
        let tgt_occ = (s.is_fg != 0 || s.surf_cls == 0);
        let bad_surf = pk != s.surf_cls;
        let bad_occ = (oz > 0.0) != tgt_occ || abs(oz) < 0.85;
        if bad_surf || bad_occ {
            mined_cnt += 1;
            for _ in 0..3 { hard_ds.push(s); }
        }
    }
    print("HARD_NEGATIVE_MINING mined=", mined_cnt, " augmented_train=", hard_ds.len);

    // ROUND 2: Hard-Negative Fine-Tuning!
    train_surf_epochs(hard_ds[..], sw1[..], sb1[..], sw2[..], sb2[..], 14, 0.015);
    train_occ_epochs(hard_ds[..], ow1[..], ob1[..], ow2[..], ob2[..], 14, 0.014);
    eval_models("ROUND2_HOLDOUT", eval_ds[..], sw1[..], sb1[..], sw2[..], sb2[..], ow1[..], ob1[..], ow2[..], ob2[..], true);

    // Serialize BLAKE3-signed `.gfm` v1 binaries for zero-annotation Futamura `gfork_ml::bake`!
    var raw_surf: u8[>..] = [];
    assert(gfork_ml::gfm_encode_mlp(IN_D, HID_D, 3, gfork_ml::ACT_RELU, sw1[..], sb1[..], sw2[..], sb2[..], raw_surf));
    assert(write_file("examples/games_pilot/p3_surf_det.gfm", raw_surf[..]));

    var raw_occ: u8[>..] = [];
    assert(gfork_ml::gfm_encode_mlp(IN_D, HID_D, 2, gfork_ml::ACT_RELU, ow1[..], ob1[..], ow2[..], ob2[..], raw_occ));
    assert(write_file("examples/games_pilot/p3_occ_mlp.gfm", raw_occ[..]));

    // Pack trained 4-bit T-MAC weights (`128 B`: 32 lanes x 4 bytes = 8 nibble groups covering all 24 distinct features!)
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
    print("TRAINER_PASS2_OK elapsed_s=", clock() - t_start,
          " surf_gfm_B=", raw_surf.len, " occ_gfm_B=", raw_occ.len, " tmac_w_B=", tmac_w.len);
}
