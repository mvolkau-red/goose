// FORKY-GOOSE: 98/2 Mechanical Verification Gate (`examples/forky_goose/forky_verify.goose`)
// Proves:
//   1. Bit-exact BLAKE3 deterministic simulation replay across 2 independent runs (360 ticks).
//   2. Goose double-wing flutter jump, big silver fork launch/impact/sticking, feather burst & honk shockwaves.
//   3. Live 3-pass Vulkan GPU rendering (`k_bake_shinkai_sky` + `k_render_forky_scene` + `k_post_anime`).
//   4. Zero-Moiré Nyquist Spectral Gate via shared `packages/gfork_opt/visual_vopr.goose` (`audit_spectral_aliasing` I12)
//      + visual color vibrancy & non-degenerate frame verification!
import std, gpu, gfork_opt;
import gfork_ui from "../../packages/gfork_ui";
import gfork_gfx from "../../packages/gfork_gfx";
import sim;
import render_gpu;

fn main() {
    // 0. Shared Package Edge-Case Proofs (`gfork_ui` offscreen clipping & `gfork_gfx` NaN-safe clamp)
    var test_fb: u32[16] = [0; 16];
    gfork_ui::stroke_rect(test_fb[..], 4, 4, gfork_ui::UiRect { x: -10, y: -10, w: 4, h: 4 }, 0xFFFFFFFF);
    for i in 0..16 { assert(test_fb[i] == 0); }
    let zero_f: f32 = 0.0;
    let nan_v: f32 = zero_f / zero_f;
    assert(gfork_gfx::f_clamp(nan_v, 0.25, 1.0) == 0.25);

    // 1. Deterministic BLAKE3 Physics Replay Parity
    var s1 = sim::ForkySim {};
    var s2 = sim::ForkySim {};
    sim::sim_init(s1, 7077, 1, 1, 5);
    sim::sim_init(s2, 7077, 1, 1, 5);
    for _ in 0..360 {
        let i1 = sim::demo_input(s1);
        let i2 = sim::demo_input(s2);
        sim::sim_step(s1, i1);
        sim::sim_step(s2, i2);
    }
    let d1 = sim::sim_digest(s1);
    let d2 = sim::sim_digest(s2);
    assert(d1 == d2);
    assert(s1.forks_fired >= 4);
    assert(s1.forks_stuck >= 1);
    assert(s1.honks_cast >= 1);
    print("GATE_DET_SIM: ok=true digest=", d1, " forks_fired=", s1.forks_fired,
          " forks_stuck=", s1.forks_stuck, " honks=", s1.honks_cast);

    // 2. Double-Wing Flutter Jump Apex Proof
    var sj = sim::ForkySim {};
    sim::sim_init(sj, 101, 0, 1, 1);
    let y0 = sj.py;
    for t in 0..160 {
        var inp = sim::PlayerInput {};
        if t == 5 || t == 32 { inp.jump = true; }
        sim::sim_step(sj, inp);
    }
    let jump_gain = sj.max_y - y0;
    assert(jump_gain >= 2.2);
    print("GATE_WING_FLAP_JUMP: ok=true gain_m=", jump_gain);

    // 3. Live 3-Pass GPU Render + Spectral Aliasing Gate (I12) + Anime Color Vibrancy Audit
    let ctx, ok_gpu = gfork_gfx::open_vulkan_or_best();
    defer gpu::close(ctx);
    assert(ok_gpu);

    let b_sky   = gpu_bundle(render_gpu::k_bake_shinkai_sky);
    let b_scene = gpu_bundle(render_gpu::k_render_forky_scene);
    let b_post  = gpu_bundle(render_gpu::k_post_anime);
    let k_sky,   ok0 = gpu::load_bundle(ctx, b_sky,   "k_bake_shinkai_sky");   defer gpu::unload(k_sky);
    let k_scene, ok1 = gpu::load_bundle(ctx, b_scene, "k_render_forky_scene"); defer gpu::unload(k_scene);
    let k_post,  ok2 = gpu::load_bundle(ctx, b_post,  "k_post_anime");         defer gpu::unload(k_post);
    if !ok0 || !ok1 || !ok2 {
        print("LOAD_FAIL ok0=", ok0, " ok1=", ok1, " ok2=", ok2,
              " blen=", b_sky.len, "/", b_scene.len, "/", b_post.len,
              " vk_err=", gpu::last_error_for(gpu::Backend.Vulkan)[..]);
    }
    assert(ok0 && ok1 && ok2);

    let w: i64 = 960;
    let h: i64 = 540;
    let d_sky,   a0 = gpu::alloc<u32>(ctx, render_gpu::SKY_W * render_gpu::SKY_H); defer gpu::free<u32>(d_sky);
    let d_scene, a1 = gpu::alloc<f32>(ctx, render_gpu::SCENE_F_LEN);              defer gpu::free<f32>(d_scene);
    let d_col,   a2 = gpu::alloc<u32>(ctx, w * h);                                defer gpu::free<u32>(d_col);
    let d_gbuf,  a3 = gpu::alloc<u32>(ctx, w * h);                                defer gpu::free<u32>(d_gbuf);
    let d_fb,    a4 = gpu::alloc<u32>(ctx, w * h);                                defer gpu::free<u32>(d_fb);
    assert(a0 && a1 && a2 && a3 && a4);

    let sky_ms = render_gpu::bake_sky_once(ctx, k_sky, d_sky);
    var scene_f: f32[>..] = []; scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var fb1: u32[>..] = []; fb1.resize(w * h, 0);
    var fb2: u32[>..] = []; fb2.resize(w * h, 0);

    var max_alias_db: f64 = -99.0;
    var tot_ms: f64 = 0.0;
    var n_eval: i64 = 0;

    for sc in 1..4 {
        var st = sim::ForkySim {};
        sim::sim_init(st, 7077, sc as! i32, 1, 5);
        for _ in 0..48 {
            let inp = sim::demo_input(st);
            sim::sim_step(st, inp);
        }
        let ms = render_gpu::dispatch_forky_frame(
            ctx, k_scene, k_post, d_sky, d_scene, d_col, d_gbuf, d_fb,
            st, w, h, scene_f[..], fb1[..]);
        tot_ms += ms;
        n_eval += 1;

        // Deterministic GPU frame parity check on Scene 1
        if sc == 1 {
            let _ = render_gpu::dispatch_forky_frame(
                ctx, k_scene, k_post, d_sky, d_scene, d_col, d_gbuf, d_fb,
                st, w, h, scene_f[..], fb2[..]);
            var diff_px: i64 = 0;
            for i in 0..(w * h) { if fb1[i] != fb2[i] { diff_px += 1; } }
            assert(diff_px == 0);
        }

        // Audit anime summer chroma vibrancy & I12 Nyquist spectral aliasing directly on BGRA u32[:]!
        var sum_b: f64 = 0.0;
        var sat_px: i64 = 0;
        for i in 0..(w * h) {
            let p = fb1[i];
            let r = (p >> 16) & 255;
            let g = (p >> 8) & 255;
            let b = p & 255;
            sum_b += b;
            let mx = max(r, max(g, b));
            let mn = min(r, min(g, b));
            if mx - mn >= 32 { sat_px += 1; }
        }
        let sat_frac = (sat_px as f64) / (w * h);
        assert(sat_frac >= 0.40); // Saturated celestial anime palette, never muddy/blank!
        assert((sum_b / (w * h)) >= 80.0);

        var rep = gfork_opt::VisualReport {};
        let th = gfork_opt::VisualThresholds {};
        let margin_db = gfork_opt::audit_spectral_aliasing(fb1[..], w, h, 7077, sc, th, rep);
        if rep.alias_ratio_db > max_alias_db { max_alias_db = rep.alias_ratio_db; }
        print("GATE_SCENE_", sc, ": gpu_ms=", ms, " sat_frac=", sat_frac,
              " alias_ratio_db=", rep.alias_ratio_db, " margin_db=", margin_db);
        assert(margin_db >= 0.0 && rep.alias_ratio_db <= th.max_alias_db);
    }

    print("GATE_VISUAL_VOPR_I12: ok=true sky_bake_ms=", sky_ms,
          " avg_gpu_ms=", tot_ms / n_eval, " max_alias_db=", max_alias_db);
    print("FORKY_GOOSE_VERIFY_ALL_PASS");
}
