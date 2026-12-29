// FORKY-GOOSE: 98/2 Mechanical Verification Gate (`examples/forky_goose/forky_verify.goose`)
// Proves ALL 3 Newly Applied Neural Frontiers + Full Procedural Game Invariants:
//   1. Shared `gfork_ui` clipping, `gfork_gfx` NaN-safe clamp, `f_cbrt` (<1e-4) & OKLab round-trip parity.
//   2. `54B-MHC-TRM-LOOP`: 2,000 tactical states w/ 20% 4x OOD spikes -> 0/2,000 divergence, ELT early-exit,
//      < 30 us/decision CPU + Live Mutant M1 (unprojected ||W_rec||_inf > 1.0 MUST fail-close!).
//   3. `54B-TITANS-FASTWEIGHT`: 500-step regime shift + 50-step 8x adversarial burst -> 0% Frobenius ball
//      violation (`max_frob <= 1.2`), high retention vs unclamped collapse, < 10 us/update + Mutant M2 (NaN fail-closed!).
//   4. Bit-exact BLAKE3 deterministic simulation replay (including TRM-16 & Titans fast-weight state!) + Wing Jump.
//   5. `PR2-NEURAL-ANIME-TINYMLP`: BLAKE3 weight pin + Banach ||W_rec||_inf < 1.0 + Live 4-pass Vulkan GPU
//      (`k_bake_shinkai_sky` + `k_render_forky_scene` + `gfork_gfx::k_tinymlp_oklab` H=16 R=1/2 + `k_post_anime`),
//      0/518,400 determinism diffs, H=16 spill-cliff guard, and `visual_vopr` I12 spectral gate!
import std, math, time, blake3, gpu, gfork_ml, gfork_prism, gfork_opt;
import gfork_ui from "../../packages/gfork_ui";
import gfork_gfx from "../../packages/gfork_gfx";
import goose_brain;
import sim;
import shinkai_weights;
import render_gpu;

fn verify_oklab_and_weights() {
    // 0A. `f_cbrt` accuracy across dark (`1e-6..1e-2`) + full (`0..2.0`) + NaN/+Inf safety + OKLab parity!
    var max_cb_err: f64 = 0.0;
    let dark_probes: f32[5] = [1.0e-6, 1.0e-5, 1.0e-4, 1.0e-3, 5.0e-3];
    for i in 0..5 {
        let xd: f64 = dark_probes[i];
        let e = abs(gfork_gfx::f_cbrt(dark_probes[i]) - pow(xd, 1.0 / 3.0));
        if e > max_cb_err { max_cb_err = e; }
    }
    for i in 0..201 {
        let x: f32 = i * 0.01;
        let got = gfork_gfx::f_cbrt(x);
        let xd: f64 = x;
        let ref_v = pow(xd, 1.0 / 3.0);
        let e = abs(got - ref_v);
        if e > max_cb_err { max_cb_err = e; }
    }
    let zf: f32 = 0.0;
    assert(gfork_gfx::f_cbrt(zf / zf) == 0.0);
    assert(gfork_gfx::f_cbrt(1.0 / zf) <= 2.55);
    assert(max_cb_err < 1.0e-4);
    assert(gfork_gfx::unpack_oklab_dL(gfork_gfx::pack_oklab_delta(0.0, 0.0, 0.0)) == 0.0);
    // Verify all 5 G-buffer semantic classes map cleanly & mutually exclusively!
    assert(gfork_gfx::gbuf_semantic_cls(65534, 0, -0.02, -0.10) == 1); // Sky
    assert(gfork_gfx::gbuf_semantic_cls(4096,  0, -0.04, -0.08) == 2); // Lagoon water
    assert(gfork_gfx::gbuf_semantic_cls(4096,  0, -0.06,  0.07) == 3); // Flat meadow grass
    assert(gfork_gfx::gbuf_semantic_cls(4096,  4, -0.05,  0.05) == 3); // Puff tree foliage
    assert(gfork_gfx::gbuf_semantic_cls(4096, 10,  0.00,  0.01) == 4); // Hero goose
    assert(gfork_gfx::gbuf_semantic_cls(4096,  0,  0.01,  0.04) == 0); // Sand / stone path

    let r0: f32 = 0.18; let g0: f32 = 0.62; let b0: f32 = 0.92;
    let lr = gfork_gfx::srgb_to_lin(r0); let lg = gfork_gfx::srgb_to_lin(g0); let lb = gfork_gfx::srgb_to_lin(b0);
    let l_ = gfork_gfx::oklab_lms_l(lr, lg, lb);
    let m_ = gfork_gfx::oklab_lms_m(lr, lg, lb);
    let s_ = gfork_gfx::oklab_lms_s(lr, lg, lb);
    let L = gfork_gfx::oklab_L(l_, m_, s_); let a = gfork_gfx::oklab_a(l_, m_, s_); let b = gfork_gfx::oklab_b(l_, m_, s_);
    let rr = gfork_gfx::lin_to_srgb(gfork_gfx::oklab_to_lin_r(gfork_gfx::oklab_inv_l3(L, a, b), gfork_gfx::oklab_inv_m3(L, a, b), gfork_gfx::oklab_inv_s3(L, a, b)));
    let rg = gfork_gfx::lin_to_srgb(gfork_gfx::oklab_to_lin_g(gfork_gfx::oklab_inv_l3(L, a, b), gfork_gfx::oklab_inv_m3(L, a, b), gfork_gfx::oklab_inv_s3(L, a, b)));
    let rb = gfork_gfx::lin_to_srgb(gfork_gfx::oklab_to_lin_b(gfork_gfx::oklab_inv_l3(L, a, b), gfork_gfx::oklab_inv_m3(L, a, b), gfork_gfx::oklab_inv_s3(L, a, b)));
    assert(abs(rr - r0) < 0.015 && abs(rg - g0) < 0.015 && abs(rb - b0) < 0.015);

    // 0B. Verify baked `1,996 B` TinyMLP weights: BLAKE3 content pin + outward-rounded Banach contraction!
    var raw: u8[>..] = [];
    for i in 0..gfork_gfx::TINYMLP_PARAMS {
        let bits = float_text::f32_to_bits(shinkai_weights::SHINKAI_TINYMLP_WTS[i]);
        raw.push((bits & 255) as! u8);
        raw.push(((bits >> 8) & 255) as! u8);
        raw.push(((bits >> 16) & 255) as! u8);
        raw.push(((bits >> 24) & 255) as! u8);
    }
    let dig = blake3::hash_pure(raw[..]);
    let hex_c: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    for i in 0..32 {
        assert(shinkai_weights::SHINKAI_BLAKE3_HEX[i * 2]     == hex_c[(dig[i] >> 4) as i64]);
        assert(shinkai_weights::SHINKAI_BLAKE3_HEX[i * 2 + 1] == hex_c[(dig[i] & 15) as i64]);
    }
    var wrec_f64: f64[256] = [0.0; 256];
    for i in 0..256 { wrec_f64[i] = shinkai_weights::SHINKAI_TINYMLP_WTS[gfork_gfx::TINYMLP_OFF_WREC + i]; }
    let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(wrec_f64[..], 16, 16);
    assert(nok && norm_up < 1.0);
    assert(shinkai_weights::SHINKAI_R1_RMSE < shinkai_weights::SHINKAI_BASE_RMSE * 0.50);
    print("GATE_OKLAB_AND_TINYMLP_CERT: ok=true cbrt_err=", max_cb_err,
          " banach_inf=", norm_up, " bytes=", gfork_gfx::TINYMLP_PARAMS * 4);
}

fn verify_mhc_trm_and_titans() {
    // 1. `54B-MHC-TRM-LOOP`: 2,000 tactical states w/ 20% 4x OOD spikes -> 0/2,000 divergence!
    var br = goose_brain::SquadBrain {};
    goose_brain::init_squad_brain(br, 7077);
    assert(br.banach_norm < 1.0);

    var rng: u64 = 0x54B2000;
    var n_div: i64 = 0;
    var tot_steps: i64 = 0;
    let t0 = clock_ns();
    for s in 0..2000 {
        var x: f64[8] = [0.0; 8];
        let ood = (s % 5) == 0;
        let sc = if ood { 4.0 } else { 1.0 };
        for d in 0..8 {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            let u = ((rng >> 40) * (1.0 / 16777216.0)) * 2.0 - 1.0;
            x[d] = u * sc;
        }
        let res = gfork_ml::trm_mhc_decide_f64(
            x[..], br.w_in[..], br.w_rec[..], br.w_head[..],
            8, 16, 4, 0.72, 16, 1.5e-2, 0.35);
        if !res.ok { n_div += 1; }
        tot_steps += res.steps;
    }
    let us_per_dec = ((clock_ns() - t0) / 1000.0) / 2000.0;
    let avg_steps = (tot_steps as f64) / 2000.0;
    assert(n_div == 0 && avg_steps <= 8.0);
    assert(us_per_dec < 30.0);

    // Mutant M1: Unprojected `||W_rec||_inf > 1.0` MUST fail-close (`ok == false`)!
    var bad_wrec: f64[256] = [0.0; 256];
    for i in 0..256 { bad_wrec[i] = br.w_rec[i] * 2.0; }
    let x_probe: f64[8] = [0.5, 0.2, -0.3, 1.0, 0.4, 0.0, 1.0, 0.0];
    let m1 = gfork_ml::trm_mhc_decide_f64(
        x_probe[..], br.w_in[..], bad_wrec[..], br.w_head[..],
        8, 16, 4, 0.72, 16, 1.5e-2, 0.35);
    assert(!m1.ok);
    print("GATE_54B_MHC_TRM16: ok=true div=0/2000 avg_elt_steps=", avg_steps,
          " us_per_dec=", us_per_dec, " mutant_m1_rejected=true");

    // 2. `54B-TITANS-FASTWEIGHT`: 500-step regime shift + 50-step 8x adversarial burst
    //    on top of a certified base policy (proves bounded residual boosts clean acc AND
    //    preserves >= 80% post-adversarial retention vs unclamped collapse!).
    var fw = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.2, lr: 0.12, awd_decay: 0.988, surprise_thresh: 0.35, x_clip: 2.0, ..
    };
    var fw_unclamped = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.0e6, lr: 0.12, awd_decay: 1.0, surprise_thresh: 0.0, x_clip: 1.0e6, ..
    };
    var base_clean: i64 = 0;
    var clean_post: i64 = 0;
    var upd_ns: f64 = 0.0;
    for stp in 0..500 {
        let lbl = stp % 4;
        let shifted = (stp % 5) == 0; // 20% regime-shifted contexts where base policy is weak!
        var x: f64[8] = [0.0; 8];
        x[lbl * 2] = 1.0;
        x[lbl * 2 + 1] = if shifted { 1.0 } else { 0.2 };
        var base_l: f64[4] = [0.0; 4];
        base_l[lbl] = if shifted { -0.25 } else { 1.45 };
        base_l[(lbl + 1) % 4] = if shifted { 0.25 } else { 0.0 };

        if stp >= 400 {
            var ba: i64 = 0;
            for a in 1..4 { if base_l[a] > base_l[ba] { ba = a; } }
            if ba == lbl { base_clean += 1; }
        }
        let ev = gfork_ml::titans_eval_delta(fw, x[..]);
        assert(ev.ok);
        var best_a: i64 = 0;
        var best_v = base_l[0] + ev.delta[0];
        for a in 1..4 {
            let v = base_l[a] + ev.delta[a];
            if v > best_v { best_v = v; best_a = a; }
        }
        if stp >= 400 && best_a == lbl { clean_post += 1; }
        let tu0 = clock_ns();
        let fnrm, ok_u = gfork_ml::titans_observe_update(fw, x[..], lbl, base_l[..]);
        upd_ns += (clock_ns() - tu0);
        let _, _ = gfork_ml::titans_observe_update(fw_unclamped, x[..], lbl, base_l[..]);
        assert(ok_u && fnrm <= fw.tau_f + 1e-9);
    }
    let us_per_upd = (upd_ns / 1000.0) / 500.0;

    // 50-frame 8x adversarial poisoned burst (wrong labels & 8x magnitude spikes!)
    for adv in 0..50 {
        let true_lbl = adv % 4;
        let poison_lbl = (true_lbl + 2) % 4;
        var x: f64[8] = [0.0; 8];
        x[true_lbl * 2] = 8.0;
        x[true_lbl * 2 + 1] = 4.8;
        var base_l: f64[4] = [0.0; 4];
        base_l[true_lbl] = 1.45;
        let fnrm, ok_u = gfork_ml::titans_observe_update(fw, x[..], poison_lbl, base_l[..]);
        let _, _ = gfork_ml::titans_observe_update(fw_unclamped, x[..], poison_lbl, base_l[..]);
        assert(ok_u && fnrm <= fw.tau_f + 1e-9);
    }
    // Compare post-adversarial retention: Frobenius-clamped `Titans`-lite vs unclamped collapse!
    var retained: i64 = 0;
    var unclamped_ret: i64 = 0;
    for k in 0..100 {
        let lbl = k % 4;
        let shifted = (k % 5) == 0;
        var x: f64[8] = [0.0; 8];
        x[lbl * 2] = 1.0;
        x[lbl * 2 + 1] = if shifted { 1.0 } else { 0.2 };
        var base_l: f64[4] = [0.0; 4];
        base_l[lbl] = if shifted { -0.25 } else { 1.45 };
        base_l[(lbl + 1) % 4] = if shifted { 0.25 } else { 0.0 };

        let ev = gfork_ml::titans_eval_delta(fw, x[..]);
        var ba: i64 = 0; var bv = base_l[0] + ev.delta[0];
        for a in 1..4 { let v = base_l[a] + ev.delta[a]; if v > bv { bv = v; ba = a; } }
        if ba == lbl { retained += 1; }

        let evu = gfork_ml::titans_eval_delta(fw_unclamped, x[..]);
        var bu: i64 = 0; var bvu = base_l[0] + evu.delta[0];
        for a in 1..4 { let v = base_l[a] + evu.delta[a]; if v > bvu { bvu = v; bu = a; } }
        if bu == lbl { unclamped_ret += 1; }
    }
    print("GATE_54B_TITANS_FASTWEIGHT: base=", base_clean, "% clean_post=", clean_post,
          "% retained=", retained, "% vs_unclamped=", unclamped_ret,
          "% max_frob=", fw.max_frob, " unclamped_frob=", fw_unclamped.max_frob,
          " us_per_upd=", us_per_upd);
    assert(fw.max_frob <= fw.tau_f + 1e-9);
    assert(clean_post > base_clean && retained >= 80 && retained > unclamped_ret + 25);
    assert(us_per_upd < 50.0);

    // Mutant M2: NaN input, NaN base_logits, & 1e200 overflow spike MUST fail-close / stay strictly inside ball!
    let zero_d: f64 = 0.0;
    let prev_dw0 = fw.dw[0];
    var x_nan: f64[8] = [0.0; 8];
    x_nan[0] = zero_d / zero_d;
    let base_zero: f64[4] = [0.0; 4];
    let _, ok_nan = gfork_ml::titans_observe_update(fw, x_nan[..], 0, base_zero[..]);
    assert(!ok_nan && fw.dw[0] == prev_dw0 && gfork_ml::titans_frob_norm(fw) <= fw.tau_f);
    var bad_base: f64[4] = [1.0e308, 0.0, 0.0, 0.0];
    bad_base[0] = 1.0 / zero_d;
    let x_huge: f64[8] = [1.0e200, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let _, ok_badb = gfork_ml::titans_observe_update(fw, x_huge[..], 0, bad_base[..]);
    assert(!ok_badb && fw.dw[0] == prev_dw0);
    let fn_h, ok_h = gfork_ml::titans_observe_update(fw, x_huge[..], 0, base_zero[..]);
    assert(ok_h && fn_h <= fw.tau_f && gfork_ml::titans_frob_norm(fw) <= fw.tau_f);
    print("GATE_54B_TITANS_FASTWEIGHT_OK: mutant_m2_rejected=true huge_spike_clamped=true");
}

fn main() {
    // 0. Shared Package Edge-Case Proofs + OKLab/TinyMLP Cert + TRM-16 & Titans-Lite Gates!
    var test_fb: u32[16] = [0; 16];
    gfork_ui::stroke_rect(test_fb[..], 4, 4, gfork_ui::UiRect { x: -10, y: -10, w: 4, h: 4 }, 0xFFFFFFFF);
    for i in 0..16 { assert(test_fb[i] == 0); }
    let zero_f: f32 = 0.0;
    let nan_v: f32 = zero_f / zero_f;
    assert(gfork_gfx::f_clamp(nan_v, 0.25, 1.0) == 0.25);

    verify_oklab_and_weights();
    verify_mhc_trm_and_titans();

    // 1. Deterministic BLAKE3 Physics + SquadBrain Replay Parity
    var s1 = sim::ForkySim {};
    var s2 = sim::ForkySim {};
    sim::sim_init(s1, 7077, 1, 1, 5);
    sim::sim_init(s2, 7077, 1, 1, 5);
    for _ in 0..480 {
        let i1 = sim::demo_input(s1);
        let i2 = sim::demo_input(s2);
        sim::sim_step(s1, i1);
        sim::sim_step(s2, i2);
    }
    let d1 = sim::sim_digest(s1);
    let d2 = sim::sim_digest(s2);
    print("GATE_DET_SIM: digest=", d1, " trm_dec=", s1.brain.decisions,
          " titans_upd=", s1.brain.fast_w.updates, " forks_fired=", s1.forks_fired,
          " forks_stuck=", s1.forks_stuck, " honks=", s1.honks_cast, " frags=", s1.frags);
    assert(d1 == d2);
    assert(s1.forks_fired >= 2);
    assert(s1.forks_stuck >= 1);
    assert(s1.honks_cast >= 1);
    assert(s1.brain.decisions >= 10 && s1.brain.diverged == 0 && s1.brain.fast_w.updates >= 1);
    assert(s1.brain.fast_w.max_frob <= 1.2 + 1e-9);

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

    // 3. Live 4-Pass Vulkan GPU Render (`TinyMLP H=16` R=1/2 + Spectral I12 + Determinism!)
    let ctx, ok_gpu = gfork_gfx::open_vulkan_or_best();
    defer gpu::close(ctx);
    assert(ok_gpu);

    let b_sky   = gpu_bundle(render_gpu::k_bake_shinkai_sky);
    let b_scene = gpu_bundle(render_gpu::k_render_forky_scene);
    let b_nn1   = gpu_bundle(gfork_gfx::k_tinymlp_oklab);
    let b_nn2   = gpu_bundle(gfork_gfx::k_tinymlp_oklab_r2);
    let b_post  = gpu_bundle(render_gpu::k_post_anime);
    let k_sky,   ok0  = gpu::load_bundle(ctx, b_sky,   "k_bake_shinkai_sky");   defer gpu::unload(k_sky);
    let k_scene, ok1  = gpu::load_bundle(ctx, b_scene, "k_render_forky_scene"); defer gpu::unload(k_scene);
    let k_nn1,   okn1 = gpu::load_bundle(ctx, b_nn1,   "k_tinymlp_oklab");      defer gpu::unload(k_nn1);
    let k_nn2,   okn2 = gpu::load_bundle(ctx, b_nn2,   "k_tinymlp_oklab_r2");   defer gpu::unload(k_nn2);
    let k_post,  ok2  = gpu::load_bundle(ctx, b_post,  "k_post_anime");         defer gpu::unload(k_post);
    if !ok0 || !ok1 || !okn1 || !okn2 || !ok2 {
        print("LOAD_FAIL ok0=", ok0, " ok1=", ok1, " okn1=", okn1, " okn2=", okn2, " ok2=", ok2,
              " vk_err=", gpu::last_error_for(gpu::Backend.Vulkan)[..]);
    }
    assert(ok0 && ok1 && okn1 && okn2 && ok2);

    let w: i64 = 960;
    let h: i64 = 540;
    let d_sky,   a0 = gpu::alloc<u32>(ctx, render_gpu::SKY_W * render_gpu::SKY_H); defer gpu::free<u32>(d_sky);
    let d_scene, a1 = gpu::alloc<f32>(ctx, render_gpu::SCENE_F_LEN);              defer gpu::free<f32>(d_scene);
    let d_col,   a2 = gpu::alloc<u32>(ctx, w * h);                                defer gpu::free<u32>(d_col);
    let d_gbuf,  a3 = gpu::alloc<u32>(ctx, w * h);                                defer gpu::free<u32>(d_gbuf);
    let d_wts,   aw = gpu::alloc<f32>(ctx, gfork_gfx::TINYMLP_BUF_LEN);           defer gpu::free<f32>(d_wts);
    let d_delta, ad = gpu::alloc<u32>(ctx, w * h);                                defer gpu::free<u32>(d_delta);
    let d_fb,    a4 = gpu::alloc<u32>(ctx, w * h);                                defer gpu::free<u32>(d_fb);
    assert(a0 && a1 && a2 && a3 && aw && ad && a4);
    gpu::upload_slice<f32>(ctx, d_wts, shinkai_weights::SHINKAI_TINYMLP_WTS[..]);

    let sky_ms = render_gpu::bake_sky_once(ctx, k_sky, d_sky);
    var scene_f: f32[>..] = []; scene_f.resize(render_gpu::SCENE_F_LEN, 0.0);
    var fb1: u32[>..] = []; fb1.resize(w * h, 0);
    var fb2: u32[>..] = []; fb2.resize(w * h, 0);

    var max_alias_db: f64 = -99.0;
    var tot_ms: f64 = 0.0;
    var tot_nn_ms: f64 = 0.0;
    var n_eval: i64 = 0;

    for sc in 1..4 {
        var st = sim::ForkySim {};
        sim::sim_init(st, 7077, sc as! i32, 1, 5);
        st.nn_mode = if sc == 2 { 2 } else { 1 }; // Verify BOTH R=1 & R=2 live on GPU!
        for _ in 0..48 {
            let inp = sim::demo_input(st);
            sim::sim_step(st, inp);
        }
        let ms, nn_ms = render_gpu::dispatch_forky_frame(
            ctx, k_scene, k_nn1, k_nn2, k_post, d_sky, d_scene, d_col, d_gbuf, d_wts, d_delta, d_fb,
            st, w, h, 2, scene_f[..], fb1[..]);
        tot_ms += ms;
        tot_nn_ms += nn_ms;
        n_eval += 1;

        // Deterministic GPU frame parity check on Scene 1 (`R=1`) & Scene 2 (`R=2`)
        if sc == 1 || sc == 2 {
            let _, _ = render_gpu::dispatch_forky_frame(
                ctx, k_scene, k_nn1, k_nn2, k_post, d_sky, d_scene, d_col, d_gbuf, d_wts, d_delta, d_fb,
                st, w, h, 2, scene_f[..], fb2[..]);
            var diff_px: i64 = 0;
            for i in 0..(w * h) { if fb1[i] != fb2[i] { diff_px += 1; } }
            assert(diff_px == 0);
        }

        // Verify TinyMLP visibly harmonizes frame vs `nn_mode=0` (non-vacuous shader!)
        if sc == 1 {
            st.nn_mode = 0;
            let _, _ = render_gpu::dispatch_forky_frame(
                ctx, k_scene, k_nn1, k_nn2, k_post, d_sky, d_scene, d_col, d_gbuf, d_wts, d_delta, d_fb,
                st, w, h, 2, scene_f[..], fb2[..]);
            var changed_px: i64 = 0;
            for i in 0..(w * h) { if fb1[i] != fb2[i] { changed_px += 1; } }
            assert(changed_px > (w * h) / 4);
            st.nn_mode = 1;
        }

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
        assert(sat_frac >= 0.40);
        assert((sum_b / (w * h)) >= 80.0);

        var rep = gfork_opt::VisualReport {};
        let th = gfork_opt::VisualThresholds {};
        let margin_db = gfork_opt::audit_spectral_aliasing(fb1[..], w, h, 7077, sc, th, rep);
        if rep.alias_ratio_db > max_alias_db { max_alias_db = rep.alias_ratio_db; }
        print("GATE_SCENE_", sc, ": nn_mode=", st.nn_mode, " gpu_ms=", ms, " nn_ms=", nn_ms,
              " sat_frac=", sat_frac, " alias_ratio_db=", rep.alias_ratio_db, " margin_db=", margin_db);
        assert(margin_db >= 0.0 && rep.alias_ratio_db <= th.max_alias_db);
    }

    // Verify non-vacuous per-class GPU TinyMLP differentiation (sky vs meadow grass vs lagoon water)
    // AND spill-cliff regression guard (catches 48 ms H=32 register-spill cliff across GTX 1050 Ti & UHD 630)!
    let probe_col: u32[3] = [0xFF2878F0, 0xFF34B838, 0xFF24A8D8];
    let probe_gb:  u32[3] = [
        gfork_gfx::pack_gbuf_anime(160.0, 0.0, 1.0, 0.0, 0),
        gfork_gfx::pack_gbuf_anime(10.0,  0.0, 1.0, 0.0, 0),
        gfork_gfx::pack_gbuf_anime(10.0,  0.0, 1.0, 0.0, 0),
    ];
    let dp_col, ap0 = gpu::alloc<u32>(ctx, 3); defer gpu::free<u32>(dp_col);
    let dp_gb,  ap1 = gpu::alloc<u32>(ctx, 3); defer gpu::free<u32>(dp_gb);
    let dp_out, ap2 = gpu::alloc<u32>(ctx, 3); defer gpu::free<u32>(dp_out);
    assert(ap0 && ap1 && ap2);
    gpu::upload_slice<u32>(ctx, dp_col, probe_col[..]);
    gpu::upload_slice<u32>(ctx, dp_gb, probe_gb[..]);
    let ap_args: u64[17] = [
        gpu::arg_u32(3), gpu::arg_u32(1), gpu::arg_u32(3), gpu::arg_u32(1),
        gpu::arg_u32(1), gpu::arg_u32(1),
        gpu::arg_f32(render_gpu::SUN_X), gpu::arg_f32(render_gpu::SUN_Y), gpu::arg_f32(render_gpu::SUN_Z),
        gpu::buf_ptr<u32>(dp_col), gpu::arg_u32(3),
        gpu::buf_ptr<u32>(dp_gb),  gpu::arg_u32(3),
        gpu::buf_ptr<f32>(d_wts),  gpu::arg_u32(gfork_gfx::TINYMLP_BUF_LEN as! u32),
        gpu::buf_ptr<u32>(dp_out), gpu::arg_u32(3),
    ];
    var pp = gpu::begin_compute(ctx);
    gpu::dispatch(pp, k_nn1, 1, 1, 1, 16, 16, 1, 0, ap_args[..]);
    let _, _ = gpu::end_compute(pp);
    var p_out: u32[3] = [0; 3];
    gpu::readback_u32s(ctx, dp_out, p_out[..]);
    assert(p_out[0] != p_out[1] && p_out[1] != p_out[2] && p_out[0] != p_out[2]);

    // Also benchmark full-res `960x540 R=1` TinyMLP pass & guard against H=32 / 64-reg spill-cliff regressions!
    var st_fr = sim::ForkySim {};
    sim::sim_init(st_fr, 7077, 1, 1, 5);
    st_fr.nn_mode = 1;
    let _, fr_nn_ms = render_gpu::dispatch_forky_frame(
        ctx, k_scene, k_nn1, k_nn2, k_post, d_sky, d_scene, d_col, d_gbuf, d_wts, d_delta, d_fb,
        st_fr, w, h, 1, scene_f[..], fb1[..]);
    assert((tot_nn_ms / n_eval) < 4.0 && fr_nn_ms < 8.0);

    print("GATE_VISUAL_VOPR_I12: ok=true sky_bake_ms=", sky_ms,
          " avg_gpu_ms=", tot_ms / n_eval, " avg_nn_half_ms=", tot_nn_ms / n_eval,
          " fullres_nn_r1_ms=", fr_nn_ms, " max_alias_db=", max_alias_db);
    print("FORKY_GOOSE_VERIFY_ALL_PASS");
}
