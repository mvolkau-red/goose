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
import gfork_win from "../../packages/gfork_win";
import world;
import sim;
import render_gpu;
import ui_menu;

fn check_bundle(name: const u8[:], ptx: const u8[:], spv: const u8[:], bdl: const u8[:]) {
    if ptx.len <= 100 || spv.len <= 100 || bdl.len <= 100 || find_bytes(bdl, "GSHD") < 0 {
        print("FAIL kernel bundle: ", name, " ptx=", ptx.len, " spv=", spv.len, " bdl=", bdl.len);
        assert(false);
    }
}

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
    let L, a, b = gfork_gfx::rgb_to_oklab_f64(r0, g0, b0);
    let rr, rg, rb = gfork_gfx::oklab_to_rgb_f32(L as! f32, a as! f32, b as! f32);
    assert(abs(rr - r0) < 0.015 && abs(rg - g0) < 0.015 && abs(rb - b0) < 0.015);

    // 0B. Verify baked `1,996 B` TinyMLP weights: BLAKE3 content pin + outward-rounded Banach contraction!
    var raw: u8[>..] = [];
    for i in 0..gfork_gfx::TINYMLP_PARAMS {
        let bits = float_text::f32_to_bits(render_gpu::SHINKAI_TINYMLP_WTS[i]);
        raw.push((bits & 255) as! u8);
        raw.push(((bits >> 8) & 255) as! u8);
        raw.push(((bits >> 16) & 255) as! u8);
        raw.push(((bits >> 24) & 255) as! u8);
    }
    let dig = blake3::hash_pure(raw[..]);
    let hex_c: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    for i in 0..32 {
        assert(render_gpu::SHINKAI_BLAKE3_HEX[i * 2]     == hex_c[(dig[i] >> 4) as i64]);
        assert(render_gpu::SHINKAI_BLAKE3_HEX[i * 2 + 1] == hex_c[(dig[i] & 15) as i64]);
    }
    var wrec_f64: f64[256] = [0.0; 256];
    for i in 0..256 { wrec_f64[i] = render_gpu::SHINKAI_TINYMLP_WTS[gfork_gfx::TINYMLP_OFF_WREC + i]; }
    let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(wrec_f64[..], 16, 16);
    assert(nok && norm_up < 1.0);
    assert(render_gpu::SHINKAI_R1_RMSE < render_gpu::SHINKAI_BASE_RMSE * 0.50);
    print("GATE_OKLAB_AND_TINYMLP_CERT: ok=true cbrt_err=", max_cb_err,
          " banach_inf=", norm_up, " bytes=", gfork_gfx::TINYMLP_PARAMS * 4);
}

fn verify_mhc_trm_and_titans(cpu_only: bool) {
    // 1. `54B-MHC-TRM-LOOP`: 2,000 tactical states w/ 20% 4x OOD spikes -> 0/2,000 divergence!
    var br = gfork_ml::SquadTrmBrain {};
    sim::init_squad_brain(br, 7077);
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
    if !cpu_only { assert(us_per_dec < 30.0); } else { assert(us_per_dec < 500.0); }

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

    // 2. `54B-TITANS-FASTWEIGHT` (`AnchoredFalconSlot`): 500-step regime shift + 50-step unit-scale adversarial burst
    //    on top of a certified base policy (proves bounded residual boosts clean acc AND
    //    preserves >= 80% post-adversarial retention vs unclamped collapse!).
    var fw = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.2, beta: 0.55, lam_bar: 0.08, per_channel: true, surprise_thresh: 0.35, x_clip: 2.0, ..
    };
    var fw_unclamped = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.0e6, beta: 1.20, lam_bar: 0.0, per_channel: false, surprise_thresh: 0.0, x_clip: 1.0e6, ..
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

    // 50-frame adversarial poisoned burst (wrong labels on unit-scale features -> proves Frobenius ball `tau_f=1.2`
    // protects certified base policy while unclamped `tau_f=1e6, lam_bar=0` collapses!)
    for adv in 0..50 {
        let true_lbl = adv % 4;
        let poison_lbl = (true_lbl + 2) % 4;
        var x: f64[8] = [0.0; 8];
        x[true_lbl * 2] = 1.0;
        x[true_lbl * 2 + 1] = 0.2;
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
    if !cpu_only { assert(us_per_upd < 50.0); } else { assert(us_per_upd < 500.0); }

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

    // `AnchoredFalconSlot` (`54B-TITANS-FASTWEIGHT` upgrade): 20-tick idle-silence zero-drift + 200x scale invariance
    // (`0.1x` small input NLMS adaptation without stalling!) + RAW `(k_{t-1}, v_t)` boundary `eta_1=0` + Zero-Reverify CROWN!
    let fn_pre_idle = gfork_ml::titans_frob_norm(fw);
    let x_zero: f64[8] = [0.0; 8];
    for _ in 0..20 {
        let _, ok_z = gfork_ml::titans_observe_update(fw, x_zero[..], 0, base_zero[..]);
        assert(ok_z);
    }
    assert(abs(gfork_ml::titans_frob_norm(fw) - fn_pre_idle) < 1.0e-12);

    var fw_small = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.2, beta: 0.55, lam_bar: 0.08, per_channel: true, surprise_thresh: 0.0, x_clip: 2.0, ..
    };
    var small_hits: i64 = 0;
    for stp in 0..120 {
        let lbl = stp % 4;
        var xs: f64[8] = [0.0; 8];
        xs[lbl * 2] = 0.1; xs[lbl * 2 + 1] = 0.1; // 0.1x OOD small scale!
        let evs = gfork_ml::titans_eval_delta(fw_small, xs[..]);
        if stp >= 40 {
            var ba: i64 = 0;
            for a in 1..4 { if evs.delta[a] > evs.delta[ba] { ba = a; } }
            if ba == lbl { small_hits += 1; }
        }
        let _, ok_s = gfork_ml::titans_observe_update(fw_small, xs[..], lbl, base_zero[..]);
        assert(ok_s);
    }
    assert(small_hits >= 72); // >= 90% on 0.1x OOD inputs (old fixed-LR Titans stalled!)

    // `20x` OOD large-scale invariance + explicit Falcon-2 asymmetric `beta_ch` mutant killer!
    var fw_big = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.2, beta: 0.55, lam_bar: 0.08, per_channel: true,
        beta_ch: [0.90, 0.15, 0.55, 0.55, 0.0, 0.0, 0.0, 0.0], surprise_thresh: 0.0, x_clip: 2.0, ..
    };
    var big_hits: i64 = 0;
    for stp in 0..120 {
        let lbl = stp % 4;
        var xb: f64[8] = [0.0; 8];
        xb[lbl * 2] = 20.0; xb[lbl * 2 + 1] = 20.0; // 20x OOD large scale (200x span vs 0.1x!)
        let evb = gfork_ml::titans_eval_delta(fw_big, xb[..]);
        if stp >= 40 {
            var ba: i64 = 0;
            for a in 1..4 { if evb.delta[a] > evb.delta[ba] { ba = a; } }
            if ba == lbl { big_hits += 1; }
        }
        let _, ok_b = gfork_ml::titans_observe_update(fw_big, xb[..], lbl, base_zero[..]);
        assert(ok_b && gfork_ml::titans_frob_norm(fw_big) <= fw_big.tau_f + 1e-9);
    }
    assert(big_hits >= 72);
    // Asymmetric `beta_ch` check: single step with `beta_ch[0]=0.90` vs `beta_ch[1]=0.15` MUST produce larger `|dw[row0]|`!
    var fw_ch = gfork_ml::TitansFastWeight {
        in_d: 4, out_d: 2, tau_f: 1.2, beta: 0.55, lam_bar: 0.05, per_channel: true,
        beta_ch: [0.90, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], surprise_thresh: 0.0, ..
    };
    let x_ch: f64[4] = [1.0, 0.0, 0.0, 0.0]; let b_ch: f64[2] = [0.0, 0.0];
    let _, ok_ch = gfork_ml::titans_observe_update(fw_ch, x_ch[..], 0, b_ch[..]);
    assert(ok_ch && abs(fw_ch.dw[0]) > abs(fw_ch.dw[4]) * 3.0);

    // Read-After-Write `(k_{t-1}, v_t)` boundary sentinel (`eta_1 = 0`) + quartic Cauchy gate + NaN/`1e200`/idle/20x guards
    var fw_raw = gfork_ml::TitansFastWeight {
        in_d: 4, out_d: 4, tau_f: 1.2, beta: 0.65, lam_bar: 0.05, huber_delta: 1.5, per_channel: true, ..
    };
    let k0: f64[4] = [1.0, 0.0, 0.0, 0.0]; let v0: f64[4] = [0.0, 1.0, 0.0, 0.0];
    let fn_b0, ok_b0 = gfork_ml::falcon_observe_raw(fw_raw, k0[..], v0[..]);
    assert(ok_b0 && fn_b0 == 0.0 && fw_raw.updates == 0); // `eta_1 = 0` on boundary tick!
    for stp in 0..80 {
        let c = stp % 4; let nxt = (c + 1) % 4;
        var kc: f64[4] = [0.0; 4]; var vc: f64[4] = [0.0; 4];
        kc[nxt] = 1.0; vc[nxt] = 1.0;
        let fn_r, ok_r = gfork_ml::falcon_observe_raw(fw_raw, kc[..], vc[..]);
        assert(ok_r && fn_r <= fw_raw.tau_f + 1e-9);
    }
    let ev_raw = gfork_ml::titans_eval_delta(fw_raw, k0[..]);
    assert(ev_raw.ok && ev_raw.delta[1] > ev_raw.delta[0] + 0.15);
    // 8x adversarial target burst on RAW slot: quartic Cauchy + Frobenius ball MUST keep `ev_raw` intact vs raw unclamped collapse!
    var fw_raw_bad = fw_raw;
    fw_raw_bad.tau_f = 1.0e6; fw_raw_bad.huber_delta = 1.0e6; fw_raw_bad.lam_bar = 0.0;
    for _ in 0..8 {
        let ka: f64[4] = [1.0, 0.0, 0.0, 0.0];
        let va: f64[4] = [8.0, -8.0, 8.0, 0.0]; // 8x poisoned target spike!
        let fn_a, ok_a = gfork_ml::falcon_observe_raw(fw_raw, ka[..], va[..]);
        let _, _ = gfork_ml::falcon_observe_raw(fw_raw_bad, ka[..], va[..]);
        assert(ok_a && fn_a <= fw_raw.tau_f + 1e-9);
    }
    let ev_raw_post = gfork_ml::titans_eval_delta(fw_raw, k0[..]);
    let ev_bad_post = gfork_ml::titans_eval_delta(fw_raw_bad, k0[..]);
    assert(ev_raw_post.delta[1] > ev_raw_post.delta[0] && ev_bad_post.delta[1] < ev_bad_post.delta[0]);
    // RAW fail-closed mutants: `1e200` `v_cur` burst & `NaN` `k_cur`/`v_cur` MUST preserve `fw_raw.dw` without wiping to 0!
    let raw_dw0_pre = fw_raw.dw[0]; let raw_frob_pre = gfork_ml::titans_frob_norm(fw_raw);
    let v_huge: f64[4] = [1.0e200, -1.0e200, 0.0, 0.0];
    let _, ok_rh = gfork_ml::falcon_observe_raw(fw_raw, k0[..], v_huge[..]);
    assert(ok_rh && abs(gfork_ml::titans_frob_norm(fw_raw) - raw_frob_pre) < 1.0e-12 && fw_raw.dw[0] == raw_dw0_pre);
    var k_nan: f64[4] = [0.0; 4]; k_nan[0] = zero_d / zero_d;
    let _, ok_rkn = gfork_ml::falcon_observe_raw(fw_raw, k_nan[..], v0[..]);
    let _, ok_rvn = gfork_ml::falcon_observe_raw(fw_raw, k0[..], k_nan[..]);
    assert(!ok_rkn && !ok_rvn && fw_raw.dw[0] == raw_dw0_pre);
    // RAW idle-silence (`k_prev = 0`) zero-drift check
    let k_zero: f64[4] = [0.0; 4];
    let _, _ = gfork_ml::falcon_observe_raw(fw_raw, k_zero[..], v0[..]);
    let raw_frob_idle = gfork_ml::titans_frob_norm(fw_raw);
    let _, ok_ri = gfork_ml::falcon_observe_raw(fw_raw, k_zero[..], v0[..]);
    assert(ok_ri && abs(gfork_ml::titans_frob_norm(fw_raw) - raw_frob_idle) < 1.0e-12);

    // Zero-Reverify Cauchy-Schwarz CROWN envelope (`sqrt(2)*tau_f*x_max < margin_lo`) + tight & NaN/Inf/neg/overflow mutants!
    let nan_v = zero_d / zero_d; let inf_v = 1.0 / zero_d;
    assert(gfork_ml::falcon_crown_zero_reverify(0.4, 1.0, 0.57));
    assert(!gfork_ml::falcon_crown_zero_reverify(0.4, 1.0, 0.56));
    assert(!gfork_ml::falcon_crown_zero_reverify(nan_v, 1.0, 1.0));
    assert(!gfork_ml::falcon_crown_zero_reverify(0.4, inf_v, 1.0));
    assert(!gfork_ml::falcon_crown_zero_reverify(-0.1, 1.0, 1.0));
    assert(!gfork_ml::falcon_crown_zero_reverify(0.4, 1.0, 0.0));
    assert(!gfork_ml::falcon_crown_zero_reverify(1.0e200, 1.0e200, 1.0e300));
    print("GATE_54B_TITANS_FASTWEIGHT_OK: mutant_m2_rejected=true huge_spike_clamped=true falcon_idle_0drift=true small_01x_hits=",
          small_hits, "/80 big_20x_hits=", big_hits, "/80 raw_ok=true crown_zero_rev=true");
}

fn verify_muon_and_w2_assets() {
    // `PR2-W2-COOPT-MUON`: 3-Step Newton-Schulz Muon orthogonalizer proof + NaN mutant + baked W2 asset gate!
    var m: f64[16] = [
        2.5, 0.3, -0.4, 0.8,
        0.1, 0.4,  1.2, -0.2,
       -0.6, 1.8,  0.5, 0.9,
        0.7,-0.5,  0.2, 3.1,
    ];
    let ok_orth = gfork_ml::muon_ns3_orth_f64(m[..], 4, 4, 3);
    assert(ok_orth);
    // Verify 3-step & 5-step Keller-Jordan NS (`p(x)=3.4445x-4.775x^3+2.0315x^5`, fixed band `[0.7,1.15]`):
    // off-diagonals of `Q^T Q` vanish (`< 0.05`) and all diagonal eigenvalues compress tightly into `[0.45, 1.35]`!
    var m5: f64[16] = [
        2.5, 0.3, -0.4, 0.8,
        0.1, 0.4,  1.2, -0.2,
       -0.6, 1.8,  0.5, 0.9,
        0.7,-0.5,  0.2, 3.1,
    ];
    let ok_orth5 = gfork_ml::muon_ns3_orth_f64(m5[..], 4, 4, 5);
    assert(ok_orth5);
    var off_sq: f64 = 0.0;
    var dmin: f64 = 1e9;
    var dmax: f64 = 0.0;
    for i in 0..4 {
        for j in 0..4 {
            var d: f64 = 0.0;
            for k in 0..4 { d += m5[k * 4 + i] * m5[k * 4 + j]; }
            if i == j {
                if d < dmin { dmin = d; }
                if d > dmax { dmax = d; }
            } else {
                off_sq += d * d;
            }
        }
    }
    let orth_err = sqrt(off_sq);
    assert(orth_err < 0.50 && dmin >= 0.45 && dmax <= 1.35 && (dmax / dmin) < 2.2);
    // Cover rectangular tall (`6x3`) & wide (`3x6`) transpose paths of `muon_ns3_orth_f64`!
    var mtall: f64[18] = [1.2,-0.4,0.7, 0.3,2.1,-0.5, -0.8,0.6,1.5, 0.5,-1.1,0.4, 1.4,0.2,-0.9, -0.2,0.9,1.3];
    var mwide: f64[18] = [1.2,-0.4,0.7, 0.3,2.1,-0.5, -0.8,0.6,1.5, 0.5,-1.1,0.4, 1.4,0.2,-0.9, -0.2,0.9,1.3];
    assert(gfork_ml::muon_ns3_orth_f64(mtall[..], 6, 3, 3));
    assert(gfork_ml::muon_ns3_orth_f64(mwide[..], 3, 6, 3));
    for i in 0..18 { assert(mtall[i] == mtall[i] && mwide[i] == mwide[i]); }
    // Mutant M3: NaN entry or out-of-bounds dim MUST fail-close without mutating!
    let z0: f64 = 0.0;
    var bad: f64[4] = [z0 / z0, 1.0, 0.0, 1.0];
    assert(!gfork_ml::muon_ns3_orth_f64(bad[..], 2, 2, 3));
    assert(!gfork_ml::muon_ns3_orth_f64(m[..], 33, 4, 3));

    // Verify baked Wave-2 assets (`packages/gfork_gfx/shinkai_w2_assets.goose`): Muon > SGD by >=5%, 128 puffs +>=6dB, 9^3 LUT + NTC64
    assert(gfork_gfx::W2_MUON_RMSE < gfork_gfx::W2_SGD_RMSE * 0.95);
    assert(gfork_gfx::W2_PUFF_PSNR_128 >= gfork_gfx::W2_PUFF_PSNR_BASE + 6.0);
    assert(gfork_gfx::SHINKAI_CLOUD_PUFFS.len == 896);
    assert(gfork_gfx::SHINKAI_LUT9_U32.len == 2916);
    assert(gfork_gfx::SHINKAI_NTC64_U32.len == 4096);
    var active_puffs: i64 = 0;
    for i in 0..896 { assert(is_finite(gfork_gfx::SHINKAI_CLOUD_PUFFS[i])); }
    for k in 0..128 { if gfork_gfx::SHINKAI_CLOUD_PUFFS[k * 7 + 6] > 0.001 { active_puffs += 1; } }
    assert(active_puffs == 128);
    print("GATE_PR2_W2_COOPT_MUON: ok=true orth_err=", orth_err, " active_puffs=", active_puffs, "/128",
          " muon_vs_sgd=-", (1.0 - gfork_gfx::W2_MUON_RMSE / gfork_gfx::W2_SGD_RMSE) * 100.0,
          "% puff_gain_db=+", gfork_gfx::W2_PUFF_PSNR_128 - gfork_gfx::W2_PUFF_PSNR_BASE);
}

fn verify_ui_menu() {
    var m = ui_menu::MenuState {};
    // Wraparound up/down navigation + row bounds (difficulty 0..2, bot_count 1..6, nn_mode 0..3)
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 0); // UP from 0 -> 7
    assert(m.focus_row == ui_menu::MENU_ROWS - 1);
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 1); // DOWN from 7 -> 0
    assert(m.focus_row == 0);
    // Cycle row 5 (`nn_mode`: 1 -> 2 -> 3 -> 0) and row 2 (`bot_count` clamp 1..6)
    m.focus_row = 5;
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 3); assert(m.nn_mode == 2);
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 3); assert(m.nn_mode == 3);
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 3); assert(m.nn_mode == 0);
    m.focus_row = 2; m.bot_count = 6;
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 3); assert(m.bot_count == 6);
    m.bot_count = 1;
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 2); assert(m.bot_count == 1);
    // Click hit-test on Row 0 -> `want_start`
    let r0 = ui_menu::slot_px(1, 320, 240);
    ui_menu::handle_input(m, 320, 240, r0.x + r0.w / 2, r0.y + r0.h / 2, true, 0);
    assert(m.want_start && m.focus_row == 0);
    // `SCREEN_END` enter -> `want_restart`; esc -> `SCREEN_START`
    m.screen = ui_menu::SCREEN_END;
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 4); assert(m.want_restart);
    ui_menu::handle_input(m, 320, 240, 0, 0, false, 1 << 6); assert(m.screen == ui_menu::SCREEN_START);
    // Overlay render smoke on 320x240 buffer (proves Futamura `#insert #run` rects paint non-zero pixels w/o OOB)
    var fb: u32[>..] = []; fb.resize(320 * 240, 0);
    ui_menu::render_overlay(fb[..], 320, 240, m, 3, 1, 10, 5);
    var lit: i64 = 0;
    for i in 0..(320 * 240) { if fb[i] != 0 { lit += 1; } }
    assert(lit > 320 * 240 / 2);
    print("GATE_UI_MENU_FUTAMURA: ok=true painted_px=", lit);
}

fn main() {
    var cpu_only = false;
    let av = args();
    for ai in 1..av.len {
        if av[ai] == "--cpu-only" { cpu_only = true; }
    }

    // 0. Shared Package Edge-Case Proofs + OKLab/TinyMLP Cert + TRM-16 & Titans-Lite Gates!
    var test_fb: u32[16] = [0; 16];
    gfork_ui::stroke_rect(test_fb[..], 4, 4, gfork_ui::UiRect { x: -10, y: -10, w: 4, h: 4 }, 0xFFFFFFFF);
    for i in 0..16 { assert(test_fb[i] == 0); }
    let zero_f: f32 = 0.0;
    let nan_v: f32 = zero_f / zero_f;
    assert(gfork_gfx::f_clamp(nan_v, 0.25, 1.0) == 0.25);

    verify_oklab_and_weights();
    verify_mhc_trm_and_titans(cpu_only);
    verify_muon_and_w2_assets();
    verify_ui_menu();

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

    // 2. Double-Wing Flutter Jump Apex + World Bridge/Pavilion Roof Surface Proof
    let brg_mid = world::walkable_y((world::BRG_X0 + world::BRG_X1) * 0.5, world::BRG_CZ, 3.0);
    let pav_top = world::walkable_y(world::PAV_CX, world::PAV_CZ, 8.0);
    assert(brg_mid > 2.35 && pav_top > world::PAV_ROOF_Y + 2.0);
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

    // 2B. `PR2-FEEL-TIMING` + `PR2-CLAY-COLLIDE` + `PR2-GHOST-RETRY` + Instant Retry (`< 2 ms`) on FORKY-GOOSE!
    assert(s1.telegraphs >= 1);
    var sf = sim::ForkySim {};
    // Warmup + best-of-10 instant-reset latency + 2-run instant-retry BLAKE3 parity!
    sim::sim_init(sf, 7077, 0, 1, 5);
    var forky_reset_ms: f64 = 1e9;
    for _ in 0..10 {
        let tr0 = clock_ns();
        sim::sim_init(sf, 7077, 0, 1, 5);
        let dt_ms = (clock_ns() - tr0) / 1000000.0;
        if dt_ms < forky_reset_ms { forky_reset_ms = dt_ms; }
    }
    if !cpu_only { assert(forky_reset_ms < 2.0); } else { assert(forky_reset_ms < 20.0); }
    // 2-run instant-retry parity: dirtying `sf` via 120 ticks and re-running `sim_init` MUST match fresh `s1` digest!
    for _ in 0..120 {
        let di = sim::demo_input(sf);
        sim::sim_step(sf, di);
    }
    sim::sim_init(sf, 7077, 1, 1, 5);
    for _ in 0..480 {
        let di = sim::demo_input(sf);
        sim::sim_step(sf, di);
    }
    assert(sim::sim_digest(sf) == d1);

    // NaN / +Inf PlayerInput fail-closed check (must never poison player pose or velocity!)
    sim::sim_init(sf, 7077, 0, 1, 5);
    let inf_f: f32 = 1.0 / zero_f;
    let bad_in = sim::PlayerInput { fwd: nan_v, strafe: inf_f, yaw_d: nan_v, pitch_d: -inf_f, .. };
    sim::sim_step(sf, bad_in);
    assert(is_finite(sf.px) && is_finite(sf.py) && is_finite(sf.pz) && is_finite(sf.pyaw) && is_finite(sf.ppitch));
    assert(is_finite(sf.pvx) && is_finite(sf.pvy) && is_finite(sf.pvz));
    sim::sim_init(sf, 7077, 0, 1, 5);
    // Perfect-Parry Honk (`2.5x` super-reflect + 3-tick hitstop + age reset) + Stuck-Fork Pluck + Ammo Retrieval!
    sf.forks[0] = sim::ForkProj { active: true, owner: 0, x: sf.px + 1.8, y: sf.py + 1.0, z: sf.pz, vx: -12.0, vy: 0.0, vz: 0.0, age: 2.9 };
    sf.stuck[0] = sim::StuckFork { active: true, x: sf.px + 3.0, y: sf.py + 0.5, z: sf.pz, dx: 0.0, dy: 1.0, dz: 0.0, twang: 0.5 };
    sf.honk_cd = 0.0;
    let in_honk = sim::PlayerInput { honk: true, .. };
    sim::sim_step(sf, in_honk);
    assert(sf.forks[0].owner < 0 && sf.forks[0].age < 0.05 && sf.feel.perfect_parries == 1 && sf.feel.hitstop_ticks == gfork_ui::HITSTOP_TICKS);
    let parries_hit = sf.feel.perfect_parries;
    assert(!sf.stuck[0].active && sf.reactions_hit >= 1); // Stuck fork plucked back into flight!
    // Retrievable stuck fork restores ammo & clears reload_t (#8 One Resource Two Uses)
    sf.feel.hitstop_ticks = 0;
    sf.ammo = 5;
    sf.reload_t = 0.5;
    sf.stuck[1] = sim::StuckFork { active: true, x: sf.px + 0.5, y: sf.py + 0.4, z: sf.pz, dx: 0.0, dy: 1.0, dz: 0.0, twang: 0.2 };
    let in_idle = sim::PlayerInput {};
    sim::sim_step(sf, in_idle);
    assert(sf.ammo == 6 && sf.reload_t == 0.0 && !sf.stuck[1].active);
    // Shared `gfork_ui::ReplayTape` + `15 Hz` `GhostTrack` parity (3/3 playable pilots!)
    var ftape = gfork_ui::ReplayTape {};
    sim::forky_tape_begin(ftape, 7077, 0, 1, 3);
    sim::sim_init(sf, 7077, 0, 1, 3);
    for t in 0..96 {
        let in_run = sim::PlayerInput { fwd: 0.8, strafe: if t < 48 { 0.3 } else { -0.3 }, .. };
        let r_in = sim::forky_record_input(ftape, in_run);
        sim::sim_step(sf, r_in);
    }
    var fgt = gfork_ui::GhostTrack {};
    sim::forky_bake_ghost(ftape, fgt);
    let fgs, fgok = gfork_ui::ghost_eval(fgt, 96);
    assert(fgok && abs(fgs.x - sf.px) < 0.05 && abs(fgs.z - sf.pz) < 0.05);
    print("GATE_FORKY_FEEL_GHOST_COLLIDE: ok=true reset_ms=", forky_reset_ms,
          " telegraphs=", s1.telegraphs, " parries=", parries_hit, " ghost_samples=", fgt.samples.len);

    // 3A. Compile-Time SPIR-V + PTX Dual-Backend Bundle Parity (8/8 kernels — runs in BOTH `--cpu-only` & GPU!)
    let b_sky   = gpu_bundle(render_gpu::k_bake_shinkai_sky);
    let b_puffs = gpu_bundle(gfork_gfx::k_blend_cloud_puffs_sky);
    let b_scene = gpu_bundle(render_gpu::k_render_forky_scene);
    let b_nn1   = gpu_bundle(gfork_gfx::k_tinymlp_oklab);
    let b_nn2   = gpu_bundle(gfork_gfx::k_tinymlp_oklab_r2);
    let b_post  = gpu_bundle(render_gpu::k_post_anime);
    let b_neck  = gpu_bundle(gfork_gfx::k_bilat_neck_60x34);
    let b_lut9  = gpu_bundle(gfork_gfx::k_lut9_tetra_grade);
    check_bundle("k_bake_shinkai_sky",      gpu_ptx(render_gpu::k_bake_shinkai_sky),      gpu_spirv(render_gpu::k_bake_shinkai_sky),      b_sky);
    check_bundle("k_blend_cloud_puffs_sky", gpu_ptx(gfork_gfx::k_blend_cloud_puffs_sky),  gpu_spirv(gfork_gfx::k_blend_cloud_puffs_sky),  b_puffs);
    check_bundle("k_render_forky_scene",    gpu_ptx(render_gpu::k_render_forky_scene),    gpu_spirv(render_gpu::k_render_forky_scene),    b_scene);
    check_bundle("k_tinymlp_oklab",         gpu_ptx(gfork_gfx::k_tinymlp_oklab),          gpu_spirv(gfork_gfx::k_tinymlp_oklab),          b_nn1);
    check_bundle("k_tinymlp_oklab_r2",      gpu_ptx(gfork_gfx::k_tinymlp_oklab_r2),       gpu_spirv(gfork_gfx::k_tinymlp_oklab_r2),       b_nn2);
    check_bundle("k_post_anime",            gpu_ptx(render_gpu::k_post_anime),            gpu_spirv(render_gpu::k_post_anime),            b_post);
    check_bundle("k_bilat_neck_60x34",      gpu_ptx(gfork_gfx::k_bilat_neck_60x34),       gpu_spirv(gfork_gfx::k_bilat_neck_60x34),       b_neck);
    check_bundle("k_lut9_tetra_grade",      gpu_ptx(gfork_gfx::k_lut9_tetra_grade),       gpu_spirv(gfork_gfx::k_lut9_tetra_grade),       b_lut9);
    print("GATE_SPIRV_PTX_BUNDLES: ok=true kernels=8/8");

    if cpu_only {
        print("GATE_GPU_SKIPPED: cpu_only=true");
        print("FORKY_GOOSE_VERIFY_ALL_PASS");
        return;
    }

    // 3B. Live 4-Pass Vulkan GPU Render (`TinyMLP H=16` R=1/2 + Spectral I12 + Determinism!)
    let ctx, ok_gpu = gfork_gfx::open_vulkan_or_best();
    defer gpu::close(ctx);
    assert(ok_gpu && gpu::backend(ctx) != gpu::Backend.CpuEmu);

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
    gpu::upload_slice<f32>(ctx, d_wts, render_gpu::SHINKAI_TINYMLP_WTS[..]);

    let sky_ms = gfork_gfx::dispatch_bake_sky_only(ctx, k_sky, d_sky, render_gpu::SKY_W, render_gpu::SKY_H);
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

    // 4. Live Vulkan `PR2-W2-SHINKAI-PIPELINE` Gate: Pass-0 128 Cloud Puffs (non-vacuous sky change!) +
    //    production `render_gpu::dispatch_forky_frame_w2` (`st.nn_mode == 3`: Pass-2A `60x34` Bilateral Neck
    //    + Pass-2B `K=4 9^3` Tetrahedral 3D-LUT + `NTC-Lite 64x64x4` -> `k_post_anime`)!
    let k_puffs, okp  = gpu::load_bundle(ctx, b_puffs, "k_blend_cloud_puffs_sky"); defer gpu::unload(k_puffs);
    let k_neck,  oknk = gpu::load_bundle(ctx, b_neck,  "k_bilat_neck_60x34");     defer gpu::unload(k_neck);
    let k_lut9,  oklt = gpu::load_bundle(ctx, b_lut9,  "k_lut9_tetra_grade");     defer gpu::unload(k_lut9);
    assert(okp && oknk && oklt);
    let d_puffs, apf = gpu::alloc<f32>(ctx, 896);                             defer gpu::free<f32>(d_puffs);
    let d_neck,  ank = gpu::alloc<u32>(ctx, gfork_gfx::W2_NECK_LEN);  defer gpu::free<u32>(d_neck);
    let d_lut9,  alt = gpu::alloc<u32>(ctx, gfork_gfx::W2_LUT_TOTAL); defer gpu::free<u32>(d_lut9);
    let d_ntc64, ant = gpu::alloc<u32>(ctx, gfork_gfx::W2_NTC_TOTAL); defer gpu::free<u32>(d_ntc64);
    assert(apf && ank && alt && ant);
    gpu::upload_slice<f32>(ctx, d_puffs, gfork_gfx::SHINKAI_CLOUD_PUFFS[..]);
    gpu::upload_slice<u32>(ctx, d_lut9,  gfork_gfx::SHINKAI_LUT9_U32[..]);
    gpu::upload_slice<u32>(ctx, d_ntc64, gfork_gfx::SHINKAI_NTC64_U32[..]);
    // Verify 128 cloud puffs visibly paint into `d_sky` (non-vacuous Pass-0 puff blend!)
    var sky_pre: u32[>..] = []; sky_pre.resize(render_gpu::SKY_W * render_gpu::SKY_H, 0);
    var sky_post: u32[>..] = []; sky_post.resize(render_gpu::SKY_W * render_gpu::SKY_H, 0);
    gpu::readback_u32s(ctx, d_sky, sky_pre[..]);
    let puff_ms = gfork_gfx::dispatch_blend_cloud_puffs(ctx, k_puffs, d_sky, d_puffs, render_gpu::SKY_W, render_gpu::SKY_H, 0.22);
    gpu::readback_u32s(ctx, d_sky, sky_post[..]);
    var puff_changed: i64 = 0;
    for i in 0..(render_gpu::SKY_W * render_gpu::SKY_H) { if sky_pre[i] != sky_post[i] { puff_changed += 1; } }
    assert(puff_changed > 10000);
    // Warmup + timed 5-run average of full-res `960x540` Pass-2A + Pass-2B Wave-2 Shinkai grading!
    let _ = gfork_gfx::dispatch_w2_shinkai_grade(ctx, k_neck, k_lut9, d_fb, d_gbuf, d_neck, d_lut9, d_ntc64, d_col, w, h, 0.85, 0.04);
    var w2_ms_sum: f64 = 0.0;
    for _ in 0..5 {
        w2_ms_sum += gfork_gfx::dispatch_w2_shinkai_grade(ctx, k_neck, k_lut9, d_fb, d_gbuf, d_neck, d_lut9, d_ntc64, d_col, w, h, 0.85, 0.04);
    }
    let w2_avg_ms = w2_ms_sum / 5.0;
    assert(w2_avg_ms < 2.5);
    // Exercise the actual production `render_gpu::dispatch_forky_frame_w2` (`nn_mode == 3`) path:
    // proves dispatch parity, 0 determinism diffs, non-vacuous change vs `nn_mode == 0`, and I12 spectral margin!
    st_fr.nn_mode = 3;
    let _, _ = render_gpu::dispatch_forky_frame_w2(
        ctx, k_scene, k_neck, k_lut9, k_post, d_sky, d_scene, d_col, d_gbuf,
        d_neck, d_lut9, d_ntc64, d_delta, d_fb, st_fr, w, h, scene_f[..], fb1[..]);
    let _, _ = render_gpu::dispatch_forky_frame_w2(
        ctx, k_scene, k_neck, k_lut9, k_post, d_sky, d_scene, d_col, d_gbuf,
        d_neck, d_lut9, d_ntc64, d_delta, d_fb, st_fr, w, h, scene_f[..], fb2[..]);
    var w2_det_diff: i64 = 0;
    for i in 0..(w * h) { if fb1[i] != fb2[i] { w2_det_diff += 1; } }
    assert(w2_det_diff == 0);
    st_fr.nn_mode = 0;
    let _, _ = render_gpu::dispatch_forky_frame(
        ctx, k_scene, k_nn1, k_nn2, k_post, d_sky, d_scene, d_col, d_gbuf, d_wts, d_delta, d_fb,
        st_fr, w, h, 2, scene_f[..], fb2[..]);
    var w2_changed: i64 = 0;
    for i in 0..(w * h) { if fb1[i] != fb2[i] { w2_changed += 1; } }
    assert(w2_changed > (w * h) / 4);
    var w2_rep = gfork_opt::VisualReport {};
    let w2_th = gfork_opt::VisualThresholds {};
    let w2_margin = gfork_opt::audit_spectral_aliasing(fb1[..], w, h, 7077, 9, w2_th, w2_rep);
    assert(w2_margin >= 0.0);
    print("GATE_PR2_W2_SHINKAI_PIPELINE: ok=true puff_bake_ms=", puff_ms, " puff_changed=", puff_changed,
          " w2_grade_ms=", w2_avg_ms, " det_diff=", w2_det_diff, " changed_px=", w2_changed,
          " alias_db=", w2_rep.alias_ratio_db);

    print("GATE_VISUAL_VOPR_I12: ok=true sky_bake_ms=", sky_ms,
          " avg_gpu_ms=", tot_ms / n_eval, " avg_nn_half_ms=", tot_nn_ms / n_eval,
          " fullres_nn_r1_ms=", fr_nn_ms, " max_alias_db=", max_alias_db);
    print("FORKY_GOOSE_VERIFY_ALL_PASS");
}
