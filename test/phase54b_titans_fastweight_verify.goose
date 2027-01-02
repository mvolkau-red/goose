// Stage 54B (`54B-TITANS-FASTWEIGHT`): AnchoredFalconSlot (Falcon-1/2 NLMS, Scale-Coupled Anchor Ridge,
// Idle-Silence Guard, RAW `(k_{t-1}, v_t)` Prefix, Zero-Reverify Cauchy-Schwarz CROWN Envelope w/ `1.0001` Margin,
// `H6` `tau_f <= 0 / NaN` Fail-Closed Fix, & `SquadTrmBrain` TRM-16 Readout w/ `H1` Standalone Import)!
import std, math, binary, os, proc, fs, gfork_ml;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, name: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        print("FAIL: ", name);
    }
}

fn next_u01(rng: u64&) -> f64 {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return (rng >> 40) * (1.0 / 16777216.0);
}

fn make_synth_sample(rng: u64&, x: f64[8]&, scale: f64) -> i64 {
    let lbl = (rng % 4) as i64;
    for d in 0..8 {
        let u = next_u01(rng) * 2.0 - 1.0;
        x[d] = (if (d / 2) == lbl { 1.1 + 0.2 * u } else { 0.2 * u }) * scale;
    }
    return lbl;
}

fn eval_slot_acc(fw: const gfork_ml::TitansFastWeight&, seed_in: u64, n_eval: i64, scale: f64) -> f64 {
    var rng = seed_in;
    var ok_cnt: i64 = 0;
    var x: f64[8] = [0.0; 8];
    for _ in 0..n_eval {
        let lbl = make_synth_sample(rng, x, scale);
        let ev = gfork_ml::titans_eval_delta(fw, x[..]);
        if !ev.ok { return 0.0; }
        var best: i64 = 0;
        for a in 1..4 { if ev.delta[a] > ev.delta[best] { best = a; } }
        if best == lbl { ok_cnt += 1; }
    }
    return (ok_cnt as f64) / n_eval;
}

fn test_t1_clamp_frob_ball_h6() {
    let anc: f64[4] = [1.0, -2.0, 0.5, 0.25];
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    let inf_v = binary::f64_of_bits(0x7FF0000000000000);

    // 1. `tau_f == 0.0`, `< 0.0`, `NaN`, `+Inf` MUST freeze `w = anc` (NOT no-op!).
    var w0: f64[4] = [5.0, 3.0, -4.0, 9.0];
    gfork_ml::clamp_frob_ball(w0[..], anc[..], 0.0);
    var wneg: f64[4] = [5.0, 3.0, -4.0, 9.0];
    gfork_ml::clamp_frob_ball(wneg[..], anc[..], -0.5);
    var wnan: f64[4] = [5.0, 3.0, -4.0, 9.0];
    gfork_ml::clamp_frob_ball(wnan[..], anc[..], nan_v);
    var winf: f64[4] = [5.0, 3.0, -4.0, 9.0];
    gfork_ml::clamp_frob_ball(winf[..], anc[..], inf_v);
    var frozen_ok = true;
    for i in 0..4 {
        if w0[i] != anc[i] || wneg[i] != anc[i] || wnan[i] != anc[i] || winf[i] != anc[i] {
            frozen_ok = false;
        }
    }
    check(frozen_ok, "t1: clamp_frob_ball freezes w=anc on tau_f<=0, NaN, and +Inf (H6)");

    // 2. Positive `tau_f` clamps ||w - anc||_F <= tau_f and resets NaN entries to anc.
    var wp: f64[4] = [4.0, 2.0, 0.5, 0.25]; // diff = [3, 4, 0, 0], norm = 5.0
    gfork_ml::clamp_frob_ball(wp[..], anc[..], 1.0);
    var d2: f64 = 0.0;
    for i in 0..4 { let d = wp[i] - anc[i]; d2 += d * d; }
    check(abs(sqrt(d2) - 1.0) < 1.0e-12 && abs((wp[0] - anc[0]) - 0.6) < 1.0e-12,
          "t1: clamp_frob_ball projects positive tau_f onto exact Frobenius sphere");

    var wbad: f64[4] = [nan_v, 2.0, 0.5, 0.25];
    gfork_ml::clamp_frob_ball(wbad[..], anc[..], 1.0);
    check(wbad[0] == anc[0] && wbad[1] == anc[1],
          "t1: clamp_frob_ball resets non-finite weight vector back to anchor");

    // 3. Inside-ball unchanged & tiny underflow (`1e-200`, `tau_f = 1e-250`) projects accurately!
    var win_b: f64[4] = [1.1, -2.0, 0.5, 0.25];
    gfork_ml::clamp_frob_ball(win_b[..], anc[..], 1.0);
    let zanc: f64[4] = [0.0; 4];
    var wtiny: f64[4] = [1.0e-200, 0.0, 0.0, 0.0];
    gfork_ml::clamp_frob_ball(wtiny[..], zanc[..], 1.0e-250);
    check(win_b[0] == 1.1 && abs(wtiny[0] - 1.0e-250) <= 1.0e-262,
          "t1: clamp_frob_ball preserves interior points & projects 1e-200 underflow cleanly");
}

fn test_t2_falcon_nlms_scale_and_retention() {
    let base_zero: f64[4] = [0.0; 4];

    // 1. Clean adaptation + adversarial poisoning retention (`tau_f = 1.2` vs unclamped `tau_f = 1000.0`)
    var fw = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.2, beta: 0.6, lam_bar: 0.08, x_clip: 4.0, ..
    };
    var fw_wide = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1000.0, beta: 0.6, lam_bar: 0.0, x_clip: 4.0, ..
    };
    var rng: u64 = 0x54B717A115000001;
    var x: f64[8] = [0.0; 8];
    var viol: i64 = 0;
    for _ in 0..120 {
        let lbl = make_synth_sample(rng, x, 1.0);
        let fnrm, ok = gfork_ml::titans_observe_update(fw, x[..], lbl, base_zero[..]);
        if !ok || fnrm > fw.tau_f || gfork_ml::titans_frob_norm(fw) > fw.tau_f { viol += 1; }
        let _, _ = gfork_ml::titans_observe_update(fw_wide, x[..], lbl, base_zero[..]);
    }
    let clean_acc = eval_slot_acc(fw, 0xCAFEBABE0001, 80, 1.0);
    check(viol == 0 && clean_acc >= 0.90 && fw.updates == 120,
          "t2: AnchoredFalcon-1 adapts to >=90% clean acc with 0 ball violations");

    // Poisoning burst: 60 flipped labels -> bounded ball retains stability & stays <= tau_f!
    for _ in 0..60 {
        let lbl = make_synth_sample(rng, x, 1.0);
        let poison = (lbl + 1) % 4;
        let fnrm, ok = gfork_ml::titans_observe_update(fw, x[..], poison, base_zero[..]);
        if !ok || fnrm > fw.tau_f || gfork_ml::titans_frob_norm(fw) > fw.tau_f { viol += 1; }
        let _, _ = gfork_ml::titans_observe_update(fw_wide, x[..], poison, base_zero[..]);
    }
    let wide_norm = gfork_ml::titans_frob_norm(fw_wide);
    let tight_norm = gfork_ml::titans_frob_norm(fw);
    check(viol == 0 && tight_norm <= fw.tau_f && fw.clamps > 0 && wide_norm > fw.tau_f * 1.5,
          "t2: Frobenius ball hard-clamps adversarial drift (0% viol vs unclamped drift)");

    // 2. 200x scale invariance (`0.1x` vs `20.0x` with unclipped `x_clip = 100.0`)
    var fw_lo = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 2.0, beta: 0.6, lam_bar: 0.08, x_clip: 100.0, ..
    };
    var fw_hi = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 2.0, beta: 0.6, lam_bar: 0.08, x_clip: 100.0, ..
    };
    var r1: u64 = 0x1122334455667788;
    var r2: u64 = 0x1122334455667788;
    for _ in 0..120 {
        let l1 = make_synth_sample(r1, x, 0.1);
        let _, ok1 = gfork_ml::titans_observe_update(fw_lo, x[..], l1, base_zero[..]);
        assert(ok1);
        let l2 = make_synth_sample(r2, x, 20.0);
        let _, ok2 = gfork_ml::titans_observe_update(fw_hi, x[..], l2, base_zero[..]);
        assert(ok2);
    }
    let acc_lo = eval_slot_acc(fw_lo, 0xCAFEBABE0002, 80, 0.1);
    let acc_hi = eval_slot_acc(fw_hi, 0xCAFEBABE0002, 80, 20.0);
    check(acc_lo >= 0.85 && acc_hi >= 0.85,
          "t2: NLMS achieves >=85% across 200x input scale (0.1x vs 20.0x)");

    // 3. Falcon-2 per-channel `beta_ch` overrides scalar `beta`
    var fw_f1 = gfork_ml::TitansFastWeight { in_d: 4, out_d: 2, tau_f: 4.0, beta: 0.4, lam_bar: 0.05, per_channel: false, .. };
    var fw_f2 = gfork_ml::TitansFastWeight {
        in_d: 4, out_d: 2, tau_f: 4.0, beta: 0.4, lam_bar: 0.05, per_channel: true,
        beta_ch: [1.6, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], ..
    };
    let x4: f64[4] = [1.0, 0.5, -0.5, 0.25];
    let b2: f64[2] = [0.0, 0.0];
    let _, ok_f1 = gfork_ml::titans_observe_update(fw_f1, x4[..], 0, b2[..]);
    let _, ok_f2 = gfork_ml::titans_observe_update(fw_f2, x4[..], 0, b2[..]);
    check(ok_f1 && ok_f2 && abs(fw_f2.dw[0]) > abs(fw_f1.dw[0]) * 2.5 && abs(fw_f2.dw[4]) < abs(fw_f1.dw[4]) * 0.5,
          "t2: Falcon-2 per-channel beta_ch scales each output channel independently");

    // 4. Idle-silence guard (`||x||^2 < 1e-12`): 100 silent frames cause 0.0 drift & 0 updates!
    let pre_norm = gfork_ml::titans_frob_norm(fw);
    let pre_upd = fw.updates;
    let pre_dw0 = fw.dw[0];
    let x_idle: f64[8] = [1.0e-8, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]; // ||x||^2 = 1e-16 < 1e-12
    var idle_ok = true;
    for _ in 0..100 {
        let _, ok_z = gfork_ml::titans_observe_update(fw, x_idle[..], 0, base_zero[..]);
        if !ok_z { idle_ok = false; }
    }
    check(idle_ok && fw.updates == pre_upd && fw.dw[0] == pre_dw0 &&
          abs(gfork_ml::titans_frob_norm(fw) - pre_norm) == 0.0,
          "t2: idle-silence ||x||^2 < 1e-12 causes exact 0.0 drift over 100 frames");
}

fn test_t3_fail_closed_nan_and_tau_h6() {
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    let inf_v = binary::f64_of_bits(0x7FF0000000000000);
    let base: f64[2] = [0.1, -0.1];
    let x_ok: f64[4] = [1.0, -0.5, 0.5, 0.25];

    var fw = gfork_ml::TitansFastWeight { in_d: 4, out_d: 2, tau_f: 1.5, beta: 0.5, lam_bar: 0.05, .. };
    let _, ok_seed = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    assert(ok_seed && gfork_ml::titans_frob_norm(fw) > 0.05);
    let saved_dw0 = fw.dw[0];
    let saved_upd = fw.updates;

    // 1. NaN/Inf in x or base_logits rejected BEFORE mutating dw!
    let x_nan: f64[4] = [nan_v, 0.5, 0.5, 0.25];
    let b_inf: f64[2] = [0.0, inf_v];
    let _, ok_xn = gfork_ml::titans_observe_update(fw, x_nan[..], 0, base[..]);
    let _, ok_bi = gfork_ml::titans_observe_update(fw, x_ok[..], 0, b_inf[..]);
    check(!ok_xn && !ok_bi && fw.dw[0] == saved_dw0 && fw.updates == saved_upd,
          "t3: NaN/Inf in x or base_logits fails closed without mutating dw");

    // 2. Non-finite/invalid config params rejected BEFORE mutating dw!
    fw.beta = nan_v;
    let _, ok_bn = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    fw.beta = 0.5;
    fw.lam_bar = -0.1;
    let _, ok_ln = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    fw.lam_bar = 0.05;
    fw.x_clip = 0.0;
    let _, ok_xc = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    let ev_xc = gfork_ml::titans_eval_delta(fw, x_ok[..]);
    fw.x_clip = 2.0;
    fw.per_channel = true;
    fw.beta_ch[1] = -0.5;
    let _, ok_bc = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    fw.per_channel = false;
    fw.beta_ch[1] = 0.0;
    check(!ok_bn && !ok_ln && !ok_xc && !ev_xc.ok && !ok_bc && fw.dw[0] == saved_dw0,
          "t3: invalid beta/lam_bar/x_clip/beta_ch fails closed without mutating dw");

    // 3. `H6`: `tau_f == 0.0`, `tau_f < 0.0`, and `tau_f == NaN` MUST freeze `dw = 0` & return `!ok`!
    fw.tau_f = 0.0;
    let n0, ok0 = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    check(!ok0 && n0 == 0.0 && gfork_ml::titans_frob_norm(fw) == 0.0,
          "t3: H6 titans_observe_update tau_f == 0.0 freezes dw=0 (no silent 1.2 default)");

    fw.tau_f = 1.5;
    let _, ok_re = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    assert(ok_re && gfork_ml::titans_frob_norm(fw) > 0.05);
    fw.tau_f = -1.0;
    let nn, okn = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    check(!okn && nn == 0.0 && gfork_ml::titans_frob_norm(fw) == 0.0,
          "t3: H6 titans_observe_update tau_f < 0.0 freezes dw=0 & fails closed");

    fw.tau_f = 1.5;
    let _, ok_re2 = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    assert(ok_re2 && gfork_ml::titans_frob_norm(fw) > 0.05);
    fw.tau_f = nan_v;
    let nna, okna = gfork_ml::titans_observe_update(fw, x_ok[..], 0, base[..]);
    check(!okna && nna == 0.0 && gfork_ml::titans_frob_norm(fw) == 0.0,
          "t3: H6 titans_observe_update tau_f == NaN freezes dw=0 & fails closed");

    // 4. Overflow-safe `1e308` huge finite input (`x_norm == +Inf` path!), subnormal `tau_f`,
    //    `x_clip = 1e-4` (no silent 1e-3 raise!), and pre-existing `dw[0] = NaN` under idle-silence!
    fw.tau_f = 1.2;
    let x_huge: f64[4] = [1.0e308, -1.0e308, 1.0e308, 1.0e308];
    let nh, okh = gfork_ml::titans_observe_update(fw, x_huge[..], 1, base[..]);
    let evh = gfork_ml::titans_eval_delta(fw, x_huge[..]);
    check(okh && is_finite(nh) && nh <= fw.tau_f && evh.ok && is_finite(evh.delta[0]),
          "t3: 1e308 huge finite input (x_norm=+Inf) clips overflow-safely inside tau_f");

    var fw_small_xc = gfork_ml::TitansFastWeight { in_d: 4, out_d: 2, tau_f: 1.0, x_clip: 1.0e-4, .. };
    fw_small_xc.dw[0] = 1.0;
    let x_big: f64[4] = [10.0, 0.0, 0.0, 0.0];
    let ev_sxc = gfork_ml::titans_eval_delta(fw_small_xc, x_big[..]);
    check(ev_sxc.ok && abs(ev_sxc.delta[0] - 1.0e-4) < 1.0e-12,
          "t3: small x_clip=1e-4 is NOT silently raised to 1e-3 (CROWN bound preserved)");

    fw_small_xc.tau_f = 1.0e-310; // subnormal tau_f freezes dw=0
    let nsub, oksub = gfork_ml::titans_observe_update(fw_small_xc, x_ok[..], 0, base[..]);
    check(!oksub && nsub == 0.0 && gfork_ml::titans_frob_norm(fw_small_xc) == 0.0,
          "t3: subnormal tau_f freezes dw=0 & fails closed");

    var fw_poison = gfork_ml::TitansFastWeight { in_d: 4, out_d: 2, tau_f: 1.0, .. };
    fw_poison.dw[0] = nan_v;
    let x_zero: f64[4] = [0.0; 4];
    let _, ok_p_idle = gfork_ml::titans_observe_update(fw_poison, x_zero[..], 0, base[..]);
    check(!ok_p_idle && !is_finite(gfork_ml::titans_frob_norm(fw_poison)),
          "t3: pre-existing NaN in dw fails closed on idle-silence & frob_norm returns non-finite");
}

fn test_t4_falcon_observe_raw() {
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    var fw = gfork_ml::TitansFastWeight {
        in_d: 4, out_d: 2, tau_f: 3.0, beta: 0.7, lam_bar: 0.02, huber_delta: 1.5, x_clip: 4.0, ..
    };
    let k0: f64[4] = [1.0, 0.0, 0.5, -0.5];
    let v0: f64[2] = [0.2, -0.2];

    // 1. Tick 0 (`!has_prev`): `eta_1 = 0` sentinel preserves carried non-zero `dw` with ZERO decay!
    fw.dw[0] = 0.5;
    let n_t0, ok_t0 = gfork_ml::falcon_observe_raw(fw, k0[..], v0[..]);
    check(ok_t0 && fw.has_prev && fw.updates == 0 && abs(n_t0 - 0.5) < 1.0e-12 && fw.dw[0] == 0.5,
          "t4: RAW tick-0 eta_1=0 stores prev_x & preserves carried dw=0.5 with zero decay");
    fw.dw[0] = 0.0;

    // 2. Clean linear transition `v_t = [0.6*k0 - 0.4*k1, -0.5*k2 + 0.7*k3]` learned online!
    var rng: u64 = 0xFA1C0123456789AB;
    var k_prev = k0;
    var k_cur: f64[4] = [0.0; 4];
    var v_cur: f64[2] = [0.0; 2];
    for _ in 0..80 {
        v_cur[0] = 0.6 * k_prev[0] - 0.4 * k_prev[1];
        v_cur[1] = -0.5 * k_prev[2] + 0.7 * k_prev[3];
        for d in 0..4 { k_cur[d] = next_u01(rng) * 2.0 - 1.0; }
        let _, ok_r = gfork_ml::falcon_observe_raw(fw, k_cur[..], v_cur[..]);
        assert(ok_r);
        k_prev = k_cur;
    }
    let kt: f64[4] = [0.8, -0.6, 0.4, 0.9];
    let ev = gfork_ml::titans_eval_delta(fw, kt[..]);
    let t0_exp = 0.6 * kt[0] - 0.4 * kt[1];
    let t1_exp = -0.5 * kt[2] + 0.7 * kt[3];
    let err_raw = abs(ev.delta[0] - t0_exp) + abs(ev.delta[1] - t1_exp);
    check(ev.ok && err_raw < 0.25 && gfork_ml::titans_frob_norm(fw) <= fw.tau_f,
          "t4: RAW (k_{t-1}, v_t) learns next-latent transition map accurately");

    // 3. Extreme outlier target burst (`1e12` & `80.0`) suppressed by quartic Cauchy gate!
    let pre_n = gfork_ml::titans_frob_norm(fw);
    let pre_dw0 = fw.dw[0];
    let v_burst: f64[2] = [1.0e12, -1.0e12];
    let _, ok_b1 = gfork_ml::falcon_observe_raw(fw, kt[..], v_burst[..]);
    let v_8x: f64[2] = [80.0, -80.0];
    let _, ok_b2 = gfork_ml::falcon_observe_raw(fw, kt[..], v_8x[..]);
    check(ok_b1 && ok_b2 && abs(fw.dw[0] - pre_dw0) < 0.01 &&
          abs(gfork_ml::titans_frob_norm(fw) - pre_n) < 0.05,
          "t4: RAW quartic Cauchy gate suppresses 8x & 1e12 target bursts");

    // 4. NaN `k_cur` / `v_cur` / bad `huber_delta` / poisoned `dw` rejected BEFORE mutating `dw` or `prev_x`!
    let saved_prev0 = fw.prev_x[0];
    let saved_dw0 = fw.dw[0];
    let k_nan: f64[4] = [nan_v, 0.0, 0.0, 0.0];
    let v_nan: f64[2] = [0.0, nan_v];
    let _, ok_kn = gfork_ml::falcon_observe_raw(fw, k_nan[..], v0[..]);
    let _, ok_vn = gfork_ml::falcon_observe_raw(fw, kt[..], v_nan[..]);
    fw.huber_delta = 0.0;
    let _, ok_hd0 = gfork_ml::falcon_observe_raw(fw, kt[..], v0[..]);
    fw.huber_delta = nan_v;
    let _, ok_hdn = gfork_ml::falcon_observe_raw(fw, kt[..], v0[..]);
    fw.huber_delta = 1.5;
    var fw_rnan = gfork_ml::TitansFastWeight { in_d: 4, out_d: 2, tau_f: 1.5, .. };
    fw_rnan.dw[0] = nan_v;
    let _, ok_rnan = gfork_ml::falcon_observe_raw(fw_rnan, k0[..], v0[..]);
    check(!ok_kn && !ok_vn && !ok_hd0 && !ok_hdn && !ok_rnan && !fw_rnan.has_prev &&
          fw.prev_x[0] == saved_prev0 && fw.dw[0] == saved_dw0,
          "t4: RAW rejects NaN k_cur/v_cur, bad huber_delta, & poisoned dw atomically");

    // 5. `H6`: `falcon_observe_raw` with `tau_f <= 0` freezes `dw = 0` & fails closed!
    fw.tau_f = 0.0;
    let nr0, ok_r0 = gfork_ml::falcon_observe_raw(fw, kt[..], v0[..]);
    check(!ok_r0 && nr0 == 0.0 && gfork_ml::titans_frob_norm(fw) == 0.0,
          "t4: H6 falcon_observe_raw tau_f == 0.0 freezes dw=0 & fails closed");
}

fn test_t5_crown_zero_reverify_envelope() {
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    let inf_v = binary::f64_of_bits(0x7FF0000000000000);
    let tau_f = 0.5;
    let x_max = 2.0;
    let exact = sqrt(2.0) * tau_f * x_max;

    // 1. Exact theoretical boundary & inside `1.0001` safety margin MUST return `false`!
    let at_exact = gfork_ml::falcon_crown_zero_reverify(tau_f, x_max, exact);
    let in_guard = gfork_ml::falcon_crown_zero_reverify(tau_f, x_max, exact * 1.00005);
    let outside  = gfork_ml::falcon_crown_zero_reverify(tau_f, x_max, exact * 1.0002);
    check(!at_exact && !in_guard && outside,
          "t5: falcon_crown_zero_reverify enforces strict < with 1.0001 safety margin");

    // 2. Edge & fail-closed cases (`tau_f==0`, negative, NaN, Inf, overflow)
    let z_ok = gfork_ml::falcon_crown_zero_reverify(0.0, x_max, 0.01);
    let bad_m0 = gfork_ml::falcon_crown_zero_reverify(0.0, x_max, 0.0);
    let bad_neg = gfork_ml::falcon_crown_zero_reverify(-0.1, x_max, 1.0);
    let bad_nan = gfork_ml::falcon_crown_zero_reverify(nan_v, x_max, 1.0);
    let bad_inf = gfork_ml::falcon_crown_zero_reverify(inf_v, x_max, 1.0);
    let bad_ovf = gfork_ml::falcon_crown_zero_reverify(1.0e200, 1.0e200, 1.0e300);
    check(z_ok && !bad_m0 && !bad_neg && !bad_nan && !bad_inf && !bad_ovf,
          "t5: falcon_crown_zero_reverify handles zero/neg/NaN/Inf/overflow fail-closed");

    // 3. Worst-case Cauchy-Schwarz tightness witness (`dW_0 = +u*tau/sqrt(2)`, `dW_1 = -u*tau/sqrt(2)`) + 200 random!
    let margin_lo = exact * 1.0002;
    assert(gfork_ml::falcon_crown_zero_reverify(tau_f, x_max, margin_lo));
    var fw_tight = gfork_ml::TitansFastWeight { in_d: 8, out_d: 4, tau_f: tau_f, x_clip: x_max, .. };
    fw_tight.dw[0] = tau_f / sqrt(2.0);
    fw_tight.dw[8] = -tau_f / sqrt(2.0);
    let x_tight: f64[8] = [x_max, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let ev_t = gfork_ml::titans_eval_delta(fw_tight, x_tight[..]);
    let diff_t = abs(ev_t.delta[0] - ev_t.delta[1]);
    check(ev_t.ok && abs(diff_t - exact) < 1.0e-12 && diff_t < margin_lo,
          "t5: worst-case Cauchy-Schwarz witness attains exact sqrt(2)*tau_f*x_max < margin_lo");
    var rng: u64 = 0xC200110054B;
    var viol: i64 = 0;
    for _ in 0..200 {
        var fw = gfork_ml::TitansFastWeight { in_d: 8, out_d: 4, tau_f: tau_f, x_clip: x_max, .. };
        var s2: f64 = 0.0;
        for i in 0..32 {
            let v = next_u01(rng) * 2.0 - 1.0;
            fw.dw[i] = v; s2 += v * v;
        }
        let sc_w = tau_f / sqrt(s2);
        for i in 0..32 { fw.dw[i] *= sc_w; }
        var x: f64[8] = [0.0; 8];
        var x2: f64 = 0.0;
        for d in 0..8 {
            let v = next_u01(rng) * 2.0 - 1.0;
            x[d] = v; x2 += v * v;
        }
        let sc_x = x_max / sqrt(x2);
        for d in 0..8 { x[d] *= sc_x; }
        let ev = gfork_ml::titans_eval_delta(fw, x[..]);
        assert(ev.ok);
        for a in 0..4 {
            for b in (a + 1)..4 {
                if abs(ev.delta[a] - ev.delta[b]) >= margin_lo { viol += 1; }
            }
        }
    }
    check(viol == 0, "t5: 0/200 empirical pairwise logit shift violations inside CROWN envelope");
}

fn test_t6_squad_trm_and_h1_standalone_import() {
    var br = gfork_ml::SquadTrmBrain {};
    gfork_ml::squad_trm_init(br, 0x54B00050AD1234);
    check(br.banach_norm > 0.0 && br.banach_norm < 1.0,
          "t6: SquadTrmBrain initializes Banach-contractive ||W_rec||_inf < 1.0");

    // 200 decisions incl. 4x OOD spikes -> 0 divergence!
    var rng: u64 = 0x50AD50AD11223344;
    var x: f64[8] = [0.0; 8];
    var all_valid = true;
    for step in 0..200 {
        let sc = if (step % 5) == 0 { 4.0 } else { 1.0 };
        for d in 0..8 { x[d] = (next_u01(rng) * 2.0 - 1.0) * sc; }
        let act, conf, st = gfork_ml::squad_trm_decide(br, x, 1.0);
        if act < 0 || act >= 4 || !is_finite(conf) || conf < 0.49 || conf > 1.01 || st < 1 || st > 16 {
            all_valid = false;
        }
        if (step % 4) == 0 { gfork_ml::squad_trm_observe(br, x, (step / 4) % 4); }
    }
    check(all_valid && br.decisions == 200 && br.diverged == 0 &&
          br.fast_w.updates > 0 && gfork_ml::titans_frob_norm(br.fast_w) <= br.fast_w.tau_f,
          "t6: SquadTrmBrain 0/200 divergence (incl. 4x OOD) + bounded fast-weight updates");

    // Fail-closed guards: out-of-range rewarded_act ignored, NaN/neg/overflow fw_scale finite,
    // AND non-vacuity check that fast-weight adaptation shifts `squad_trm_decide(..., 1.0)` vs `0.0`!
    let pre_u = br.fast_w.updates;
    gfork_ml::squad_trm_observe(br, x, -1);
    gfork_ml::squad_trm_observe(br, x, 4);
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    let a_nan, c_nan, _ = gfork_ml::squad_trm_decide(br, x, nan_v);
    let a_neg, c_neg, _ = gfork_ml::squad_trm_decide(br, x, -1.0);
    let a_base, c_base, _ = gfork_ml::squad_trm_decide(br, x, 0.0);
    // Overflow trigger: `br_ovf` has `delta[0] == 2.0`, so `2.0 * 1.0e308` overflows `+Inf` -> atomic fallback!
    var br_ovf = br;
    for i in 0..32 { br_ovf.fast_w.dw[i] = 0.0; }
    br_ovf.fast_w.dw[0] = 2.0;
    let x_unit: f64[8] = [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let a_ub, c_ub, _ = gfork_ml::squad_trm_decide(br_ovf, x_unit, 0.0);
    let a_ovf, c_ovf, _ = gfork_ml::squad_trm_decide(br_ovf, x_unit, 1.0e308);
    check(br.fast_w.updates == pre_u &&
          a_nan == a_base && is_finite(c_nan) &&
          a_neg == a_base && c_neg == c_base &&
          a_ovf == a_ub && c_ovf == c_ub && is_finite(c_ovf),
          "t6: SquadTrmBrain ignores invalid rewarded_act & falls back cleanly on NaN/neg/1e308 fw_scale");

    // Non-vacuity: repeatedly rewarding a non-base action flips `decide(br, x_nv, 1.0)` vs `decide(br, x_nv, 0.0)`!
    let x_nv: f64[8] = [1.0, -0.5, 0.75, -0.25, 0.5, 0.5, -0.75, 0.25];
    let a0_nv, _, _ = gfork_ml::squad_trm_decide(br, x_nv, 0.0);
    let target_nv = (a0_nv + 1) % 4;
    for _ in 0..40 { gfork_ml::squad_trm_observe(br, x_nv, target_nv); }
    let a1_nv, _, _ = gfork_ml::squad_trm_decide(br, x_nv, 1.0);
    let a0_after, _, _ = gfork_ml::squad_trm_decide(br, x_nv, 0.0);
    check(a0_after == a0_nv && a1_nv == target_nv,
          "t6: SquadTrmBrain fast-weight readout actively shifts decision vs frozen fw_scale=0.0");

    // `H1`: verify `packages/gfork_ml/squad_trm.goose` compiles standalone with `goose check`!
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gb: const u8[:] = gbin[..];
    let r_h1 = proc::run([gb, "check", "packages/gfork_ml/squad_trm.goose"], "", "", 45000);
    check(r_h1.code == 0, "t6: H1 packages/gfork_ml/squad_trm.goose compiles standalone (imports continual)");
}

fn main() {
    test_t1_clamp_frob_ball_h6();
    test_t2_falcon_nlms_scale_and_retention();
    test_t3_fail_closed_nan_and_tau_h6();
    test_t4_falcon_observe_raw();
    test_t5_crown_zero_reverify_envelope();
    test_t6_squad_trm_and_h1_standalone_import();
    print("phase54b_titans_fastweight_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail != 0 { exit(1); }
}
