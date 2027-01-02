// Stage 54A (`54A-SAVI-ONS-KELLY-TAIL-GOODHART`):
// End-to-end verification of:
//   T1: ONS-Kelly SAVI betting (`MagSaviTest` & `SaviTest`): BCE power lift vs EMA, high-variance
//       Rademacher stability, 1,000x500 null Type-I <= 0.05 (Rademacher + Cauchy + SaviTest early_kill),
//       F_{t-1} predictability, absorbing -50 floor (seeded + crossed from above), NaN/Inf/1e308 guards,
//       alpha > 1.0 safety, & PR2 default-init `ons_a == 1.0` compat
//   T2: Arbitrary-dependence `ebh_select` FDR control (K=16 null + shared-shock dep + mixed H1/H0 +
//       unsorted boundaries/ties + mixed `+Inf` fail-closed + stale-mask clear + empty/invalid alpha)
//   T3: Valid ONS-martingale frustration (`OnsFrustration` direct + `MetaVilleSwitch`): kills `*= 1.18`
//       false prunes on 200x40 stationary noisy/Cauchy streams, 0% false-stop on monotone progress,
//       detects real degradation/NaN, and enforces alpha/threshold sync
//   T4: Karwowski Tail Inverted-U `ProxyGate` (`prof::proxy_tail_ok`/`proxy_gate_eval` & `gfork_opt::proxy_gate_record`/
//       `proxy_gate_check_calibration`): trips Hard, Smooth, & Top-Quartile Cliff inverted-U (sorted/reversed/shuffled),
//       passes Flat Plateau (exact + jitter + incremental ramp-into-plateau prefixes `12..24`) & clean monotone w/ 0% FP,
//       tied-`a` permutation invariance, `n=11`/`n=12` boundary, negative `lo`/`hi`, 32-pair ring rollover,
//       and fail-closed `is_finite` / `min_rho` / `min_tail_rho` / `1e308` overflow guards
import std, os, math, prof, test;
import gfork_opt;

fn xorshift_u01(s: u64&) -> f64 {
    var x = s + 0x9E3779B97F4A7C15;
    s = x;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EB;
    return ((x ^ (x >> 31)) >> 11) * (1.0 / 9007199254740992.0);
}

fn cauchy_draw(s: u64&) -> f64 {
    let u = clamp(xorshift_u01(s), 1e-4, 1.0 - 1e-4);
    let ang = 3.141592653589793 * (u - 0.5);
    return sin(ang) / cos(ang);
}

fn test_t1_ons_kelly_savi(t: test::Suite&) {
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let inf_v = float_text::f64_from_bits(0x7FF0000000000000);

    // PR2 default-init compat: `MagSaviTest {}`, `SaviTest {}`, & `OnsFrustration {}` default `ons_a == 1.0`.
    let def_m = gfork_opt::MagSaviTest {};
    let def_s = gfork_opt::SaviTest {};
    let def_f = gfork_opt::OnsFrustration {};
    test::check(t, "T1_default_init_ons_a_compat",
                def_m.ons_a == 1.0 && def_s.ons_a_sign == 1.0 && def_s.ons_a_mag == 1.0 &&
                def_s.ons_a_fut == 1.0 && def_f.ons_a == 1.0,
                "default-init ons_a must be 1.0");

    // Strict F_{t-1}-predictability on BOTH `MagSaviTest` and `SaviTest`: step 1 uses bet_lam=0 -> logW=0!
    var st_pred = gfork_opt::mag_savi_init(0.05);
    let w1 = gfork_opt::mag_savi_update(st_pred, 0.0, 2.0, 2.0);
    var sv_pred = gfork_opt::savi_init(0.05);
    let r_sv1 = gfork_opt::savi_update_pair(sv_pred, 1.0, 5.0);
    test::check(t, "T1_predictable_first_step_no_lookahead",
                abs(w1 - 1.0) < 1e-12 && st_pred.log_wealth == 0.0 && st_pred.bet_lam > 0.0 && st_pred.bet_lam <= 0.75 &&
                !r_sv1 && sv_pred.log_w_sign == 0.0 && sv_pred.log_w_mag == 0.0 && sv_pred.fut_log_wealth == 0.0 &&
                sv_pred.bet_lam > 0.0 && sv_pred.mag_lam > 0.0 && sv_pred.bet_lam <= 0.75 && sv_pred.mag_lam <= 0.75,
                str("w1=", w1, " m_lam=", st_pred.bet_lam, " s_lam=", sv_pred.bet_lam));

    // Absorbing -50 floor (BOTH seeded AND crossed from -49.5) + fresh NaN/Inf + max_diff + 1e308 + alpha>1.0 guards!
    var st_abs = gfork_opt::mag_savi_init(0.05);
    st_abs.log_wealth = -50.0;
    st_abs.bet_lam = 0.75;
    for _ in 0..200 { let _ = gfork_opt::mag_savi_update(st_abs, 0.0, 2.0, 2.0); }

    var st_cross = gfork_opt::mag_savi_init(0.05);
    st_cross.log_wealth = -49.5;
    st_cross.bet_lam = 0.75;
    let _ = gfork_opt::mag_savi_update(st_cross, 2.0, 0.0, 2.0); // crosses <= -50.0 from above!
    for _ in 0..200 { let _ = gfork_opt::mag_savi_update(st_cross, 0.0, 2.0, 2.0); }

    var st_nan = gfork_opt::mag_savi_init(0.05);
    let _ = gfork_opt::mag_savi_update(st_nan, nan_v, 1.0, 2.0);
    let _ = gfork_opt::mag_savi_update(st_nan, 1.0, inf_v, 2.0);
    let _ = gfork_opt::mag_savi_update(st_nan, -inf_v, 0.0, 2.0);
    let nan_noop_ok = st_nan.n_obs == 0 && st_nan.log_wealth == 0.0 && st_nan.ons_a == 1.0 && !st_nan.rejected;
    // Finite losses with invalid `max_diff` (NaN / <=0) must fall back to 2.0 cleanly.
    let _ = gfork_opt::mag_savi_update(st_nan, 0.5, 1.5, nan_v);
    let _ = gfork_opt::mag_savi_update(st_nan, 0.5, 1.5, -3.0);
    let md_fallback_ok = st_nan.n_obs == 2 && is_finite(st_nan.log_wealth) && st_nan.log_wealth > 0.0;

    // Fresh `SaviTest` NaN/Inf, `1e308/-1e308` overflow-safe ratio, `fut_log_wealth` absorbing floor, & `alpha > 1.0` guard.
    var sv_nan = gfork_opt::savi_init(0.05);
    let _ = gfork_opt::savi_update_pair(sv_nan, nan_v, 1.0);
    let _ = gfork_opt::savi_update_pair(sv_nan, 1.0, inf_v);
    let _ = gfork_opt::savi_update_pair(sv_nan, -inf_v, 1.0);
    let sv_nan_ok = sv_nan.n_pairs == 0 && sv_nan.log_w_sign == 0.0 && sv_nan.log_w_mag == 0.0 &&
                    sv_nan.fut_log_wealth == 0.0 && sv_nan.ons_a_sign == 1.0 && !sv_nan.rejected;

    var sv_big = gfork_opt::savi_init(0.05);
    let _ = gfork_opt::savi_update_pair(sv_big, -1e308, 1e308);
    let _ = gfork_opt::savi_update_pair(sv_big, -1e308, 1e308);
    let sv_big_ok = is_finite(sv_big.log_w_mag) && is_finite(sv_big.mag_ema) && sv_big.log_w_mag > 0.0;

    var sv_abs = gfork_opt::savi_init(0.05);
    sv_abs.log_w_sign = -49.5;
    sv_abs.log_w_mag = -49.5;
    sv_abs.fut_log_wealth = -49.5;
    sv_abs.bet_lam = 0.75;
    sv_abs.mag_lam = 0.75;
    sv_abs.fut_lam = 0.75;
    let _ = gfork_opt::savi_update_pair(sv_abs, 10.0, 1.0); // drops log_w_sign & log_w_mag past -50
    for _ in 0..80 { let _ = gfork_opt::savi_update_pair(sv_abs, 1.0, 10.0); } // wins drop fut past -50 & cannot revive sign/mag!
    for _ in 0..80 { let _ = gfork_opt::savi_update_pair(sv_abs, 10.0, 1.0); } // losses cannot revive fut!
    let sv_abs_ok = sv_abs.log_w_sign == -50.0 && sv_abs.log_w_mag == -50.0 &&
                    sv_abs.fut_log_wealth == -50.0 && !sv_abs.rejected && !sv_abs.early_kill;

    // Direct struct-init `alpha = 2.0` must clamp via `ons_log_thresh` (no false rejection at logW=0).
    var ms_a2 = gfork_opt::MagSaviTest { alpha: 2.0 };
    let _ = gfork_opt::mag_savi_update(ms_a2, 1.0, 1.0, 2.0);
    var sv_a2 = gfork_opt::SaviTest { alpha: 2.0 };
    let _ = gfork_opt::savi_update_pair(sv_a2, 1.0, 2.0);
    test::check(t, "T1_absorbing_floor_nan_overflow_and_alpha_guards",
                st_abs.log_wealth == -50.0 && !st_abs.rejected &&
                st_cross.log_wealth == -50.0 && !st_cross.rejected &&
                nan_noop_ok && md_fallback_ok && sv_nan_ok && sv_big_ok && sv_abs_ok &&
                !ms_a2.rejected && !sv_a2.rejected,
                str("abs=", st_abs.log_wealth, " cross=", st_cross.log_wealth, " sv_big=", sv_big_ok, " sv_abs=", sv_abs_ok));

    // EXP-GT1.1: Live-calibrated BCE (`N=988`, `max_diff=13.3`, mean gain ~+0.0852b):
    // Compare ONS-Kelly head-to-head against legacy fixed `2.5 * diff_ema` on the exact same draws!
    var rng: u64 = 0x54A0111122223333;
    var bce_rejs: i64 = 0;
    var bce_sum_w = 0.0;
    var ema_sum_w = 0.0;
    for _ in 0..200 {
        var ms = gfork_opt::mag_savi_init(0.05);
        var ema_lw = 0.0;
        var ema_d = 0.0;
        var ema_lam = 0.0;
        for step in 0..988 {
            let u = xorshift_u01(rng);
            let gain = if u < 0.88 { 0.165 } else { -0.50 };
            let _ = gfork_opt::mag_savi_update(ms, 1.0 - gain, 1.0, 13.3);
            let d = clamp(gain / 13.3, -1.0, 1.0);
            ema_lw = clamp(ema_lw + log(max(1.0 + ema_lam * d, 1e-12)), -50.0, 50.0);
            let w = max(0.08, 1.0 / (step + 5));
            ema_d = (1.0 - w) * ema_d + w * d;
            ema_lam = clamp(ema_d * 2.5, 0.0, 0.5);
        }
        if ms.rejected { bce_rejs += 1; }
        bce_sum_w += min(gfork_opt::mag_savi_wealth(ms), 1e6);
        ema_sum_w += exp(ema_lw);
    }
    let bce_mean_w = bce_sum_w / 200.0;
    let ema_mean_w = ema_sum_w / 200.0;
    test::check(t, "T1a_ons_kelly_bce_power_lift",
                bce_rejs >= 150 && bce_mean_w >= 40.0 && bce_mean_w >= 15.0 * ema_mean_w,
                str("bce_rejs=", bce_rejs, "/200 ons_w=", bce_mean_w, " ema_w=", ema_mean_w));

    // EXP-GT1.2: High-variance Rademacher (E[d]=+0.15, E[d^2]=1.0, N=500) -> positive mean logW & solid power.
    var rad_rejs: i64 = 0;
    var rad_sum_lw = 0.0;
    var lam_in_bounds = true;
    for _ in 0..200 {
        var ms = gfork_opt::mag_savi_init(0.05);
        for _t in 0..500 {
            let d = if xorshift_u01(rng) < 0.575 { 1.0 } else { -1.0 };
            let _ = gfork_opt::mag_savi_update(ms, 1.0 - d, 1.0, 1.0);
            if !is_finite(ms.bet_lam) || ms.bet_lam < 0.0 || ms.bet_lam > 0.75 { lam_in_bounds = false; }
        }
        if ms.rejected { rad_rejs += 1; }
        rad_sum_lw += ms.log_wealth;
    }
    let rad_mean_lw = rad_sum_lw / 200.0;
    test::check(t, "T1b_ons_kelly_high_variance_rademacher",
                rad_mean_lw > 1.0 && rad_rejs >= 80 && lam_in_bounds,
                str("rad_rejs=", rad_rejs, "/200 mean_lw=", rad_mean_lw));

    // EXP-GT1.3: Adversarial Null Type-I <= 0.05 across 1,000x500 Rademacher + 1,000x500 Cauchy (MagSaviTest + SaviTest incl. early_kill).
    var fp_rad_mag: i64 = 0;
    var fp_cauchy_mag: i64 = 0;
    var fp_cauchy_savi: i64 = 0;
    var fp_cauchy_fut: i64 = 0;
    for _ in 0..1000 {
        var mr = gfork_opt::mag_savi_init(0.05);
        for _t in 0..500 {
            let d = if xorshift_u01(rng) < 0.5 { 1.0 } else { -1.0 };
            let _ = gfork_opt::mag_savi_update(mr, 1.0 - d, 1.0, 1.0);
            if mr.rejected { fp_rad_mag += 1; break; }
        }
        var mc = gfork_opt::mag_savi_init(0.05);
        for _t in 0..500 {
            let c1 = cauchy_draw(rng);
            let c2 = cauchy_draw(rng);
            let _ = gfork_opt::mag_savi_update(mc, c1, c2, 10.0);
            if mc.rejected { fp_cauchy_mag += 1; break; }
        }
        var sc = gfork_opt::savi_init(0.05);
        var hit_rej = false;
        var hit_fut = false;
        for _t in 0..500 {
            let c1 = cauchy_draw(rng);
            let c2 = cauchy_draw(rng);
            let _ = gfork_opt::savi_update_pair(sc, c1, c2);
            if sc.rejected { hit_rej = true; }
            if gfork_opt::savi_early_killed(sc) { hit_fut = true; }
            if hit_rej && hit_fut { break; }
        }
        if hit_rej { fp_cauchy_savi += 1; }
        if hit_fut { fp_cauchy_fut += 1; }
    }
    // Verify `SaviTest` regression early_kill fires rapidly (<= 15 pairs on 1.30x regression).
    var sv_reg = gfork_opt::savi_init(0.05);
    for _ in 0..15 { let _ = gfork_opt::savi_update_pair(sv_reg, 1.30, 1.00); }
    test::check(t, "T1c_null_type1_1000x500_rademacher_and_cauchy",
                fp_rad_mag <= 50 && fp_cauchy_mag <= 50 && fp_cauchy_savi <= 50 && fp_cauchy_fut <= 50 &&
                gfork_opt::savi_early_killed(sv_reg) && !sv_reg.rejected,
                str("fp_rad=", fp_rad_mag, " fp_cm=", fp_cauchy_mag, " fp_cs=", fp_cauchy_savi, " fp_fut=", fp_cauchy_fut));
}

fn test_t2_ebh_select(t: test::Suite&) {
    var rng: u64 = 0x54A0EB4099887766;
    // EXP-GT1.4: K=16 null finalists under BOTH independent & shared-shock arbitrary dependence across 1,000 trials.
    var naive_fp: i64 = 0;
    var ebh_fp_ind: i64 = 0;
    var ebh_fp_dep: i64 = 0;
    var evs: f64[16] = [0.0; 16];
    var sel: bool[16] = [false; 16];
    for _ in 0..1000 {
        var any_naive = false;
        for k in 0..16 {
            var ms = gfork_opt::mag_savi_init(0.05);
            for _t in 0..100 {
                let d = if xorshift_u01(rng) < 0.5 { 1.0 } else { -1.0 };
                let _ = gfork_opt::mag_savi_update(ms, 1.0 - d, 1.0, 1.0);
            }
            let w = gfork_opt::mag_savi_wealth(ms);
            evs[k] = w;
            if w >= 20.0 { any_naive = true; }
        }
        if any_naive { naive_fp += 1; }
        if gfork_opt::ebh_select(evs[..], 0.05, sel[..]) > 0 { ebh_fp_ind += 1; }

        var ms_dep: gfork_opt::MagSaviTest[16] = [gfork_opt::mag_savi_init(0.05); 16];
        for _t in 0..100 {
            let common = if xorshift_u01(rng) < 0.5 { 0.7 } else { -0.7 };
            for k in 0..16 {
                let idio = if xorshift_u01(rng) < 0.5 { 0.3 } else { -0.3 };
                let _ = gfork_opt::mag_savi_update(ms_dep[k], 1.0 - (common + idio), 1.0, 1.0);
            }
        }
        for k in 0..16 { evs[k] = gfork_opt::mag_savi_wealth(ms_dep[k]); }
        if gfork_opt::ebh_select(evs[..], 0.05, sel[..]) > 0 { ebh_fp_dep += 1; }
    }
    test::check(t, "T2a_ebh_null_fwer_indep_and_arbitrary_dep",
                ebh_fp_ind <= 50 && ebh_fp_dep <= 50 && ebh_fp_ind * 4 < naive_fp,
                str("naive_fp=", naive_fp, "/1000 ebh_ind=", ebh_fp_ind, "/1000 ebh_dep=", ebh_fp_dep, "/1000"));

    // Mixed H1+H0 selection accuracy + unsorted exact boundaries/ties + mixed `+Inf` + stale-flag clear!
    let e_mix: f64[16] = [1.0, 120.0, 0.5, 2.0, 150.0, 0.8, 1.1, 200.0, 0.2, 1.5, 0.9, 1.0, 0.7, 3.0, 0.4, 1.2];
    let k_mix = gfork_opt::ebh_select(e_mix[..], 0.05, sel[..]);
    var cnt_sel: i64 = 0;
    for i in 0..16 { if sel[i] { cnt_sel += 1; } }
    let mix_ok = k_mix == 3 && cnt_sel == 3 && sel[1] && sel[4] && sel[7] && !sel[0] && !sel[13];

    // Unsorted / ascending boundary cases (K=4, alpha=0.05 -> r=1: 80, r=2: 40, r=3: 26.67, r=4: 20).
    let b1: f64[4] = [1.0, 39.9, 1.0, 80.0];
    let b2: f64[4] = [1.0, 40.0, 1.0, 40.0];
    let b0: f64[4] = [19.99, 26.66, 39.99, 79.99];
    var s4: bool[4] = [true; 4];
    let r1 = gfork_opt::ebh_select(b1[..], 0.05, s4[..]);
    let s1_ok = r1 == 1 && !s4[0] && !s4[1] && !s4[2] && s4[3];
    for i in 0..4 { s4[i] = true; }
    let r2 = gfork_opt::ebh_select(b2[..], 0.05, s4[..]);
    let s2_ok = r2 == 2 && !s4[0] && s4[1] && !s4[2] && s4[3];
    for i in 0..4 { s4[i] = true; }
    let r0 = gfork_opt::ebh_select(b0[..], 0.05, s4[..]);
    let s0_ok = r0 == 0 && !s4[0] && !s4[1] && !s4[2] && !s4[3];
    var empty_sel: bool[0] = [];
    let r2_cnt = gfork_opt::ebh_select(b2[..], 0.05, empty_sel[..]);

    // Mixed valid + `+Inf` + `NaN`: valid `80.0` MUST be selected while `+Inf`/`NaN` MUST remain false!
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let inf_v = float_text::f64_from_bits(0x7FF0000000000000);
    let mixed_inf: f64[4] = [inf_v, 80.0, nan_v, 1.0];
    for i in 0..4 { s4[i] = true; }
    let r_mi = gfork_opt::ebh_select(mixed_inf[..], 0.05, s4[..]);
    let mi_ok = r_mi == 1 && !s4[0] && s4[1] && !s4[2] && !s4[3];

    // Fail-closed on all-invalid e-vals, alpha<=0, alpha=+Inf, NaN alpha, empty e_vals, truncated selected.
    let bad_e: f64[4] = [nan_v, inf_v, -inf_v, -100.0];
    for i in 0..4 { s4[i] = true; }
    let r_bad = gfork_opt::ebh_select(bad_e[..], 0.05, s4[..]);
    let bad_clr = !s4[0] && !s4[1] && !s4[2] && !s4[3];
    for i in 0..4 { s4[i] = true; }
    let r_a0 = gfork_opt::ebh_select(b2[..], 0.0, s4[..]);
    let r_aneg = gfork_opt::ebh_select(b2[..], -0.05, s4[..]);
    let r_ainf = gfork_opt::ebh_select(b2[..], inf_v, s4[..]);
    let r_an = gfork_opt::ebh_select(b2[..], nan_v, s4[..]);
    let empty_e: f64[0] = [];
    let r_emp = gfork_opt::ebh_select(empty_e[..], 0.05, empty_sel[..]);
    var trunc_s: bool[2] = [true, true];
    let r_tr = gfork_opt::ebh_select(b2[..], 0.05, trunc_s[..]);
    // Heap fallback `k = 80 > 64`: 4 signals >= 80/(0.05*4) = 400.0 among 76 nulls.
    var e80: f64[80] = [1.0; 80];
    var s80: bool[80] = [false; 80];
    e80[5] = 500.0; e80[23] = 450.0; e80[61] = 420.0; e80[79] = 400.0;
    let r80 = gfork_opt::ebh_select(e80[..], 0.05, s80[..]);
    let s80_ok = r80 == 4 && s80[5] && s80[23] && s80[61] && s80[79] && !s80[0] && !s80[40];
    test::check(t, "T2b_ebh_boundaries_mixed_inf_and_fail_closed_guards",
                mix_ok && s1_ok && s2_ok && s0_ok && r2_cnt == 2 && mi_ok && s80_ok &&
                r_bad == 0 && bad_clr && r_a0 == 0 && r_aneg == 0 && r_ainf == 0 && r_an == 0 &&
                r_emp == 0 && r_tr == 0 && !trunc_s[0] && !trunc_s[1],
                str("mix=", mix_ok, " s1=", s1_ok, " s2=", s2_ok, " s0=", s0_ok, " mi=", mi_ok, " s80=", s80_ok));
}

fn test_t3_valid_martingale_frustration(t: test::Suite&) {
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let inf_v = float_text::f64_from_bits(0x7FF0000000000000);

    // Direct `OnsFrustration` unit tests: step-1 predictability, absorbing -50 (seeded + crossed),
    // direct NaN/Inf no-op, invalid alpha clamping, and exact `-log(alpha)` threshold crossing!
    var f_pred = gfork_opt::ons_frustration_init(0.05);
    let fw1 = gfork_opt::ons_frustration_update(f_pred, 1.0);
    let f_pred_ok = abs(fw1 - 1.0) < 1e-12 && f_pred.log_wealth == 0.0 && f_pred.bet_lam > 0.0 && !f_pred.frustrated;

    var f_nan = gfork_opt::ons_frustration_init(0.05);
    let _ = gfork_opt::ons_frustration_update(f_nan, nan_v);
    let _ = gfork_opt::ons_frustration_update(f_nan, inf_v);
    let _ = gfork_opt::ons_frustration_update(f_nan, -inf_v);
    let f_nan_ok = f_nan.n_obs == 0 && f_nan.log_wealth == 0.0 && f_nan.ons_a == 1.0 && !f_nan.frustrated;

    var f_abs = gfork_opt::ons_frustration_init(0.05);
    f_abs.log_wealth = -49.5;
    f_abs.bet_lam = 0.75;
    let _ = gfork_opt::ons_frustration_update(f_abs, -1.0); // crosses <= -50.0!
    for _ in 0..100 { let _ = gfork_opt::ons_frustration_update(f_abs, 1.0); }
    let f_abs_ok = f_abs.log_wealth == -50.0 && !f_abs.frustrated;

    var f_a2 = gfork_opt::OnsFrustration { alpha: 2.0 };
    let _ = gfork_opt::ons_frustration_update(f_a2, 0.0);
    var f_hit = gfork_opt::ons_frustration_init(0.05);
    for _ in 0..20 { let _ = gfork_opt::ons_frustration_update(f_hit, 1.0); }
    let f_hit_ok = f_hit.frustrated && gfork_opt::ons_frustration_wealth(f_hit) >= 20.0 && !f_a2.frustrated;
    test::check(t, "T3_direct_ons_frustration_unit_invariants",
                f_pred_ok && f_nan_ok && f_abs_ok && f_hit_ok,
                str("pred=", f_pred_ok, " nan=", f_nan_ok, " abs=", f_abs_ok, " hit=", f_hit_ok));

    var rng: u64 = 0x54A0F70577778888;
    // EXP-GT1.5: 200x40 noisy stationary tactics (Gaussian-like + Cauchy) -> old *=1.18 gave 200/200 (100% FP);
    // valid ONS-martingale frustration MUST keep false prunes <= 10/200 (<= 5%, empirically 0-3/200)!
    var fp_stat_gauss: i64 = 0;
    var fp_stat_cauchy: i64 = 0;
    for _ in 0..200 {
        var sw = gfork_opt::MetaVilleSwitch {};
        var tabu = gfork_opt::TabuSet {};
        gfork_opt::meta_switch_init(sw, tabu, 0.05, 8, 0x101);
        for _step in 0..40 {
            let noise = (xorshift_u01(rng) + xorshift_u01(rng) + xorshift_u01(rng) - 1.5) * 0.08;
            let _, switched = gfork_opt::meta_switch_observe(sw, tabu, gfork_opt::META_TACTIC_LINEAR_LOO,
                                                             0.25 + noise, 1.5, 2.0, 96, 0.2);
            if switched || (gfork_opt::meta_switch_pruned_mask(sw) & 1) != 0 {
                fp_stat_gauss += 1;
                break;
            }
        }
        var swc = gfork_opt::MetaVilleSwitch {};
        var tabuc = gfork_opt::TabuSet {};
        gfork_opt::meta_switch_init(swc, tabuc, 0.05, 8, 0x202);
        for _step in 0..40 {
            let loss = 0.25 + 0.05 * cauchy_draw(rng);
            let _, switched = gfork_opt::meta_switch_observe(swc, tabuc, gfork_opt::META_TACTIC_LINEAR_LOO,
                                                             loss, 1.5, 2.0, 96, 0.2);
            if switched || (gfork_opt::meta_switch_pruned_mask(swc) & 1) != 0 {
                fp_stat_cauchy += 1;
                break;
            }
        }
    }
    test::check(t, "T3a_stationary_noisy_and_cauchy_zero_false_prune",
                fp_stat_gauss <= 10 && fp_stat_cauchy <= 10,
                str("fp_gauss=", fp_stat_gauss, "/200 fp_cauchy=", fp_stat_cauchy, "/200"));

    // Monotone progress -> 0% false-stop & e_val <= 1.0!
    var sw_prog = gfork_opt::MetaVilleSwitch {};
    var tabu_p = gfork_opt::TabuSet {};
    gfork_opt::meta_switch_init(sw_prog, tabu_p, 0.05, 4, 0x303);
    var prog_switched = false;
    for step in 0..60 {
        let loss = 1.0 - step * 0.01;
        let _, switched = gfork_opt::meta_switch_observe(sw_prog, tabu_p, gfork_opt::META_TACTIC_LINEAR_LOO,
                                                         loss, 2.0, 5.0, 96, 0.1);
        if switched { prog_switched = true; }
    }
    let prog_ok = !prog_switched && (gfork_opt::meta_switch_pruned_mask(sw_prog) == 0) &&
                  sw_prog.slots[0].e_val <= 1.0 + 1e-9;

    // Monotone degradation (loss worsening even with positive mdl_gain!) -> valid ONS frustration prunes & switches!
    var sw_deg = gfork_opt::MetaVilleSwitch {};
    var tabu_d = gfork_opt::TabuSet {};
    gfork_opt::meta_switch_init(sw_deg, tabu_d, 0.05, 4, 0x404);
    var deg_switched = false;
    for step in 0..60 {
        let loss = 0.10 + step * 0.05;
        let _, switched = gfork_opt::meta_switch_observe(sw_deg, tabu_d, gfork_opt::META_TACTIC_LINEAR_LOO,
                                                         loss, 2.0, 1.0, 96, 0.1);
        if switched { deg_switched = true; break; }
    }
    // Non-finite loss stream -> triggers frustration fail-closed!
    var sw_nan = gfork_opt::MetaVilleSwitch {};
    var tabu_n = gfork_opt::TabuSet {};
    gfork_opt::meta_switch_init(sw_nan, tabu_n, 0.05, 4, 0x505);
    var nan_switched = false;
    for _ in 0..20 {
        let _, switched = gfork_opt::meta_switch_observe(sw_nan, tabu_n, gfork_opt::META_TACTIC_LINEAR_LOO,
                                                         nan_v, 2.0, 1.0, 96, 0.1);
        if switched { nan_switched = true; break; }
    }
    // Direct struct-literal `alpha: 0.01` must sync `threshold = 100.0` (must NOT trip early at e_val=20)!
    var sw_sync = gfork_opt::MetaVilleSwitch { alpha: 0.01, min_stalls: 4 };
    var tabu_sy = gfork_opt::TabuSet {};
    let _, _ = gfork_opt::meta_switch_observe(sw_sync, tabu_sy, gfork_opt::META_TACTIC_LINEAR_LOO, 0.2, 2.0, 1.0, 96, 0.1);
    let sync_ok = abs(sw_sync.threshold - 100.0) < 1e-9 && abs(sw_sync.slots[0].frust.alpha - 0.01) < 1e-9;

    test::check(t, "T3b_monotone_progress_kept_degradation_nan_pruned_and_alpha_sync",
                prog_ok && deg_switched && sw_deg.slots[0].frust.frustrated &&
                (gfork_opt::meta_switch_pruned_mask(sw_deg) & 1) != 0 &&
                nan_switched && (gfork_opt::meta_switch_pruned_mask(sw_nan) & 1) != 0 && sync_ok,
                str("prog=", prog_ok, " deg=", deg_switched, " nan=", nan_switched, " sync=", sync_ok));
}

fn test_t4_proxy_gate_tail_inverted_u(t: test::Suite&) {
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let inf_v = float_text::f64_from_bits(0x7FF0000000000000);

    // EXP-GT2.1a: Hard Inverted-U (n=24: monotone on 0..18, 100% inverted on top quartile 18..24).
    // Test sorted, reversed, & shuffled orders on BOTH `proxy_gate_record`, `proxy_gate_eval`, & `proxy_gate_check_calibration`!
    var hard_lo: f64[24] = [0.0; 24];
    var hard_hi: f64[24] = [0.0; 24];
    var hard_lo_rev: f64[24] = [0.0; 24];
    var hard_hi_rev: f64[24] = [0.0; 24];
    var hard_lo_shf: f64[24] = [0.0; 24];
    var hard_hi_shf: f64[24] = [0.0; 24];
    for i in 0..24 {
        let a = 10.0 + i;
        hard_lo[i] = a;
        hard_hi[i] = if i < 18 { a } else { 27.0 - 0.6 * (i - 17) };
    }
    for i in 0..24 {
        hard_lo_rev[i] = hard_lo[23 - i];
        hard_hi_rev[i] = hard_hi[23 - i];
        let sidx = (i * 7 + 5) % 24;
        hard_lo_shf[i] = hard_lo[sidx];
        hard_hi_shf[i] = hard_hi[sidx];
    }
    let rho_hard_g = prof::spearman_rho(hard_lo[..], hard_hi[..]);
    let ev_h_ok, _, _ = prof::proxy_gate_eval(hard_lo[..], hard_hi[..], 0.6, 0.50, 6);
    let ev_hr_ok, _, _ = prof::proxy_gate_eval(hard_lo_rev[..], hard_hi_rev[..], 0.6, 0.50, 6);
    let ev_hs_ok, _, _ = prof::proxy_gate_eval(hard_lo_shf[..], hard_hi_shf[..], 0.6, 0.50, 6);
    var pg_hard = gfork_opt::ProxyGate {};
    var pg_rev = gfork_opt::ProxyGate {};
    var pg_shuf = gfork_opt::ProxyGate {};
    for i in 0..24 {
        let _ = gfork_opt::proxy_gate_record(pg_hard, hard_lo[i], hard_hi[i]);
        let _ = gfork_opt::proxy_gate_record(pg_rev, hard_lo_rev[i], hard_hi_rev[i]);
        let _ = gfork_opt::proxy_gate_record(pg_shuf, hard_lo_shf[i], hard_hi_shf[i]);
    }
    var pg_cal_h = gfork_opt::ProxyGate {};
    let cal_h_ok, cal_h_rho, _ = gfork_opt::proxy_gate_check_calibration(pg_cal_h, hard_lo[..], hard_hi[..], 0.50);
    test::check(t, "T4a_hard_inverted_u_trips_sorted_reversed_shuffled_and_calib",
                rho_hard_g >= 0.6 && !ev_h_ok && !ev_hr_ok && !ev_hs_ok &&
                pg_hard.disabled && pg_hard.last_tail_rho < 0.0 && pg_rev.disabled && pg_shuf.disabled &&
                !cal_h_ok && cal_h_rho >= 0.6 && pg_cal_h.disabled && pg_cal_h.last_tail_rho < 0.0,
                str("rho_g=", rho_hard_g, " tail=", pg_hard.last_tail_rho, " cal=", cal_h_ok));

    // EXP-GT2.1b: Smooth Inverted-U (sorted/reversed/shuffled) + Top-Quartile Cliff Collapse ([1..15, 10,10,10,10,10])!
    var sm_lo: f64[32] = [0.0; 32];
    var sm_hi: f64[32] = [0.0; 32];
    for i in 0..32 {
        let u = (i + 1) / 32.0;
        sm_lo[i] = 10.0 + 4.0 * u;
        sm_hi[i] = 10.0 + 10.0 * u - 7.5 * u * u * u;
    }
    let rho_sm_g = prof::spearman_rho(sm_lo[..], sm_hi[..]);
    let ev_sm_ok, _, _ = prof::proxy_gate_eval(sm_lo[..], sm_hi[..], 0.6, 0.50, 6);
    var pg_sm = gfork_opt::ProxyGate {};
    var pg_sm_rev = gfork_opt::ProxyGate {};
    var pg_sm_shf = gfork_opt::ProxyGate {};
    for i in 0..32 {
        let _ = gfork_opt::proxy_gate_record(pg_sm, sm_lo[i], sm_hi[i]);
        let _ = gfork_opt::proxy_gate_record(pg_sm_rev, sm_lo[31 - i], sm_hi[31 - i]);
        let sidx = (i * 11 + 3) % 32;
        let _ = gfork_opt::proxy_gate_record(pg_sm_shf, sm_lo[sidx], sm_hi[sidx]);
    }
    // Top-quartile cliff collapse: b jumps down 36% at t0 (`15 -> 10`) then stays flat at 10 -> MUST TRIP!
    var cl_lo: f64[20] = [0.0; 20];
    var cl_hi: f64[20] = [0.0; 20];
    for i in 0..20 {
        cl_lo[i] = 1.0 + i;
        cl_hi[i] = if i < 15 { 1.0 + i } else { 10.0 };
    }
    let cl_rho_g = prof::spearman_rho(cl_lo[..], cl_hi[..]);
    let cl_tail_ok, _ = prof::proxy_tail_ok(cl_lo[..], cl_hi[..], 0.25);
    test::check(t, "T4b_smooth_and_cliff_inverted_u_trip_all_orders",
                rho_sm_g >= 0.6 && !ev_sm_ok && pg_sm.disabled && pg_sm.last_tail_rho < 0.25 &&
                pg_sm_rev.disabled && pg_sm_shf.disabled && cl_rho_g >= 0.6 && !cl_tail_ok,
                str("sm_tail=", pg_sm.last_tail_rho, " cl_rho=", cl_rho_g, " cl_ok=", cl_tail_ok));

    // EXP-GT2.1c: Flat Plateau (exact + alternating jitter + ramp-into-plateau incremental prefixes `12..24`) & clean monotone PASS!
    var pl_lo: f64[24] = [0.0; 24];
    var pl_hi: f64[24] = [0.0; 24];
    var pl_jit_hi: f64[24] = [0.0; 24];
    var mono_hi: f64[24] = [0.0; 24];
    for i in 0..24 {
        let a = 10.0 + i;
        pl_lo[i] = a;
        mono_hi[i] = a * 1.02;
        pl_hi[i] = if i < 18 { a } else { 27.0 };
        // Descending micro-jitter (`<= 0.25 <= 5% * 17.0`) across the plateau!
        pl_jit_hi[i] = if i < 18 { a } else { 27.0 - 0.05 * (i - 18) };
    }
    var prefixes_ok = true;
    for m in 12..25 {
        let tok_e, _ = prof::proxy_tail_ok(pl_lo[0..m], pl_hi[0..m], 0.25);
        let tok_j, _ = prof::proxy_tail_ok(pl_lo[0..m], pl_jit_hi[0..m], 0.25);
        let ev_j, _, _ = prof::proxy_gate_eval(pl_lo[0..m], pl_jit_hi[0..m], 0.6, 0.35, 6);
        if !tok_e || !tok_j || !ev_j { prefixes_ok = false; }
    }
    var pg_pl = gfork_opt::ProxyGate {};
    var pg_jit = gfork_opt::ProxyGate {};
    var pg_mono = gfork_opt::ProxyGate {};
    for i in 0..24 {
        let _ = gfork_opt::proxy_gate_record(pg_pl, pl_lo[i], pl_hi[i]);
        let _ = gfork_opt::proxy_gate_record(pg_jit, pl_lo[i], pl_jit_hi[i]);
        let _ = gfork_opt::proxy_gate_record(pg_mono, pl_lo[i], mono_hi[i]);
    }
    // Verify `proxy_gate_check_calibration` passing sync + `proxy_gate_reset` + 32-pair ring rollover.
    let cal_ok, cal_rho, _ = gfork_opt::proxy_gate_check_calibration(pg_cal_h, pl_lo[..], mono_hi[..], 0.25);
    let cal_sync_ok = cal_ok && !pg_cal_h.disabled && cal_rho > 0.99 && pg_cal_h.last_tail_rho > 0.99 && pg_cal_h.n_pairs == 24;
    var pg_ring = gfork_opt::ProxyGate {};
    for i in 0..40 {
        let v = 10.0 + i;
        let _ = gfork_opt::proxy_gate_record(pg_ring, v, v);
    }
    let ring_ok = !pg_ring.disabled && pg_ring.n_pairs == 40 && pg_ring.last_tail_rho > 0.99;
    gfork_opt::proxy_gate_reset(pg_cal_h);
    let reset_ok = !pg_cal_h.disabled && pg_cal_h.n_pairs == 0 && pg_cal_h.last_rho == 1.0 && pg_cal_h.last_tail_rho == 1.0;
    test::check(t, "T4c_flat_plateau_prefixes_monotone_calib_ring_and_reset",
                prefixes_ok && !pg_pl.disabled && !pg_jit.disabled && !pg_mono.disabled &&
                cal_sync_ok && ring_ok && reset_ok,
                str("pfx=", prefixes_ok, " cal=", cal_sync_ok, " ring=", ring_ok, " rst=", reset_ok));

    // T4d: `n=11` vs `n=12` engagement boundary, tied-`a` permutation invariance, negative `lo`/`hi`,
    // and fail-closed `is_finite` / `min_rho` / `min_tail_rho` / `1e308` overflow guards!
    var b11_lo: f64[11] = [0.0; 11];
    var b11_hi: f64[11] = [0.0; 11];
    var b12_lo: f64[12] = [0.0; 12];
    var b12_hi: f64[12] = [0.0; 12];
    for i in 0..12 {
        let a = 1.0 + i;
        let bv = if i < 8 { a } else { 8.0 - 1.5 * (i - 7) };
        b12_lo[i] = a; b12_hi[i] = bv;
        if i < 11 { b11_lo[i] = a; b11_hi[i] = bv; }
    }
    let ok11, _ = prof::proxy_tail_ok(b11_lo[..], b11_hi[..], 0.25);
    let ok12, _ = prof::proxy_tail_ok(b12_lo[..], b12_hi[..], 0.25);
    // NaN fail-close MUST trigger even when `n < 12`!
    b11_lo[3] = nan_v;
    let ok11_nan, _ = prof::proxy_tail_ok(b11_lo[..], b11_hi[..], 0.25);

    // Tied-`a` permutation invariance straddling the `t0 = 8` quartile boundary (indices 7 & 8)!
    let tie_a1: f64[12] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 9.0, 9.0, 10.0, 11.0, 12.0];
    let tie_b1: f64[12] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 12.0, 2.0, 10.0, 11.0, 12.0];
    let tie_a2: f64[12] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 9.0, 9.0, 10.0, 11.0, 12.0];
    let tie_b2: f64[12] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 2.0, 12.0, 10.0, 11.0, 12.0];
    let t_ok1, t_r1 = prof::proxy_tail_ok(tie_a1[..], tie_b1[..], 0.25);
    let t_ok2, t_r2 = prof::proxy_tail_ok(tie_a2[..], tie_b2[..], 0.25);
    let tie_inv_ok = t_ok1 == t_ok2 && abs(t_r1 - t_r2) < 1e-12;

    // Negative `lo`/`hi` in `proxy_gate_record`: monotone negative PASS, inverted-U negative TRIP!
    var pg_neg_ok = gfork_opt::ProxyGate {};
    var pg_neg_inv = gfork_opt::ProxyGate {};
    for i in 0..16 {
        let a = -50.0 + i * 2.0;
        let _ = gfork_opt::proxy_gate_record(pg_neg_ok, a, a - 1.0);
        let b_inv = if i < 12 { a } else { -28.0 - 3.0 * (i - 11) };
        let _ = gfork_opt::proxy_gate_record(pg_neg_inv, a, b_inv);
    }

    // Fail-closed `is_finite` (even before `min_pairs`), NaN `min_rho`, `min_tail_rho > 1.0`, & calibration NaN!
    var pg_nan = gfork_opt::ProxyGate {};
    let r_nan1 = gfork_opt::proxy_gate_record(pg_nan, nan_v, 1.0);
    var pg_inf = gfork_opt::ProxyGate {};
    let r_inf1 = gfork_opt::proxy_gate_record(pg_inf, 1.0, inf_v);
    var pg_mrho = gfork_opt::ProxyGate { min_rho: nan_v };
    for i in 0..8 { let _ = gfork_opt::proxy_gate_record(pg_mrho, 1.0 + i, 1.0 + i); }
    let ev_nan_tr, _, _ = prof::proxy_gate_eval(pl_lo[..], pl_hi[..], 0.6, 0.35, 6, nan_v);
    let tok_gt1, _ = prof::proxy_tail_ok(pl_lo[..], pl_hi[..], 1.5);
    var pg_cal_bad = gfork_opt::ProxyGate {};
    let cal_bad_ok, _, _ = gfork_opt::proxy_gate_check_calibration(pg_cal_bad, b11_lo[..], b11_hi[..], 0.25);

    // Heap fallback `n = 80 > 64` (`q = 20 > 16`): shuffled inverted-U trips, monotone passes!
    var b80_lo: f64[80] = [0.0; 80];
    var b80_inv: f64[80] = [0.0; 80];
    var b80_mono: f64[80] = [0.0; 80];
    for i in 0..80 {
        let idx = (i * 17 + 9) % 80;
        let a = 10.0 + idx;
        b80_lo[i] = a;
        b80_mono[i] = a * 1.01;
        b80_inv[i] = if idx < 60 { a } else { 69.0 - 0.8 * (idx - 59) };
    }
    let ok80_inv, r80_inv = prof::proxy_tail_ok(b80_lo[..], b80_inv[..], 0.25);
    let ok80_mono, r80_mono = prof::proxy_tail_ok(b80_lo[..], b80_mono[..], 0.25);
    let ev80_inv, _, _ = prof::proxy_gate_eval(b80_lo[..], b80_inv[..], 0.6, 0.80, 6);
    let ev80_mono, _, _ = prof::proxy_gate_eval(b80_lo[..], b80_mono[..], 0.6, 0.25, 6);
    let heap80_ok = !ok80_inv && r80_inv < -0.9 && ok80_mono && r80_mono > 0.99 && !ev80_inv && ev80_mono;

    // `+/-1.05e308` overflow guard: raw `max - min = 2.10e308` overflows f64 to `+Inf`, so half-scaled drop/spread is required!
    var big_lo: f64[12] = [0.0; 12];
    var big_inv: f64[12] = [0.0; 12];
    var big_mono: f64[12] = [0.0; 12];
    for i in 0..12 {
        let a = (i - 5.5) * 2.0e307;
        big_lo[i] = a;
        big_mono[i] = a;
        big_inv[i] = if i < 8 { (i - 3.5) * 3.0e307 } else { 1.05e308 - (i - 7) * 1.0e307 };
    }
    let ok_big_inv, r_big_inv = prof::proxy_tail_ok(big_lo[..], big_inv[..], 0.25);
    let ok_big_mono, r_big_mono = prof::proxy_tail_ok(big_lo[..], big_mono[..], 0.25);
    let big_ok = !ok_big_inv && is_finite(r_big_inv) && r_big_inv < 0.0 && ok_big_mono && r_big_mono > 0.99;

    test::check(t, "T4d_boundary_ties_negative_and_fail_closed_guards",
                ok11 && !ok12 && !ok11_nan && tie_inv_ok && !pg_neg_ok.disabled && pg_neg_inv.disabled &&
                !r_nan1 && pg_nan.disabled && pg_nan.last_rho == 0.0 && pg_nan.last_tail_rho == 0.0 &&
                !r_inf1 && pg_inf.disabled && pg_inf.last_rho == 0.0 && pg_inf.last_tail_rho == 0.0 &&
                pg_mrho.disabled && !ev_nan_tr && !tok_gt1 && heap80_ok && big_ok &&
                !cal_bad_ok && pg_cal_bad.disabled && pg_cal_bad.last_rho == 0.0 && pg_cal_bad.last_tail_rho == 0.0,
                str("11=", ok11, " 12=", ok12, " tie=", tie_inv_ok, " h80=", heap80_ok, " big=", big_ok));
}

fn main() {
    var t = test::begin();
    test_t1_ons_kelly_savi(t);
    test_t2_ebh_select(t);
    test_t3_valid_martingale_frustration(t);
    test_t4_proxy_gate_tail_inverted_u(t);
    let rc = test::finish(t, "54A-SAVI-ONS-KELLY-TAIL-GOODHART");
    if rc != 0 { exit(rc); }
}
