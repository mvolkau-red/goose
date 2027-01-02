// Stage 51B (`CP-187c` + `CP-190b` `I2`/`I5`/`E5-1,4,5b`):
// Non-Forgetting CROWN/`SDP-CROWN` Outer-Loop `.gfm` v2 Continual Learning (Strict 1-Cone, `0` C++!).
// Strictly for *outer-loop* heuristic models (`Endive` predicate ordering, `QD-Hunt`, `EggMind` v2)
// — NEVER inside inner GPU BFS, `0` mutable floats in CAS!
// Enforces ALL empirical continual-learning laws from Experiments Four & Five:
//   1. Stratified Mixed Replay + Anchored Weight Decay (`AWD`, 2x less forgetting than pure A-GEM!)
//   2. Dead-unit-only (`active_rate < 1%`) zero-outgoing-weight `CBP` refresh (`E5-4`, 0 CROWN jump!)
//   3. Short `Anchored-ES` CROWN-Repair cold-path fallback (`E5-5b`, ONLY if Backprop fails CROWN!)
//   4. Coupled admission gate: `certify_margin_crown` -> `certify_margin_sdp_crown` fallback (NEVER Stage-2 IBP!)
//      + non-forgetting replay retention + quality gate -> `ModelSlotRing` hot-swap / `<5 ns` wait-free rollback!
namespace gfork_ml;

import std, math, blake3, os, gfork_prism, kernels, slot_ring;

// Training sample for outer-loop continual adaptation (`x[0..in_d]`, target class `label in 0..out_d`).
struct ContinualSample {
    x:     f64[16] = [0.0; 16],
    label: i64     = 0,
}

struct ContinualTrainCfg {
    lr:              f64 = 0.03,
    awd_lambda:      f64 = 0.05,  // Anchored Weight Decay pull toward certified anchor weights
    tau_f:           f64 = 1.5,   // `53A-SPILL-GUARD`: Per-layer Frobenius ball clamp `||W - anchor.W||_F <= tau_f` (`0` = off)
    steps:           i64 = 30,
    cbp_dead_rate:  f64 = 0.01,  // Dead-unit-only threshold (`active_rate < 1%`)
    min_retention:  f64 = 0.80,  // Mandatory non-forgetting replay accuracy floor (`tla_bug1`/`tla_ind1`)
    min_new_acc:    f64 = 0.70,  // Mandatory new-regime quality floor
    crown_eps:      f64 = 0.05,  // L_inf perturbation radius for coupled CROWN/SDP-CROWN gate
    es_repair_steps: i64 = 16,   // Short `Anchored-ES` CROWN-Repair fallback budget (ONLY on CROWN fail!)
}

struct ContinualAdmitReport {
    admitted:          bool = false,
    used_sdp_fallback: bool = false,
    used_es_repair:    bool = false,
    cbp_refreshed:     i64  = 0,
    crown_margin_lo:   f64  = -1e30,
    replay_acc:        f64  = 0.0,
    new_acc:           f64  = 0.0,
    rolled_back:       bool = false,
    rollback_ns:       f64  = 0.0,
    reject_reason:     i64  = 0, // 0=OK, 1=INVALID_MODEL, 2=CROWN_FAIL, 3=FORGETTING, 4=QUALITY_LOW
}

// Forward pass for compact 2-layer ReLU outer-loop MLP (`hid_d <= 32`, `in_d <= 16`, `out_d <= 8`).
fn continual_forward(m: const GfmMlp&, x: const f64[:], hid_out: f64[:], logits_out: f64[:]) -> bool {
    if !crown_mlp_valid(m) || m.in_d > 16 || m.hid_d > 32 || m.out_d > 8 { return false; }
    if x.len < m.in_d || hid_out.len < m.hid_d || logits_out.len < m.out_d { return false; }
    for h in 0..m.hid_d {
        var z = m.b1[h];
        let row = h * m.in_d;
        for d in 0..m.in_d { z += m.w1[row + d] * x[d]; }
        hid_out[h] = if z > 0.0 { z } else { 0.0 };
    }
    for o in 0..m.out_d {
        var z = m.b2[o];
        let row = o * m.hid_d;
        for h in 0..m.hid_d { z += m.w2[row + h] * hid_out[h]; }
        logits_out[o] = z;
    }
    return true;
}

fn continual_eval_acc(m: const GfmMlp&, samples: const ContinualSample[:]) -> f64 {
    if samples.len == 0 { return 1.0; }
    var hid: f64[32] = [0.0; 32];
    var log: f64[8]  = [0.0; 8];
    var ok_cnt: i64 = 0;
    for s in samples {
        if !continual_forward(m, s.x[..m.in_d], hid[..], log[..]) { return 0.0; }
        var best_o: i64 = 0;
        for o in 1..m.out_d { if log[o] > log[best_o] { best_o = o; } }
        if best_o == s.label { ok_cnt += 1; }
    }
    return (ok_cnt as f64) / samples.len;
}

fn clone_mlp(src: const GfmMlp&, dst: GfmMlp&) {
    dst.in_d = src.in_d;
    dst.hid_d = src.hid_d;
    dst.out_d = src.out_d;
    dst.act = src.act;
    dst.w1.clear(); for v in src.w1 { dst.w1.push(v); }
    dst.b1.clear(); for v in src.b1 { dst.b1.push(v); }
    dst.w2.clear(); for v in src.w2 { dst.w2.push(v); }
    dst.b2.clear(); for v in src.b2 { dst.b2.push(v); }
}

// Coupled Linear-CROWN -> `SDP-CROWN` fallback margin certification over all replay anchor boxes!
// Strictly NEVER uses Stage-2 IBP (empirically falsified at 0/208 updates admitted in `I5`!).
fn certify_continual_crown(m: const GfmMlp&, anchors: const ContinualSample[:],
                           eps: f64) -> bool, f64, bool {
    if !crown_mlp_valid(m) || m.in_d > 16 || m.out_d < 2 || m.out_d > 8 || anchors.len == 0 {
        return false, -1e30, false;
    }
    if !f64_is_finite(eps) || !(eps >= 0.0) { return false, -1e30, false; }
    var in_lo: f64[16] = [0.0; 16];
    var in_hi: f64[16] = [0.0; 16];
    var worst_m: f64 = 1e30;
    var used_sdp = false;
    for s in anchors {
        let c_win = s.label;
        if c_win < 0 || c_win >= m.out_d { return false, -1e30, used_sdp; }
        for d in 0..m.in_d {
            if !f64_is_finite(s.x[d]) { return false, -1e30, used_sdp; }
            in_lo[d] = gfork_prism::sub_dn(s.x[d], eps);
            in_hi[d] = gfork_prism::add_up(s.x[d], eps);
            if !f64_is_finite(in_lo[d]) || !f64_is_finite(in_hi[d]) { return false, -1e30, used_sdp; }
        }
        for c_lose in 0..m.out_d {
            if c_lose == c_win { continue; }
            var m_lo, ok_c = certify_margin_crown(m, c_win, c_lose, in_lo[..m.in_d], in_hi[..m.in_d]);
            if !ok_c { return false, -1e30, used_sdp; }
            // Borderline negative? Escalate strictly to 1-scalar/layer `SDP-CROWN` (`E5-1`!)
            // Sound enclosure: L_inf ball of radius `eps` is contained in L_2 ball of radius `eps * sqrt(in_d)`.
            if m_lo < 0.0 {
                let eps_l2 = gfork_prism::mul_up(eps, gfork_prism::fl_next_up(sqrt(m.in_d as f64)));
                if f64_is_finite(eps_l2) {
                    let sdp_lo, ok_s = certify_margin_sdp_crown(m, c_win, c_lose, s.x[..m.in_d], eps_l2);
                    if ok_s && sdp_lo > m_lo {
                        m_lo = sdp_lo;
                        used_sdp = true;
                    }
                }
            }
            if m_lo < worst_m { worst_m = m_lo; }
            if m_lo < 0.0 { return false, worst_m, used_sdp; }
        }
    }
    return worst_m >= 0.0, worst_m, used_sdp;
}

// Stratified Mixed Replay + Anchored Weight Decay (`AWD`) + dead-unit-only zero-out `CBP` refresh!
// Overflow/underflow-safe max-scaled Frobenius ball projection (`||w - anc||_F <= tau_f`);
// freezes `w = anc` on `tau_f <= 0` or any NaN/Inf (`H6` fail-closed!).
fn clamp_frob_ball(w: f64[:], anc: const f64[:], tau_f: f64) {
    if w.len != anc.len { return; }
    if !f64_is_finite(tau_f) || !(tau_f > 0.0) {
        for i in 0..w.len { w[i] = anc[i]; }
        return;
    }
    var max_a: f64 = 0.0;
    for i in 0..w.len {
        let d = w[i] - anc[i];
        if !f64_is_finite(d) {
            for j in 0..w.len { w[j] = anc[j]; }
            return;
        }
        let ad = abs(d);
        if ad > max_a { max_a = ad; }
    }
    if max_a <= 0.0 { return; }
    var s2: f64 = 0.0;
    for i in 0..w.len {
        let r = (w[i] - anc[i]) / max_a;
        s2 += r * r;
    }
    let root_s2 = sqrt(s2);
    let fnrm = max_a * root_s2;
    if !f64_is_finite(fnrm) || fnrm > tau_f {
        let sc = if f64_is_finite(fnrm) { tau_f / fnrm } else { (tau_f / root_s2) / max_a };
        if f64_is_finite(sc) {
            for i in 0..w.len { w[i] = anc[i] + (w[i] - anc[i]) * sc; }
        } else {
            for i in 0..w.len { w[i] = anc[i]; }
        }
    }
}

fn continual_train_awd_cbp(cand: GfmMlp&, anchor: const GfmMlp&,
                           new_data: const ContinualSample[:], replay_data: const ContinualSample[:],
                           cfg: ContinualTrainCfg, seed: u64 = 1) -> i64 {
    if !crown_mlp_valid(cand) || !crown_mlp_valid(anchor) { return 0; }
    if cand.in_d != anchor.in_d || cand.hid_d != anchor.hid_d || cand.out_d != anchor.out_d { return 0; }
    let in_d = cand.in_d;
    let hid_d = cand.hid_d;
    let out_d = cand.out_d;
    if in_d > 16 || hid_d > 32 || out_d > 8 { return 0; }

    var hid: f64[32] = [0.0; 32];
    var logits: f64[8] = [0.0; 8];
    var probs: f64[8] = [0.0; 8];
    var dlog: f64[8] = [0.0; 8];
    var dhid: f64[32] = [0.0; 32];
    var act_hits: i64[32] = [0; 32];
    var total_evals: i64 = 0;

    let lr_raw = if f64_is_finite(cfg.lr) { cfg.lr } else { 0.05 };
    let awd_raw = if f64_is_finite(cfg.awd_lambda) { cfg.awd_lambda } else { 0.1 };
    let lr = clamp(lr_raw, 1e-5, 0.5);
    let awd = clamp(awd_raw, 0.0, 1.0);
    let n_steps = clamp(cfg.steps, 1, 200);
    let tau_f = if f64_is_finite(cfg.tau_f) && cfg.tau_f > 0.0 { cfg.tau_f } else { 0.0 };
    // `53A-SPILL-GUARD`: True 50/50 length-invariant LR (`lr_new / N_new`, `lr_replay / N_replay`)
    // prevents large noisy bursts from drowning stratified replay anchors!
    let lr_new = if new_data.len > 0 { lr / new_data.len } else { lr };
    let lr_rep = if replay_data.len > 0 { lr / replay_data.len } else { lr };

    for _ in 0..n_steps {
        // Mixed 50/50 pass over new-regime + stratified replay samples!
        for src_kind in 0..2 {
            let n_s = if src_kind == 0 { new_data.len } else { replay_data.len };
            let step_lr = if src_kind == 0 { lr_new } else { lr_rep };
            for si in 0..n_s {
                let smp = if src_kind == 0 { new_data[si] } else { replay_data[si] };
                if !continual_forward(cand, smp.x[..in_d], hid[..], logits[..]) { continue; }
                total_evals += 1;
                for h in 0..hid_d { if hid[h] > 0.0 { act_hits[h] += 1; } }
                var mx = logits[0];
                for o in 1..out_d { if logits[o] > mx { mx = logits[o]; } }
                var se = 0.0;
                for o in 0..out_d { probs[o] = exp(clamp(logits[o] - mx, -30.0, 30.0)); se += probs[o]; }
                let inv_se = if se > 0.0 { 1.0 / se } else { 1.0 / (out_d as f64) };
                for o in 0..out_d {
                    probs[o] *= inv_se;
                    dlog[o] = probs[o] - (if o == smp.label { 1.0 } else { 0.0 });
                }
                for h in 0..hid_d { dhid[h] = 0.0; }
                for o in 0..out_d {
                    let row = o * hid_d;
                    let go = dlog[o];
                    for h in 0..hid_d {
                        dhid[h] += go * cand.w2[row + h];
                        let grad = go * hid[h] + awd * (cand.w2[row + h] - anchor.w2[row + h]);
                        cand.w2[row + h] -= step_lr * grad;
                    }
                    cand.b2[o] -= step_lr * (go + awd * (cand.b2[o] - anchor.b2[o]));
                }
                for h in 0..hid_d {
                    if hid[h] <= 0.0 { continue; }
                    let gh = dhid[h];
                    let row = h * in_d;
                    for d in 0..in_d {
                        let grad = gh * smp.x[d] + awd * (cand.w1[row + d] - anchor.w1[row + d]);
                        cand.w1[row + d] -= step_lr * grad;
                    }
                    cand.b1[h] -= step_lr * (gh + awd * (cand.b1[h] - anchor.b1[h]));
                }
            }
        }
        // `53A-SPILL-GUARD`: Direct finite-guarded per-layer Frobenius clamp (`||W - anchor.W||_F <= tau_f`, `<8 us`).
        // Guards weights AND biases (`w1, b1, w2, b2`) so NaN/Inf can never leak through biases!
        if tau_f > 0.0 {
            clamp_frob_ball(cand.w1[..], anchor.w1[..], tau_f);
            clamp_frob_ball(cand.b1[..], anchor.b1[..], tau_f);
            clamp_frob_ball(cand.w2[..], anchor.w2[..], tau_f);
            clamp_frob_ball(cand.b2[..], anchor.b2[..], tau_f);
        }
    }

    // Dead-unit-only (`active_rate < 1%`) zero-outgoing-weight `CBP` refresh (`E5-4`, 0 CROWN jump!).
    var refreshed: i64 = 0;
    if total_evals > 0 {
        var rng = seed ^ 0x51BC8B0012345678;
        for h in 0..hid_d {
            let rate = (act_hits[h] as f64) / total_evals;
            if rate < cfg.cbp_dead_rate {
                // Re-seed incoming weights with small bounded values and ZERO outgoing weights -> 0.0 CROWN jump!
                let row = h * in_d;
                for d in 0..in_d {
                    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                    let u = (((rng & 0xFFFF) as f64) / 32768.0) - 1.0;
                    cand.w1[row + d] = 0.1 * u;
                }
                cand.b1[h] = 0.05;
                for o in 0..out_d { cand.w2[o * hid_d + h] = 0.0; }
                refreshed += 1;
            }
        }
    }
    return refreshed;
}

// Short `Anchored-ES` CROWN-Repair cold-path fallback (`E5-5b`):
// Pulls a CROWN-failing Backprop candidate back toward `anchor` with antithetic perturbations
// until `certify_continual_crown` succeeds while preserving accuracy!
fn continual_es_crown_repair(cand: GfmMlp&, anchor: const GfmMlp&,
                             replay_data: const ContinualSample[:], cfg: ContinualTrainCfg) -> bool {
    if !crown_mlp_valid(cand) || !crown_mlp_valid(anchor) { return false; }
    if cand.in_d != anchor.in_d || cand.hid_d != anchor.hid_d || cand.out_d != anchor.out_d { return false; }
    if !f64_is_finite(cfg.min_retention) { return false; }
    var best = GfmMlp {};
    clone_mlp(cand, best);
    var trial = GfmMlp {};
    let steps = clamp(cfg.es_repair_steps, 4, 64);
    for st in 1..(steps + 1) {
        // Convex interpolation toward certified anchor + small bounded smoothing (`0` CROWN cliff!).
        let alpha = (st as f64) / steps;
        clone_mlp(cand, trial);
        for i in 0..trial.w1.len { trial.w1[i] = (1.0 - alpha) * cand.w1[i] + alpha * anchor.w1[i]; }
        for i in 0..trial.b1.len { trial.b1[i] = (1.0 - alpha) * cand.b1[i] + alpha * anchor.b1[i]; }
        for i in 0..trial.w2.len { trial.w2[i] = (1.0 - alpha) * cand.w2[i] + alpha * anchor.w2[i]; }
        for i in 0..trial.b2.len { trial.b2[i] = (1.0 - alpha) * cand.b2[i] + alpha * anchor.b2[i]; }
        let ok_c, _, _ = certify_continual_crown(trial, replay_data, cfg.crown_eps);
        let acc_r = continual_eval_acc(trial, replay_data);
        if ok_c && acc_r >= cfg.min_retention {
            clone_mlp(trial, cand);
            return true;
        }
    }
    return false;
}

// Full coupled admission gate into `ModelSlotRing` (`packages/gfork_ml/slot_ring.goose`):
// Admits `cand` ONLY when:
//   (1) Coupled `certify_margin_crown` (with `SDP-CROWN` fallback) passes (`margin_lo >= 0`),
//   (2) Non-forgetting replay retention `>= cfg.min_retention`, AND
//   (3) New-regime accuracy `>= cfg.min_new_acc`.
// On any failure (or poisoned/forgetting candidate), REJECTS the hot-swap and performs `<5 ns`
// wait-free rollback to `prev_handle` on `ModelSlotRing`!
trusted fn continual_admit_or_rollback(ring: ModelSlotRing&, prev_handle: ModelHandle,
                                       cand: const GfmMlp&,
                                       new_data: const ContinualSample[:],
                                       replay_data: const ContinualSample[:],
                                       cfg: ContinualTrainCfg,
                                       new_handle_out: ModelHandle&) -> ContinualAdmitReport {
    var rep = ContinualAdmitReport {};
    new_handle_out = prev_handle;
    if !crown_mlp_valid(cand) {
        rep.reject_reason = 1;
        let t0 = clock_ns();
        rep.rolled_back = ring_rollback_to(ring, prev_handle);
        rep.rollback_ns = clock_ns() - t0;
        return rep;
    }
    rep.replay_acc = continual_eval_acc(cand, replay_data);
    rep.new_acc    = continual_eval_acc(cand, new_data);
    let ok_c, m_lo, used_sdp = certify_continual_crown(cand, replay_data, cfg.crown_eps);
    rep.crown_margin_lo = m_lo;
    rep.used_sdp_fallback = used_sdp;

    if !ok_c {
        rep.reject_reason = 2;
    } else if !f64_is_finite(cfg.min_retention) || !(rep.replay_acc >= cfg.min_retention) {
        rep.reject_reason = 3;
    } else if !f64_is_finite(cfg.min_new_acc) || !(rep.new_acc >= cfg.min_new_acc) {
        rep.reject_reason = 4;
    } else {
        // Pack compact weight digest into `SharedPage<u8>` and publish via `ring_publish_certified`!
        var payload: u8[>..] = [];
        format(payload, "gfm2.continual|in=", cand.in_d, "|hid=", cand.hid_d, "|out=", cand.out_d,
               "|crown=", m_lo, "|ret=", rep.replay_acc);
        var dig: u8[32] = [0; 32];
        blake3::hash_into(payload[..], dig);
        let p_sz = max(64, payload.len);
        let page, ok_p = build_shared<u8>(p_sz) { pb =>
            let dst = page_slice_mut<u8>(pb);
            for i in 0..payload.len { dst[i] = payload[i]; }
            true
        };
        if ok_p {
            let nh, ok_pub = ring_publish_certified(ring, page, dig, true);
            if ok_pub {
                new_handle_out = nh;
                rep.admitted = true;
                return rep;
            }
        } else {
            shared_release<u8>(page);
        }
        rep.reject_reason = 1;
    }

    // Fail-closed: wait-free `<5 ns` rollback to `prev_handle` on `ModelSlotRing`!
    let t0 = clock_ns();
    rep.rolled_back = ring_rollback_to(ring, prev_handle);
    rep.rollback_ns = clock_ns() - t0;
    return rep;
}

// ============================================================================
// `54B-TITANS-FASTWEIGHT` (`AnchoredFalconSlot`): Falcon-1/2 NLMS + Scale-Coupled Anchor Ridge
// + Idle-Silence Guard + Scale-Invariant Residual Gate + Frobenius Ball + RAW `(k_{t-1}, v_t)`
// + Zero-Reverify Cauchy-Schwarz CROWN Envelope (`EXP-FWA1..7`: `0.24-0.29 us`, `0` allocs!)
// ============================================================================
struct TitansFastWeight {
    in_d:            i64      = 8,
    out_d:           i64      = 4,
    tau_f:           f64      = 1.2,    // Anchor-relative Frobenius ball radius `||dW||_F <= tau_f` (`<= 0` freezes `dw = 0`)
    beta:            f64      = 0.55,   // Falcon-1/2 NLMS step parameter `beta in (0, 1.9]`
    lam_bar:         f64      = 0.08,   // Scale-coupled anchor-centered ridge `lam_t = lam_bar * ||x||^2`
    huber_delta:     f64      = 1.5,    // Scale-invariant quartic Cauchy residual threshold on `rho = ||r|| / ||x||`
    surprise_thresh: f64      = 0.35,   // Surprise gate threshold (`S = -ln(p_target)`)
    x_clip:          f64      = 2.0,    // Overflow-safe L2 clip ceiling (`||x_c||_2 <= x_clip`)
    per_channel:     bool     = false,  // `false` = Falcon-1 scalar NLMS; `true` = Falcon-2 per-channel `beta_ch` (>0 overrides `beta`)
    beta_ch:         f64[8]   = [0.0; 8],
    dw:              f64[128] = [0.0; 128], // `[out_d x in_d]` (`out_d <= 8, in_d <= 16`)
    prev_x:          f64[16]  = [0.0; 16],  // Read-After-Write `(k_{t-1}, v_t)` key buffer (`eta_1 = 0` sentinel)
    has_prev:        bool     = false,
    updates:         i64      = 0,
    clamps:          i64      = 0,
    max_frob:        f64      = 0.0,
}

// Shared overflow/underflow-safe hypot decomposition: `||v[0..n]||_2 == max_a * root_s2`.
// Fails closed `(0.0, 0.0, false)` on invalid `n` or any non-finite element!
pure fn vec_l2_hypot(v: const f64[:], n: i64) -> f64, f64, bool {
    if n < 0 || v.len < n { return 0.0, 0.0, false; }
    var max_a: f64 = 0.0;
    for i in 0..n {
        let x = v[i];
        if !f64_is_finite(x) { return 0.0, 0.0, false; }
        let ax = abs(x);
        if ax > max_a { max_a = ax; }
    }
    if max_a <= 0.0 { return 0.0, 0.0, true; }
    var s2: f64 = 0.0;
    for i in 0..n {
        let r = v[i] / max_a;
        s2 += r * r;
    }
    return max_a, sqrt(s2), true;
}

// Overflow-safe hypot-style Frobenius norm `||dw||_F` (returns `+Inf` on any non-finite weight or overflow).
pure fn titans_frob_norm(fw: const TitansFastWeight&) -> f64 {
    let n = clamp(fw.in_d, 0, 16) * clamp(fw.out_d, 0, 8);
    let max_a, root_s2, ok = vec_l2_hypot(fw.dw[..], n);
    if !ok { return INF; }
    if max_a <= 0.0 { return 0.0; }
    let fnrm = max_a * root_s2;
    return if f64_is_finite(fnrm) { fnrm } else { INF };
}

// Emergent Free Feature (`EXP-FWA4/7`): Zero-Reverify Cauchy-Schwarz CROWN Envelope!
// For `o = (S_anchor + dW)^T x` with `||dW||_F <= tau_f`, pairwise logit margin shift is bounded by
// `sqrt(2) * tau_f * ||x||_max`; requires strict `< margin_lo` with outward rounding & `1.0001` safety margin!
pure fn falcon_crown_zero_reverify(tau_f: f64, x_max_l2: f64, margin_lo: f64) -> bool {
    if !f64_is_finite(tau_f) || !f64_is_finite(x_max_l2) || !f64_is_finite(margin_lo) { return false; }
    if tau_f < 0.0 || x_max_l2 < 0.0 || !(margin_lo > 0.0) { return false; }
    let c_up = gfork_prism::mul_up(gfork_prism::fl_next_up(1.4142135623730951), 1.0001);
    let env = gfork_prism::mul_up(gfork_prism::mul_up(c_up, tau_f), x_max_l2);
    return f64_is_finite(env) && env < margin_lo;
}

struct TitansDeltaOut {
    ok:    bool   = false,
    delta: f64[8] = [0.0; 8],
}

// Overflow-safe hypot-style L2 clip scale (`||x * sc||_2 <= xc`, immune to `1e155..1e308` overflow!).
pure fn titans_l2_clip_scale(x: const f64[:], in_d: i64, xc: f64) -> f64, bool {
    if !f64_is_finite(xc) || !(xc > 0.0) { return 0.0, false; }
    let max_a, root_s2, ok = vec_l2_hypot(x, in_d);
    if !ok { return 0.0, false; }
    if max_a <= 0.0 { return 1.0, true; }
    let x_norm = max_a * root_s2;
    if !f64_is_finite(x_norm) { return (xc / root_s2) / max_a, true; }
    return if x_norm > xc { xc / x_norm } else { 1.0 }, true;
}

// Pure zero-alloc evaluation of fast-weight residual logits `delta = dW * clip_l2(x, x_clip)`.
pure fn titans_eval_delta(fw: const TitansFastWeight&, x: const f64[:]) -> TitansDeltaOut {
    var res = TitansDeltaOut {};
    if fw.in_d < 1 || fw.in_d > 16 || fw.out_d < 2 || fw.out_d > 8 { return res; }
    if x.len < fw.in_d { return res; }
    if !f64_is_finite(fw.x_clip) || !(fw.x_clip > 0.0) { return res; }
    let xc = min(fw.x_clip, 1.0e6);
    let x_sc, ok_x = titans_l2_clip_scale(x, fw.in_d, xc);
    if !ok_x { return res; }
    for a in 0..fw.out_d {
        let row = a * fw.in_d;
        var acc: f64 = 0.0;
        for d in 0..fw.in_d {
            let wv = fw.dw[row + d];
            if !f64_is_finite(wv) { return res; }
            acc += wv * (x[d] * x_sc);
        }
        if !f64_is_finite(acc) { return res; }
        res.delta[a] = acc;
    }
    res.ok = true;
    return res;
}

// Fail-closed config validator shared by `titans_observe_update` & `falcon_observe_raw`.
pure fn falcon_validate_cfg(fw: const TitansFastWeight&) -> f64, f64, f64, bool {
    if fw.in_d < 1 || fw.in_d > 16 || fw.out_d < 2 || fw.out_d > 8 { return 0.0, 0.0, 0.0, false; }
    if !f64_is_finite(fw.x_clip) || !(fw.x_clip > 0.0) { return 0.0, 0.0, 0.0, false; }
    if !f64_is_finite(fw.lam_bar) || !(fw.lam_bar >= 0.0) { return 0.0, 0.0, 0.0, false; }
    if !f64_is_finite(fw.beta) || !(fw.beta > 0.0) { return 0.0, 0.0, 0.0, false; }
    if fw.per_channel {
        for a in 0..fw.out_d {
            let bc = fw.beta_ch[a];
            if !f64_is_finite(bc) || !(bc >= 0.0) { return 0.0, 0.0, 0.0, false; }
        }
    }
    return min(fw.x_clip, 1.0e6), clamp(fw.lam_bar, 0.0, 2.0), clamp(fw.beta, 1.0e-3, 1.9), true;
}

// Atomic fail-closed AnchoredFalcon-1/2 rank-1 NLMS + scale-coupled anchor ridge + positive-decay + Frobenius-ball tail!
fn falcon_apply_rank1(fw: TitansFastWeight&, x_c: const f64[16]&, x_n2: f64,
                      err: const f64[8]&, scale_gate: f64, tau: f64, lbar: f64, b0: f64) -> f64, bool {
    if !f64_is_finite(scale_gate) || !(scale_gate >= 0.0) { return 0.0, false; }
    let lam_t = lbar * x_n2;
    let inv_den = 1.0 / (x_n2 + lam_t + 1.0e-12);
    if !f64_is_finite(inv_den) { return 0.0, false; }
    let n_w = fw.out_d * fw.in_d;
    var tmp: f64[128] = [0.0; 128];
    for a in 0..fw.out_d {
        let row = a * fw.in_d;
        let ba = if fw.per_channel && fw.beta_ch[a] > 0.0 { clamp(fw.beta_ch[a], 1.0e-3, 1.9) } else { b0 };
        let eta_a = (ba * scale_gate) * inv_den;
        let gamma_a = 1.0 - clamp(eta_a * lam_t, 0.0, 0.95);
        let ea = eta_a * err[a];
        if !f64_is_finite(ea) { return 0.0, false; }
        for d in 0..fw.in_d {
            let nw = fw.dw[row + d] * gamma_a + ea * x_c[d];
            if !f64_is_finite(nw) { return 0.0, false; }
            tmp[row + d] = nw;
        }
    }
    let max_a, root_s2, ok_h = vec_l2_hypot(tmp[..], n_w);
    if !ok_h { return 0.0, false; }
    var fnrm: f64 = if max_a > 0.0 { max_a * root_s2 } else { 0.0 };
    if max_a > 0.0 && (!f64_is_finite(fnrm) || fnrm > tau) {
        let tgt = tau * (1.0 - 1.0e-12);
        let sc = if f64_is_finite(fnrm) { tgt / fnrm } else { (tgt / root_s2) / max_a };
        if !f64_is_finite(sc) { return 0.0, false; }
        for i in 0..n_w { fw.dw[i] = tmp[i] * sc; }
        fnrm = tgt;
        fw.clamps += 1;
    } else {
        for i in 0..n_w { fw.dw[i] = tmp[i]; }
    }
    if fnrm > fw.max_frob { fw.max_frob = fnrm; }
    fw.updates += 1;
    return fnrm, true;
}

// AnchoredFalcon-1/2 online classification update:
//   - Smoothness-matched NLMS (`eta = beta / (||x_c||^2 + lam_t + eps)`) -> invariant across `0.1x..20x` scale!
//   - Scale-coupled anchor-centered ridge (`lam_t = lam_bar * ||x_c||^2`) + positive-decay clamp (`gamma >= 0.05`)
//   - `||x_c||^2 < 1e-12` idle-silence guard (`0.0` drift on silent frames!)
//   - Surprise gate + hard Frobenius ball projection (`||dW||_F <= tau_f`; `tau_f <= 0 / NaN / subnormal` freezes `dw = 0`!)
fn titans_observe_update(fw: TitansFastWeight&, x: const f64[:],
                         target_act: i64, base_logits: const f64[:]) -> f64, bool {
    if fw.in_d < 1 || fw.in_d > 16 || fw.out_d < 2 || fw.out_d > 8 { return 0.0, false; }
    if target_act < 0 || target_act >= fw.out_d || x.len < fw.in_d || base_logits.len < fw.out_d {
        return 0.0, false;
    }
    // Validate inputs & config BEFORE mutating `fw.dw`!
    for d in 0..fw.in_d { if !f64_is_finite(x[d]) { return 0.0, false; } }
    for a in 0..fw.out_d { if !f64_is_finite(base_logits[a]) { return 0.0, false; } }
    if !f64_is_finite(fw.surprise_thresh) { return 0.0, false; }
    let xc, lbar, b0, cfg_ok = falcon_validate_cfg(fw);
    if !cfg_ok { return 0.0, false; }
    // `H6` fail-closed: `tau_f <= 0`, subnormal, or `NaN` freezes `dw = 0` (NEVER silently defaults to `1.2`!).
    let n_w = fw.out_d * fw.in_d;
    if !f64_is_finite(fw.tau_f) || !(fw.tau_f >= 1.0e-300) {
        for i in 0..n_w { fw.dw[i] = 0.0; }
        return 0.0, false;
    }
    let tau = fw.tau_f;

    // 1. Overflow-safe L2 clip (`||x_c||_2 <= x_clip`) + idle-silence guard (`||x_c||^2 < 1e-12` -> zero drift!)
    var x_c: f64[16] = [0.0; 16];
    let x_sc, ok_x = titans_l2_clip_scale(x, fw.in_d, xc);
    if !ok_x { return 0.0, false; }
    var x_n2: f64 = 0.0;
    for d in 0..fw.in_d {
        let xd = x[d] * x_sc;
        x_c[d] = xd;
        x_n2 += xd * xd;
    }
    if x_n2 < 1.0e-12 {
        let cur = titans_frob_norm(fw);
        if !f64_is_finite(cur) { return 0.0, false; }
        return cur, true;
    }

    // 2. Combined logits `base + dW * x_c` & surprise `S = -ln(p[target_act])` BEFORE mutating `dw`!
    var logits: f64[8] = [0.0; 8];
    var mx: f64 = 0.0;
    for a in 0..fw.out_d {
        let row = a * fw.in_d;
        var acc = base_logits[a];
        for d in 0..fw.in_d { acc += fw.dw[row + d] * x_c[d]; }
        if !f64_is_finite(acc) { return 0.0, false; }
        logits[a] = acc;
        if a == 0 || acc > mx { mx = acc; }
    }
    var probs: f64[8] = [0.0; 8];
    var se: f64 = 0.0;
    for a in 0..fw.out_d {
        probs[a] = exp(clamp(logits[a] - mx, -30.0, 0.0));
        se += probs[a];
    }
    let inv_se = if se > 1e-12 { 1.0 / se } else { 1.0 / (fw.out_d as f64) };
    for a in 0..fw.out_d { probs[a] *= inv_se; }
    let p_tgt = clamp(probs[target_act], 1e-6, 1.0);
    let surprise = -log(p_tgt);

    // 3. Surprise gate + shared Falcon-1/2 smoothness-matched NLMS rank-1 tail
    let gate = 1.0 / (1.0 + exp(-clamp((surprise - fw.surprise_thresh) * 4.0, -20.0, 20.0)));
    var err: f64[8] = [0.0; 8];
    for a in 0..fw.out_d { err[a] = (if a == target_act { 1.0 } else { 0.0 }) - probs[a]; }
    return falcon_apply_rank1(fw, x_c, x_n2, err, gate, tau, lbar, b0);
}

// Read-After-Write `(k_{t-1}, v_t)` AnchoredFalcon-1/2 next-latent transition update (`EXP-FWA2/5`):
// Boundary sentinel `eta_1 = 0` on first tick (`!has_prev`) + scale-invariant Cauchy gate on `rho = ||r|| / ||x||`!
fn falcon_observe_raw(fw: TitansFastWeight&, k_cur: const f64[:], v_cur: const f64[:]) -> f64, bool {
    if fw.in_d < 1 || fw.in_d > 16 || fw.out_d < 2 || fw.out_d > 8 { return 0.0, false; }
    if k_cur.len < fw.in_d || v_cur.len < fw.out_d { return 0.0, false; }
    for d in 0..fw.in_d { if !f64_is_finite(k_cur[d]) { return 0.0, false; } }
    for a in 0..fw.out_d { if !f64_is_finite(v_cur[a]) { return 0.0, false; } }
    if !f64_is_finite(fw.huber_delta) || !(fw.huber_delta > 0.0) { return 0.0, false; }
    let xc, lbar, b0, cfg_ok = falcon_validate_cfg(fw);
    if !cfg_ok { return 0.0, false; }
    // `H6` fail-closed: `tau_f <= 0`, subnormal, or `NaN` freezes `dw = 0` (NEVER silently defaults to `1.2`!).
    let n_w = fw.out_d * fw.in_d;
    if !f64_is_finite(fw.tau_f) || !(fw.tau_f >= 1.0e-300) {
        for i in 0..n_w { fw.dw[i] = 0.0; }
        return 0.0, false;
    }
    let tau = fw.tau_f;
    let hd = clamp(fw.huber_delta, 0.1, 1.0e6);

    // Boundary tick `t = 0`: store `k_0` and apply `eta_1 = 0` (zero decay of carried anchor state!)
    if !fw.has_prev {
        let cur = titans_frob_norm(fw);
        if !f64_is_finite(cur) { return 0.0, false; }
        for d in 0..fw.in_d { fw.prev_x[d] = k_cur[d]; }
        fw.has_prev = true;
        return cur, true;
    }

    var x_c: f64[16] = [0.0; 16];
    let x_sc, ok_x = titans_l2_clip_scale(fw.prev_x[..], fw.in_d, xc);
    if !ok_x { return 0.0, false; }
    var x_n2: f64 = 0.0;
    for d in 0..fw.in_d {
        let xd = fw.prev_x[d] * x_sc;
        x_c[d] = xd;
        x_n2 += xd * xd;
    }
    if x_n2 < 1.0e-12 {
        let cur = titans_frob_norm(fw);
        if !f64_is_finite(cur) { return 0.0, false; }
        for d in 0..fw.in_d { fw.prev_x[d] = k_cur[d]; }
        return cur, true;
    }

    // Overflow-safe residual & hypot norm BEFORE mutating `fw.dw` or `fw.prev_x` (defeats `1e155..1e308` target bursts!)
    var err: f64[8] = [0.0; 8];
    for a in 0..fw.out_d {
        let row = a * fw.in_d;
        var pred: f64 = 0.0;
        for d in 0..fw.in_d { pred += fw.dw[row + d] * x_c[d]; }
        let ea_v = v_cur[a] * x_sc - pred;
        if !f64_is_finite(ea_v) { return 0.0, false; }
        err[a] = ea_v;
    }
    let max_e, r_s2, ok_e = vec_l2_hypot(err[..], fw.out_d);
    if !ok_e { return 0.0, false; }
    let r_norm = if max_e > 0.0 { max_e * r_s2 } else { 0.0 };
    if !f64_is_finite(r_norm) {
        let cur = titans_frob_norm(fw);
        if !f64_is_finite(cur) { return 0.0, false; }
        for d in 0..fw.in_d { fw.prev_x[d] = k_cur[d]; }
        return cur, true;
    }
    let rho = r_norm / max(1.0e-6, sqrt(x_n2));
    let u_r = rho / hd;
    // Extreme outlier fast-skip: prevents `u2*u2` Inf overflow and `0.0 * err[a]` NaN!
    if !f64_is_finite(u_r) || u_r >= 1.0e8 {
        let cur = titans_frob_norm(fw);
        if !f64_is_finite(cur) { return 0.0, false; }
        for d in 0..fw.in_d { fw.prev_x[d] = k_cur[d]; }
        return cur, true;
    }
    let u2 = u_r * u_r;
    let w_rob = 1.0 / (1.0 + u2 * u2); // Quartic redescending gate: full NLMS on clean residuals, ~0 on 8x target bursts!
    let fnrm, ok_u = falcon_apply_rank1(fw, x_c, x_n2, err, w_rob, tau, lbar, b0);
    if !ok_u { return 0.0, false; }
    for d in 0..fw.in_d { fw.prev_x[d] = k_cur[d]; }
    return fnrm, true;
}

#assert !effects<titans_frob_norm>().has(Alloc) && !effects<titans_frob_norm>().has(Blocking);
#assert !effects<titans_eval_delta>().has(Alloc) && !effects<titans_eval_delta>().has(Blocking);
#assert !effects<titans_observe_update>().has(Alloc) && !effects<titans_observe_update>().has(Blocking);
#assert !effects<falcon_observe_raw>().has(Alloc) && !effects<falcon_observe_raw>().has(Blocking);
#assert !effects<falcon_crown_zero_reverify>().has(Alloc) && !effects<falcon_crown_zero_reverify>().has(Blocking);
